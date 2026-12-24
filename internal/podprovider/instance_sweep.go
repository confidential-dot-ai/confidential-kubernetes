package podprovider

import (
	"context"
	"errors"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

// List Pods after Cloud so a live Pod protects its instance even if the
// record was lost. Pod UIDs cannot be reused.
func (r *Reconciler) sweepInstances(ctx context.Context) error {
	if err := r.ownsNode(ctx); err != nil {
		return fmt.Errorf("provider node: %w", err)
	}
	instances, err := r.cloud.List(ctx, r.cfg.ProviderID)
	if err != nil {
		return err
	}
	var pods corev1.PodList
	if err := r.client.List(ctx, &pods, client.MatchingFields{"spec.nodeName": r.cfg.NodeName}); err != nil {
		return fmt.Errorf("list provider Pods: %w", err)
	}
	if pods.Continue != "" {
		return errors.New("incomplete provider Pod list")
	}
	live := make(map[string]bool)
	for i := range pods.Items {
		pod := &pods.Items[i]
		if pod.DeletionTimestamp.IsZero() && pod.Annotations[Annotation] == "true" {
			live[identityKey(r.cfg.ProviderID, string(pod.UID))] = true
		}
	}
	var errs []error
	candidates := 0
	for i := range instances {
		candidate, err := r.sweepInstance(ctx, &instances[i], live)
		if candidate {
			candidates++
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("instance %s: %w", instances[i].ID, err))
		}
	}
	log.FromContext(ctx).Info("Pod CVM instance sweep", "candidates", candidates, "deleteOrphanInstances", r.cfg.DeleteOrphans)
	return errors.Join(errs...)
}

// Any record protects the instance. Recheck absence under the lock before
// reserving the key so another Pod can reconcile during the Cloud request.
func (r *Reconciler) sweepInstance(ctx context.Context, in *instance, live map[string]bool) (bool, error) {
	allocation := in.Labels[allocationLabel]
	key := recordPrefix + allocation
	if in.ID == "" || in.Status == "terminated" || in.Labels[providerLabel] != r.cfg.ProviderID || !allocationValue.MatchString(allocation) {
		return false, nil
	}
	if _, _, err := r.loadRecord(ctx, key); live[key] && err != nil {
		return false, fmt.Errorf("live Pod has no readable record %s/%s: %w", r.cfg.Namespace, key, err)
	} else if !notFound(err) {
		return false, err
	}
	r.mu.Lock()
	if _, _, err := r.loadRecord(ctx, key); !notFound(err) {
		r.mu.Unlock()
		return false, err
	}
	r.sweeping = key
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		r.sweeping = ""
		r.mu.Unlock()
	}()
	// Cleanup may have removed the instance and its record since List.
	current, err := r.cloud.Get(ctx, in.ID)
	if errors.Is(err, errCloudNotFound) {
		return false, nil
	}
	if err != nil || current.Status == "terminated" {
		return false, err
	}
	if current.ID != in.ID || current.Labels[providerLabel] != r.cfg.ProviderID || current.Labels[allocationLabel] != allocation {
		return false, errors.New("instance identity changed since listing")
	}
	// Labels identify candidates. Only the original create key authorizes deletion.
	var launch *instance
	if r.cfg.DeleteOrphans {
		launch, err = r.cloud.Find(ctx, key)
	}
	if err := r.ownsNode(ctx); err != nil {
		return false, fmt.Errorf("provider node: %w", err)
	}
	log.FromContext(ctx).Info("Pod CVM orphan candidate", "deleteOrphanInstances", r.cfg.DeleteOrphans, "instance", in.ID, "record", key, "namespace", r.cfg.Namespace)
	if !r.cfg.DeleteOrphans || err != nil {
		return true, err
	}
	if launch == nil || launch.ID != in.ID {
		return true, errors.New("cloud idempotency key does not identify this instance")
	}
	return true, r.cloud.Delete(ctx, in.ID)
}
