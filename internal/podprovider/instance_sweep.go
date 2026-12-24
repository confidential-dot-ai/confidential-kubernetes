package podprovider

import (
	"context"
	"errors"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

// List Pods after Cloud so a new Pod is visible before classifying its instance.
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
		if err := ctx.Err(); err != nil {
			return err
		}
		candidate, err := r.sweepInstance(ctx, &instances[i], live)
		if candidate {
			candidates++
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("instance %s: %w", instances[i].ID, err))
		}
	}
	log.FromContext(ctx).Info("Pod CVM instance sweep", "candidates", candidates)
	return errors.Join(errs...)
}

// An absent local record is a reason to report an instance. Only the
// record-backed cleanup path has enough information to delete it.
func (r *Reconciler) sweepInstance(ctx context.Context, in *instance, live map[string]bool) (bool, error) {
	allocation := in.Labels[allocationLabel]
	key := recordPrefix + allocation
	if in.ID == "" || in.Status == "terminated" || in.Labels[providerLabel] != r.cfg.ProviderID || !allocationValue.MatchString(allocation) {
		return false, nil
	}
	if _, _, err := r.loadRecord(ctx, key); !notFound(err) {
		if live[key] && err != nil {
			return false, fmt.Errorf("live Pod has no readable record %s/%s: %w", r.cfg.Namespace, key, err)
		}
		return false, err
	}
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
	if err := r.ownsNode(ctx); err != nil {
		return false, fmt.Errorf("provider node: %w", err)
	}
	// A record may have appeared while Cloud answered.
	if _, _, err := r.loadRecord(ctx, key); live[key] && err != nil {
		return false, fmt.Errorf("live Pod has no readable record %s/%s: %w", r.cfg.Namespace, key, err)
	} else if !notFound(err) {
		return false, err
	}
	log.FromContext(ctx).Info("Pod CVM orphan candidate", "instance", in.ID, "record", key, "namespace", r.cfg.Namespace)
	return true, nil
}
