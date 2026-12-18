package podprovider

import (
	"context"
	"errors"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// decidedDestructions each give a record one of the facts that decide its instance's destruction.
var decidedDestructions = map[string]func(*record){
	"the Pod ended": func(rec *record) {
		rec.TerminalStatus = &corev1.PodStatus{Phase: corev1.PodSucceeded}
	},
	"destruction was requested": func(rec *record) {
		rec.DeleteRequested = true
	},
	"destruction is confirmed": func(rec *record) {
		rec.Deleted = true
	},
}

// editRecord saves a record that loadRecord accepts, written past the provider's own steps.
func editRecord(t *testing.T, r *Reconciler, pod *corev1.Pod, edit func(*record)) {
	t.Helper()
	rec, secret, err := r.loadRecord(context.Background(), identityKey(r.cfg.ProviderID, string(pod.UID)))
	if err != nil {
		t.Fatal(err)
	}
	edit(rec)
	if err := r.save(context.Background(), rec, secret); err != nil {
		t.Fatal(err)
	}
}

func TestPodWhoseInstanceDestructionIsDecidedIsNeverRunAgain(t *testing.T) {
	t.Parallel()
	for name, decide := range decidedDestructions {
		t.Run(name, func(t *testing.T) {
			pod := fixturePod()
			r, cloud, guest := fixture(t, pod)
			runToRunning(t, r, pod)
			editRecord(t, r, pod, decide)
			reads, sends := guest.reads, guest.sends

			for range 2 {
				if err := reconcile(t, r, pod); err != nil {
					t.Fatal(err)
				}
			}
			if guest.reads != reads || guest.sends != sends || cloud.createCalls != 1 {
				t.Fatalf(
					"%d guest reads, %d sends, %d creates after the decision, want 0, 0 and the first create only",
					guest.reads-reads,
					guest.sends-sends,
					cloud.createCalls,
				)
			}
			if endpoints := getPod(t, r, pod).Annotations[endpointsAnnotation]; endpoints != "" {
				t.Fatalf("endpoints %q still published, want them withdrawn", endpoints)
			}
		})
	}
}

func TestDeletionDoesNotWaitOnceTheInstanceDestructionIsDecided(t *testing.T) {
	t.Parallel()
	for name, decide := range decidedDestructions {
		t.Run(name, func(t *testing.T) {
			pod := fixturePod()
			r, cloud := fixtureReconciler(t, pod)
			runToRunning(t, r, pod)
			editRecord(t, r, pod, decide)
			cloud.in.Status = "terminated"
			deleteWithGraceLeft(t, r, pod, 30*time.Second)

			if err := reconcile(t, r, pod); err != nil {
				t.Fatal(err)
			}
			if err := r.client.Get(context.Background(), client.ObjectKeyFromObject(pod), &corev1.Pod{}); !notFound(err) {
				t.Fatalf("Pod still held inside its grace period (%v), want it released in this pass", err)
			}
		})
	}
}

func TestPodWhoseInstanceDestructionIsDecidedIsCleanedUpWhileItsVirtualNodeIsUnavailable(t *testing.T) {
	t.Parallel()
	for name, decide := range decidedDestructions {
		t.Run(name, func(t *testing.T) {
			pod := fixturePod()
			r, cloud := fixtureReconciler(t, pod)
			runToRunning(t, r, pod)
			editRecord(t, r, pod, decide)
			cloud.in.Status = "terminated"
			r.ownsNode = func(context.Context) error {
				return errors.New("node unavailable")
			}

			if err := reconcile(t, r, pod); err != nil {
				t.Fatalf("pass failed (%v), want the cleanup to go on without the node", err)
			}
			if !getRecord(t, r, pod).Deleted {
				t.Fatal("instance's destruction not confirmed, want the cleanup to go on without the node")
			}
		})
	}
}

func TestRecordThatAppearsBetweenTwoReadsIsNotRunAgain(t *testing.T) {
	t.Parallel()
	for name, decide := range decidedDestructions {
		t.Run(name, func(t *testing.T) {
			pod := fixturePod()
			r, cloud, guest := fixture(t, pod)
			runToRunning(t, r, pod)
			editRecord(t, r, pod, decide)
			reads, sends := guest.reads, guest.sends
			r.client = interceptor.NewClient(r.client.(client.WithWatch), interceptor.Funcs{
				Get: missTheFirstRecordRead(),
			})

			if err := reconcile(t, r, pod); err != nil {
				t.Fatal(err)
			}
			if guest.reads != reads || guest.sends != sends || cloud.createCalls != 1 {
				t.Fatalf(
					"%d guest reads, %d sends, %d creates after the decision, want 0, 0 and the first create only",
					guest.reads-reads,
					guest.sends-sends,
					cloud.createCalls,
				)
			}
			if endpoints := getPod(t, r, pod).Annotations[endpointsAnnotation]; endpoints != "" {
				t.Fatalf("endpoints %q still published, want them withdrawn", endpoints)
			}
		})
	}
}

// missTheFirstRecordRead answers NotFound to the first Secret read and passes every later read through.
func missTheFirstRecordRead() func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
	missed := false
	return func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
		if _, ok := obj.(*corev1.Secret); ok && !missed {
			missed = true
			return apierrors.NewNotFound(schema.GroupResource{Resource: "secrets"}, key.Name)
		}
		return c.Get(ctx, key, obj, opts...)
	}
}
