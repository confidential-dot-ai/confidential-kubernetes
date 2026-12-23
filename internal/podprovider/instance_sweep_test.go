package podprovider

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func labelled(id, provider, key string) instance {
	return instance{ID: id, Status: "running", Labels: map[string]string{providerLabel: provider, allocationLabel: allocationOf(key)}}
}

const orphanUID = "22222222-2222-2222-2222-222222222222"

func TestInstanceSweepDestroysOnlyARecordlessInstanceOfItsOwn(t *testing.T) {
	const provider = "test-provider"
	orphan := identityKey(provider, orphanUID)
	live := identityKey(provider, string(fixturePod().UID))
	for name, tc := range map[string]struct {
		in      instance
		pod     func(*corev1.Pod)
		prepare func(*testing.T, *Reconciler)
		observe bool
		deleted bool
		fails   bool
	}{
		"observe by default": {in: labelled("i-observed", provider, orphan), observe: true},
		"opted out":          {in: labelled("i-opted-out", provider, live), deleted: true, pod: func(p *corev1.Pod) { delete(p.Annotations, Annotation) }},
		"terminating": {in: labelled("i-deleting", provider, live), deleted: true, pod: func(p *corev1.Pod) {
			p.DeletionTimestamp, p.Finalizers = new(metav1.Now()), []string{finalizer}
		}},
		"live Pod without record":     {in: labelled("i-live", provider, live)},
		"failed Pod list":             {in: labelled("i-held", provider, live), fails: true, prepare: podListError(errors.New("Pods unavailable"))},
		"incomplete Pod list":         {in: labelled("i-partial", provider, live), fails: true, prepare: podListError(nil)},
		"no record":                   {in: labelled("i-orphan", provider, orphan), deleted: true},
		"another provider":            {in: labelled("i-other", "other-provider", orphan)},
		"no allocation label":         {in: instance{ID: "i-bare", Status: "running", Labels: map[string]string{providerLabel: provider}}},
		"malformed allocation":        {in: instance{ID: "i-odd", Status: "running", Labels: map[string]string{providerLabel: provider, allocationLabel: "../" + strings.Repeat("a", 37)}}},
		"terminated":                  {in: instance{ID: "i-ended", Status: "terminated", Labels: labelled("", provider, orphan).Labels}},
		"no identity":                 {in: labelled("", provider, orphan)},
		"record naming no instance":   {in: labelled("i-unrecorded", provider, orphan), prepare: writeRecord},
		"unreadable record":           {in: labelled("i-unreadable", provider, orphan), prepare: writeRawRecord(orphan, "{"), fails: true},
		"failed record read":          {in: labelled("i-unread", provider, orphan), prepare: failRecordReads(errors.New("api server unavailable")), fails: true},
		"bare 404 on the record read": {in: labelled("i-proxied", provider, orphan), prepare: failRecordReads(bare404(t)), fails: true},
		"record of another version":   {in: labelled("i-versioned", provider, orphan), prepare: writeRawRecord(orphan, `{"version":2}`), fails: true},
	} {
		t.Run(name, func(t *testing.T) {
			pod := fixturePod()
			if tc.pod != nil {
				tc.pod(pod)
			}
			r, cloud := fixtureReconciler(t, pod)
			r.cfg.DeleteOrphans = !tc.observe
			cloud.in = &tc.in
			if tc.prepare != nil {
				tc.prepare(t, r)
			}
			var want []string
			if tc.deleted {
				want = []string{tc.in.ID, tc.in.ID}
			}
			for i := range len(want) + 1 {
				if i == 2 {
					cloud.in = nil
				}
				if err := r.sweepInstances(t.Context()); (err != nil) != tc.fails {
					t.Fatalf("sweep %d: %v", i, err)
				}
			}
			if !slices.Equal(cloud.deleted, want) || cloud.createCalls != 0 || cloud.listed[0] != provider {
				t.Fatalf("listed %v deleted %v creates %d, want %v", cloud.listed, cloud.deleted, cloud.createCalls, want)
			}
		})
	}
}

func podListError(err error) func(*testing.T, *Reconciler) {
	return func(_ *testing.T, r *Reconciler) {
		r.client = interceptor.NewClient(r.client.(client.WithWatch), interceptor.Funcs{List: func(_ context.Context, _ client.WithWatch, list client.ObjectList, _ ...client.ListOption) error {
			list.SetContinue("more")
			return err
		}})
	}
}

func writeRecord(t *testing.T, r *Reconciler) {
	t.Helper()
	pod := fixturePod()
	pod.UID = orphanUID
	rec, _, err := r.ensureRecord(t.Context(), pod)
	if err != nil || rec.InstanceID != "" {
		t.Fatalf("record %v, error %v", rec, err)
	}
}

func writeRawRecord(key, state string) func(*testing.T, *Reconciler) {
	return func(t *testing.T, r *Reconciler) {
		t.Helper()
		secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: key, Namespace: r.cfg.Namespace}, Data: map[string][]byte{"state.json": []byte(state)}}
		if err := r.client.Create(t.Context(), secret); err != nil {
			t.Fatal(err)
		}
	}
}

func failRecordReads(err error) func(*testing.T, *Reconciler) {
	return func(_ *testing.T, r *Reconciler) { failReads[*corev1.Secret](r, err) }
}

func TestInstanceSweepReservesOnlyTheDeletingKey(t *testing.T) {
	pod, other := fixturePod(), fixturePod()
	other.Name, other.UID = "other", "other"
	r, cloud := fixtureReconciler(t, other)
	r.cfg.DeleteOrphans = true
	unreadable := identityKey(r.cfg.ProviderID, "unreadable")
	writeRawRecord(unreadable, "{")(t, r)
	orphan := labelled("lost", r.cfg.ProviderID, identityKey(r.cfg.ProviderID, string(pod.UID)))
	cloud.list = func() ([]instance, error) {
		return []instance{labelled("held", r.cfg.ProviderID, unreadable), orphan, labelled("next", r.cfg.ProviderID, identityKey(r.cfg.ProviderID, "gone"))}, nil
	}
	failed := errors.New("delete failed")
	cloud.onDelete = func(id string) error {
		if id == "lost" {
			if err := r.client.Create(t.Context(), pod); err != nil {
				t.Fatal(err)
			}
			if !r.mu.TryLock() {
				t.Fatal("Cloud delete holds the reconcile lock")
			}
			r.mu.Unlock()
			if reconcileResult(t, r, pod).RequeueAfter == 0 || cloud.createCalls != 0 {
				t.Fatal("the reserved Pod did not wait")
			}
			reconcileResult(t, r, other)
			return failed
		}
		return nil
	}
	if err := r.sweepInstances(t.Context()); !errors.Is(err, failed) || cloud.createCalls != 1 || cloud.deleteCalls != 2 || r.sweeping != "" {
		t.Fatalf("sweep %v, creates %d, deletes %d, reserved %q", err, cloud.createCalls, cloud.deleteCalls, r.sweeping)
	}
}

func TestInstanceSweepReadsTheRecordAgainUnderTheLock(t *testing.T) {
	r, cloud := fixtureReconciler(t, fixturePod())
	r.cfg.DeleteOrphans = true
	key := identityKey(r.cfg.ProviderID, orphanUID)
	in := labelled("i-late", r.cfg.ProviderID, key)
	cloud.in = &in
	inner, reads := r.client, 0
	r.client = interceptor.NewClient(inner.(client.WithWatch), interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, k client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
		err := c.Get(ctx, k, obj, opts...)
		if reads++; reads == 1 {
			if r.mu.TryLock() {
				r.mu.Unlock()
			} else {
				t.Error("the first record read held the lock")
			}
			writeRecord(t, &Reconciler{client: inner, cfg: r.cfg, now: r.now})
		} else if r.mu.TryLock() {
			r.mu.Unlock()
			t.Error("the second record read did not hold the lock")
		}
		return err
	}})
	if err := r.sweepInstances(t.Context()); err != nil || reads != 2 || len(cloud.deleted) != 0 {
		t.Fatalf("error %v, record reads %d, deleted %v", err, reads, cloud.deleted)
	}
}

func TestInstanceSweepWaitsForTheProvidersNode(t *testing.T) {
	r, cloud := fixtureReconciler(t, fixturePod())
	r.cfg.DeleteOrphans = true
	r.ownsNode = (&virtualNode{}).checkOwnership
	if err := r.sweepInstances(t.Context()); !errors.Is(err, errNodeRegistrationPending) || len(cloud.listed) != 0 {
		t.Fatalf("before registration: %v", err)
	}
	lost := errors.New("provider node replaced")
	var ownership error
	r.ownsNode = func(context.Context) error { return ownership }
	cloud.list = func() ([]instance, error) {
		ownership = lost
		return []instance{labelled("i-orphan", r.cfg.ProviderID, identityKey(r.cfg.ProviderID, "gone"))}, nil
	}
	if err := r.sweepInstances(t.Context()); !errors.Is(err, lost) || cloud.deleteCalls != 0 {
		t.Fatalf("error %v, deletes %d", err, cloud.deleteCalls)
	}
}

func TestCloudListFollowsEveryPageOfTheProvidersInstances(t *testing.T) {
	var calls int
	pages := map[string]string{
		"":    `{"items":[{"id":"i-one"}],"nextPageToken":"two"}`,
		"two": `{"items":[{"id":"i-two"},{"id":"i-three"}]}`,
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.Method != http.MethodGet || r.URL.Path != "/v1/instances" || !slices.Equal(q["label"], []string{"podcvm-provider=a provider&id"}) || q.Has("status") {
			t.Errorf("wrong listing %s %s", r.Method, r.URL)
		}
		if pages != nil {
			_, _ = io.WriteString(w, pages[q.Get("pageToken")])
			return
		}
		calls++
		_, _ = io.WriteString(w, `{"items":[],"nextPageToken":"`+strconv.Itoa(calls)+`"}`)
	}))
	defer srv.Close()
	c := newCloudClient(&Config{CloudURL: srv.URL, token: "test"})
	c.http.Transport = srv.Client().Transport
	got, err := c.List(t.Context(), "a provider&id")
	if err != nil || len(got) != 3 || got[0].ID != "i-one" || got[2].ID != "i-three" {
		t.Fatalf("instances %v, error %v", got, err)
	}
	pages["two"] = `{"items":[],"nextPageToken":"two"}`
	if _, err := c.List(t.Context(), "a provider&id"); err == nil {
		t.Fatal("a listing that repeats its page token never ends")
	}
	pages["two"] = `{`
	if got, err := c.List(t.Context(), "a provider&id"); err == nil || got != nil {
		t.Fatalf("a failed page returned %v", got)
	}
	pages = nil
	if _, err := c.List(t.Context(), "a provider&id"); err == nil || calls != maxListPages {
		t.Fatalf("error %v after %d pages", err, calls)
	}
}
