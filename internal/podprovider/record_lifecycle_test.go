package podprovider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/go-logr/logr/funcr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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

func labelled(id, provider, key string) instance {
	return instance{ID: id, Status: "running", Labels: map[string]string{providerLabel: provider, allocationLabel: allocationOf(key)}}
}

const orphanUID = "22222222-2222-2222-2222-222222222222"

func sweepLogged(t *testing.T, r *Reconciler) (string, error) {
	var lines strings.Builder
	ctx := logr.NewContext(t.Context(), funcr.NewJSON(func(line string) { lines.WriteString(line + "\n") }, funcr.Options{}))
	err := r.sweepInstances(ctx)
	return lines.String(), err
}

func TestInstanceSweepReportsOnlyRecordlessCandidates(t *testing.T) {
	const provider = "test-provider"
	orphan := identityKey(provider, orphanUID)
	live := identityKey(provider, string(fixturePod().UID))
	listed := labelled("i-orphan", provider, orphan)
	for name, tc := range map[string]struct {
		in         instance
		fresh      *instance
		getErr     error
		pod        func(*corev1.Pod)
		prepare    func(*testing.T, *Reconciler)
		candidates int
		wantErr    string
	}{
		"opted out": {in: labelled("i-opted-out", provider, live), candidates: 1, pod: func(p *corev1.Pod) { delete(p.Annotations, Annotation) }},
		"terminating": {in: labelled("i-deleting", provider, live), candidates: 1, pod: func(p *corev1.Pod) {
			p.DeletionTimestamp, p.Finalizers = new(metav1.Now()), []string{finalizer}
		}},
		"live Pod without record":         {in: labelled("i-live", provider, live), wantErr: "live Pod has no readable record"},
		"live Pod with corrupt record":    {in: labelled("i-corrupt", provider, live), prepare: writeRawRecord(live, "{"), wantErr: "live Pod has no readable record"},
		"failed Pod list":                 {in: labelled("i-held", provider, live), wantErr: "Pods unavailable", prepare: podListError(errors.New("Pods unavailable"))},
		"incomplete Pod list":             {in: labelled("i-partial", provider, live), wantErr: "incomplete provider Pod list", prepare: podListError(nil)},
		"no record":                       {in: listed, candidates: 1},
		"live Pod and VM gone since list": {in: labelled("i-stale", provider, live), getErr: errCloudNotFound},
		"gone since list":                 {in: listed, getErr: errCloudNotFound},
		"terminated since list":           {in: listed, fresh: &instance{ID: listed.ID, Labels: listed.Labels, Status: "terminated"}},
		"changed ID":                      {in: listed, fresh: new(labelled("other", provider, orphan)), wantErr: "identity changed"},
		"changed provider":                {in: listed, fresh: new(labelled(listed.ID, "other", orphan)), wantErr: "identity changed"},
		"changed allocation":              {in: listed, fresh: new(labelled(listed.ID, provider, live)), wantErr: "identity changed"},
		"failed refresh":                  {in: listed, getErr: &cloudProblem{status: http.StatusNotFound}, wantErr: "HTTP 404"},
		"another provider":                {in: labelled("i-other", "other-provider", orphan)},
		"no allocation label":             {in: instance{ID: "i-bare", Status: "running", Labels: map[string]string{providerLabel: provider}}},
		"malformed allocation":            {in: instance{ID: "i-odd", Status: "running", Labels: map[string]string{providerLabel: provider, allocationLabel: "../" + strings.Repeat("a", 37)}}},
		"terminated":                      {in: instance{ID: "i-ended", Status: "terminated", Labels: labelled("", provider, orphan).Labels}},
		"no identity":                     {in: labelled("", provider, orphan)},
		"record naming no instance":       {in: labelled("i-unrecorded", provider, orphan), prepare: writeRecord},
		"unreadable record":               {in: labelled("i-unreadable", provider, orphan), prepare: writeRawRecord(orphan, "{"), wantErr: "record is invalid"},
		"failed record read":              {in: labelled("i-unread", provider, orphan), prepare: func(_ *testing.T, r *Reconciler) { failReads[*corev1.Secret](r, errors.New("unavailable")) }, wantErr: "unavailable"},
		"bare 404 on the record read":     {in: labelled("i-proxied", provider, orphan), prepare: func(t *testing.T, r *Reconciler) { failReads[*corev1.Secret](r, bare404(t)) }, wantErr: "instance i-proxied"},
		"record of another version":       {in: labelled("i-versioned", provider, orphan), prepare: writeRawRecord(orphan, `{"version":2}`), wantErr: "record version"},
	} {
		t.Run(name, func(t *testing.T) {
			pod := fixturePod()
			if tc.pod != nil {
				tc.pod(pod)
			}
			r, cloud := fixtureReconciler(t, pod)
			cloud.snapshot, cloud.in = []instance{tc.in}, &tc.in
			if tc.fresh != nil || tc.getErr != nil {
				cloud.get = func(string) (*instance, error) { return tc.fresh, tc.getErr }
			}
			if tc.prepare != nil {
				tc.prepare(t, r)
			}
			lines, err := sweepLogged(t, r)
			if (err == nil) != (tc.wantErr == "") || err != nil && !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("got %v, want %q", err, tc.wantErr)
			}
			summary := fmt.Sprintf(`"candidates":%d`, tc.candidates)
			if strings.Count(lines, "Pod CVM orphan candidate") != tc.candidates || err == nil && !strings.Contains(lines, summary) {
				t.Fatalf("want %d candidates, got %s", tc.candidates, lines)
			}
			if cloud.listed != provider || cloud.createCalls != 0 || cloud.deleteCalls != 0 {
				t.Fatalf("listed %q, created %d, deleted %d", cloud.listed, cloud.createCalls, cloud.deleteCalls)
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
	key := identityKey(r.cfg.ProviderID, orphanUID)
	writeRawRecord(key, fmt.Sprintf(`{"version":%d,"providerID":%q,"uid":%q,"key":%q}`, recordVersion, r.cfg.ProviderID, orphanUID, key))(t, r)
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

func TestInstanceSweepReportsAcrossClustersWithoutDeleting(t *testing.T) {
	pod := fixturePod()
	owner, cloud := fixtureReconciler(t, pod)
	runToRunning(t, owner, pod)
	rec := getRecord(t, owner, pod)
	if rec.InstanceID == "" || rec.InstanceID != cloud.in.ID {
		t.Fatal("expected a recorded instance in the first cluster")
	}

	other := fixturePod()
	other.UID = "other-uid"
	r, _ := fixtureReconciler(t, other)
	r.cfg.ClusterID = "second-cluster"
	r.cfg.ProviderID = owner.cfg.ProviderID
	// An obsolete configuration key must not turn a report into a delete.
	if err := decode([]byte(`{"deleteOrphanInstances":true}`), r.cfg); err != nil {
		t.Fatal(err)
	}
	r.cloud = cloud
	cloud.snapshot = []instance{*cloud.in}
	lines, err := sweepLogged(t, r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(lines, "Pod CVM orphan candidate") || !strings.Contains(lines, rec.InstanceID) ||
		!strings.Contains(lines, rec.Key) || !strings.Contains(lines, r.cfg.Namespace) || cloud.deleteCalls != 0 {
		t.Fatalf("report %s, deletes %d", lines, cloud.deleteCalls)
	}
}

func TestInstanceSweepRechecksTheRecordAfterCloudRefresh(t *testing.T) {
	r, cloud := fixtureReconciler(t, fixturePod())
	in := labelled("i-late", r.cfg.ProviderID, identityKey(r.cfg.ProviderID, orphanUID))
	cloud.get = func(string) (*instance, error) {
		writeRecord(t, r)
		return &in, nil
	}
	if reported, err := r.sweepInstance(t.Context(), &in, nil); err != nil || reported {
		t.Fatalf("record appeared during refresh: reported=%t, error=%v", reported, err)
	}
}

func TestInstanceSweepReportsCandidatesAfterAnUnreadableRecord(t *testing.T) {
	r, cloud := fixtureReconciler(t, fixturePod())
	bad := identityKey(r.cfg.ProviderID, "unreadable")
	writeRawRecord(bad, "{")(t, r)
	next := labelled("next", r.cfg.ProviderID, identityKey(r.cfg.ProviderID, orphanUID))
	cloud.snapshot, cloud.in = []instance{labelled("held", r.cfg.ProviderID, bad), next}, &next
	lines, err := sweepLogged(t, r)
	if err == nil || !strings.Contains(err.Error(), "instance held") {
		t.Fatalf("want the unreadable record error for instance held, got %v", err)
	}
	if !strings.Contains(lines, `"instance":"next"`) || !strings.Contains(lines, `"candidates":1`) || cloud.deleteCalls != 0 {
		t.Fatalf("sweep %v, log %s, deletes %d", err, lines, cloud.deleteCalls)
	}
}

func TestInstanceSweepWaitsForTheProvidersNode(t *testing.T) {
	r, cloud := fixtureReconciler(t, fixturePod())
	r.ownsNode = (&virtualNode{}).checkOwnership
	if err := r.sweepInstances(t.Context()); !errors.Is(err, errNodeRegistrationPending) || cloud.listed != "" {
		t.Fatalf("before registration: %v", err)
	}
	lost := errors.New("provider node replaced")
	r.ownsNode = func(context.Context) error { return nil }
	cloud.snapshot = []instance{labelled("i-orphan", r.cfg.ProviderID, identityKey(r.cfg.ProviderID, "gone"))}
	cloud.in = &cloud.snapshot[0]
	cloud.get = func(string) (*instance, error) {
		r.ownsNode = func(context.Context) error { return lost }
		return cloud.in, nil
	}
	if err := r.sweepInstances(t.Context()); !errors.Is(err, lost) || cloud.deleteCalls != 0 {
		t.Fatalf("error %v, deletes %d", err, cloud.deleteCalls)
	}
}
