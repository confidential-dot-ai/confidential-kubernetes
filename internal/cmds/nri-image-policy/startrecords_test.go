package nriimagepolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/containerd/nri/pkg/api"
)

// startRecordPlugin is a ready node whose records live under dir, with app, a
// validated container the start check admits once it runs as pid 42.
func startRecordPlugin(t *testing.T) (p *plugin, dir string, pod *api.PodSandbox, app *api.Container) {
	t.Helper()
	p, _ = newCachedPlugin(&config{Policy: enforcing, Allowlist: allowlistConfig{Pull: pullConfig{URL: "https://cds"}}}, workloadAllowlist(t, pushDigestA, pushDigestB, []string{"/bin/app"}))
	p.SetReady()
	p.inventory = newAdmissionInventory(t.TempDir())
	dir = filepath.Join(t.TempDir(), "starts")
	p.startRecords = newStartRecords(dir)
	pod = makePod("default", "pod")
	app = makeCtrWithImageArgs(pod.Id, "app", "registry/repo@"+pushDigestB, []string{"/bin/app"})
	app.Id = strings.Repeat("e", 64)
	if err := p.ValidateContainerAdjustment(t.Context(), &api.ValidateContainerAdjustmentRequest{Pod: pod, Container: app}); err != nil {
		t.Fatalf("ValidateContainerAdjustment(app) = %v, want admitted", err)
	}
	app.Pid = 42
	return p, dir, pod, app
}

func startRecord(t *testing.T, dir, containerID string) []string {
	t.Helper()
	if !StartRecorded(dir, containerID) {
		return nil
	}
	record, err := newStartRecords(dir).read(containerID)
	if err != nil {
		t.Fatal(err)
	}
	return slices.Concat(record...)
}

// Validation holds every container to the start check, fs-verity bind or not;
// only a start check that completed for a live runtime call releases it.
func TestStartRecordFollowsTheStartCheck(t *testing.T) {
	t.Parallel()
	expired, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name    string
		ctx     context.Context
		argv    []string
		refused bool
		cause   error
		want    []string
	}{
		{"start check admits", context.Background(), []string{"/bin/app"}, false, nil, []string{"42"}},
		{"start check refuses", context.Background(), []string{"/bin/other"}, true, nil, []string{"0"}},
		{"runtime abandoned the call", expired, []string{"/bin/app"}, true, context.Canceled, []string{"0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, dir, pod, app := startRecordPlugin(t)
			if got := startRecord(t, dir, app.Id); !slices.Equal(got, []string{"0"}) {
				t.Fatalf("record after validation = %v, want [0]", got)
			}
			recordingStops(p, false)
			app.Args = tc.argv
			err := p.StartContainer(tc.ctx, pod, app)
			if (err != nil) != tc.refused || (tc.cause != nil && !errors.Is(err, tc.cause)) {
				t.Fatalf("StartContainer(%s) = %v, want refused %t (cause %v)", tc.name, err, tc.refused, tc.cause)
			}
			if got := startRecord(t, dir, app.Id); !slices.Equal(got, tc.want) {
				t.Fatalf("record after StartContainer(%s) = %v, want %v", tc.name, got, tc.want)
			}
			if err := p.RemoveContainer(t.Context(), pod, app); err != nil {
				t.Fatal(err)
			}
			if StartRecorded(dir, app.Id) {
				t.Fatal("RemoveContainer left the start record")
			}
		})
	}
}

// A create validation refuses leaves no record behind.
func TestRefusedCreateLeavesNoStartRecord(t *testing.T) {
	t.Parallel()
	p, dir, pod, _ := startRecordPlugin(t)
	denied := makeCtrWithImageArgs(pod.Id, "denied", "registry/repo@"+pushDigestB, []string{"/bin/other"})
	denied.Id = strings.Repeat("f", 64)
	if err := p.ValidateContainerAdjustment(t.Context(), &api.ValidateContainerAdjustmentRequest{Pod: pod, Container: denied}); err == nil {
		t.Fatal("ValidateContainerAdjustment(denied) = nil, want refused")
	}
	if StartRecorded(dir, denied.Id) {
		t.Fatal("a refused create left a start record")
	}
}

// A create that fails after validation leaves no record: the runtime undoes it
// with a stop and a removal of the created container.
func TestUndoneCreateLeavesNoStartRecord(t *testing.T) {
	t.Parallel()
	p, dir, pod, app := startRecordPlugin(t)
	app.State = api.ContainerState_CONTAINER_CREATED
	if _, err := p.StopContainer(t.Context(), pod, app); err != nil {
		t.Fatal(err)
	}
	if err := p.RemoveContainer(t.Context(), pod, app); err != nil {
		t.Fatal(err)
	}
	if StartRecorded(dir, app.Id) {
		t.Fatal("an undone create left a start record")
	}
}

// A refusal the runtime received takes the container off the running set. One
// it abandoned, whose stop fails, stays there for KillRevoked, since the
// runtime may have started it.
func TestRefusedStartTracking(t *testing.T) {
	t.Parallel()
	expired, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name    string
		ctx     context.Context
		tracked bool
	}{
		{"runtime received the refusal", context.Background(), false},
		{"runtime abandoned the call", expired, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _, pod, app := startRecordPlugin(t)
			recordingStops(p, true)
			app.Args = []string{"/bin/other"}
			if err := p.StartContainer(tc.ctx, pod, app); err == nil {
				t.Fatalf("StartContainer(%s) = nil, want refused", tc.name)
			}
			if got := p.running.contains(app.Id); got != tc.tracked {
				t.Fatalf("running.contains after StartContainer(%s) = %t, want %t", tc.name, got, tc.tracked)
			}
		})
	}
}

// podStartRecordFixture is podStartFixture with its records under dir and ctr
// validated, so it holds record "0".
func podStartRecordFixture(t *testing.T, ready bool) (p *plugin, dir string, pod *api.PodSandbox, ctr *api.Container) {
	t.Helper()
	p, pod, ctr, _ = podStartFixture(t, ready)
	dir = filepath.Join(t.TempDir(), "starts")
	p.startRecords = newStartRecords(dir)
	ctr.Id = strings.Repeat("d", 64)
	if err := p.ValidateContainerAdjustment(t.Context(), &api.ValidateContainerAdjustmentRequest{Pod: pod, Container: ctr}); err != nil {
		t.Fatalf("ValidateContainerAdjustment(%s) = %v, want admitted", ctr.Name, err)
	}
	return p, dir, pod, ctr
}

// On the Pod role too, validation holds a container to the start check, and
// a start check that admits it on either ready path releases the record.
func TestPodStartRecordFollowsTheStartCheck(t *testing.T) {
	for _, ready := range []bool{false, true} {
		t.Run(map[bool]string{false: "initializing", true: "ready"}[ready], func(t *testing.T) {
			p, dir, pod, ctr := podStartRecordFixture(t, ready)
			if got := startRecord(t, dir, ctr.Id); !slices.Equal(got, []string{"0"}) {
				t.Fatalf("record after validation = %v, want [0]", got)
			}
			if err := p.StartContainer(t.Context(), pod, ctr); err != nil {
				t.Fatalf("StartContainer(%s) = %v, want admitted", ctr.Name, err)
			}
			if got := startRecord(t, dir, ctr.Id); !slices.Equal(got, []string{"1234"}) {
				t.Fatalf("record after StartContainer(%s) = %v, want [1234]", ctr.Name, got)
			}
		})
	}
}

// lateContext expires from the first time expired reports true: a deadline
// that passes partway through a call.
type lateContext struct {
	context.Context
	expired func() bool
	passed  bool
}

func (c *lateContext) Err() error {
	c.passed = c.passed || c.expired()
	if c.passed {
		return context.DeadlineExceeded
	}
	return nil
}

// A Pod start check the runtime abandons after issuing its grant leaves no
// grant to consume and the record at "0", and keeps the container on record
// since the runtime may have started it.
func TestPodAbandonedStartLeavesNoGrant(t *testing.T) {
	p, dir, pod, ctr := podStartRecordFixture(t, true)
	ctx := &lateContext{Context: t.Context(), expired: func() bool { return len(p.podStarts) > 0 }}
	if err := p.StartContainer(ctx, pod, ctr); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("StartContainer(%s) = %v, want %v", ctr.Name, err, context.DeadlineExceeded)
	}
	if err := p.consumePodStart(t.Context(), podStartRequest(pod, ctr)); err == nil {
		t.Error("consumePodStart after an abandoned start = nil, want refused")
	}
	if got := startRecord(t, dir, ctr.Id); !slices.Equal(got, []string{"0"}) {
		t.Errorf("record after an abandoned start = %v, want [0]", got)
	}
	if !p.running.contains(ctr.Id) {
		t.Error("running.contains after an abandoned start = false, want true")
	}
	if _, ok := p.inventory.containers[ctr.Id]; !ok {
		t.Error("inventory after an abandoned start lacks the container")
	}
}

// Synchronize removes the records of containers the runtime no longer lists
// and nothing else in the directory: not a record others could have written,
// and no entry but a regular file.
func TestSynchronizeSweepsStartRecords(t *testing.T) {
	t.Parallel()
	p, dir, pod, created := startRecordPlugin(t)
	created.State = api.ContainerState_CONTAINER_CREATED
	released := makeCtrWithImageArgs(pod.Id, "released", "registry/repo@"+pushDigestB, []string{"/bin/app"})
	released.Id = strings.Repeat("a", 64)
	released.State = api.ContainerState_CONTAINER_RUNNING
	stale, foreign := strings.Repeat("b", 64), strings.Repeat("f", 64)
	for id, pid := range map[string]string{released.Id: "7", stale: "0", foreign: "0"} {
		if err := p.startRecords.note(id, [][]string{{pid}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(filepath.Join(dir, foreign), 0o666); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link, subdir := filepath.Join(dir, strings.Repeat("1", 64)), filepath.Join(dir, strings.Repeat("2", 64))
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(subdir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{pod}, []*api.Container{created, released}); err != nil {
		t.Fatalf("Synchronize = %v", err)
	}
	if StartRecorded(dir, stale) {
		t.Error("Synchronize kept the record of an unlisted container")
	}
	if got := startRecord(t, dir, created.Id); !slices.Equal(got, []string{"0"}) {
		t.Errorf("record of a listed created container after Synchronize = %v, want [0]", got)
	}
	if got := startRecord(t, dir, released.Id); !slices.Equal(got, []string{"7"}) {
		t.Errorf("released record of a listed container after Synchronize = %v, want [7]", got)
	}
	for _, path := range []string{link, subdir, target, filepath.Join(dir, foreign)} {
		if _, err := os.Lstat(path); err != nil {
			t.Errorf("Synchronize removed %s: %v", path, err)
		}
	}
}

// writeStartRecord writes record as containerID's start record, in any shape.
func writeStartRecord(t *testing.T, p *plugin, containerID string, record [][]string) {
	t.Helper()
	data, err := json.Marshal(map[string][][]string{p.startRecords.jsonKey: record})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(p.startRecords.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p.startRecords.dir, containerID), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func recordingStops(p *plugin, fail bool) *[]string {
	var stopped []string
	p.containerd = &fakeContainerd{stop: func(_ context.Context, id string) error {
		stopped = append(stopped, id)
		if fail {
			return errors.New("kill not delivered")
		}
		return nil
	}}
	return &stopped
}

const leftUnchecked = "leaving a running container that started without a completed start check"

// Synchronize stops a running container whose start record no start check
// released, under checkExisting's gates, and leaves every other container.
func TestSynchronizeStopsUncheckedRunning(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		state   api.ContainerState
		record  [][]string // nil for none
		policy  func(*policyConfig)
		unsafe  bool // record writable by others
		denied  bool // the allowlist denies it too
		stopped bool
		left    bool // logged as left running
	}{
		{name: "pending", record: [][]string{{"0"}}, stopped: true},
		{name: "unreadable", record: [][]string{{"42"}}, unsafe: true, stopped: true},
		{name: "empty", record: [][]string{}, stopped: true},
		{name: "two_entries", record: [][]string{{"42"}, {"42"}}, stopped: true},
		{name: "two_fields", record: [][]string{{"42", "42"}}, stopped: true},
		{name: "not_a_pid", record: [][]string{{"x"}}, stopped: true},
		{name: "pid_out_of_range", record: [][]string{{"4294967296"}}, stopped: true},
		{name: "pending_audit", record: [][]string{{"0"}}, policy: func(c *policyConfig) { c.Mode = ModeAudit }, left: true},
		{name: "pending_enforce_existing_off", record: [][]string{{"0"}}, policy: func(c *policyConfig) { c.EnforceExisting = false }, left: true},
		{name: "pending_exempt_namespace", record: [][]string{{"0"}}, policy: func(c *policyConfig) { c.ExemptNamespaces = []string{"default"} }, left: true},
		{name: "released", record: [][]string{{"42"}}},
		{name: "released_denied", record: [][]string{{"42"}}, denied: true, stopped: true},
		{name: "pending_denied", record: [][]string{{"0"}}, denied: true, stopped: true},
		{name: "no_record"},
		{name: "created_pending", state: api.ContainerState_CONTAINER_CREATED, record: [][]string{{"0"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, dir, pod, app := startRecordPlugin(t)
			var logs bytes.Buffer
			p.logger = slog.New(slog.NewTextHandler(&logs, nil))
			app.State = api.ContainerState_CONTAINER_RUNNING
			if tc.state != api.ContainerState_CONTAINER_UNKNOWN {
				app.State = tc.state
			}
			p.startRecords.remove(app.Id)
			if tc.record != nil {
				writeStartRecord(t, p, app.Id, tc.record)
			}
			if tc.unsafe {
				if err := os.Chmod(filepath.Join(dir, app.Id), 0o666); err != nil {
					t.Fatal(err)
				}
			}
			if tc.policy != nil {
				tc.policy(&p.cfg.Policy)
			}
			if tc.denied {
				app.Args = []string{"/bin/other"}
			}
			stopped := recordingStops(p, false)
			if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{pod}, []*api.Container{app}); err != nil {
				t.Fatalf("Synchronize(%s) = %v", tc.name, err)
			}
			want := []string(nil)
			if tc.stopped {
				want = []string{app.Id}
			}
			if !slices.Equal(*stopped, want) {
				t.Errorf("Synchronize(%s) stopped %v, want %v", tc.name, *stopped, want)
			}
			wantTracked := tc.state != api.ContainerState_CONTAINER_CREATED && !tc.stopped
			if got := p.running.contains(app.Id); got != wantTracked {
				t.Errorf("running.contains after Synchronize(%s) = %t, want %t", tc.name, got, wantTracked)
			}
			if got := strings.Contains(logs.String(), leftUnchecked); got != tc.left {
				t.Errorf("Synchronize(%s) logged %q = %t, want %t", tc.name, leftUnchecked, got, tc.left)
			}
		})
	}
}

// A start the runtime abandoned may still run where no wrapper refuses it, so
// the plugin stops it at once, under checkExisting's gates. A stop that fails
// leaves it marked for every recheck.
func TestAbandonedStartIsStopped(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		policy   func(*policyConfig)
		failStop bool
		stopped  bool
	}{
		{name: "enforce", stopped: true},
		{name: "stop_fails", failStop: true},
		{name: "audit", policy: func(c *policyConfig) { c.Mode = ModeAudit }},
		{name: "enforce_existing_off", policy: func(c *policyConfig) { c.EnforceExisting = false }},
		{name: "exempt_namespace", policy: func(c *policyConfig) { c.ExemptNamespaces = []string{"default"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _, pod, app := startRecordPlugin(t)
			if tc.policy != nil {
				tc.policy(&p.cfg.Policy)
			}
			stopped := recordingStops(p, tc.failStop)
			expired, cancel := context.WithCancel(t.Context())
			cancel()
			_ = p.StartContainer(expired, pod, app)
			wantAttempts := []string(nil)
			if tc.stopped || tc.failStop {
				wantAttempts = []string{app.Id}
			}
			if !slices.Equal(*stopped, wantAttempts) {
				t.Errorf("StartContainer(%s, abandoned) stopped %v, want %v", tc.name, *stopped, wantAttempts)
			}
			if got := p.running.contains(app.Id); got == tc.stopped {
				t.Errorf("running.contains after StartContainer(%s, abandoned) = %t, want %t", tc.name, got, !tc.stopped)
			}
			if !tc.failStop {
				return
			}
			p.KillRevoked(t.Context())
			if want := []string{app.Id, app.Id}; !slices.Equal(*stopped, want) {
				t.Errorf("stops after a failed stop and KillRevoked = %v, want %v", *stopped, want)
			}
		})
	}
}

// A start the runtime abandoned keeps its record unreleased, so the plugin
// that registers next stops the container if this one could not.
func TestAbandonedStartIsStoppedAtNextSynchronize(t *testing.T) {
	t.Parallel()
	p, dir, pod, app := startRecordPlugin(t)
	recordingStops(p, true)
	expired, cancel := context.WithCancel(t.Context())
	cancel()
	if err := p.StartContainer(expired, pod, app); err == nil {
		t.Fatal("StartContainer(abandoned) = nil, want refused")
	}
	next, _, _, _ := startRecordPlugin(t)
	next.startRecords = newStartRecords(dir)
	stopped := recordingStops(next, false)
	app.State = api.ContainerState_CONTAINER_RUNNING
	if _, err := next.Synchronize(t.Context(), []*api.PodSandbox{pod}, []*api.Container{app}); err != nil {
		t.Fatalf("Synchronize = %v", err)
	}
	if !slices.Equal(*stopped, []string{app.Id}) {
		t.Errorf("Synchronize after an abandoned start stopped %v, want [%s]", *stopped, app.Id)
	}
}

// A stop Synchronize could not deliver is retried at the next recheck, though
// the allowlist admits the container.
func TestUncheckedStopIsRetried(t *testing.T) {
	t.Parallel()
	p, _, pod, app := startRecordPlugin(t)
	app.State = api.ContainerState_CONTAINER_RUNNING
	stopped := recordingStops(p, true)
	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{pod}, []*api.Container{app}); err != nil {
		t.Fatalf("Synchronize = %v", err)
	}
	p.KillRevoked(t.Context())
	if want := []string{app.Id, app.Id}; !slices.Equal(*stopped, want) {
		t.Errorf("stops after Synchronize and KillRevoked = %v, want %v", *stopped, want)
	}
}

// failingStops records every stop and fails the first failures of them.
func failingStops(p *plugin, failures int) *[]string {
	var stopped []string
	p.containerd = &fakeContainerd{stop: func(_ context.Context, id string) error {
		stopped = append(stopped, id)
		if len(stopped) <= failures {
			return errors.New("kill not delivered")
		}
		return nil
	}}
	return &stopped
}

// A stop Synchronize could not deliver is retried every interval, with no
// policy change, until one is delivered or the runtime reports the container
// stopped.
func TestUncheckedStopIsRetriedOnTimer(t *testing.T) {
	t.Parallel()
	const interval = time.Minute
	for _, tc := range []struct {
		name     string
		failures int
		gone     bool // the runtime reports it stopped after the first failure
		ticks    int
		stops    int
	}{
		{name: "fails_once", failures: 1, ticks: 3, stops: 2},
		{name: "fails_three_times", failures: 3, ticks: 5, stops: 4},
		{name: "never_delivered", failures: 100, ticks: 3, stops: 4},
		{name: "gone", failures: 100, gone: true, ticks: 3, stops: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p, _, pod, app := startRecordPlugin(t)
				app.State = api.ContainerState_CONTAINER_RUNNING
				stopped := failingStops(p, tc.failures)
				if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{pod}, []*api.Container{app}); err != nil {
					t.Fatalf("Synchronize = %v", err)
				}
				if tc.gone {
					exited := &api.Container{Id: app.Id, PodSandboxId: app.PodSandboxId, State: api.ContainerState_CONTAINER_STOPPED}
					if _, err := p.StopContainer(t.Context(), pod, exited); err != nil {
						t.Fatalf("StopContainer = %v", err)
					}
				}
				ctx, cancel := context.WithCancel(t.Context())
				done := make(chan struct{})
				go func() { defer close(done); p.retryUncheckedStops(ctx, interval) }()
				time.Sleep(time.Duration(tc.ticks)*interval + time.Second)
				synctest.Wait()
				cancel()
				<-done
				if got := len(*stopped); got != tc.stops {
					t.Errorf("retryUncheckedStops(%s) over %d intervals made %d stops, want %d", tc.name, tc.ticks, got, tc.stops)
				}
				wantRunning := tc.failures >= tc.stops && !tc.gone
				if got := p.running.contains(app.Id); got != wantRunning {
					t.Errorf("running.contains after retryUncheckedStops(%s) = %t, want %t", tc.name, got, wantRunning)
				}
			})
		})
	}
}

// The retry stops only a container marked unchecked, and only under the gates
// of its first stop.
func TestStopUncheckedAgainGates(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		policy   func(*policyConfig)
		unmarked bool
		stops    int
	}{
		{name: "enforce", stops: 1},
		{name: "unmarked", unmarked: true},
		{name: "audit", policy: func(c *policyConfig) { c.Mode = ModeAudit }},
		{name: "enforce_existing_off", policy: func(c *policyConfig) { c.EnforceExisting = false }},
		{name: "exempt_namespace", policy: func(c *policyConfig) { c.ExemptNamespaces = []string{"default"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _, pod, app := startRecordPlugin(t)
			app.State = api.ContainerState_CONTAINER_RUNNING
			p.running.add(pod, app)
			if !tc.unmarked {
				p.running.markUnchecked(app.Id)
			}
			if tc.policy != nil {
				tc.policy(&p.cfg.Policy)
			}
			stopped := recordingStops(p, false)
			p.stopUncheckedAgain(t.Context())
			if got := len(*stopped); got != tc.stops {
				t.Errorf("stopUncheckedAgain(%s) made %d stops, want %d", tc.name, got, tc.stops)
			}
		})
	}
}

// Once the plugin's context ends, the retry returns and stops nothing more.
func TestUncheckedStopRetryEndsWithContext(t *testing.T) {
	t.Parallel()
	const interval = time.Minute
	synctest.Test(t, func(t *testing.T) {
		p, _, pod, app := startRecordPlugin(t)
		app.State = api.ContainerState_CONTAINER_RUNNING
		p.running.add(pod, app)
		p.running.markUnchecked(app.Id)
		stopped := recordingStops(p, true)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); p.retryUncheckedStops(ctx, interval) }()
		time.Sleep(interval + time.Second)
		synctest.Wait()
		cancel()
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("retryUncheckedStops did not return once its context ended")
		}
		time.Sleep(3 * interval)
		if got := len(*stopped); got != 1 {
			t.Errorf("retryUncheckedStops made %d stops by three intervals after its context ended, want 1", got)
		}
		p.stopUncheckedAgain(ctx)
		if got := len(*stopped); got != 1 {
			t.Errorf("stopUncheckedAgain(ended context) left %d stops in all, want 1", got)
		}
	})
}

// The runtime drops the plugin with the start it abandoned, so Run returns
// only once that start's stop is delivered.
func TestRunWaitsForAbandonedStartStop(t *testing.T) {
	t.Parallel()
	p, _, pod, app := startRecordPlugin(t)
	p.stub = &fakeStub{}
	stopping, release := make(chan struct{}), make(chan struct{})
	p.containerd = &fakeContainerd{stop: func(context.Context, string) error {
		close(stopping)
		<-release
		return nil
	}}
	expired, cancel := context.WithCancel(t.Context())
	cancel()
	go func() { _ = p.StartContainer(expired, pod, app) }()
	<-stopping
	ran := make(chan error, 1)
	go func() { ran <- p.Run(expired) }()
	select {
	case err := <-ran:
		t.Fatalf("Run = %v before the abandoned start's stop returned", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if err := <-ran; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v, want %v", err, context.Canceled)
	}
}

// A container whose record Synchronize swept while the runtime did not list
// it, and which a containerd restart then reports created again, does not
// start: the start check finds no record to release, and the wrapper refuses
// a start with none.
func TestSweptRecordRefusesTheStart(t *testing.T) {
	t.Parallel()
	p, dir, pod, app := startRecordPlugin(t)
	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{pod}, nil); err != nil {
		t.Fatalf("Synchronize without the container = %v", err)
	}
	app.State = api.ContainerState_CONTAINER_CREATED
	if _, err := p.Synchronize(t.Context(), []*api.PodSandbox{pod}, []*api.Container{app}); err != nil {
		t.Fatalf("Synchronize with the container created = %v", err)
	}
	if err := p.StartContainer(t.Context(), pod, app); err != nil {
		t.Fatalf("StartContainer = %v, want admitted", err)
	}
	if StartRecorded(dir, app.Id) {
		t.Error("the start check recreated a swept record")
	}
	if err := ConsumeStartRecord(dir, app.Id, app.Pid); err == nil {
		t.Error("ConsumeStartRecord of a swept record = nil, want refused")
	}
}

// A plugin restarted between create and start keeps the record its
// predecessor wrote, releases it at the start check, and the start goes
// through.
func TestRestartedPluginReleasesTheStart(t *testing.T) {
	t.Parallel()
	_, dir, pod, app := startRecordPlugin(t)
	restarted, _ := newCachedPlugin(&config{Policy: enforcing, Allowlist: allowlistConfig{Pull: pullConfig{URL: "https://cds"}}}, workloadAllowlist(t, pushDigestA, pushDigestB, []string{"/bin/app"}))
	restarted.SetReady()
	restarted.inventory = newAdmissionInventory(t.TempDir())
	restarted.startRecords = newStartRecords(dir)
	app.State = api.ContainerState_CONTAINER_CREATED
	if _, err := restarted.Synchronize(t.Context(), []*api.PodSandbox{pod}, []*api.Container{app}); err != nil {
		t.Fatalf("Synchronize = %v", err)
	}
	if err := restarted.StartContainer(t.Context(), pod, app); err != nil {
		t.Fatalf("StartContainer = %v, want admitted", err)
	}
	if err := ConsumeStartRecord(dir, app.Id, app.Pid); err != nil {
		t.Fatalf("ConsumeStartRecord after a plugin restart = %v, want the start allowed", err)
	}
}
