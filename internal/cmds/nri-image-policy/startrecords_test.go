package nriimagepolicy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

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
// it abandoned keeps it there for KillRevoked, since the runtime may have
// started it.
func TestRefusedStartTracking(t *testing.T) {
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

// A container whose record Synchronize swept while the runtime did not list
// it, and which a containerd restart then reports created again, does not
// start: the start check finds no record to release, and the wrapper refuses
// a start with none.
func TestSweptRecordRefusesTheStart(t *testing.T) {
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
