package c8srunc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/podstart"
)

func createdPodState() specs.State {
	return specs.State{ID: "ctr", Status: specs.StateCreated, Pid: 1234, Annotations: map[string]string{
		annotationSandboxID: "sandbox", annotationContainerType: "container",
	}}
}

// podWrapper is the locked wrapper of a pod CVM whose plugin issues no start
// permission.
func podWrapper(rec *recorder, stderr *bytes.Buffer) Wrapper {
	w := lockedWrapper(rec, stderr)
	w.Floor.PodRole = true
	w.State = func(context.Context, string, []string) (specs.State, error) { return createdPodState(), nil }
	w.ConsumeStart = func(context.Context, string, podstart.Request) error { return errors.New("no permission") }
	return w
}

// A start consumes a permission bound to the created process the runtime
// persists under the same state root the start will use, once; a replay is
// refused.
func TestPodStartConsumesCreatedProcessOnce(t *testing.T) {
	rec, stderr := &recorder{}, &bytes.Buffer{}
	w := podWrapper(rec, stderr)
	w.StartRecordDir = filepath.Join(t.TempDir(), "starts")
	writeStartRecord(t, w.StartRecordDir, "1234")
	prefix := []string{"--root", "/run/private-runc", "--systemd-cgroup"}
	w.State = func(ctx context.Context, runtime string, args []string) (specs.State, error) {
		if want := append(append([]string{}, prefix...), "state", startRecordID); runtime != w.RealRunc || !reflect.DeepEqual(args, want) {
			t.Fatalf("state query %s %q", runtime, args)
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("state query has no deadline")
		}
		state := createdPodState()
		state.ID = startRecordID
		return state, nil
	}
	available := true
	w.ConsumeStart = func(ctx context.Context, socket string, request podstart.Request) error {
		want := podstart.Request{ContainerID: startRecordID, SandboxID: "sandbox", PID: 1234}
		if request != want || socket != podstart.SocketPath {
			t.Fatalf("permission request = %+v at %s", request, socket)
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("permission request has no deadline")
		}
		if !available {
			return errors.New("already consumed")
		}
		available = false
		return nil
	}
	argv := append(append([]string{"c8s-runc"}, prefix...), "start", "--", startRecordID)
	w.Run(argv)
	if !rec.called {
		t.Fatalf("admitted start refused: %s", stderr)
	}
	if !reflect.DeepEqual(rec.argv[1:], argv[1:]) {
		t.Fatal("start arguments changed")
	}
	rec.called = false
	writeStartRecord(t, w.StartRecordDir, "1234")
	if code := w.Run(argv); code != exitDenied || rec.called {
		t.Fatal("replayed permission reached runtime")
	}
}

// Every path that would start a process without the plugin's confirmation
// is refused before the real runtime runs, and a process the runtime does not
// report as created consumes no permission; a waiting guest refuses the
// pause sandbox too.
func TestPodStartRefusalsNeverExecute(t *testing.T) {
	withState := func(w *Wrapper, change func(*specs.State)) {
		state := createdPodState()
		change(&state)
		w.State = func(context.Context, string, []string) (specs.State, error) { return state, nil }
	}
	cases := []struct {
		name   string
		change func(*testing.T, *Wrapper)
		args   []string
	}{
		{"absent permission, or any client error", func(*testing.T, *Wrapper) {}, []string{"start", "ctr"}},
		{"unreadable policy", func(_ *testing.T, w *Wrapper) {
			w.FloorError = errors.New("unreadable config")
			w.Floor.PodRole = false
		}, []string{"start", "ctr"}},
		{"missing admission gate", func(_ *testing.T, w *Wrapper) { w.ConsumeStart = nil }, []string{"start", "ctr"}},
		{"failed state query", func(_ *testing.T, w *Wrapper) {
			w.State = func(context.Context, string, []string) (specs.State, error) {
				return specs.State{}, errors.New("state unavailable")
			}
		}, []string{"start", "ctr"}},
		{"process not created", func(t *testing.T, w *Wrapper) {
			withState(w, func(s *specs.State) { s.Status = specs.StateRunning })
			w.ConsumeStart = func(context.Context, string, podstart.Request) error {
				t.Fatal("invalid process consumed a permission")
				return nil
			}
		}, []string{"start", "ctr"}},
		{"forged sandbox claim", func(_ *testing.T, w *Wrapper) {
			withState(w, func(s *specs.State) {
				s.Annotations = map[string]string{annotationContainerType: containerTypeSandbox, annotationSandboxID: "other"}
			})
		}, []string{"start", "ctr"}},
		{"create and start in one step", func(*testing.T, *Wrapper) {}, []string{"run", "ctr"}},
		{"malformed container ID", func(*testing.T, *Wrapper) {}, []string{"start", "--root", "elsewhere", "ctr"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec, stderr := &recorder{}, &bytes.Buffer{}
			w := podWrapper(rec, stderr)
			tc.change(t, &w)
			if code := w.Run(append([]string{"c8s-runc"}, tc.args...)); code != exitDenied || rec.called {
				t.Fatalf("refusal reached runtime: code=%d stderr=%s", code, stderr)
			}
		})
	}
}

// The pause sandbox starts without a permission, on the runtime's
// persisted record alone.
func TestPodSandboxStartsWithoutPermission(t *testing.T) {
	rec, stderr := &recorder{}, &bytes.Buffer{}
	w := podWrapper(rec, stderr)
	state := createdPodState()
	state.Annotations = map[string]string{annotationContainerType: containerTypeSandbox, annotationSandboxID: "ctr"}
	w.State = func(context.Context, string, []string) (specs.State, error) { return state, nil }
	if w.Run([]string{"c8s-runc", "start", "ctr"}); !rec.called {
		t.Fatalf("pause sandbox refused: %s", stderr)
	}
}

// runtimeState parses the real runtime's state and bounds what it reads.
func TestRuntimeStateIsBounded(t *testing.T) {
	script := filepath.Join(t.TempDir(), "runtime")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nprintf '%s' '{\"id\":\"ctr\",\"status\":\"created\",\"pid\":1234}'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	state, err := runtimeState(context.Background(), script, []string{"state", "ctr"})
	if err != nil || state.ID != "ctr" || state.Pid != 1234 {
		t.Fatalf("state=%+v err=%v", state, err)
	}
	output := &stateOutput{remaining: 2}
	if _, err := output.Write([]byte("123")); err == nil || len(output.Bytes()) != 0 {
		t.Fatal("oversized state retained")
	}
}

var startRecordID = strings.Repeat("c", 64)

// startRecordWrapper is a node's locked wrapper whose runtime reports
// startRecordID created as pid 1234, with admission's records under dir.
func startRecordWrapper(rec *recorder, stderr *bytes.Buffer, dir string) Wrapper {
	w := lockedWrapper(rec, stderr)
	w.StartRecordDir = dir
	w.State = func(context.Context, string, []string) (specs.State, error) {
		state := createdPodState()
		state.ID = startRecordID
		return state, nil
	}
	return w
}

// writeStartRecord writes the record admission keeps for startRecordID,
// naming pid.
func writeStartRecord(t *testing.T, dir, pid string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, startRecordID), []byte(`{"verityStart":[["`+pid+`"]]}`), 0o600); err != nil {
		t.Fatal(err)
	}
}

// writeOtherStartRecord writes a released record for a container other than
// startRecordID, so dir exists with no entry for startRecordID.
func writeOtherStartRecord(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, strings.Repeat("d", 64)), []byte(`{"verityStart":[["1234"]]}`), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A node container starts only on the start check's admission of its created
// process, once; a start the plugin missed, and a container create admission
// never validated, are refused.
func TestStartRecordNeedsTheStartCheck(t *testing.T) {
	for _, tc := range []struct {
		name    string
		record  string
		started bool
		refusal string
	}{
		{name: "no record", refusal: "has no start record"},
		{name: "start check missed", record: "0", refusal: "no start check admitted this process"},
		{name: "another process admitted", record: "4321", refusal: "no start check admitted this process"},
		{name: "this process admitted", record: "1234", started: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "starts")
			writeOtherStartRecord(t, dir)
			if tc.record != "" {
				writeStartRecord(t, dir, tc.record)
			}
			rec, stderr := &recorder{}, &bytes.Buffer{}
			w := startRecordWrapper(rec, stderr, dir)
			w.Run([]string{"c8s-runc", "start", startRecordID})
			if rec.called != tc.started {
				t.Fatalf("start with record %q reached runtime = %t, want %t: %s", tc.record, rec.called, tc.started, stderr)
			}
			if !tc.started && !strings.Contains(stderr.String(), tc.refusal) {
				t.Fatalf("start with record %q refused for another reason: %s", tc.record, stderr)
			}
			if _, err := os.Stat(filepath.Join(dir, startRecordID)); tc.started && tc.record != "" && !os.IsNotExist(err) {
				t.Fatalf("admitted start left its record: %v", err)
			}
		})
	}
}

// A record another user could have written, a record directory that is
// missing or cannot be read, and a runtime that cannot identify the created
// process are refused.
func TestStartRecordRefusals(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, w *Wrapper, dir string)
		args   []string
	}{
		{"record others can write", func(t *testing.T, _ *Wrapper, dir string) {
			if err := os.Chmod(filepath.Join(dir, startRecordID), 0o666); err != nil {
				t.Fatal(err)
			}
		}, []string{"start", startRecordID}},
		{"failed state query", func(_ *testing.T, w *Wrapper, _ string) {
			w.State = func(context.Context, string, []string) (specs.State, error) {
				return specs.State{}, errors.New("state unavailable")
			}
		}, []string{"start", startRecordID}},
		{"process already running", func(_ *testing.T, w *Wrapper, _ string) {
			w.State = func(context.Context, string, []string) (specs.State, error) {
				state := createdPodState()
				state.ID, state.Status = startRecordID, specs.StateRunning
				return state, nil
			}
		}, []string{"start", startRecordID}},
		{"record directory missing", func(t *testing.T, _ *Wrapper, dir string) {
			if err := os.RemoveAll(dir); err != nil {
				t.Fatal(err)
			}
		}, []string{"start", startRecordID}},
		{"record directory others can write", func(t *testing.T, _ *Wrapper, dir string) {
			if err := os.Chmod(dir, 0o777); err != nil {
				t.Fatal(err)
			}
		}, []string{"start", startRecordID}},
		{"record directory a file", func(t *testing.T, _ *Wrapper, dir string) {
			if err := os.RemoveAll(dir); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(dir, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, []string{"start", startRecordID}},
		{"record directory unreadable", func(t *testing.T, _ *Wrapper, dir string) {
			if os.Geteuid() == 0 {
				t.Skip("root reads a directory whatever its mode")
			}
			if err := os.Chmod(dir, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		}, []string{"start", startRecordID}},
		{"no single container ID", func(*testing.T, *Wrapper, string) {}, []string{"start", startRecordID, startRecordID}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "starts")
			writeStartRecord(t, dir, "1234")
			rec, stderr := &recorder{}, &bytes.Buffer{}
			w := startRecordWrapper(rec, stderr, dir)
			tc.change(t, &w, dir)
			if code := w.Run(append([]string{"c8s-runc"}, tc.args...)); code != exitDenied || rec.called {
				t.Fatalf("refusal reached runtime: code=%d stderr=%s", code, stderr)
			}
		})
	}
}

// A single run never reaches the start check, so every container needs
// separate create and start, recorded or not.
func TestStartRecordRefusesRun(t *testing.T) {
	for _, record := range []string{"", "0", "1234"} {
		dir := filepath.Join(t.TempDir(), "starts")
		if record != "" {
			writeStartRecord(t, dir, record)
		}
		rec, stderr := &recorder{}, &bytes.Buffer{}
		w := startRecordWrapper(rec, stderr, dir)
		bundle := bundleDirWith(t, workloadBundle())
		if code := w.Run([]string{"c8s-runc", "run", "--bundle", bundle, startRecordID}); code != exitDenied || rec.called {
			t.Fatalf("run with record %q reached runtime: code=%d stderr=%s", record, code, stderr)
		}
		if !strings.Contains(stderr.String(), "separate create and admitted start") {
			t.Fatalf("run with record %q refused for another reason: %s", record, stderr)
		}
	}
}

// The pause sandbox, which the runtime never sends to admission, starts with
// no record on the runtime's persisted sandbox annotations alone; a container
// that carries only part of them is refused, and a record, or a record
// directory that cannot be read, still binds.
func TestSandboxStartsWithoutRecord(t *testing.T) {
	for _, tc := range []struct {
		name        string
		annotations map[string]string
		record      string
		dirFile     bool
		started     bool
	}{
		{
			name:        "pause sandbox",
			annotations: map[string]string{annotationContainerType: containerTypeSandbox, annotationSandboxID: startRecordID},
			started:     true,
		},
		{
			name:        "sandbox type of another sandbox",
			annotations: map[string]string{annotationContainerType: containerTypeSandbox, annotationSandboxID: "sandbox"},
		},
		{
			name:        "own sandbox ID as a container",
			annotations: map[string]string{annotationContainerType: "container", annotationSandboxID: startRecordID},
		},
		{
			name:        "sandbox type with no sandbox ID",
			annotations: map[string]string{annotationContainerType: containerTypeSandbox},
		},
		{
			name:        "pause sandbox with an unreleased record",
			annotations: map[string]string{annotationContainerType: containerTypeSandbox, annotationSandboxID: startRecordID},
			record:      "0",
		},
		{
			name:        "pause sandbox with a record directory that is a file",
			annotations: map[string]string{annotationContainerType: containerTypeSandbox, annotationSandboxID: startRecordID},
			dirFile:     true,
		},
	} {
		for _, podRole := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/pod_role=%t", tc.name, podRole), func(t *testing.T) {
				rec, stderr := &recorder{}, &bytes.Buffer{}
				dir := filepath.Join(t.TempDir(), "starts")
				if tc.record != "" {
					writeStartRecord(t, dir, tc.record)
				}
				if tc.dirFile {
					if err := os.WriteFile(dir, nil, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				w := startRecordWrapper(rec, stderr, dir)
				w.Floor.PodRole = podRole
				w.ConsumeStart = func(context.Context, string, podstart.Request) error { return nil }
				w.State = func(context.Context, string, []string) (specs.State, error) {
					return specs.State{ID: startRecordID, Status: specs.StateCreated, Pid: 1234, Annotations: tc.annotations}, nil
				}
				w.Run([]string{"c8s-runc", "start", startRecordID})
				if rec.called != tc.started {
					t.Fatalf("start of %v with record %q reached runtime = %t, want %t: %s", tc.annotations, tc.record, rec.called, tc.started, stderr)
				}
			})
		}
	}
}

// A pod CVM container starts only with both the pod start grant and a start
// record released for its created process.
func TestPodStartNeedsGrantAndStartRecord(t *testing.T) {
	for _, tc := range []struct {
		name    string
		record  string
		granted bool
		started bool
	}{
		{name: "no record", granted: true},
		{name: "start check missed", record: "0", granted: true},
		{name: "no grant", record: "1234"},
		{name: "granted and released", record: "1234", granted: true, started: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "starts")
			writeOtherStartRecord(t, dir)
			if tc.record != "" {
				writeStartRecord(t, dir, tc.record)
			}
			rec, stderr := &recorder{}, &bytes.Buffer{}
			w := podWrapper(rec, stderr)
			w.StartRecordDir = dir
			w.State = func(context.Context, string, []string) (specs.State, error) {
				state := createdPodState()
				state.ID = startRecordID
				return state, nil
			}
			if tc.granted {
				w.ConsumeStart = func(context.Context, string, podstart.Request) error { return nil }
			}
			w.Run([]string{"c8s-runc", "start", startRecordID})
			if rec.called != tc.started {
				t.Fatalf("pod start with record %q, granted %t reached runtime = %t, want %t: %s", tc.record, tc.granted, rec.called, tc.started, stderr)
			}
			refusal := "no start check admitted this process"
			if tc.record == "" {
				refusal = "has no start record"
			}
			if tc.granted && !tc.started && !strings.Contains(stderr.String(), refusal) {
				t.Fatalf("pod start with record %q refused for another reason: %s", tc.record, stderr)
			}
		})
	}
}
