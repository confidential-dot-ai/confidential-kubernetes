package c8srunc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os/exec"
	"slices"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"

	nriimagepolicy "github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/nri-image-policy"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/podstart"
)

// requireAdmittedStart starts only a created process create admission
// validated and the start check then admitted, or a pod's pause sandbox,
// which the runtime never sends to admission. The runtime skips the start
// check while the plugin is disconnected, so the start record is what holds a
// start to it; a pod CVM's start also spends the plugin's permission.
func (w Wrapper) requireAdmittedStart(g globals) error {
	if w.FloorError != nil {
		return fmt.Errorf("read measured runtime policy: %w", w.FloorError)
	}
	id, ok := startedContainer(g.rest)
	if !ok {
		return errors.New("start requires exactly one container ID")
	}
	if w.State == nil || (w.Floor.PodRole && w.ConsumeStart == nil) {
		return errors.New("the runtime admission gate is unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), podstart.Timeout)
	defer cancel()
	state, err := w.State(ctx, w.RealRunc, append(slices.Clone(g.options), "state", id))
	if err != nil {
		return fmt.Errorf("read created process: %w", err)
	}
	if state.ID != id || state.Status != specs.StateCreated || state.Pid <= 0 || int64(state.Pid) > math.MaxUint32 {
		return errors.New("runtime state does not identify the requested created process")
	}
	// Only the runtime's persisted sandbox record can exempt its pause process.
	if isPodSandbox(state.Annotations, state.ID) && !nriimagepolicy.StartRecorded(w.StartRecordDir, id) {
		return ctx.Err()
	}
	if w.Floor.PodRole {
		err := w.ConsumeStart(ctx, podstart.SocketPath, podstart.Request{
			ContainerID: state.ID, SandboxID: state.Annotations[annotationSandboxID], PID: uint32(state.Pid),
		})
		if err != nil {
			return err
		}
	}
	return nriimagepolicy.ConsumeStartRecord(w.StartRecordDir, id, uint32(state.Pid))
}

// runtimeState queries the same runc state root the eventual start will use.
func runtimeState(ctx context.Context, runtime string, args []string) (specs.State, error) {
	var state specs.State
	output := &stateOutput{remaining: 128 << 10}
	cmd := exec.CommandContext(ctx, runtime, args...)
	cmd.Stdout = output
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		return state, fmt.Errorf("runtime state query failed: %w", err)
	}
	if err := json.Unmarshal(output.Bytes(), &state); err != nil {
		return state, errors.New("runtime returned invalid state")
	}
	return state, nil
}

type stateOutput struct {
	buffer    bytes.Buffer
	remaining int
}

func (b *stateOutput) Bytes() []byte { return b.buffer.Bytes() }

func (b *stateOutput) Write(p []byte) (int, error) {
	if len(p) > b.remaining {
		return 0, errors.New("runtime state exceeds size limit")
	}
	b.remaining -= len(p)
	return b.buffer.Write(p)
}

// startedContainer is the one container ID a start names.
func startedContainer(args []string) (string, bool) {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) != 1 || isFlag(args[0]) || args[0] == "" {
		return "", false
	}
	return args[0], true
}
