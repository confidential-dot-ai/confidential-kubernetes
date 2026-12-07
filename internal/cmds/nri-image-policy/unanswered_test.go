//go:build linux

package nriimagepolicy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/containerd/nri/pkg/adaptation"
	"github.com/containerd/nri/pkg/api"
	"github.com/containerd/nri/pkg/stub"
	validator "github.com/containerd/nri/plugins/default-validator"
	"github.com/containerd/ttrpc"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/audit"
)

// workerPluginName is the name the worker's containerd requires
// (required_plugins in the worker image's containerd conf.d).
const workerPluginName = "nri-image-policy"

var errRefuseAll = errors.New("this validator refuses every container")

// unanswering is the plugin with its real Configure and stub options whose
// handlers answer at once or never. Its validator refuses every container, so
// a create that succeeds shows that the plugin did not validate it.
type unanswering struct {
	*plugin
	stall     api.Event
	stalled   chan struct{}
	release   chan struct{}
	validated atomic.Bool
}

func (u *unanswering) Synchronize(context.Context, []*api.PodSandbox, []*api.Container) ([]*api.ContainerUpdate, error) {
	return nil, nil
}

func (u *unanswering) CreateContainer(_ context.Context, _ *api.PodSandbox, _ *api.Container) (*api.ContainerAdjustment, []*api.ContainerUpdate, error) {
	u.wait(api.Event_CREATE_CONTAINER)
	adjust := &api.ContainerAdjustment{}
	adjust.AddAnnotation("c8s.test/answered", "true")
	return adjust, nil, nil
}

func (u *unanswering) ValidateContainerAdjustment(_ context.Context, _ *api.ValidateContainerAdjustmentRequest) error {
	u.validated.Store(true)
	u.wait(api.Event_VALIDATE_CONTAINER_ADJUSTMENT)
	return errRefuseAll
}

func (u *unanswering) StartContainer(_ context.Context, _ *api.PodSandbox, _ *api.Container) error {
	u.wait(api.Event_START_CONTAINER)
	return nil
}

// wait blocks the stalled event until the test ends. Waiting for ctx instead
// races the runtime's own deadline for the same instant.
func (u *unanswering) wait(event api.Event) {
	if event == u.stall {
		close(u.stalled)
		<-u.release
	}
}

// startWorkerNRI runs an NRI v0.12.5 runtime configured as the worker's
// containerd (default validator requiring workerPluginName) and registers the
// plugin under that name with the stub options newPlugin uses, plus extra.
func startWorkerNRI(t *testing.T, handler *unanswering, extra ...stub.Option) (*adaptation.Adaptation, stub.Stub) {
	t.Helper()
	dir, err := os.MkdirTemp("", "nri-unanswered-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "nri.sock")
	synced := make(chan struct{}, 2)
	runtime, err := adaptation.New("containerd", "test",
		func(ctx context.Context, cb adaptation.SyncCB) error {
			_, err := cb(ctx, nil, nil)
			synced <- struct{}{}
			return err
		},
		func(context.Context, []*api.ContainerUpdate) ([]*api.ContainerUpdate, error) { return nil, nil },
		adaptation.WithPluginPath(filepath.Join(dir, "plugins")),
		adaptation.WithPluginConfigPath(filepath.Join(dir, "config")),
		adaptation.WithSocketPath(socket),
		adaptation.WithDefaultValidator(&validator.DefaultValidatorConfig{
			Enable:          true,
			RequiredPlugins: []string{workerPluginName},
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := runtime.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runtime.Stop)
	<-synced // the empty set Start synchronizes before any plugin connects

	t.Setenv("NRI_PLUGIN_NAME", workerPluginName)
	t.Setenv("NRI_PLUGIN_IDX", "10")
	cfg := &config{Policy: policyConfig{Mode: ModeFailClosed}, Mesh: meshRoles()}
	p, err := newPlugin(cfg, &fakeContainerd{}, newPolicyStore(nil, localClock()), audit.NewLogger(), discardLogger())
	if err != nil {
		t.Fatalf("newPlugin: %v", err)
	}
	handler.plugin = p
	options := append(p.stubOptions(cfg), stub.WithSocketPath(socket))
	s, err := stub.New(handler, append(options, extra...)...)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(t.Context()); err != nil {
		t.Fatalf("register plugin: %v", err)
	}
	t.Cleanup(s.Stop)
	t.Cleanup(func() { close(handler.release) })
	<-synced
	// The runtime lists the plugin only after the sync callback returns.
	runtime.BlockPluginSync().Unblock()
	return runtime, s
}

type outcome string

const (
	proceeded     outcome = "proceeded"
	timedOut      outcome = "refused on the request timeout"
	lostPlugin    outcome = "refused on the lost connection"
	missingPlugin outcome = "refused by required_plugins"
	otherError    outcome = "refused for another reason"
)

func outcomeOf(err error) outcome {
	switch {
	case err == nil:
		return proceeded
	case errors.Is(err, context.DeadlineExceeded):
		return timedOut
	case errors.Is(err, ttrpc.ErrClosed):
		return lostPlugin
	// The builtin validator's verdict reaches the runtime as text only.
	case strings.Contains(err.Error(), fmt.Sprintf("required plugin %q not present", workerPluginName)):
		return missingPlugin
	}
	return otherError
}

// TestUnansweredRequests pins what the NRI v0.12.5 runtime does with a request
// this plugin does not answer, on the worker's validator configuration.
func TestUnansweredRequests(t *testing.T) {
	adaptation.SetPluginRequestTimeout(250 * time.Millisecond)
	t.Cleanup(func() { adaptation.SetPluginRequestTimeout(adaptation.DefaultPluginRequestTimeout) })
	noPolicy := []stub.Option{stub.WithFailurePolicy(&api.FailurePolicy{})}

	tests := []struct {
		name       string
		noPolicy   bool
		stall      api.Event
		disconnect bool
		// hangUp closes the plugin's connection while it holds the request.
		hangUp  bool
		request api.Event
		want    outcome
	}{
		// Residual: the runtime lists the plugin for the validator before it
		// sends the request, so required_plugins passes, the dropped plugin
		// never validates, and the container is created unadjusted.
		{name: "stalled_create_no_policy", noPolicy: true, stall: api.Event_CREATE_CONTAINER, request: api.Event_CREATE_CONTAINER, want: proceeded},
		{name: "stalled_create", stall: api.Event_CREATE_CONTAINER, request: api.Event_CREATE_CONTAINER, want: timedOut},
		// The runtime fails a stalled validator whatever its policy.
		{name: "stalled_validate_no_policy", noPolicy: true, stall: api.Event_VALIDATE_CONTAINER_ADJUSTMENT, request: api.Event_CREATE_CONTAINER, want: timedOut},
		{name: "stalled_validate", stall: api.Event_VALIDATE_CONTAINER_ADJUSTMENT, request: api.Event_CREATE_CONTAINER, want: timedOut},
		// Residual: without a policy a stalled start check proceeds; only the
		// worker's start record refuses that start.
		{name: "stalled_start_no_policy", noPolicy: true, stall: api.Event_START_CONTAINER, request: api.Event_START_CONTAINER, want: proceeded},
		{name: "stalled_start", stall: api.Event_START_CONTAINER, request: api.Event_START_CONTAINER, want: timedOut},
		// Residual: a policy binds only a connected plugin. The runtime starts
		// with no check; only the worker's start record refuses that start.
		{name: "disconnected_start_no_policy", noPolicy: true, disconnect: true, request: api.Event_START_CONTAINER, want: proceeded},
		{name: "disconnected_start", disconnect: true, request: api.Event_START_CONTAINER, want: proceeded},
		// required_plugins refuses a create while the plugin is not registered.
		{name: "disconnected_create_no_policy", noPolicy: true, disconnect: true, request: api.Event_CREATE_CONTAINER, want: missingPlugin},
		{name: "disconnected_create", disconnect: true, request: api.Event_CREATE_CONTAINER, want: missingPlugin},
		// Residual: as for a stalled create, the dropped plugin never validates.
		{name: "hung_up_create_no_policy", noPolicy: true, stall: api.Event_CREATE_CONTAINER, hangUp: true, request: api.Event_CREATE_CONTAINER, want: proceeded},
		{name: "hung_up_create", stall: api.Event_CREATE_CONTAINER, hangUp: true, request: api.Event_CREATE_CONTAINER, want: lostPlugin},
		{name: "hung_up_start_no_policy", noPolicy: true, stall: api.Event_START_CONTAINER, hangUp: true, request: api.Event_START_CONTAINER, want: proceeded},
		{name: "hung_up_start", stall: api.Event_START_CONTAINER, hangUp: true, request: api.Event_START_CONTAINER, want: lostPlugin},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := &unanswering{stall: tt.stall, stalled: make(chan struct{}), release: make(chan struct{})}
			var extra []stub.Option
			if tt.noPolicy {
				extra = noPolicy
			}
			runtime, plugin := startWorkerNRI(t, handler, extra...)
			ctx := t.Context()
			pod := &api.PodSandbox{Id: "pod", Name: "pod", Namespace: "default"}
			ctr := &api.Container{Id: "ctr", PodSandboxId: pod.Id, Name: "app", Pid: 1}
			if tt.disconnect {
				plugin.Stop()
				// A request the plugin cannot answer makes the runtime drop it
				// if it has not yet seen the connection close; either way the
				// plugin is unregistered afterwards.
				_, _ = runtime.StopContainer(ctx, &api.StopContainerRequest{Pod: pod, Container: ctr})
			}

			result := make(chan error, 1)
			go func() {
				switch tt.request {
				case api.Event_CREATE_CONTAINER:
					response, err := runtime.CreateContainer(ctx, &api.CreateContainerRequest{Pod: pod, Container: ctr})
					if err == nil && len(response.GetAdjust().GetAnnotations()) != 0 {
						t.Errorf("CreateContainer(%s) adjustment = %v, want none from a plugin that did not answer", tt.name, response.GetAdjust())
					}
					if err == nil && handler.validated.Load() {
						t.Errorf("CreateContainer(%s) ran the plugin's validator, yet the create proceeded", tt.name)
					}
					result <- err
				case api.Event_START_CONTAINER:
					result <- runtime.StartContainer(ctx, &api.StartContainerRequest{Pod: pod, Container: ctr})
				}
			}()
			var err error
			select {
			case <-handler.stalled:
				if tt.hangUp {
					plugin.Stop()
				}
				err = <-result
			case err = <-result:
			}
			if got := outcomeOf(err); got != tt.want {
				t.Errorf("%v(%s) = %v (%v), want %v", tt.request, tt.name, got, err, tt.want)
			}
		})
	}
}
