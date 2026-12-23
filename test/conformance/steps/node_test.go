package steps

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/cucumber/godog"
)

// nodeCalls records, in order, what the steps ask the backend to do to the
// node, the Trust Authority and the mesh members.
const nodeCalls = `
record() { echo "$*" >>"$(dirname "$0")/calls"; }
node_name() { echo "node-$1"; }
ta_unblock() { record ta_unblock; }
plugin_start() { record plugin_start "$1"; }
mesh_restart() { record mesh_restart; }
`

// A plugin answers for no pod that was running before it started, so the mesh
// members a controller owns are recreated once, after the last start of a
// scenario, whoever made it and whether or not the backend saw the plugin come
// up. They are left alone where no plugin started.
func TestRestoreNodeRecreatesMeshMembersAfterAPluginStart(t *testing.T) {
	for _, tc := range []struct {
		name    string
		backend string
		arrange func(t *testing.T, ctx context.Context, w *world)
		want    string
		wantErr bool
	}{
		{
			name:    "nothing done to the node",
			arrange: func(*testing.T, context.Context, *world) {},
		},
		{
			name: "a plugin the scenario started",
			arrange: func(t *testing.T, ctx context.Context, w *world) {
				// A blocked pull keeps the step from waiting on the allowlist.
				w.taBlocked = true
				if err := pluginStarts(ctx, "one"); err != nil {
					t.Fatal(err)
				}
			},
			want: "plugin_start node-one\nta_unblock\nmesh_restart",
		},
		{
			name: "a plugin the scenario left stopped",
			arrange: func(_ *testing.T, _ context.Context, w *world) {
				w.nodes["node-one"] = true
				w.pluginDown["node-one"] = true
			},
			want: "plugin_start node-one\nmesh_restart",
		},
		{
			name:    "a Trust Authority restart",
			arrange: func(_ *testing.T, _ context.Context, w *world) { w.taRestarted = true },
			want:    "plugin_start node-one\nmesh_restart",
		},
		{
			name: "a blocked pull alone",
			arrange: func(_ *testing.T, _ context.Context, w *world) {
				w.nodes["node-one"] = true
				w.taBlocked = true
			},
			want: "ta_unblock",
		},
		{
			name: "a plugin the scenario started and another it left stopped",
			arrange: func(t *testing.T, ctx context.Context, w *world) {
				w.taBlocked = true
				if err := pluginStarts(ctx, "one"); err != nil {
					t.Fatal(err)
				}
				w.nodes["node-two"] = true
				w.pluginDown["node-two"] = true
			},
			want: "plugin_start node-one\nta_unblock\nplugin_start node-two\nmesh_restart",
		},
		{
			// The backend restarts the plugin before it waits for it, so a
			// failed start may have restarted it all the same.
			name:    "a plugin the backend did not see come up",
			backend: nodeCalls + `plugin_start() { record plugin_start "$1"; return 1; }`,
			arrange: func(_ *testing.T, _ context.Context, w *world) {
				w.nodes["node-one"] = true
				w.pluginDown["node-one"] = true
			},
			want:    "plugin_start node-one\nmesh_restart",
			wantErr: true,
		},
		{
			name:    "a backend that cannot start a plugin",
			backend: nodeCalls + "plugin_start() { return " + strconv.Itoa(exitUnsupported) + "; }",
			arrange: func(t *testing.T, ctx context.Context, w *world) {
				w.taBlocked = true
				if err := pluginStarts(ctx, "one"); !errors.Is(err, godog.ErrSkip) {
					t.Fatalf("pluginStarts: %v, want a skip", err)
				}
				w.taBlocked = false
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			functions := tc.backend
			if functions == "" {
				functions = nodeCalls
			}
			be, dir := stubBackend(t, functions)
			w := &world{be: be, nodes: map[string]bool{}, pluginDown: map[string]bool{}}
			tc.arrange(t, context.WithValue(t.Context(), worldKey{}, w), w)
			if err := w.restoreNode(); (err != nil) != tc.wantErr {
				t.Fatalf("restoreNode: %v", err)
			}
			calls, err := os.ReadFile(filepath.Join(dir, "calls"))
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if got := strings.TrimSpace(string(calls)); got != tc.want {
				t.Fatalf("the backend was asked:\n%s\nwant:\n%s", got, tc.want)
			}
		})
	}
}
