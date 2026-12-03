package worker

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// The floor pins a host source as containerd's CRI binds it: a last
// component that is a symlink binds its target, and a symlink anywhere above
// it leaves the path as written.
func TestBoundHostSource(t *testing.T) {
	root := t.TempDir()
	lib := filepath.Join(root, "usr/lib/x86_64-linux-gnu")
	if err := os.MkdirAll(lib, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lib, "libnvidia-ml.so.595.71.05"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{
		"usr/lib/x86_64-linux-gnu/libnvidia-ml.so.1": "libnvidia-ml.so.595.71.05",
		"usr/lib/x86_64-linux-gnu/libabs.so.1":       "/usr/lib/x86_64-linux-gnu/libnvidia-ml.so.1",
		"var/run":                                    "/run",
		"usr/lib/x86_64-linux-gnu/loop":              "loop",
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, link)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(root, "run/cilium"), 0o755); err != nil {
		t.Fatal(err)
	}

	for source, want := range map[string]string{
		"/usr/lib/x86_64-linux-gnu/libnvidia-ml.so.1": "/usr/lib/x86_64-linux-gnu/libnvidia-ml.so.595.71.05",
		"/usr/lib/x86_64-linux-gnu/libabs.so.1":       "/usr/lib/x86_64-linux-gnu/libnvidia-ml.so.595.71.05",
		"/var/run/cilium":                             "/var/run/cilium",
		"/var/lib/kubelet/kubeconfig":                 "/var/lib/kubelet/kubeconfig",
	} {
		got, err := boundHostSource(root, source)
		if err != nil || got != want {
			t.Errorf("boundHostSource(%s) = %q, %v; want %q", source, got, err, want)
		}
	}
	if _, err := boundHostSource(root, "/usr/lib/x86_64-linux-gnu/loop"); err == nil {
		t.Error("a symlink loop resolved")
	}
}

// A static pod mounting a symlinked library gets an entry pinning the file
// containerd binds, so its launch is the one the floor pins.
func TestStaticPodEntryPinsTheBoundHostSource(t *testing.T) {
	root := t.TempDir()
	lib := filepath.Join(root, "usr/lib/x86_64-linux-gnu")
	if err := os.MkdirAll(lib, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lib, "libnvidia-ml.so.595.71.05"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("libnvidia-ml.so.595.71.05", filepath.Join(lib, "libnvidia-ml.so.1")); err != nil {
		t.Fatal(err)
	}
	template, err := os.ReadFile(filepath.Join(staticPodTree, "dcgm-exporter.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	_, w, err := staticPodEntry(template, root)
	if err != nil {
		t.Fatal(err)
	}
	rules := w.Containers[0].Mounts.Rules
	if len(rules) != 1 || rules[0].Source != "/usr/lib/x86_64-linux-gnu/libnvidia-ml.so.595.71.05" {
		t.Fatalf("dcgm-exporter mount rules = %+v, want the library's target pinned", rules)
	}
}

// A host source follows at most maxSymlinkHops links, as the kernel's
// MAXSYMLINKS bounds a lookup: a chain of exactly that many resolves and one
// link more is refused.
func TestBoundHostSourceBoundsTheSymlinkHops(t *testing.T) {
	for _, tc := range []struct {
		links   int
		refused bool
	}{{maxSymlinkHops, false}, {maxSymlinkHops + 1, true}} {
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "target"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		for i := range tc.links {
			target := "target"
			if i < tc.links-1 {
				target = fmt.Sprintf("l%d", i+1)
			}
			if err := os.Symlink(target, filepath.Join(root, fmt.Sprintf("l%d", i))); err != nil {
				t.Fatal(err)
			}
		}
		got, err := boundHostSource(root, "/l0")
		switch {
		case tc.refused && err == nil:
			t.Errorf("a chain of %d links resolved to %q, want a refusal", tc.links, got)
		case !tc.refused && (err != nil || got != "/target"):
			t.Errorf("a chain of %d links = %q, %v; want /target", tc.links, got, err)
		}
	}
}

// Without --image-root, `worker floor` pins every host source as written, as
// it did before the flag, so a build that does not pass it keeps its floor.
func TestFloorCmdPinsHostSourcesAsWrittenWithoutAnImageRoot(t *testing.T) {
	dir := t.TempDir()
	templatePath := filepath.Join(dir, "floor-template.yaml")
	if err := os.WriteFile(templatePath, renderedTemplate(t), 0o644); err != nil {
		t.Fatal(err)
	}
	pods := filepath.Join(dir, "static-pods")
	if err := os.Mkdir(pods, 0o755); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(staticPodTree, "dcgm-exporter.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pods, "dcgm-exporter.yaml"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "image-policy.yaml")
	cmd := NewFloorCmd()
	cmd.SetArgs([]string{"--floor-template", templatePath, "--static-pods", pods, "--out", out})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	floor, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	rules := workloadsOf(t, floor)["dcgm-exporter"].Containers[0].Mounts.Rules
	if len(rules) != 1 || rules[0].Source != "/usr/lib/x86_64-linux-gnu/libnvidia-ml.so.1" {
		t.Fatalf("dcgm-exporter mount rules = %+v, want the library pinned as written", rules)
	}
}
