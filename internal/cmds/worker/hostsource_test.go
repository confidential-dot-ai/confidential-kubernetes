package worker

import (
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
