package credvolume

import (
	"os"
	"path/filepath"
	"testing"
)

// The three reader paths must name three different files in one directory, so
// one pointer covers the whole generation.
func TestFor(t *testing.T) {
	if _, err := For("/run/certs/tls.crt", "/run/keys/tls.key", "/run/certs/ca.crt"); err == nil {
		t.Error("paths in two directories were accepted")
	}
	if _, err := For("/run/certs/tls.crt", "/run/certs/tls.crt", "/run/certs/ca.crt"); err == nil {
		t.Error("two paths naming one file were accepted")
	}
	volume, err := For("/run/certs/tls.crt", "/run/certs/tls.key", "/run/certs/ca.crt")
	if err != nil {
		t.Fatal(err)
	}
	if volume.PointerPath() != "/run/certs/current" {
		t.Errorf("PointerPath = %q", volume.PointerPath())
	}
	if volume.Dir() != "/run/certs" {
		t.Errorf("Dir = %q", volume.Dir())
	}
}

func TestExpectedWorkloadIsEmptyWithoutARecord(t *testing.T) {
	dir := t.TempDir()
	v, err := For(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), filepath.Join(dir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := v.ExpectedWorkload(); err != nil || got != "" {
		t.Fatalf("ExpectedWorkload() without a record = %q, %v, want empty", got, err)
	}
}

func TestReadyMarkers(t *testing.T) {
	dir := t.TempDir()
	for _, marker := range []ReadyMarker{SecretsReady, VolumesReady} {
		if ready, err := Ready(dir, marker); err != nil || ready {
			t.Fatalf("Ready(%q) before mark = %v, %v", marker, ready, err)
		}
		if err := MarkReady(dir, marker); err != nil {
			t.Fatalf("MarkReady(%q): %v", marker, err)
		}
		info, err := os.Lstat(filepath.Join(dir, string(marker)))
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o644 {
			t.Fatalf("Lstat(%q) = %v, %v; want regular 0644", marker, info, err)
		}
		if ready, err := Ready(dir, marker); err != nil || !ready {
			t.Fatalf("Ready(%q) after mark = %v, %v", marker, ready, err)
		}
		if err := ClearReady(dir, marker); err != nil {
			t.Fatalf("ClearReady(%q): %v", marker, err)
		}
		if err := ClearReady(dir, marker); err != nil {
			t.Fatalf("second ClearReady(%q): %v", marker, err)
		}
		if ready, err := Ready(dir, marker); err != nil || ready {
			t.Fatalf("Ready(%q) after clear = %v, %v", marker, ready, err)
		}
	}
}

func TestReadyRejectsNonRegularAndUnknownMarkers(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, string(SecretsReady))); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, string(VolumesReady)), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, marker := range []ReadyMarker{SecretsReady, VolumesReady} {
		if ready, err := Ready(dir, marker); err != nil || ready {
			t.Fatalf("Ready(%q) on non-regular entry = %v, %v", marker, ready, err)
		}
	}
	for _, bad := range []ReadyMarker{"", "other", "..", "sub/file"} {
		if _, err := Ready(dir, bad); err == nil {
			t.Errorf("Ready(%q) accepted", bad)
		}
		if err := MarkReady(dir, bad); err == nil {
			t.Errorf("MarkReady(%q) accepted", bad)
		}
		if err := ClearReady(dir, bad); err == nil {
			t.Errorf("ClearReady(%q) accepted", bad)
		}
	}
}
