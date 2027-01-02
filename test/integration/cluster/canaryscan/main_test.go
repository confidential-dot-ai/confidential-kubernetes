package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const plantedToken = "canary-00112233445566778899aabbccddeeff"

func TestRunReportsEachLeakingResponse(t *testing.T) {
	dir := t.TempDir()
	canaries := writeFile(t, dir, "canaries.json", `{"secret.token":"`+plantedToken+`","infra.peer":"192.0.2.10"}`)
	leaking := writeFile(t, dir, "leaking.json", `{"peers":["192.0.2.10/32"]}`)
	clean := writeFile(t, dir, "clean.json", `{"status":"ok"}`)
	var out strings.Builder
	leaked, err := run([]string{canaries, clean, leaking}, &out)
	if err != nil {
		t.Fatal(err)
	}
	if want := leaking + ": infra.peer at response\n"; !leaked || out.String() != want {
		t.Fatalf("leaked %v, wrote %q, want %q", leaked, out.String(), want)
	}
}

func TestRunRefusesCanariesItCannotScanFor(t *testing.T) {
	dir := t.TempDir()
	response := writeFile(t, dir, "response.json", `{}`)
	duplicate := `{"secret.token":"` + plantedToken + `","secret.token":"` + plantedToken + `"}`
	for _, canaries := range []string{`{}`, `{"secret.token":"secret"}`, duplicate} {
		path := writeFile(t, dir, "canaries.json", canaries)
		if _, err := run([]string{path, response}, &strings.Builder{}); err == nil {
			t.Errorf("canaries %s were accepted", canaries)
		}
	}
}

func TestRunFailsOnAResponseItCannotScan(t *testing.T) {
	dir := t.TempDir()
	canaries := writeFile(t, dir, "canaries.json", `{"secret.token":"`+plantedToken+`"}`)
	damagedGzip := writeFile(t, dir, "response.gz", "\x1f\x8b\x08\x00")
	if _, err := run([]string{canaries, damagedGzip}, &strings.Builder{}); err == nil {
		t.Fatal("a damaged gzip response scanned clean")
	}
}

// H4sIAA== is the base64 of a truncated gzip header.
func TestRunReportsHitsFoundBeforeAScanError(t *testing.T) {
	dir := t.TempDir()
	canaries := writeFile(t, dir, "canaries.json", `{"secret.token":"`+plantedToken+`"}`)
	response := writeFile(t, dir, "response.json", `{"value":"`+plantedToken+`","body":"H4sIAA=="}`)
	var out strings.Builder
	leaked, err := run([]string{canaries, response}, &out)
	if want := response + ": secret.token at response\n"; err == nil || !leaked || out.String() != want {
		t.Fatalf("leaked %v, error %v, wrote %q, want %q", leaked, err, out.String(), want)
	}
}

func TestExitStatusRanksAHitAboveAnError(t *testing.T) {
	failed := errors.New("scan failed")
	cases := []struct {
		leaked bool
		err    error
		want   int
	}{
		{leaked: false, err: nil, want: 0},
		{leaked: true, err: nil, want: 1},
		{leaked: false, err: failed, want: 2},
		{leaked: true, err: failed, want: 1},
	}
	for _, tc := range cases {
		if got := exitStatus(tc.leaked, tc.err); got != tc.want {
			t.Errorf("exitStatus(%v, %v) = %d, want %d", tc.leaked, tc.err, got, tc.want)
		}
	}
}

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
