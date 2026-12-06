package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
)

// The output is what the package calls canonical whatever the input's key
// order and spacing, and writing it again changes nothing.
func TestRunWritesCanonicalBytes(t *testing.T) {
	digest := "sha256:" + strings.Repeat("ab", 32)
	doc := `{
  "workloads": {"web": {"containers": [{"env": {"policy": "any"}, "args": {"policy": "any"}, "mounts": {"policy": "any"}, "command": {"policy": "any"},
    "image": "registry.example/web@` + digest + `", "digest": "` + digest + `"}], "label": "web"}},
  "schema": "c8s.allowlist/v1"
}`
	var first bytes.Buffer
	if err := run(strings.NewReader(doc), &first); err != nil {
		t.Fatal(err)
	}
	parsed, err := allowlist.ParseJSON([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	want, err := parsed.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.Bytes(), want) || bytes.HasSuffix(first.Bytes(), []byte("\n")) {
		t.Fatalf("wrote %q, want %q", first.Bytes(), want)
	}
	var second bytes.Buffer
	if err := run(bytes.NewReader(first.Bytes()), &second); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.Bytes(), second.Bytes()) {
		t.Fatalf("canonical bytes changed on a second pass:\n%s\n%s", first.Bytes(), second.Bytes())
	}
}

func TestRunRefusesWhatIsNoAllowlist(t *testing.T) {
	if err := run(strings.NewReader(`{"schema":"other"}`), &bytes.Buffer{}); err == nil {
		t.Fatal("a document of another schema was written")
	}
}
