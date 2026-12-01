package collateral

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/sitecollateral"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil/sitetest"
)

// TestCheckAcceptsACandidateForTheEnrolledQuote runs the offline check on
// Intel-signed responses recorded for the fixture quote, at their recorded time.
func TestCheckAcceptsACandidateForTheEnrolledQuote(t *testing.T) {
	const fixture = "../../localverify/testdata/uptodate"
	at := time.Date(2026, 10, 16, 0, 0, 0, 0, time.UTC)
	data, err := os.ReadFile(filepath.Join(fixture, "pcs.json"))
	if err != nil {
		t.Fatal(err)
	}
	var recorded map[string]sitecollateral.Response
	if err := json.Unmarshal(data, &recorded); err != nil {
		t.Fatal(err)
	}
	var responses intelResponses
	for name, response := range recorded {
		response.Name = name
		if err := responses.record(response); err != nil {
			t.Fatal(err)
		}
	}
	quote := filepath.Join(fixture, "quote.bin")
	end, err := responses.deadline(t.Context(), quote, &responses, at)
	if err != nil {
		t.Fatal(err)
	}
	if !end.After(at) {
		t.Fatalf("deadline %s is not after the verification time %s", end, at)
	}
	out := filepath.Join(t.TempDir(), "candidate")
	manifest := responses.manifest("inventory", 1, end)
	if err := responses.write(out, manifest); err != nil {
		t.Fatal(err)
	}
	objects := filepath.Join(out, "objects")

	var printed bytes.Buffer
	if err := check(t.Context(), quote, &manifest, objects, at, &printed); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(printed.String()); got != end.Format(time.RFC3339Nano) {
		t.Fatalf("printed expiry %q, want %s", got, end.Format(time.RFC3339Nano))
	}

	late := manifest
	late.ExpiresAt = end.Add(time.Second)
	if err := check(t.Context(), quote, &late, objects, at, &printed); err == nil || !strings.Contains(err.Error(), "outside Intel validity") {
		t.Fatalf("an expiry past the Intel deadline: %v", err)
	}
	if err := check(t.Context(), quote, &manifest, objects, end, &printed); err == nil {
		t.Fatal("accepted a candidate at its expiry instant")
	}
}

// TestSignedManifestBindsTheProfile authenticates a candidate under the
// profile's media key and target, as check-intel does before reading objects.
func TestSignedManifestBindsTheProfile(t *testing.T) {
	at := time.Date(2026, 10, 16, 0, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	profile := func(name, target string) (string, ed25519.PrivateKey) {
		t.Helper()
		pub, key, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(sitecollateral.Profile{
			MediaPublicKey: sitetest.MediaKeyPEM(t, pub),
			Target:         target,
		})
		if err != nil {
			t.Fatal(err)
		}
		return write(name, data), key
	}
	raw, err := json.Marshal(sitecollateral.Manifest{
		Generation: 7,
		Target:     "inventory",
		ExpiresAt:  at.Add(time.Hour),
		Objects: map[string]sitecollateral.Object{
			"https://example.test/object": {
				SHA256: strings.Repeat("ab", 32),
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	site, key := profile("site.json", "inventory")
	manifest := write("manifest.json", raw)
	signature := write("manifest.sig", ed25519.Sign(key, raw))

	got, err := signedManifest(site, manifest, signature, at)
	if err != nil {
		t.Fatal(err)
	}
	if got.Generation != 7 || got.Target != "inventory" {
		t.Fatalf("authenticated generation %d for %q", got.Generation, got.Target)
	}

	otherTarget, otherTargetKey := profile("other-target.json", "another-inventory")
	otherKey, _ := profile("other-key.json", "inventory")
	for name, tc := range map[string]struct {
		profile   string
		manifest  string
		signature string
		at        time.Time
		want      string
	}{
		"another media key": {
			profile:   otherKey,
			manifest:  manifest,
			signature: signature,
			at:        at,
			want:      "invalid media signature",
		},
		"another target": {
			profile:   otherTarget,
			manifest:  manifest,
			signature: write("other-target.sig", ed25519.Sign(otherTargetKey, raw)),
			at:        at,
			want:      "matching inventory ID",
		},
		"a changed manifest": {
			profile:   site,
			manifest:  write("changed.json", append(raw, '\n')),
			signature: signature,
			at:        at,
			want:      "invalid media signature",
		},
		"the expiry instant": {
			profile:   site,
			manifest:  manifest,
			signature: signature,
			at:        at.Add(time.Hour),
			want:      "snapshot expired",
		},
		"an unknown field": {
			profile:   write("unknown.json", []byte(`{"target":"inventory","extra":1}`)),
			manifest:  manifest,
			signature: signature,
			at:        at,
			want:      "extra",
		},
		"a missing signature": {
			profile:   site,
			manifest:  manifest,
			signature: filepath.Join(dir, "absent.sig"),
			at:        at,
			want:      "no such file",
		},
		"a profile without a key": {
			profile:   write("anchor.json", []byte(`{"target":"inventory","mediaPublicKey":"not a key"}`)),
			manifest:  manifest,
			signature: signature,
			at:        at,
			want:      "PEM media public key",
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := signedManifest(tc.profile, tc.manifest, tc.signature, tc.at); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("signedManifest: %v, want an error naming %q", err, tc.want)
			}
		})
	}
}

func TestSiteTimeReadsOneTimestamp(t *testing.T) {
	at, err := siteTime(strings.NewReader("2026-10-16T00:00:00Z\n"))
	if err != nil || !at.Equal(time.Date(2026, 10, 16, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("siteTime: %s, %v", at, err)
	}
	for _, input := range []string{"", "yesterday", "0001-01-01T00:00:00Z", "2026-10-16T00:00:00Z 2026-10-17T00:00:00Z"} {
		if _, err := siteTime(strings.NewReader(input)); err == nil {
			t.Errorf("accepted %q as site time", input)
		}
	}
}
