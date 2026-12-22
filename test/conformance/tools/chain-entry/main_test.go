package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// fakeReplica holds a chain and answers /ha/entries as a replica does
// (internal/taha: Replica.swap, reply): 200 for an exact retry or an entry
// that applies, 409 for one that does not follow the head, 422 otherwise.
type fakeReplica struct {
	t       *testing.T
	op      *ecdsa.PrivateKey
	entries []cdschain.Entry
	state   *cdschain.State
	posts   int
	// pending is how many posts are answered 202, not yet confirmed.
	pending int
}

func newFakeReplica(t *testing.T) *fakeReplica {
	t.Helper()
	f := &fakeReplica{t: t, op: newKey(t)}
	members := []string{pubPEM(t, newKey(t)), pubPEM(t, newKey(t)), pubPEM(t, newKey(t))}
	g, err := cdschain.Sign(f.op, cdschain.Body{Cluster: "lane", Type: cdschain.TypeGenesis, Payload: mustJSON(t, cdschain.Genesis{
		Endpoints:    []string{"a:1", "b:1", "c:1"},
		Members:      members,
		OperatorKeys: pubPEM(t, f.op),
		CAKey:        pubPEM(t, newKey(t)),
		Accepted:     []cdschain.Build{{Measurements: testutil.TAPinDocument(strings.Repeat("a1", 48), "schemaVersion: c8s-ta/v1"), Version: "v1.0.0"}},
	})})
	if err != nil {
		t.Fatal(err)
	}
	if f.state, err = cdschain.VerifyGenesis(g); err != nil {
		t.Fatal(err)
	}
	f.entries = []cdschain.Entry{g}
	return f
}

// write appends an operator entry, as a write through the c8s CLI does.
func (f *fakeReplica) write(typ cdschain.Type, payload any) {
	f.t.Helper()
	e, err := cdschain.Sign(f.op, cdschain.Body{Cluster: f.state.Cluster, Seq: f.state.Head.Seq + 1, Prev: f.state.Head.Hash, Type: typ, Payload: mustJSON(f.t, payload)})
	if err != nil {
		f.t.Fatal(err)
	}
	if f.state, err = f.state.Apply(e); err != nil {
		f.t.Fatal(err)
	}
	f.entries = append(f.entries, e)
}

func (f *fakeReplica) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/ha/chain":
		from, _ := strconv.Atoi(r.URL.Query().Get("from"))
		_ = json.NewEncoder(w).Encode(map[string]any{"head": f.state.Head, "entries": f.entries[from:]})
	case r.Method == http.MethodPost && r.URL.Path == "/ha/entries":
		f.posts++
		if f.pending > 0 {
			f.pending--
			w.WriteHeader(http.StatusAccepted)
			return
		}
		var e cdschain.Entry
		if err := json.NewDecoder(r.Body).Decode(&e); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		b, _ := e.Decode()
		if b.Seq > 0 && b.Seq < uint64(len(f.entries)) && bytes.Equal(f.entries[b.Seq].Body, e.Body) && f.entries[b.Seq].Sig == e.Sig {
			_ = json.NewEncoder(w).Encode(cdschain.Head{V: b.V, Cluster: b.Cluster, Seq: b.Seq, Hash: e.Hash()})
			return
		}
		next, err := f.state.Apply(e)
		switch {
		case errors.Is(err, cdschain.ErrNotNext):
			http.Error(w, err.Error(), http.StatusConflict)
		case err != nil:
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		default:
			f.state, f.entries = next, append(f.entries, e)
			_ = json.NewEncoder(w).Encode(next.Head)
		}
	default:
		http.NotFound(w, r)
	}
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pubPEM(t *testing.T, k *ecdsa.PrivateKey) string {
	t.Helper()
	p, err := cdschain.PublicKeyPEM(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func writeFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func keyFile(t *testing.T, k *ecdsa.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return writeFile(t, "operator.pem", pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
}

const doc = `{"schema":"c8s.allowlist/v1","workloads":{}}`

// canonical is the form a policy entry carries the document in.
func canonical(t *testing.T, document string) json.RawMessage {
	t.Helper()
	parsed, err := allowlist.ParseJSON([]byte(document))
	if err != nil {
		t.Fatal(err)
	}
	b, err := parsed.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func manifestAt(revision uint64) []byte {
	return []byte(fmt.Sprintf(`{"schema":"c8s.routes/v1","revision":%d,"notBefore":"%s","maxAgeSeconds":86400,"hosts":{}}`,
		revision, time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)))
}

// command runs chain-entry against f and returns its first line.
func (f *fakeReplica) command(t *testing.T, args ...string) (string, error) {
	t.Helper()
	srv := httptest.NewServer(f)
	defer srv.Close()
	var out bytes.Buffer
	args = append(args, "--url", srv.URL, "--insecure", "--genesis", f.entries[0].Hash().String(), "--operator-key", keyFile(t, f.op))
	err := run(context.Background(), args, &out)
	first, _, _ := strings.Cut(out.String(), "\n")
	return first, err
}

func TestSubmit(t *testing.T) {
	tests := []struct {
		name, typ, fault string
		payload          []byte
		signatureOf      bool
		want             int
	}{
		{name: "unsigned policy", typ: "policy", fault: faultUnsigned, payload: []byte(doc), want: 422},
		{name: "foreign policy", typ: "policy", fault: faultForeign, payload: []byte(doc), want: 422},
		{name: "unsigned routes", typ: "routes", fault: faultUnsigned, payload: manifestAt(9), want: 422},
		{name: "foreign routes", typ: "routes", fault: faultForeign, payload: manifestAt(9), want: 422},
		{name: "captured signature", typ: "policy", fault: faultCaptured, payload: []byte(doc), signatureOf: true, want: 422},
		{name: "stale head", typ: "policy", fault: faultStaleHead, payload: []byte(doc), want: 409},
		{name: "policy with an unknown member", typ: "policy", fault: faultPayload, payload: []byte(`{"schema":"c8s.allowlist/v1","workloads":{},"note":"x"}`), want: 422},
		{name: "routes with an unknown member", typ: "routes", fault: faultPayload, payload: []byte(`{"schema":"c8s.routes/v1","revision":9,"maxAgeSeconds":1,"hosts":{},"note":"x"}`), want: 200},
		{name: "routes at the stored revision", typ: "routes", fault: faultRevision, payload: manifestAt(5), want: 200},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeReplica(t)
			f.write(cdschain.TypePolicy, cdschain.Policy{Allowlist: canonical(t, `{"schema":"c8s.allowlist/v1","workloads":{"web":{"containers":[]}}}`)})
			f.write(cdschain.TypeRoutes, cdschain.Routes{Manifest: manifestAt(5), Token: "t"})
			head := f.state.Head
			args := []string{"submit", "--type", tt.typ, "--fault", tt.fault, "--payload", writeFile(t, "payload", tt.payload)}
			if tt.signatureOf {
				args = append(args, "--signature-of", "1")
			}
			first, err := f.command(t, args...)
			if err != nil {
				t.Fatal(err)
			}
			// A routes payload the chain's own checks pass is the replica's to
			// refuse (validateRoutes); the fake has none, so it answers 200.
			if !strings.HasPrefix(first, strconv.Itoa(tt.want)+" ") {
				t.Fatalf("answer %q, want %d", first, tt.want)
			}
			if tt.want != 200 && f.state.Head != head {
				t.Fatalf("the head moved to %d", f.state.Head.Seq)
			}
		})
	}
}

// TestSubmitRefusesAnEntryThatFailsOtherwise: an entry that would fail for
// another reason than its fault is never sent.
func TestSubmitRefusesAnEntryThatFailsOtherwise(t *testing.T) {
	tests := []struct {
		name, typ, fault string
		payload          []byte
	}{
		{name: "an unsigned entry whose payload is invalid", typ: "policy", fault: faultUnsigned, payload: []byte(`{"workloads":{}}`)},
		{name: "a payload fault whose payload is valid", typ: "policy", fault: faultPayload, payload: []byte(doc)},
		{name: "a revision fault whose manifest is invalid", typ: "routes", fault: faultRevision, payload: []byte(`{"revision":1}`)},
		{name: "a revision fault whose revision is above", typ: "routes", fault: faultRevision, payload: manifestAt(6)},
		{name: "a payload fault whose manifest fails only its revision", typ: "routes", fault: faultPayload, payload: manifestAt(5)},
		{name: "a routes fault whose revision is stale", typ: "routes", fault: faultForeign, payload: manifestAt(5)},
		{name: "a captured signature from no entry", typ: "policy", fault: faultCaptured, payload: []byte(doc)},
		{name: "another entry type", typ: "nodes", fault: faultUnsigned, payload: []byte(doc)},
		{name: "an unknown fault", typ: "policy", fault: "late", payload: []byte(doc)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeReplica(t)
			f.write(cdschain.TypeRoutes, cdschain.Routes{Manifest: manifestAt(5), Token: "t"})
			if _, err := f.command(t, "submit", "--type", tt.typ, "--fault", tt.fault, "--payload", writeFile(t, "payload", tt.payload)); err == nil {
				t.Fatal("submit sent the entry")
			}
			if f.posts != 0 {
				t.Fatalf("%d entries posted", f.posts)
			}
		})
	}
}

func TestStaleHeadNeedsAnEntryBeforeTheHead(t *testing.T) {
	f := newFakeReplica(t)
	if _, err := f.command(t, "submit", "--type", "policy", "--fault", faultStaleHead, "--payload", writeFile(t, "doc", []byte(doc))); err == nil || f.posts != 0 {
		t.Fatalf("submit on a genesis-only chain: %v, %d posted", err, f.posts)
	}
}

func TestResubmit(t *testing.T) {
	f := newFakeReplica(t)
	f.write(cdschain.TypePolicy, cdschain.Policy{Allowlist: canonical(t, doc)})
	f.write(cdschain.TypeRoutes, cdschain.Routes{Manifest: manifestAt(5), Token: "t"})
	first, err := f.command(t, "resubmit", "--seq", "1")
	if err != nil {
		t.Fatal(err)
	}
	if want := "200 1:" + f.entries[1].Hash().String(); first != want {
		t.Fatalf("answer %q, want %q", first, want)
	}
	if f.state.Head.Seq != 2 {
		t.Fatalf("the head moved to %d", f.state.Head.Seq)
	}
	if _, err := f.command(t, "resubmit", "--seq", "3"); err == nil {
		t.Fatal("resubmit of an entry the chain does not hold")
	}
}

func TestHeadAndGenesisPin(t *testing.T) {
	f := newFakeReplica(t)
	f.write(cdschain.TypePolicy, cdschain.Policy{Allowlist: canonical(t, doc)})
	first, err := f.command(t, "head")
	if err != nil {
		t.Fatal(err)
	}
	if want := "1 " + f.state.Head.Hash.String(); first != want {
		t.Fatalf("head %q, want %q", first, want)
	}
	srv := httptest.NewServer(f)
	defer srv.Close()
	other := newFakeReplica(t)
	// A chain that verifies, from another genesis than the one pinned: no
	// entry is built on it.
	args := []string{"--url", srv.URL, "--insecure", "--genesis", other.entries[0].Hash().String(), "--operator-key", keyFile(t, f.op)}
	if err := run(context.Background(), append([]string{"head"}, args...), &bytes.Buffer{}); err == nil {
		t.Fatal("a chain of another genesis was read")
	}
	submit := append([]string{"submit", "--type", "policy", "--fault", faultUnsigned, "--payload", writeFile(t, "doc", []byte(doc))}, args...)
	if err := run(context.Background(), submit, &bytes.Buffer{}); err == nil || f.posts != 0 {
		t.Fatalf("an entry on a chain of another genesis: %v, %d posted", err, f.posts)
	}
	// A chain that does not verify.
	f.entries[0] = other.entries[0]
	if err := run(context.Background(), []string{"head", "--url", srv.URL, "--insecure", "--genesis", other.entries[0].Hash().String()}, &bytes.Buffer{}); err == nil {
		t.Fatal("a chain that does not verify was read")
	}
}

// An entry answered 202 is sent again, the same entry, until it is confirmed
// or retryFor runs out: more than the three sends a late quorum used to get.
func TestSendRetriesAnUnconfirmedEntry(t *testing.T) {
	pause, retry := retryPause, retryFor
	t.Cleanup(func() { retryPause, retryFor = pause, retry })
	retryPause = time.Millisecond

	f := newFakeReplica(t)
	f.pending, retryFor = 5, time.Minute
	got, err := f.command(t, "submit", "--type", "policy", "--fault", faultUnsigned, "--payload", writeFile(t, "doc", []byte(doc)))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(got, "422 ") || f.posts != 6 {
		t.Fatalf("after 5 answers of 202: %q, %d posts; want the refusal on the 6th", got, f.posts)
	}

	f.pending, f.posts, retryFor = 1000, 0, 20*time.Millisecond
	got, err = f.command(t, "submit", "--type", "policy", "--fault", faultUnsigned, "--payload", writeFile(t, "doc", []byte(doc)))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(got, "202 ") || f.posts < 2 {
		t.Fatalf("never confirmed: %q after %d posts; want 202 once retryFor ran out", got, f.posts)
	}
}

// The site profile reaches the connection, which refuses it on plaintext.
func TestTDXCollateralProfileReachesTheConnection(t *testing.T) {
	err := run(context.Background(), []string{"head", "--url", "http://127.0.0.1:1", "--insecure", "--genesis", "x", "--tdx-collateral-profile", "site.json"}, &bytes.Buffer{})
	if want := "--tdx-collateral-profile requires attested HTTPS"; err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("run(head --tdx-collateral-profile over http) = %v, want an error containing %q", err, want)
	}
}
