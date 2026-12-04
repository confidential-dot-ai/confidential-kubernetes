package taha

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/taconn"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/localverify"
	haapi "github.com/confidential-dot-ai/confidential-kubernetes/internal/taha"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
	pkgallowlist "github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// policyChain is a genesis naming policyKey, signed by key.
func policyChain(t *testing.T, key, policyKey *ecdsa.PrivateKey) []cdschain.Entry {
	t.Helper()
	pub, _ := cdschain.PublicKeyPEM(&key.PublicKey)
	policyPub, _ := cdschain.PublicKeyPEM(&policyKey.PublicKey)
	payload, _ := json.Marshal(cdschain.Genesis{
		Endpoints:    []string{"a:1"},
		Members:      []string{pub},
		OperatorKeys: pub,
		CAKey:        pub,
		Accepted:     []cdschain.Build{{Measurements: testutil.TAPinDocument(testutil.TestMeasurement, "schemaVersion: c8s-ta/v1"), Version: "v1.0.0"}},
		PolicyKeys:   policyPub,
		Evidence:     []cdschain.Evidence{{Slot: 0, Evidence: []byte("evidence")}},
	})
	e, err := cdschain.Sign(key, cdschain.Body{Cluster: "lane", Type: cdschain.TypeGenesis, Payload: payload})
	if err != nil {
		t.Fatal(err)
	}
	return []cdschain.Entry{e}
}

func writeKeysPEM(t *testing.T, keys ...*ecdsa.PrivateKey) string {
	t.Helper()
	var bundle []byte
	for _, k := range keys {
		p, _ := cdschain.PublicKeyPEM(&k.PublicKey)
		bundle = append(bundle, p...)
	}
	path := filepath.Join(t.TempDir(), "keys.pem")
	if err := os.WriteFile(path, bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// In a chain with policy keys only --policy-key signs a policy entry, and
// --policy-key signs nothing in a chain without them.
func TestPolicyEntriesNeedThePolicyKey(t *testing.T) {
	operator, policy := testKey(t), testKey(t)
	allowlist := cdschain.Policy{Allowlist: json.RawMessage(`{"schema":"c8s.allowlist/v1","workloads":{}}`)}
	tests := []struct {
		name      string
		key       *ecdsa.PrivateKey
		policyKey *ecdsa.PrivateKey
		typ       cdschain.Type
		payload   any
		wantErr   string
	}{
		{name: "operator_key_refused", key: operator, typ: cdschain.TypePolicy, payload: allowlist, wantErr: "--policy-key"},
		{name: "policy_key_signs", policyKey: policy, typ: cdschain.TypePolicy, payload: allowlist},
		{name: "foreign_policy_key", policyKey: testKey(t), typ: cdschain.TypePolicy, payload: allowlist, wantErr: "policy key in force"},
		{name: "operator_entry_needs_operator_key", policyKey: policy, typ: cdschain.TypeOperatorKeys, payload: cdschain.OperatorKeys{Keys: "k"}, wantErr: "--operator-key"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			state, err := cdschain.Verify(policyChain(t, operator, policy))
			if err != nil {
				t.Fatal(err)
			}
			w := &writer{key: tt.key, policyKey: tt.policyKey}
			e, err := w.sign(state, tt.typ, tt.payload)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("sign(%s) = %v, want an error naming %s", tt.typ, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("sign(%s) = %v", tt.typ, err)
			}
			if next, err := state.Apply(e); err != nil || next.NewestPolicy == nil || next.NewestPolicy.Seq != next.Head.Seq {
				t.Errorf("sign(%s) = an entry that applies as %v, want the newest policy entry", tt.typ, err)
			}
		})
	}

	entries, key := testChain(t, 1)
	state, err := cdschain.Verify(entries)
	if err != nil {
		t.Fatal(err)
	}
	w := &writer{key: key, policyKey: policy}
	if _, err := w.sign(state, cdschain.TypePolicy, allowlist); err == nil || !strings.Contains(err.Error(), "names no policy keys") {
		t.Errorf("sign with --policy-key in a chain without policy keys = %v, want a refusal", err)
	}
}

// A write signed with --policy-key alone needs no operator key, and lands.
func TestPolicyKeyWriterNeedsNoOperatorKey(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv(taconn.EnvOperatorKey, "")
	operator, policy := testKey(t), testKey(t)
	replica := &racedReplica{entries: policyChain(t, operator, policy)}
	srv := httptest.NewServer(replica)
	defer srv.Close()
	o := &options{
		Options:    taconn.Options{URL: srv.URL, Insecure: true, PolicyKey: writeOperatorKey(t, policy), Timeout: 5 * time.Second},
		stateDir:   t.TempDir(),
		genesisPin: replica.entries[0].Hash().String(),
	}
	w, err := o.writer(context.Background())
	if err != nil {
		t.Fatalf("writer with --policy-key alone: %v", err)
	}
	payloads := map[cdschain.Type]any{
		cdschain.TypePolicy: cdschain.Policy{Allowlist: json.RawMessage(`{"schema":"c8s.allowlist/v1","workloads":{}}`)},
		cdschain.TypeRoutes: cdschain.Routes{Manifest: []byte(`{"schema":"c8s.routes/v1"}`)},
	}
	for _, typ := range []cdschain.Type{cdschain.TypePolicy, cdschain.TypeRoutes} {
		state, err := w.verified(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.append(context.Background(), state, typ, payloads[typ]); err != nil {
			t.Fatalf("write %s: %v", typ, err)
		}
	}
	replica.mu.Lock()
	defer replica.mu.Unlock()
	if len(replica.entries) != 3 {
		t.Errorf("the chain holds %d entries, want the genesis and two policy entries", len(replica.entries))
	}
}

// The second read must come from the cache: the replica sends what follows
// the cached head, never the whole chain again.
func TestPolicyKeyCacheRoundTrip(t *testing.T) {
	operator, policy := testKey(t), testKey(t)
	entries := policyChain(t, operator, policy)
	state, err := cdschain.Verify(entries)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	o := &options{stateDir: dir}
	o.cache(&verifiedChain{Genesis: entries[0], Hashes: []cdschain.Hash{entries[0].Hash()}, state: state})
	data, err := os.ReadFile(filepath.Join(dir, "lane.chain"))
	if err != nil {
		t.Fatalf("no cache written: %v", err)
	}
	var c verifiedChain
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	if err := c.restore(); err != nil {
		t.Fatalf("restore() = %v", err)
	}
	if len(c.state.PolicyKeys) != 1 || !c.state.PolicyKeys[0].Equal(&policy.PublicKey) {
		t.Errorf("restored policy keys %v, want the genesis key", c.state.PolicyKeys)
	}
}

// pendingReplica answers a genesis-pending replica's status and genesis
// reads, and keeps the genesis posted to it.
type pendingReplica struct {
	member, ca string
	evidence   []byte
	posted     cdschain.Entry
}

func (p *pendingReplica) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == haapi.StatusPath:
		_ = json.NewEncoder(w).Encode(haapi.Status{Member: p.member, Pending: true})
	case r.URL.Path == haapi.GenesisPath && r.Method == http.MethodGet:
		_ = json.NewEncoder(w).Encode(haapi.Pending{Cluster: "lane", Endpoints: []string{"a:1"}, CAKey: p.ca, Member: p.member, Evidence: p.evidence})
	case r.URL.Path == haapi.GenesisPath:
		_ = json.NewDecoder(r.Body).Decode(&p.posted)
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

// fakeEvidence is an evidence envelope that reportDataVerifier accepts for
// reportData alone.
func fakeEvidence(t *testing.T, reportData []byte) []byte {
	t.Helper()
	evidence, err := json.Marshal(teetypes.AttestationEvidence{Platform: teetypes.PlatformSNP, Evidence: json.RawMessage(strconv.Quote(hex.EncodeToString(reportData)))})
	if err != nil {
		t.Fatal(err)
	}
	return evidence
}

// reportDataVerifier approves evidence as testutil.ApproveAll does, but
// only for the report data fakeEvidence put in it.
func reportDataVerifier() testutil.VerifierStub {
	return func(ctx context.Context, platform string, evidence json.RawMessage, params localverify.Params) (*teetypes.VerificationResult, error) {
		if string(evidence) != strconv.Quote(hex.EncodeToString(params.ExpectedReportData)) {
			return nil, errors.New("report data mismatch")
		}
		return testutil.ApproveAll()(ctx, platform, evidence, params)
	}
}

// genesis --policy-keys posts a genesis only when every slot serves evidence
// that verifies against the accepted build and binds the CA key it names; it
// then names the keys and the evidence and prints the policy pin.
func TestGenesisWithPolicyKeys(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	operator, policy, memberKey, caKey := testKey(t), testKey(t), testKey(t), testKey(t)
	member, _ := cdschain.PublicKeyPEM(&memberKey.PublicKey)
	ca, _ := cdschain.PublicKeyPEM(&caKey.PublicKey)
	keys, err := os.ReadFile(writeKeysPEM(t, policy))
	if err != nil {
		t.Fatal(err)
	}
	reportData := func(ca *ecdsa.PublicKey) []byte {
		var key crypto.PublicKey
		if ca != nil {
			key = ca
		}
		data, err := haapi.GenesisReportData("lane", 0, &memberKey.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	pin := []byte(testutil.TAPinDocument(testutil.TestMeasurement, testutil.TALaunchFile))
	for _, tc := range []struct {
		name     string
		evidence []byte
		wantErr  string
	}{
		{name: "binds_the_ca_key", evidence: fakeEvidence(t, reportData(&caKey.PublicKey))},
		{name: "no_evidence", wantErr: "serves no genesis evidence"},
		{name: "binds_no_ca_key", evidence: fakeEvidence(t, reportData(nil)), wantErr: "0 genesis evidence items bind"},
		{name: "binds_another_ca_key", evidence: fakeEvidence(t, reportData(&testKey(t).PublicKey)), wantErr: "does not verify"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			replica := &pendingReplica{member: member, ca: ca, evidence: tc.evidence}
			srv := httptest.NewServer(replica)
			defer srv.Close()
			o := &options{
				Options:    taconn.Options{URL: srv.URL, Insecure: true, OperatorKey: writeOperatorKey(t, operator), Timeout: 5 * time.Second, Verifier: reportDataVerifier()},
				endpoints:  []string{"a:1"},
				stateDir:   t.TempDir(),
				policyKeys: keys,
			}
			var out bytes.Buffer
			err := o.genesis(context.Background(), &out, []string{srv.URL}, "lane", "v1.0.0", pin, "")
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("genesis --policy-keys = %v, want an error containing %q", err, tc.wantErr)
				}
				if replica.posted.Body != nil {
					t.Fatal("the genesis was posted")
				}
				return
			}
			if err != nil {
				t.Fatalf("genesis --policy-keys = %v", err)
			}
			state, err := cdschain.VerifyGenesis(replica.posted)
			if err != nil {
				t.Fatalf("the posted genesis: %v", err)
			}
			if len(state.PolicyKeys) != 1 || len(state.Evidence) != 1 || !bytes.Equal(state.Evidence[0].Evidence, tc.evidence) {
				t.Errorf("the posted genesis names %d policy keys and evidence %+v, want one key and the replica's evidence", len(state.PolicyKeys), state.Evidence)
			}
			want, _ := cdschain.NewPin("lane", keys)
			if !strings.Contains(out.String(), "policy pin "+want.String()+"\n") {
				t.Errorf("genesis printed %q, want the policy pin %s", out.String(), want)
			}
		})
	}
}

func TestPolicyPinCommand(t *testing.T) {
	policy := testKey(t)
	path := writeKeysPEM(t, policy)
	cmd := NewCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"policy-pin", "--policy-keys", path, "--cluster", "lane"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	keys, _ := os.ReadFile(path)
	want, _ := cdschain.NewPin("lane", keys)
	if got := strings.TrimSpace(out.String()); got != want.String() {
		t.Errorf("policy-pin = %q, want %q", got, want)
	}
}

// policy-keys rotates the set: the old key signs the rotation, the new one
// signs what follows, and the old one no longer does.
func TestPolicyKeysRotation(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv(taconn.EnvOperatorKey, "")
	operator, oldKey, newKey := testKey(t), testKey(t), testKey(t)
	replica := &racedReplica{entries: policyChain(t, operator, oldKey)}
	srv := httptest.NewServer(replica)
	defer srv.Close()
	run := func(key *ecdsa.PrivateKey, args ...string) error {
		cmd := NewCmd()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs(append(args, "--url", srv.URL, "--insecure", "--policy-key", writeOperatorKey(t, key), "--state-dir", filepath.Join(t.TempDir(), "state"),
			"--genesis", replica.entries[0].Hash().String()))
		return cmd.Execute()
	}
	if err := run(oldKey, "policy-keys", "--keys", writeKeysPEM(t, newKey)); err != nil {
		t.Fatalf("policy-keys signed by the key in force: %v", err)
	}
	if err := run(oldKey, "policy-keys", "--keys", writeKeysPEM(t, oldKey)); err == nil {
		t.Fatal("the rotated-out key signed a policy entry")
	}
	if err := run(newKey, "policy-keys", "--keys", writeKeysPEM(t, oldKey, newKey)); err != nil {
		t.Fatalf("the new key: %v", err)
	}
}

// After a resolve, the allowlist refresh of a chain with policy keys is
// signed with --policy-key: every read restores the policy keys from the
// chain cache, and a replica takes no operator-signed policy entry there.
func TestAfterResolveRefreshesWithThePolicyKey(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv(taconn.EnvOperatorKey, "")
	operator, policy := testKey(t), testKey(t)
	entries := policyChain(t, operator, policy)
	state, err := cdschain.Verify(entries)
	if err != nil {
		t.Fatal(err)
	}
	al, err := pkgallowlist.ParseJSON([]byte(`{"schema":"c8s.allowlist/v1","workloads":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	canonical, _ := al.Canonical()
	payload, _ := json.Marshal(cdschain.Policy{Allowlist: canonical})
	e, err := state.SignPolicy(policy, cdschain.TypePolicy, payload)
	if err != nil {
		t.Fatal(err)
	}
	replica := &racedReplica{entries: append(entries, e)}
	srv := httptest.NewServer(replica)
	defer srv.Close()
	o := &options{
		Options: taconn.Options{
			URL: srv.URL, Insecure: true, Timeout: 5 * time.Second,
			OperatorKey: writeOperatorKey(t, operator), PolicyKey: writeOperatorKey(t, policy),
		},
		stateDir: t.TempDir(),
	}
	const held = 3
	if err := o.afterResolve(context.Background(), []string{srv.URL}, held, 10*time.Second); err != nil {
		t.Fatalf("afterResolve = %v", err)
	}
	replica.mu.Lock()
	state, err = cdschain.Verify(replica.entries)
	replica.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if state.PolicySeq <= held || string(state.Policy) != string(canonical) {
		t.Fatalf("the kept allowlist is at seq %d, want above %d: %s", state.PolicySeq, held, state.Policy)
	}
}

// A refresh no key the command holds may sign fails at once, not at the
// settle timeout.
func TestAfterResolveStopsOnTheWrongSigner(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv(taconn.EnvOperatorKey, "")
	entries, key := testChain(t, 1)
	al, err := pkgallowlist.ParseJSON([]byte(`{"schema":"c8s.allowlist/v1","workloads":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	canonical, _ := al.Canonical()
	payload, _ := json.Marshal(cdschain.Policy{Allowlist: canonical})
	e, _ := cdschain.Sign(key, cdschain.Body{Cluster: "lane", Seq: 1, Prev: entries[0].Hash(), Type: cdschain.TypePolicy, Payload: payload})
	replica := &racedReplica{entries: append(entries, e)}
	srv := httptest.NewServer(replica)
	defer srv.Close()
	o := &options{
		Options: taconn.Options{
			URL: srv.URL, Insecure: true, Timeout: 5 * time.Second,
			OperatorKey: writeOperatorKey(t, key), PolicyKey: writeOperatorKey(t, testKey(t)),
		},
		stateDir: t.TempDir(),
	}
	start := time.Now()
	err = o.afterResolve(context.Background(), []string{srv.URL}, 3, time.Minute)
	if !errors.Is(err, errSigner) || time.Since(start) > 10*time.Second {
		t.Fatalf("afterResolve with --policy-key on a chain without policy keys = %v after %s, want errSigner at once", err, time.Since(start))
	}
}
