package ta

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/confidential-dot-ai/attestation-go/attestation/snp"
	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/remote"
	"github.com/confidential-dot-ai/attestation-go/remote/mockapi"
	"github.com/confidential-dot-ai/attestation-go/runtimemeasure"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/taconfig"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/taha"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// servedState is a replica state at head seq 12; with policy keys when
// policyKeys is set.
func servedState(t *testing.T, policyKeys bool) *cdschain.State {
	t.Helper()
	s := &cdschain.State{Head: cdschain.Head{Seq: 12, Hash: cdschain.Hash(sha256.Sum256([]byte("head 12")))}}
	if policyKeys {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		s.PolicyKeys = []*ecdsa.PublicKey{&key.PublicKey}
	}
	return s
}

func servingState(s *cdschain.State) func(*AttestHandler) {
	return func(h *AttestHandler) {
		h.ServingState = func(context.Context) (*cdschain.State, error) { return s, nil }
	}
}

// Only a named leaf of a replica in a cluster with policy keys carries the
// head stamp, and it names the head the serving check returned.
func TestAttest_HeadStamp(t *testing.T) {
	withKeys := servedState(t, true)
	tests := []struct {
		name      string
		tune      func(*AttestHandler)
		named     bool
		wantStamp bool
	}{
		{name: "named_with_policy_keys", tune: servingState(withKeys), named: true, wantStamp: true},
		{name: "unnamed_with_policy_keys", tune: servingState(withKeys)},
		{name: "named_without_policy_keys", tune: servingState(servedState(t, false)), named: true},
		{name: "named_outside_a_replica_set", named: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			containers := containersView(wlDigestA)
			if !tc.named {
				containers = nil
			}
			leaf := leafFromInventory(t, completeAPIStore(t), []string{wlDigestA}, containers, tc.tune)
			got, ok, err := armtls.HeadStampFromCert(leaf)
			if err != nil {
				t.Fatal(err)
			}
			want := armtls.HeadStamp{Seq: withKeys.Head.Seq, Hash: withKeys.Head.Hash}
			if ok != tc.wantStamp || (ok && got != want) {
				t.Errorf("head stamp = %+v (present %v), want present %v with %+v", got, ok, tc.wantStamp, want)
			}
		})
	}
}

// In a cluster with policy keys the clock for notBefore is read before the
// serving check, so a check that takes an hour still dates the leaf from
// before it. Without policy keys the leaf keeps the time of signing.
func TestAttest_NotBeforeIsReadBeforeTheServingCheck(t *testing.T) {
	for _, policyKeys := range []bool{true, false} {
		start := time.Now().Add(-10 * time.Minute).Truncate(time.Second)
		now := start
		state := servedState(t, policyKeys)
		leaf := leafFromInventory(t, completeAPIStore(t), []string{wlDigestA}, containersView(wlDigestA), func(h *AttestHandler) {
			h.Now = func() time.Time { return now }
			h.ServingState = func(context.Context) (*cdschain.State, error) {
				now = now.Add(time.Hour)
				return state, nil
			}
		})
		if dated := leaf.NotBefore.Equal(start); dated != policyKeys {
			t.Errorf("policy keys %v: notBefore = %v, the clock before the check %v", policyKeys, leaf.NotBefore, start)
		}
	}
}

// A named leaf's allowlist stamp must be the policy of the head it carries: a
// replica that adopted another allowlist during the serving check refuses
// rather than pair the old allowlist with the new head, even at the same
// version, as on the kept branch of a resolved fork. Before a policy entry
// the launch seed's leaves keep being issued.
func TestAttest_HeadStampRefusesAMovedAllowlist(t *testing.T) {
	store := completeAPIStore(t)
	snapshot := issueWithInventory(t, store, []string{wlDigestA}, containersView(wlDigestA), nil)
	withManifest := func(allowlist string) *cdschain.State {
		s := servedState(t, true)
		s.Manifest = &cdschain.PolicyEntry{Seq: 12, Hash: s.Head.Hash, Manifest: cdschain.Manifest{Allowlist: allowlist}}
		return s
	}
	movedVersion := servedState(t, true)
	movedVersion.Policy, movedVersion.PolicySeq = []byte("{}"), 11
	other := sha256.Sum256([]byte("kept branch allowlist"))
	tests := []struct {
		name  string
		state *cdschain.State
		want  int
	}{
		{name: "same_allowlist", state: withManifest("sha256:" + hex.EncodeToString(snapshot.AllowlistDigest)), want: http.StatusOK},
		{name: "seed_before_a_policy_entry", state: withManifest(""), want: http.StatusOK},
		{name: "moved_version", state: movedVersion, want: http.StatusServiceUnavailable},
		{name: "same_version_other_allowlist", state: withManifest("sha256:" + hex.EncodeToString(other[:])), want: http.StatusServiceUnavailable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := attestWithInventory(t, store, []string{wlDigestA}, containersView(wlDigestA), servingState(tc.state))
			if w.Code != tc.want {
				t.Errorf("/attest = %d, want %d: %s", w.Code, tc.want, w.Body)
			}
		})
	}
}

func TestCheckRouterLeafSpan(t *testing.T) {
	tests := []struct {
		name       string
		policyKeys bool
		ttl        time.Duration
		wantErr    bool
	}{
		{name: "policy_keys_at_the_bound", policyKeys: true, ttl: cdschain.MaxRouterLeafSpan},
		{name: "policy_keys_above_the_bound", policyKeys: true, ttl: cdschain.MaxRouterLeafSpan + time.Second, wantErr: true},
		{name: "no_policy_keys_above_the_bound", ttl: 5 * time.Minute},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := checkRouterLeafSpan(servedState(t, tc.policyKeys), tc.ttl)
			if (err != nil) != tc.wantErr {
				t.Errorf("checkRouterLeafSpan(policy keys %v, %v) = %v, want error %v", tc.policyKeys, tc.ttl, err, tc.wantErr)
			}
		})
	}
}

// A replica that adopts a genesis with policy keys serves nothing while its
// router leaves may outlive cdschain.MaxRouterLeafSpan.
func TestRunRefusesAPolicyKeyChainWithLongRouterLeaves(t *testing.T) {
	cfg := armTLSRunConfig(t)
	cfg.routerCertTTL = 2 * cdschain.MaxRouterLeafSpan
	cfg.allowlistNodeDelay = 2 * cfg.routerCertTTL
	operator, keysPEM := operatorKeyPair(t)
	endpoint := fmt.Sprintf("127.0.0.1:%d", cfg.port)
	document := measuredDocument(t, cluster{
		operatorPEM: keysPEM,
		workloads:   map[string]string{"ta": digestA},
		nodes:       `{"schema_version":"1","tee":"sev-snp","measurements":[]}`,
	})
	document = append(document, []byte("\nha:\n  endpoints: ["+endpoint+"]\n")...)
	var err error
	if cfg.measured, err = taconfig.Parse(document); err != nil {
		t.Fatal(err)
	}
	cfg.ha = haConfig{
		storeMemory:  true,
		gossip:       50 * time.Millisecond,
		peerTimeout:  50 * time.Millisecond,
		storeTimeout: time.Second,
	}
	stub := newStubAttestationApi(t, testLaunchDigest)
	verdict := mockapi.PassingVerdict(testLaunchDigest)
	binding := runtimemeasure.HostData(document)
	verdict.Claims.InitData = binding[:]
	stub.SetVerdict(verdict)
	cfg.attestationApiURL = reportDataAPI(t, stub)
	base, client := startRunServer(t, cfg)
	t.Cleanup(client.CloseIdleConnections)

	policyKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	policyPEM, err := cdschain.PublicKeyPEM(&policyKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	var pending taha.Pending
	fetchJSON(t, client, base+taha.GenesisPath, &pending)
	if len(pending.Evidence) == 0 {
		t.Fatalf("GET %s served no genesis evidence", taha.GenesisPath)
	}
	payload, err := json.Marshal(cdschain.Genesis{
		Endpoints:    []string{endpoint},
		Members:      []string{pending.Member},
		OperatorKeys: string(keysPEM),
		CAKey:        pending.CAKey,
		Accepted: []cdschain.Build{{
			Measurements: testutil.TAPinDocument(testLaunchDigest, string(document)),
			Version:      "v1.0.0",
		}},
		PolicyKeys: policyPEM,
		Evidence:   []cdschain.Evidence{{Slot: 0, Evidence: pending.Evidence}},
	})
	if err != nil {
		t.Fatal(err)
	}
	genesis, err := cdschain.Sign(operator, cdschain.Body{Cluster: "lane", Type: cdschain.TypeGenesis, Payload: payload})
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(genesis)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Post(base+taha.GenesisPath, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST %s = %d, want 204", taha.GenesisPath, resp.StatusCode)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		var status taha.Status
		fetchJSON(t, client, base+taha.StatusPath, &status)
		if strings.Contains(status.Serving, "--router-cert-ttl") {
			return
		}
		if status.Serving == "" && status.Build == "v1.0.0" || time.Now().After(deadline) {
			t.Fatalf("a policy-key chain with %v router leaves: status %+v, want a refusal naming --router-cert-ttl", cfg.routerCertTTL, status)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// reportDataAPI fronts stub, whose verdict is fixed, with a /verify that
// matches the expected report data against the data its fake SNP evidence
// carries, as genesis evidence verification needs.
func reportDataAPI(t *testing.T, stub *mockapi.Stub) string {
	t.Helper()
	upstream, err := url.Parse(stub.URL())
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	mux := http.NewServeMux()
	mux.Handle("/", proxy)
	mux.HandleFunc("POST /verify", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var req remote.VerifyRequest
		var evidence snp.SnpEvidence
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := json.Unmarshal(req.Evidence, &evidence); err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		report, err := base64.StdEncoding.DecodeString(evidence.AttestationReport)
		if err != nil || len(report) < snp.ReportDataOffset+64 {
			http.Error(w, "malformed report", http.StatusUnprocessableEntity)
			return
		}
		match := req.Params == nil || bytes.HasPrefix(report[snp.ReportDataOffset:snp.ReportDataOffset+64], req.Params.ExpectedReportData)
		resp, err := http.Post(stub.URL()+"/verify", "application/json", bytes.NewReader(body))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		var verdict remote.VerifyResponse
		if err := json.NewDecoder(resp.Body).Decode(&verdict); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		if !match {
			verdict.Result.ReportDataMatch = teetypes.Ptr(false)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(verdict)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL
}
