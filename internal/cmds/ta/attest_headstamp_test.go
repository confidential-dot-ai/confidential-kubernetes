package ta

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"testing"
	"time"

	"github.com/confidential-dot-ai/attestation-go/attestation/snp"
	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/remote"
	"github.com/confidential-dot-ai/attestation-go/remote/mockapi"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// servedState is a replica state at head seq 12.
func servedState(t *testing.T) *cdschain.State {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &cdschain.State{
		Head:       cdschain.Head{Seq: 12, Hash: cdschain.Hash(sha256.Sum256([]byte("head 12")))},
		PolicyKeys: []*ecdsa.PublicKey{&key.PublicKey},
	}
}

func servingState(s *cdschain.State) func(*AttestHandler) {
	return func(h *AttestHandler) {
		h.ServingState = func(context.Context) (*cdschain.State, error) { return s, nil }
	}
}

// Only a named leaf of a replica carries the head stamp, and it names the
// head the serving check returned.
func TestAttest_HeadStamp(t *testing.T) {
	withKeys := servedState(t)
	tests := []struct {
		name      string
		tune      func(*AttestHandler)
		named     bool
		wantStamp bool
	}{
		{name: "named_in_a_replica_set", tune: servingState(withKeys), named: true, wantStamp: true},
		{name: "unnamed_in_a_replica_set", tune: servingState(withKeys)},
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

// In a replica set the clock for notBefore is read before the serving
// check, so a check that takes an hour still dates the leaf from before it.
func TestAttest_NotBeforeIsReadBeforeTheServingCheck(t *testing.T) {
	start := time.Now().Add(-10 * time.Minute).Truncate(time.Second)
	now := start
	state := servedState(t)
	leaf := leafFromInventory(t, completeAPIStore(t), []string{wlDigestA}, containersView(wlDigestA), func(h *AttestHandler) {
		h.Now = func() time.Time { return now }
		h.ServingState = func(context.Context) (*cdschain.State, error) {
			now = now.Add(time.Hour)
			return state, nil
		}
	})
	if !leaf.NotBefore.Equal(start) {
		t.Errorf("notBefore = %v, the clock before the check %v", leaf.NotBefore, start)
	}
}

// A named leaf's allowlist stamp must be the policy of the head it carries: a
// replica that adopted another allowlist during the serving check refuses
// rather than pair the old allowlist with the new head, even at the same
// version, as on the kept branch of a resolved fork. Before a policy entry
// the launch seed's leaves keep being issued.
func TestAttest_HeadStampRefusesAMovedAllowlist(t *testing.T) {
	store := completeAPIStore(t)
	al, _, err := store.LoadAll()
	if err != nil {
		t.Fatal(err)
	}
	served, err := al.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	// PolicySeq 0 keeps the store's version, "1".
	withPolicy := func(allowlist []byte) *cdschain.State {
		s := servedState(t)
		s.Policy = allowlist
		s.NewestPolicy = &cdschain.PolicyEntry{Seq: 12, Hash: s.Head.Hash}
		return s
	}
	movedVersion := servedState(t)
	movedVersion.Policy, movedVersion.PolicySeq = []byte("{}"), 11
	tests := []struct {
		name  string
		state *cdschain.State
		want  int
	}{
		{name: "same_allowlist", state: withPolicy(served), want: http.StatusOK},
		{name: "seed_before_a_policy_entry", state: withPolicy(nil), want: http.StatusOK},
		{name: "moved_version", state: movedVersion, want: http.StatusServiceUnavailable},
		{name: "same_version_other_allowlist", state: withPolicy([]byte("kept branch allowlist")), want: http.StatusServiceUnavailable},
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
		// Evidence with no SNP report, as a test node sends, takes the
		// stub's verdict as it is.
		match := true
		if json.Unmarshal(req.Evidence, &evidence) == nil && evidence.AttestationReport != "" {
			report, err := base64.StdEncoding.DecodeString(evidence.AttestationReport)
			if err != nil || len(report) < snp.ReportDataOffset+64 {
				http.Error(w, "malformed report", http.StatusUnprocessableEntity)
				return
			}
			match = req.Params == nil || bytes.HasPrefix(report[snp.ReportDataOffset:snp.ReportDataOffset+64], req.Params.ExpectedReportData)
		}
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
