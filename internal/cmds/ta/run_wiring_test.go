package ta

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/confidential-dot-ai/attestation-go/remote/mockapi"
	"github.com/confidential-dot-ai/attestation-go/runtimemeasure"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/secrets"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/taconfig"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/taha"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/operatorauth"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/routes"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

// /secrets is routed only when the Trust Authority can bound the inventory
// callback, and pod secret release only when a KMS is configured.
func TestRun_RoutesSecretsOnlyWhenItCanAnswer(t *testing.T) {
	explain := "/secrets-explain/" + strings.Repeat("a", 64)
	for _, tc := range []struct {
		name       string
		configure  func(*taconfig.Config)
		secrets    bool
		podSecrets bool
	}{
		{
			name:      "defaults",
			configure: func(*taconfig.Config) {},
			secrets:   true,
		},
		{
			name:      "no node addresses",
			configure: func(m *taconfig.Config) { m.NodeCIDRs = nil },
		},
		{
			name:       "KMS configured",
			configure:  func(m *taconfig.Config) { m.KMS = &taconfig.KMS{URL: "https://kms.example/release"} },
			secrets:    true,
			podSecrets: true,
		},
		{
			name: "KMS configured, no node addresses",
			configure: func(m *taconfig.Config) {
				m.KMS = &taconfig.KMS{URL: "https://kms.example/release"}
				m.NodeCIDRs = nil
			},
			podSecrets: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := armTLSRunConfig(t)
			tc.configure(cfg.measured)
			base, client := startRunServer(t, cfg)
			for _, route := range []struct {
				method, path string
				want         bool
			}{
				{http.MethodPost, "/secrets", tc.secrets},
				{http.MethodGet, "/secrets/a", tc.secrets},
				{http.MethodPost, "/secrets/a", tc.secrets},
				{http.MethodPut, "/secrets/a", tc.secrets},
				{http.MethodGet, explain, tc.secrets},
				{http.MethodPost, "/pod-secrets", tc.podSecrets},
			} {
				if got := routed(t, client, route.method, base+route.path); got != route.want {
					t.Errorf("%s %s routed = %v, want %v", route.method, route.path, got, route.want)
				}
			}
		})
	}
}

// A non-persistent store refuses an operator token issued before start-up or
// within --jwt-clock-skew after it, on every operator route of a Trust
// Authority and of a replica.
func TestRun_NonPersistentStoreRefusesEarlyTokensOnEveryOperatorRoute(t *testing.T) {
	type write struct {
		method, path string
		body         []byte
		refusal      int
	}
	trustAuthority := []write{
		{http.MethodPut, routes.Path, []byte("{}"), http.StatusUnauthorized},
		{http.MethodPut, "/secrets/a", mustJSON(t, secrets.PutRequest{Value: base64.StdEncoding.EncodeToString([]byte("v1"))}), http.StatusUnauthorized},
		{http.MethodGet, "/secrets-explain/" + strings.Repeat("a", 64), nil, http.StatusUnauthorized},
	}
	replica := []write{{http.MethodPost, taha.StoreCredentialPath, []byte("{}"), http.StatusServiceUnavailable}}
	for _, tc := range []struct {
		name           string
		replica        bool
		skew           int64
		refusedAfterUp bool
	}{
		{name: "Trust Authority", skew: 30, refusedAfterUp: true},
		{name: "Trust Authority, no skew", skew: 0},
		{name: "replica", replica: true, skew: 30, refusedAfterUp: true},
		{name: "replica, no skew", replica: true, skew: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, keysPEM := operatorKeyPair(t)
			cfg := armTLSRunConfig(t)
			cfg.jwtClockSkew = tc.skew
			writes := trustAuthority
			if tc.replica {
				singleReplica(t, &cfg, keysPEM)
				writes = replica
			} else {
				cfg.measured = measuredConfig(t, cluster{operatorPEM: keysPEM, workloads: map[string]string{"ta": digestA}})
			}
			signer, err := operatorauth.NewSigner(key)
			if err != nil {
				t.Fatal(err)
			}
			var beforeUp []string
			if tc.replica {
				for _, write := range writes {
					beforeUp = append(beforeUp, sign(t, signer, write.method, write.path, write.body))
				}
			}
			issued := time.Now()
			base, client := startRunServer(t, cfg)
			var authorizer operatorauth.Authorizer = signer
			if !tc.replica {
				instance := taInstance(t, base, client)
				authorizer = signer.WithAudience(instance)
				// No token signed before start-up names the instance start-up draws.
				for _, write := range writes {
					beforeUp = append(beforeUp, signIssuedAt(t, key, instance, issued, write.method, write.path, write.body))
				}
			}
			// Tokens carry whole seconds: one signed in start-up's second predates it.
			time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))
			for i, write := range writes {
				for _, token := range []struct {
					signed, authz string
					refused       bool
				}{
					{"before start-up", beforeUp[i], true},
					{"after start-up", sign(t, authorizer, write.method, write.path, write.body), tc.refusedAfterUp},
				} {
					code, body := send(t, client, write.method, base+write.path, write.body, token.authz)
					refused := code == write.refusal && strings.Contains(body, operatorauth.ErrTokenBeforeStart.Error())
					if refused != token.refused {
						t.Errorf("%s %s, token signed %s = %d (%s), refused as early = %v, want %v", write.method, write.path, token.signed, code, body, refused, token.refused)
					}
				}
			}
		})
	}
}

// A nonce minted for /secrets is redeemable only at /secrets, and one minted
// for issuance only at /attest.
func TestRun_SecretsAndIssuanceChallengesAreSeparatePools(t *testing.T) {
	cfg := armTLSRunConfig(t)
	base, client := startRunServer(t, cfg)
	challenge := func(path string) string {
		t.Helper()
		resp, err := client.Post(base+path, "application/json", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var got types.ChallengeResponse
		if err := json.NewDecoder(resp.Body).Decode(&got); err != nil || got.Challenge == "" {
			t.Fatalf("POST %s: %d, %v", path, resp.StatusCode, err)
		}
		return got.Challenge
	}
	redeemAtSecrets := func(nonce string) int {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, base+"/secrets/a", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(secrets.ChallengeHeader, nonce)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	redeemAtAttest := func(nonce string) string {
		t.Helper()
		body, _ := json.Marshal(types.AttestRequestBody{Challenge: nonce, CSR: "not a CSR"})
		resp, err := client.Post(base+"/attest", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var refusal types.ErrorResponse
		if err := json.NewDecoder(resp.Body).Decode(&refusal); err != nil {
			t.Fatalf("POST /attest: %d, %v", resp.StatusCode, err)
		}
		return refusal.Error
	}

	if got := redeemAtSecrets(challenge("/secrets")); got != http.StatusForbidden {
		t.Errorf("a /secrets nonce at GET /secrets/a = %d, want 403 (consumed, then unauthorized)", got)
	}
	if got := redeemAtSecrets(challenge("/authenticate")); got != http.StatusBadRequest {
		t.Errorf("an /authenticate nonce at GET /secrets/a = %d, want 400 (unknown challenge)", got)
	}
	if got := redeemAtAttest(challenge("/authenticate")); got == types.ErrorCodeInvalidChallenge {
		t.Errorf("an /authenticate nonce at POST /attest was refused as %s", got)
	}
	if got := redeemAtAttest(challenge("/secrets")); got != types.ErrorCodeInvalidChallenge {
		t.Errorf("a /secrets nonce at POST /attest = %s, want %s", got, types.ErrorCodeInvalidChallenge)
	}
}

// /readyz follows the readiness checker: not ready while the attestation API
// is unhealthy, ready once it is healthy.
func TestRun_ReadyzFollowsTheAttestationAPI(t *testing.T) {
	upstream, err := url.Parse(mockapi.New(t).URL())
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	var healthy atomic.Bool
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" && !healthy.Load() {
			http.Error(w, "unhealthy", http.StatusServiceUnavailable)
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(api.Close)
	cfg := validRunConfig(t, api.URL)
	cfg.port = freePort(t)
	cfg.armtlsPlatform = "sev-snp"
	base, client := startRunServer(t, cfg)
	readyz := func() int {
		t.Helper()
		resp, err := client.Get(base + "/readyz")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	for range 10 {
		if code := readyz(); code != http.StatusServiceUnavailable {
			t.Fatalf("GET /readyz with an unhealthy attestation API = %d, want 503", code)
		}
		time.Sleep(cfg.readinessInterval)
	}
	healthy.Store(true)
	deadline := time.Now().Add(10 * time.Second)
	for readyz() != http.StatusOK {
		if time.Now().After(deadline) {
			t.Fatal("GET /readyz never turned 200 once the attestation API was healthy")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A replica authorizes /secrets operator writes under the operator keys its
// chain names now, not the ones its launch configuration pinned.
func TestRun_ReplicaSecretsWritesFollowTheChainsOperatorKeys(t *testing.T) {
	cfg := armTLSRunConfig(t)
	launchKey, launchPEM := operatorKeyPair(t)
	chainKey, chainPEM := operatorKeyPair(t)
	endpoint := fmt.Sprintf("127.0.0.1:%d", cfg.port)
	document := singleReplica(t, &cfg, launchPEM)
	cfg.allowlistPersistent = true
	stub := newStubAttestationApi(t, testLaunchDigest)
	cfg.attestationApiURL = stub.URL()
	verdict := mockapi.PassingVerdict(testLaunchDigest)
	binding := runtimemeasure.HostData(document)
	verdict.Claims.InitData = binding[:]
	stub.SetVerdict(verdict)
	base, client := startRunServer(t, cfg)
	t.Cleanup(client.CloseIdleConnections)

	var pending taha.Pending
	fetchJSON(t, client, base+taha.GenesisPath, &pending)
	payload, err := json.Marshal(cdschain.Genesis{
		Endpoints:    []string{endpoint},
		Members:      []string{pending.Member},
		OperatorKeys: string(launchPEM),
		CAKey:        pending.CAKey,
		Accepted: []cdschain.Build{{
			Measurements: testutil.TAPinDocument(testLaunchDigest, string(document)),
			Version:      "v1.0.0",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	genesis, err := cdschain.Sign(launchKey, cdschain.Body{Cluster: "lane", Type: cdschain.TypeGenesis, Payload: payload})
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := send(t, client, http.MethodPost, base+taha.GenesisPath, mustJSON(t, genesis), ""); code != http.StatusNoContent {
		t.Fatalf("POST %s = %d, want 204", taha.GenesisPath, code)
	}
	waitForStatus(t, client, base, func(s taha.Status) bool { return s.Build == "v1.0.0" && s.Serving == "" })
	rotate, err := cdschain.Sign(launchKey, cdschain.Body{
		Cluster: "lane",
		Seq:     1,
		Prev:    genesis.Hash(),
		Type:    cdschain.TypeOperatorKeys,
		Payload: mustJSON(t, cdschain.OperatorKeys{Keys: string(chainPEM)}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := send(t, client, http.MethodPost, base+taha.EntriesPath, mustJSON(t, rotate), ""); code != http.StatusOK {
		t.Fatalf("POST %s = %d, want 200", taha.EntriesPath, code)
	}
	waitForStatus(t, client, base, func(s taha.Status) bool { return s.Serving == "" })

	put := mustJSON(t, secrets.PutRequest{Value: base64.StdEncoding.EncodeToString([]byte("v1"))})
	for _, step := range []struct {
		name string
		key  *ecdsa.PrivateKey
		want int
	}{
		{"launch key", launchKey, http.StatusUnauthorized},
		{"chain key", chainKey, http.StatusCreated},
	} {
		signer, err := operatorauth.NewSigner(step.key)
		if err != nil {
			t.Fatal(err)
		}
		authz := sign(t, signer, http.MethodPut, "/secrets/a", put)
		if got, _ := send(t, client, http.MethodPut, base+"/secrets/a", put, authz); got != step.want {
			t.Errorf("PUT /secrets/a signed with the %s = %d, want %d", step.name, got, step.want)
		}
	}
}

// signIssuedAt mints an operator token for instance dated iat.
func signIssuedAt(t *testing.T, key *ecdsa.PrivateKey, instance string, iat time.Time, method, path string, body []byte) string {
	t.Helper()
	sum := sha256.Sum256(body)
	token, err := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"aud": instance,
		"iat": iat.Unix(),
		"exp": iat.Add(time.Minute).Unix(),
		"htm": method,
		"htu": path,
		"pbh": base64.RawURLEncoding.EncodeToString(sum[:]),
	}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return "Bearer " + token
}

// routed reports whether the request reached a handler rather than chi's plain 404 or a 405.
func routed(t *testing.T, client *http.Client, method, url string) bool {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	unrouted := resp.StatusCode == http.StatusNotFound && string(body) == "404 page not found\n"
	return !unrouted && resp.StatusCode != http.StatusMethodNotAllowed
}

func waitForStatus(t *testing.T, client *http.Client, base string, done func(taha.Status) bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var status taha.Status
		fetchJSON(t, client, base+taha.StatusPath, &status)
		if done(status) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("replica status never settled: %+v", status)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// singleReplica makes cfg a one-replica set with an in-memory chain; it returns the launch document.
func singleReplica(t *testing.T, cfg *config, keysPEM []byte) []byte {
	t.Helper()
	document := measuredDocument(t, cluster{
		operatorPEM: keysPEM,
		workloads:   map[string]string{"ta": digestA},
		nodes:       `{"schema_version":"1","tee":"sev-snp","measurements":[]}`,
	})
	document = append(document, fmt.Sprintf("\nha:\n  endpoints: [127.0.0.1:%d]\n", cfg.port)...)
	var err error
	if cfg.measured, err = taconfig.Parse(document); err != nil {
		t.Fatal(err)
	}
	cfg.ha = haConfig{storeMemory: true, gossip: 50 * time.Millisecond, peerTimeout: 50 * time.Millisecond, storeTimeout: time.Second}
	return document
}

func send(t *testing.T, client *http.Client, method, url string, body []byte, authz string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if authz != "" {
		req.Header.Set("Authorization", authz)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(answer)
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return body
}
