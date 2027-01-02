package verify

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/runtimemeasure"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/localverify"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/taconfig"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/taha"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
	pkgallowlist "github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/certutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/overenc"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/published"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

// logCluster is a chain and the router that publishes it with its Trust
// Authority's mesh CA evidence.
type logCluster struct {
	taLaunch string
	entries  []cdschain.Entry
	ca       *ecdsa.PrivateKey
	caPEM    string
	evidence published.CAEvidence
	nodes    string
	policy   []byte
	routes   []byte
	operator *ecdsa.PrivateKey
}

// config verifies the cluster's router with --ta-images naming images and
// --operator-keys naming the operator that signed the genesis.
func (c *logCluster) config(t *testing.T, url, images string) config {
	t.Helper()
	keys := filepath.Join(t.TempDir(), "operator-keys.pem")
	if err := os.WriteFile(keys, []byte(pubPEM(t, c.operator)), 0o600); err != nil {
		t.Fatal(err)
	}
	return config{url: url, taImages: writeTAImages(t, images), operatorKeys: keys, timeout: 5 * time.Second}
}

// append signs an entry of typ onto the chain and points the evidence at it.
func (c *logCluster) append(t *testing.T, typ cdschain.Type, payload any) {
	t.Helper()
	data, _ := json.Marshal(payload)
	prev := c.entries[len(c.entries)-1]
	e, err := cdschain.Sign(c.operator, cdschain.Body{Cluster: "lane", Seq: uint64(len(c.entries)), Prev: prev.Hash(), Type: typ, Payload: data})
	if err != nil {
		t.Fatal(err)
	}
	c.entries = append(c.entries, e)
	c.evidence.Head = published.HeadRef{Seq: uint64(len(c.entries) - 1), Hash: e.Hash()}
}

// taLaunchFile is a Trust Authority launch file naming operator as its writer
// and an empty workloads seed.
func taLaunchFile(t *testing.T, operator *ecdsa.PrivateKey) string {
	t.Helper()
	keys := strings.ReplaceAll(strings.TrimSpace(pubPEM(t, operator)), "\n", "\n    ")
	return "schemaVersion: c8s-ta/v1\nclusterID: lane\noperatorPublicKeys: |\n    " + keys + "\n" +
		"workloads: '{\"schema\":\"c8s.allowlist/v1\",\"workloads\":{}}'\n" +
		"nodes: |\n    {\"schema_version\":\"1\",\"tee\":\"tdx\",\"measurements\":[]}\n" +
		"nodeCIDRs:\n    - 10.48.64.0/18\nha:\n    endpoints:\n        - ta.example:8443\n"
}

func newLogCluster(t *testing.T) *logCluster {
	t.Helper()
	return newLogClusterWithCA(t, mustKey(t, elliptic.P384()))
}

// newLogClusterWithCA is a cluster whose genesis names ca, under a fresh
// operator key.
func newLogClusterWithCA(t *testing.T, ca *ecdsa.PrivateKey) *logCluster {
	t.Helper()
	operator := mustKey(t, elliptic.P256())
	c := &logCluster{ca: ca, operator: operator, routes: []byte(`{"schema":"c8s.routes/v1"}`), taLaunch: taLaunchFile(t, operator)}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "c8s Mesh CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &c.ca.PublicKey, c.ca)
	if err != nil {
		t.Fatal(err)
	}
	c.caPEM = string(certutil.EncodeCertPEM(der))
	al, err := pkgallowlist.ParseJSON([]byte(`{"schema":"c8s.allowlist/v1","workloads":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.policy, err = al.Canonical(); err != nil {
		t.Fatal(err)
	}
	c.nodes = tdxNodesJSON(testTDXLaunchDigest)
	payload, _ := json.Marshal(cdschain.Genesis{
		Endpoints: []string{"ta.example:8443"}, Members: []string{pubPEM(t, operator)}, OperatorKeys: pubPEM(t, operator),
		CAKey:    pubPEM(t, c.ca),
		Accepted: []cdschain.Build{{Measurements: testutil.TAPinDocument(testutil.TestMeasurement, c.taLaunch), Version: "v1.0.0"}},
	})
	genesis, err := cdschain.Sign(operator, cdschain.Body{Cluster: "lane", Type: cdschain.TypeGenesis, Payload: payload})
	if err != nil {
		t.Fatal(err)
	}
	c.entries = []cdschain.Entry{genesis}
	c.append(t, cdschain.TypeNodes, cdschain.Nodes{Nodes: c.nodes})
	c.append(t, cdschain.TypePolicy, cdschain.Policy{Allowlist: c.policy})
	c.append(t, cdschain.TypeRoutes, cdschain.Routes{Manifest: c.routes})
	if _, err := cdschain.Verify(c.entries); err != nil {
		t.Fatal(err)
	}
	c.evidence = published.CAEvidence{Cluster: "lane", CACert: c.caPEM, Genesis: c.entries[0].Hash(), Head: c.evidence.Head, IssuedAt: time.Now().Add(-time.Minute).Unix(),
		Evidence: []byte(`{"platform":"snp","evidence":{}}`)}
	return c
}

// serve publishes the chain two entries a page, as a relay may page it.
func (c *logCluster) serve(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(c.serveLogEndpoint))
	t.Cleanup(srv.Close)
	return srv
}

func (c *logCluster) serveLogEndpoint(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case published.LogPath:
		from, _ := strconv.Atoi(r.URL.Query().Get("from"))
		end := min(len(c.entries), from+2)
		page := taha.Chain{Entries: []cdschain.Entry{}}
		if from < end {
			page.Entries = c.entries[from:end]
		}
		_ = json.NewEncoder(w).Encode(page)
	case published.CAEvidencePath:
		_ = json.NewEncoder(w).Encode(c.evidence)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// stubTAEvidence accepts evidence that binds the cluster's CA key at its
// issue time, as a Trust Authority of the TA pin's image and launch file.
func stubTAEvidence(t *testing.T, c *logCluster, launchFile string) {
	stubVerifyLocally(t, func(_ context.Context, _ string, _ json.RawMessage, params localverify.Params) (*teetypes.VerificationResult, *time.Time, error) {
		want, _ := published.ReportData("lane", &c.ca.PublicKey, c.evidence.Genesis, c.evidence.Head, c.evidence.IssuedAt)
		if string(params.ExpectedReportData) != string(want) {
			return nil, nil, errors.New("the evidence binds other report data")
		}
		hostData := runtimemeasure.HostData([]byte(launchFile))
		return &teetypes.VerificationResult{SignatureValid: true, Platform: teetypes.PlatformSNP, ReportDataMatch: teetypes.Ptr(true),
			Claims: teetypes.Claims{LaunchDigest: testutil.TestMeasurement, InitData: hostData[:]}}, nil, nil
	})
}

// --ta-images derives the mesh CA, node pins, allowlist and route digest
// from what the router publishes, after verifying the chain and the Trust
// Authority's evidence.
func TestDeriveFromLog(t *testing.T) {
	c := newLogCluster(t)
	stubTAEvidence(t, c, c.taLaunch)
	srv := c.serve(t)
	cfg := c.config(t, srv.URL, testutil.TestMeasurement)
	got, cleanup, err := deriveFromLog(t.Context(), cfg, io.Discard)
	if cleanup != nil {
		defer cleanup()
	}
	if err != nil {
		t.Fatal(err)
	}
	route := sha256.Sum256(c.routes)
	for path, want := range map[string]string{got.meshCA: c.caPEM, got.measurementsConfig: c.nodes, got.allowlistFile: string(c.policy)} {
		if data, err := os.ReadFile(path); err != nil || string(data) != want {
			t.Errorf("%s = %q, %v; want %q", filepath.Base(path), data, err, want)
		}
	}
	config, err := taconfig.Parse([]byte(c.taLaunch))
	if err != nil {
		t.Fatal(err)
	}
	seed, err := config.Workloads.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{published.PolicyDigest(seed), published.PolicyDigest(c.policy)}; !slices.Equal(got.pinPolicies, want) {
		t.Errorf("pinned policies %v, want the chain's allowlist and the Trust Authority's seed %v", got.pinPolicies, want)
	}
	if got.unmeasuredPolicyHistory {
		t.Errorf("unmeasuredPolicyHistory = true for TDX nodes, want false")
	}
	if len(got.routeDigests) != 1 || got.routeDigests[0] != hex.EncodeToString(route[:]) || got.taImages != "" {
		t.Errorf("route digests %v, ta images %q; want the chain's route digest and the derived run", got.routeDigests, got.taImages)
	}
}

// The Trust Authority's TDX status check reads Intel collateral from the
// mirror too, and a bad mirror is refused before any read.
func TestDeriveFromLogPassesIntelCollateralMirror(t *testing.T) {
	c := newLogCluster(t)
	stubTAEvidence(t, c, c.taLaunch)
	stub := verifyLocally
	var got string
	stubVerifyLocally(t, func(ctx context.Context, platform string, evidence json.RawMessage, params localverify.Params) (*teetypes.VerificationResult, *time.Time, error) {
		got = params.IntelCollateralMirror
		return stub(ctx, platform, evidence, params)
	})
	srv := c.serve(t)
	derive := func(cfg config) error {
		_, cleanup, err := deriveFromLog(t.Context(), cfg, io.Discard)
		if cleanup != nil {
			cleanup()
		}
		return err
	}

	t.Setenv(envIntelCollateralMirror, "https://mirror.example")
	if err := derive(c.config(t, srv.URL, testutil.TestMeasurement)); err != nil || got != "https://mirror.example" {
		t.Fatalf("mirror from the environment = %q, %v", got, err)
	}
	cfg := c.config(t, srv.URL, testutil.TestMeasurement)
	cfg.intelCollateralMirror = "http://127.0.0.1:8455"
	if err := derive(cfg); err != nil || got != "http://127.0.0.1:8455" {
		t.Fatalf("mirror from the flag = %q, %v", got, err)
	}

	got = ""
	cfg.url = "https://127.0.0.1:1"
	cfg.intelCollateralMirror = "http://10.0.0.10:8455"
	if err := derive(cfg); err == nil || !strings.Contains(err.Error(), "--intel-collateral-mirror") || got != "" {
		t.Fatalf("a plain http mirror off loopback = %v (verified with %q), want it refused before any read", err, got)
	}
}

// A router that refreshes its copy between a client's reads serves evidence
// naming a head past the chain read before it; the client reads the evidence
// first, so the chain it reads next holds that head.
func TestDeriveFromLogAcrossARefresh(t *testing.T) {
	c := newLogCluster(t)
	before := len(c.entries)
	c.append(t, cdschain.TypeRoutes, cdschain.Routes{Manifest: c.routes})
	stubTAEvidence(t, c, c.taLaunch)
	var mu sync.Mutex
	refreshed := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		entries := c.entries[:before]
		if refreshed {
			entries = c.entries
		}
		switch r.URL.Path {
		case published.LogPath:
			from, _ := strconv.Atoi(r.URL.Query().Get("from"))
			_ = json.NewEncoder(w).Encode(taha.Chain{Entries: entries[min(from, len(entries)):min(from+2, len(entries))]})
		case published.CAEvidencePath:
			refreshed = true
			_ = json.NewEncoder(w).Encode(c.evidence)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	_, cleanup, err := deriveFromLog(t.Context(), c.config(t, srv.URL, testutil.TestMeasurement), io.Discard)
	if cleanup != nil {
		defer cleanup()
	}
	if err != nil {
		t.Errorf("deriveFromLog across a refresh = %v, want the chain read after the evidence to hold its head", err)
	}
}

// Before the chain's first policy entry the cluster serves the Trust
// Authority's seed, so that is the allowlist the router's stamp must name.
func TestDeriveFromLogPinsTheSeedBeforeAnyPolicy(t *testing.T) {
	c := newLogCluster(t)
	c.entries = c.entries[:2]
	c.append(t, cdschain.TypeRoutes, cdschain.Routes{Manifest: c.routes})
	stubTAEvidence(t, c, c.taLaunch)
	cfg := c.config(t, c.serve(t).URL, testutil.TestMeasurement)
	got, cleanup, err := deriveFromLog(t.Context(), cfg, io.Discard)
	if cleanup != nil {
		defer cleanup()
	}
	if err != nil {
		t.Fatal(err)
	}
	config, err := taconfig.Parse([]byte(c.taLaunch))
	if err != nil {
		t.Fatal(err)
	}
	seed, err := config.Workloads.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(got.allowlistFile); err != nil || string(data) != string(seed) {
		t.Errorf("allowlist = %q, %v; want the seed %q", data, err, seed)
	}
}

// Without the operator's keys nothing ties the chain to a cluster.
func TestDeriveFromLogRequiresOperatorKeys(t *testing.T) {
	t.Parallel()
	c := newLogCluster(t)
	cfg := c.config(t, c.serve(t).URL, testutil.TestMeasurement)
	cfg.operatorKeys = ""
	if _, cleanup, err := deriveFromLog(t.Context(), cfg, io.Discard); cleanup != nil || err == nil || !strings.Contains(err.Error(), "requires --operator-keys") {
		t.Errorf("deriveFromLog without --operator-keys = %v, want it refused", err)
	}
}

// runFromLog hands the derived inputs to the verifier, which then needs the
// router's evidence; a chain or evidence that does not hold fails the run.
func TestRunFromLog(t *testing.T) {
	c := newLogCluster(t)
	stubTAEvidence(t, c, c.taLaunch)
	srv := c.serve(t)
	cfg := c.config(t, srv.URL, testutil.TestMeasurement)
	cfg.mode, cfg.output = "attest-lb", "text"
	var out, errOut bytes.Buffer
	if code := runFromLog(t.Context(), cfg, &out, &errOut); code != exitNoEvidence || !strings.Contains(errOut.String(), "log: cluster lane, genesis "+c.entries[0].Hash().String()) || !strings.Contains(errOut.String(), " ago)") {
		t.Errorf("runFromLog = %d, %q; want %d after deriving from the chain with evidence age", code, errOut.String(), exitNoEvidence)
	}
	c.evidence.Genesis = cdschain.Hash{9}
	errOut.Reset()
	if code := runFromLog(t.Context(), cfg, &out, &errOut); code != exitFailed || !strings.Contains(errOut.String(), "names genesis") {
		t.Errorf("runFromLog over evidence of another genesis = %d, %q; want %d", code, errOut.String(), exitFailed)
	}
}

// Extend applies only the entries after the chain's head, and leaves the chain
// as it was when the router serves a fork.
func TestChainExtend(t *testing.T) {
	t.Parallel()
	c := newLogCluster(t)
	full := c.entries
	get := func(_ context.Context, url string) ([]byte, error) {
		from, _ := strconv.Atoi(url[strings.LastIndex(url, "=")+1:])
		return json.Marshal(taha.Chain{Entries: c.entries[min(from, len(c.entries)):]})
	}
	c.entries = full[:2]
	chain, err := published.ReadChain(t.Context(), get, "")
	if err != nil {
		t.Fatal(err)
	}
	c.entries = newLogClusterWithCA(t, c.ca).entries
	if err := chain.Extend(t.Context(), get, ""); err == nil || chain.State.Head.Seq != 1 {
		t.Errorf("Extend over a fork = %v, head %d; want an error and head 1", err, chain.State.Head.Seq)
	}
	c.entries = full
	if err := chain.Extend(t.Context(), get, ""); err != nil {
		t.Fatal(err)
	}
	if chain.State.Head.Seq != 3 || len(chain.Hashes) != 4 || len(chain.Policies) != 2 || string(chain.Allowlist) != string(c.policy) {
		t.Errorf("extended chain: head %d, %d hashes, policies %v; want head 3, 4 hashes, the seed and the chain's policy", chain.State.Head.Seq, len(chain.Hashes), chain.Policies)
	}
}

// Each input --ta-images rests on is refused when it does not hold.
func TestDeriveFromLogRefuses(t *testing.T) {
	tests := []struct {
		name       string
		edit       func(*testing.T, *logCluster)
		images     string
		launchFile string
		want       string
	}{
		{name: "another_ca_cert", edit: func(t *testing.T, c *logCluster) { c.evidence.CACert = newLogCluster(t).caPEM }, want: "CA certificate of another key"},
		{name: "too_old", edit: func(_ *testing.T, c *logCluster) { c.evidence.IssuedAt = time.Now().Add(-time.Hour).Unix() }, want: "more than 30m0s"},
		{name: "image_not_accepted", images: testMRTD, want: "no Trust Authority build"},
		{name: "another_launch_file", launchFile: "other", want: "Trust Authority's evidence"},
		{name: "extra_ca_cert", edit: func(t *testing.T, c *logCluster) { c.evidence.CACert = c.caPEM + newLogCluster(t).caPEM }, want: "exactly one CA certificate"},
		{name: "other_genesis", edit: func(_ *testing.T, c *logCluster) { c.evidence.Genesis = cdschain.Hash{9} }, want: "names genesis"},
		{name: "head_not_held", edit: func(_ *testing.T, c *logCluster) { c.evidence.Head.Seq = 99 }, want: "does not hold the head"},
		// Another chain naming the same CA key, cluster and Trust Authority
		// build, under the router's own operator key.
		{name: "forged_chain", edit: func(t *testing.T, c *logCluster) { c.entries = newLogClusterWithCA(t, c.ca).entries }, want: "signed by none of the operator keys"},
		// The router's own cluster, whole: its own Trust Authority holds its
		// chain and attests its CA.
		{name: "other_operators_cluster", edit: func(t *testing.T, c *logCluster) {
			other := newLogCluster(t)
			c.entries, c.evidence, c.ca = other.entries, other.evidence, other.ca
		}, want: "signed by none of the operator keys"},
		{name: "unanchored_nodes", edit: func(t *testing.T, c *logCluster) {
			c.entries = c.entries[:1]
			c.append(t, cdschain.TypeNodes, cdschain.Nodes{Nodes: strings.Replace(c.nodes, `"launch_file_digest":"`+strings.Repeat("ab", 48)+`"`, `"launch_file":"schemaVersion: c8s-worker/v1\n"`, 1)})
			c.append(t, cdschain.TypeRoutes, cdschain.Routes{Manifest: c.routes})
		}, want: "no node's policy history"},
		{name: "tampered_chain", edit: func(_ *testing.T, c *logCluster) { c.entries[2].Sig = c.entries[1].Sig }, want: "the published chain"},
		{name: "no_nodes_entry", edit: func(_ *testing.T, c *logCluster) {
			c.entries = c.entries[:1]
			c.evidence.Head = published.HeadRef{Seq: 0, Hash: c.entries[0].Hash()}
		}, want: "no nodes entry"},
		{name: "empty_measurements", edit: func(t *testing.T, c *logCluster) {
			c.entries = c.entries[:1]
			c.append(t, cdschain.TypeNodes, cdschain.Nodes{Nodes: `{"schema_version":"2","tee":"sev-snp","measurements":[]}`})
			c.append(t, cdschain.TypeRoutes, cdschain.Routes{Manifest: c.routes})
		}, want: "measurements is empty"},
		{name: "unknown_tee", edit: func(t *testing.T, c *logCluster) {
			c.entries = c.entries[:1]
			c.append(t, cdschain.TypeNodes, cdschain.Nodes{Nodes: `{"schema_version":"2","tee":"nitro","measurements":[{"name":"w","measurement":"` + testSNPLaunch + `","launch_file_digest":"` + testSNPLaunchDigest + `"}]}`})
			c.append(t, cdschain.TypeRoutes, cdschain.Routes{Manifest: c.routes})
		}, want: "unknown TEE"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newLogCluster(t)
			if tt.edit != nil {
				tt.edit(t, c)
			}
			launchFile, images := c.taLaunch, testutil.TestMeasurement
			if tt.launchFile != "" {
				launchFile = tt.launchFile
			}
			if tt.images != "" {
				images = tt.images
			}
			stubTAEvidence(t, c, launchFile)
			cfg := c.config(t, c.serve(t).URL, images)
			_, cleanup, err := deriveFromLog(t.Context(), cfg, io.Discard)
			if cleanup != nil {
				cleanup()
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("deriveFromLog() = %v, want an error naming %q", err, tt.want)
			}
		})
	}
}

// --ta-images refuses the inputs it derives.
func TestFromLogConflicts(t *testing.T) {
	for _, tt := range []struct {
		args    []string
		wantErr bool
	}{
		{args: []string{"--ta-images", "ta.json", "--operator-keys", "op.pem"}},
		{args: []string{"--ta-images", "ta.json", "--mesh-ca", "ca.pem"}, wantErr: true},
		{args: []string{"--ta-images", "ta.json", "--route-digest", strings.Repeat("ab", 32)}, wantErr: true},
		{args: []string{"--ta-images", "ta.json", "--pin-policy", "sha256:" + strings.Repeat("ab", 32)}, wantErr: true},
		{args: []string{"--mesh-ca", "ca.pem"}},
	} {
		fs := NewCmd(Defaults{}).Flags()
		if err := fs.Parse(tt.args); err != nil {
			t.Fatal(err)
		}
		if err := fromLogConflicts(fs); (err != nil) != tt.wantErr {
			t.Errorf("fromLogConflicts(%q) = %v, want error %v", tt.args, err, tt.wantErr)
		}
	}
}

// writeTAImages writes a --ta-images file naming one SEV-SNP Trust Authority
// image by its launch measurement.
func writeTAImages(t *testing.T, measurement string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ta-images.json")
	doc := `{"schema_version":"2","tee":"sev-snp","measurements":[{"name":"ta","measurement":"` + measurement + `"}]}`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func mustKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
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

const (
	testSNPLaunch       = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"
	testSNPLaunchFile   = "schemaVersion: c8s-worker/v1\n"
	testSNPLaunchDigest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testTDXLaunchDigest = "abababababababababababababababababababababababababababababababababababababababababababababababab"
)

func tdxNodesJSON(launchDigestHex string) string {
	return `{"schema_version":"2","tee":"tdx","measurements":[{"name":"worker","mrtd":"` + testMRTD + `","rtmr":[null,"` + testRTMR1 + `","` + testRTMR2 + `",null],"launch_file_digest":"` + launchDigestHex + `"}]}`
}

func snpNodesJSON(binding string) string {
	return `{"schema_version":"2","tee":"sev-snp","measurements":[{"name":"worker","measurement":"` + testSNPLaunch + `",` + binding + `}]}`
}

func extendTDXLaunchDigest(launchDigestHex string, policies []string) [48]byte {
	launchDigest, _ := hex.DecodeString(launchDigestHex)
	seed := sha512.Sum384(append(make([]byte, sha512.Size384), launchDigest...))
	return runtimemeasure.FromDigestsSeeded(seed, policies)
}

func newLogClusterWithNodes(t *testing.T, nodes string) *logCluster {
	t.Helper()
	c := newLogCluster(t)
	policy, _ := testHeldAllowlist(t)
	c.nodes, c.policy = nodes, policy
	c.entries = c.entries[:1]
	c.append(t, cdschain.TypeNodes, cdschain.Nodes{Nodes: c.nodes})
	c.append(t, cdschain.TypePolicy, cdschain.Policy{Allowlist: c.policy})
	c.append(t, cdschain.TypeRoutes, cdschain.Routes{Manifest: c.routes})
	return c
}

func matchedWorkloadExt(t *testing.T, policy []byte) pkix.Extension {
	t.Helper()
	sum := sha256.Sum256(policy)
	ext, err := armtls.MarshalMatchedWorkloadExtension(&armtls.MatchedWorkload{Name: "api", AllowlistVersion: "1", AllowlistDigest: sum[:]})
	if err != nil {
		t.Fatal(err)
	}
	return ext
}

func (c *logCluster) routerIdentity(t *testing.T) *endpointIdentity {
	t.Helper()
	caCerts, err := certutil.ParsePEMCertificates([]byte(c.caPEM))
	if err != nil {
		t.Fatal(err)
	}
	leafKey := mustKey(t, elliptic.P256())
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "router.c8s-system.svc"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		ExtraExtensions: []pkix.Extension{matchedWorkloadExt(t, c.policy)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCerts[0], &leafKey.PublicKey, c.ca)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &endpointIdentity{leaf: leaf, ca: caCerts[0], key: leafKey, chainPEM: string(certutil.EncodeCertPEM(der)) + c.caPEM}
}

func writeAttestLBResponse(t *testing.T, w http.ResponseWriter, r *http.Request, servingLeaf []byte, id *endpointIdentity, platform string, routeDigest []byte, measured []string) {
	t.Helper()
	nonce, err := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("nonce"))
	if err != nil {
		http.Error(w, "bad nonce", http.StatusBadRequest)
		return
	}
	transcript, err := overenc.LBTranscriptHash(types.FrontDoorModeTA, nonce, servingLeaf, id.leaf.Raw, id.ca.Raw, routeDigest)
	if err != nil {
		t.Error(err)
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"version": types.BindingAttestLB, "platform": platform,
		"nonce": base64.RawURLEncoding.EncodeToString(nonce), "evidence": map[string]any{"attestation_report": "AAAA"},
		"front_door_mode": "ta", "ta_cert_pem": id.chainPEM, "identity_proof": id.proofJSON(t, transcript),
		"measured_policies": measured, "route_digest": hex.EncodeToString(routeDigest),
	})
}

func (c *logCluster) serveAttestLB(t *testing.T, platform string, measured []string) *httptest.Server {
	t.Helper()
	id := c.routerIdentity(t)
	routeSum := sha256.Sum256(c.routes)
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case published.LogPath, published.CAEvidencePath:
			c.serveLogEndpoint(w, r)
		case "/.well-known/c8s/attest-lb":
			writeAttestLBResponse(t, w, r, srv.Certificate().Raw, id, platform, routeSum[:], measured)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func stubVerifyTAAndRouter(t *testing.T, c *logCluster, routerResult *teetypes.VerificationResult, expires *time.Time) {
	t.Helper()
	wantTA, _ := published.ReportData("lane", &c.ca.PublicKey, c.evidence.Genesis, c.evidence.Head, c.evidence.IssuedAt)
	hostData := runtimemeasure.HostData([]byte(c.taLaunch))
	stubVerifyLocally(t, func(_ context.Context, _ string, _ json.RawMessage, params localverify.Params) (*teetypes.VerificationResult, *time.Time, error) {
		if string(params.ExpectedReportData) == string(wantTA) {
			return &teetypes.VerificationResult{SignatureValid: true, Platform: teetypes.PlatformSNP, ReportDataMatch: teetypes.Ptr(true),
				Claims: teetypes.Claims{LaunchDigest: testutil.TestMeasurement, InitData: hostData[:]}}, nil, nil
		}
		return routerResult, expires, nil
	})
}

func snpRouterResult(measurement string, initData []byte) *teetypes.VerificationResult {
	return &teetypes.VerificationResult{
		SignatureValid: true, Platform: teetypes.PlatformSNP, ReportDataMatch: teetypes.Ptr(true),
		Claims: teetypes.Claims{LaunchDigest: measurement, InitData: initData, TCB: teetypes.TcbInfo{Type: "Snp"}},
	}
}

func tdxRouterResult(rtmr3 [48]byte) (*teetypes.VerificationResult, *time.Time) {
	exp := time.Now().Add(time.Hour)
	res := tdxResult(testMRTD, rtmr3Claims(rtmr3))
	res.TCBStatus = &teetypes.DcapVerificationStatus{TCBStatus: teetypes.TdxUpToDate}
	return res, &exp
}

func runFromLogMode(t *testing.T, c *logCluster, url, output string) (int, string, string) {
	t.Helper()
	cfg := c.config(t, url, testutil.TestMeasurement)
	cfg.mode, cfg.output = "attest-lb", output
	var out, errOut bytes.Buffer
	return runFromLog(t.Context(), cfg, &out, &errOut), out.String(), errOut.String()
}

func decodeOutcome(t *testing.T, raw string) Outcome {
	t.Helper()
	var oc Outcome
	if err := json.Unmarshal([]byte(raw), &oc); err != nil {
		t.Fatalf("decode json: %v\n%s", err, raw)
	}
	return oc
}

func assertSEVSNPPartial(t *testing.T, c *logCluster, url string) {
	t.Helper()
	code, text, errText := runFromLogMode(t, c, url, "text")
	if code != exitPartial || !strings.HasPrefix(text, "~ PARTIALLY VERIFIED") || !strings.Contains(text, "not proven:   "+unmeasuredHistoryNote) {
		t.Fatalf("text run = %d, out=%q, err=%q; want partial naming the unmeasured policy history", code, text, errText)
	}
	code, rawJSON, errText := runFromLogMode(t, c, url, "json")
	oc := decodeOutcome(t, rawJSON)
	if code != exitPartial || oc.Verified || !oc.Partial || oc.Error != "" || !slices.Equal(oc.NotProven, []string{unmeasuredHistoryNote}) {
		t.Fatalf("json run = %d, oc=%+v, err=%q; want partial with only the unmeasured policy history not proven", code, oc, errText)
	}
	if slices.ContainsFunc(oc.Warnings, func(w string) bool { return strings.Contains(w, "policy history") }) {
		t.Fatalf("warnings = %q; want the policy history named only in not_proven", oc.Warnings)
	}
}

func TestDeriveFromLogSEVSNP(t *testing.T) {
	approverJSON, _ := json.Marshal(pubPEM(t, mustKey(t, elliptic.P256())))
	for _, tc := range []struct{ name, binding string }{
		{"launch_file_digest", `"launch_file_digest":"` + testSNPLaunchDigest + `"`},
		{"launch_file", `"launch_file":"` + strings.ReplaceAll(testSNPLaunchFile, "\n", `\n`) + `"`},
		{"approver_key", `"approver_key":` + string(approverJSON)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newLogClusterWithNodes(t, snpNodesJSON(tc.binding))
			stubTAEvidence(t, c, c.taLaunch)
			got, cleanup, err := deriveFromLog(t.Context(), c.config(t, c.serve(t).URL, testutil.TestMeasurement), io.Discard)
			if cleanup != nil {
				t.Cleanup(cleanup)
			}
			if err != nil {
				t.Fatalf("deriveFromLog() = %v", err)
			}
			if len(got.pinPolicies) != 0 || !got.unmeasuredPolicyHistory {
				t.Fatalf("pinPolicies = %v, unmeasuredPolicyHistory = %v; want empty and true", got.pinPolicies, got.unmeasuredPolicyHistory)
			}
		})
	}
}

func TestRunFromLogSEVSNP(t *testing.T) {
	digest, _ := hex.DecodeString(testSNPLaunchDigest)
	fileHostData := runtimemeasure.HostData([]byte(testSNPLaunchFile))
	for _, tc := range []struct {
		name     string
		binding  string
		initData []byte
	}{
		{"launch_file_digest", `"launch_file_digest":"` + testSNPLaunchDigest + `"`, digest},
		{"launch_file", `"launch_file":"` + strings.ReplaceAll(testSNPLaunchFile, "\n", `\n`) + `"`, fileHostData[:]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newLogClusterWithNodes(t, snpNodesJSON(tc.binding))
			stubVerifyTAAndRouter(t, c, snpRouterResult(testSNPLaunch, tc.initData), nil)
			assertSEVSNPPartial(t, c, c.serveAttestLB(t, "snp", nil).URL)
		})
	}
}

func TestRunFromLogSEVSNPFailureStaysFailed(t *testing.T) {
	digest, _ := hex.DecodeString(testSNPLaunchDigest)
	for _, tc := range []struct {
		name, measurement, wantErr string
		stamped                    []byte
	}{
		{"launch_measurement", strings.Repeat("ff", 48), "", nil},
		{"allowlist_stamp", testSNPLaunch, "allowlist_digest_mismatch", []byte(`{"other":true}`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newLogClusterWithNodes(t, snpNodesJSON(`"launch_file_digest":"`+testSNPLaunchDigest+`"`))
			stubVerifyTAAndRouter(t, c, snpRouterResult(tc.measurement, digest), nil)
			chainPolicy := c.policy
			if tc.stamped != nil {
				c.policy = tc.stamped
			}
			srv := c.serveAttestLB(t, "snp", nil)
			c.policy = chainPolicy

			code, text, _ := runFromLogMode(t, c, srv.URL, "text")
			if code != exitFailed || !strings.HasPrefix(text, "✗ NOT VERIFIED") || strings.Contains(text, unmeasuredHistoryNote) {
				t.Fatalf("text failed run = %d, out=%q; want exit %d without the policy history note", code, text, exitFailed)
			}
			code, rawJSON, _ := runFromLogMode(t, c, srv.URL, "json")
			oc := decodeOutcome(t, rawJSON)
			if code != exitFailed || oc.Verified || oc.Partial || !strings.Contains(oc.Error, tc.wantErr) || slices.Contains(oc.NotProven, unmeasuredHistoryNote) {
				t.Fatalf("json failed run = %d, oc=%+v; want a failed verdict naming %q, not a partial one", code, oc, tc.wantErr)
			}
		})
	}
}

func TestRunFromLogTDXRetention(t *testing.T) {
	c := newLogClusterWithNodes(t, tdxNodesJSON(testTDXLaunchDigest))
	allowed := []string{published.PolicyDigest(c.policy)}
	res, exp := tdxRouterResult(extendTDXLaunchDigest(testTDXLaunchDigest, allowed))
	stubVerifyTAAndRouter(t, c, res, exp)
	code, rawJSON, errText := runFromLogMode(t, c, c.serveAttestLB(t, "tdx", allowed).URL, "json")
	oc := decodeOutcome(t, rawJSON)
	if code != exitVerified || !oc.Verified || oc.Partial || len(oc.NotProven) != 0 {
		t.Fatalf("tdx allowed = %d, oc=%+v, err=%q; want verified with nothing not proven", code, oc, errText)
	}
	unpinned := []string{testPolicyP}
	res2, exp2 := tdxRouterResult(extendTDXLaunchDigest(testTDXLaunchDigest, unpinned))
	stubVerifyTAAndRouter(t, c, res2, exp2)
	code, rawJSON, _ = runFromLogMode(t, c, c.serveAttestLB(t, "tdx", unpinned).URL, "json")
	oc = decodeOutcome(t, rawJSON)
	if code != exitFailed || !strings.Contains(oc.Error, "policy_history_not_pinned") {
		t.Fatalf("tdx unpinned = %d, oc=%+v; want policy_history_not_pinned", code, oc)
	}
}

func TestRunFromLogSEVSNPFailClosed(t *testing.T) {
	c := newLogClusterWithNodes(t, snpNodesJSON(`"launch_file_digest":"`+testSNPLaunchDigest+`"`))
	t.Run("snp_nodes_against_tdx_evidence", func(t *testing.T) {
		res, exp := tdxRouterResult([48]byte{})
		stubVerifyTAAndRouter(t, c, res, exp)
		code, rawJSON, _ := runFromLogMode(t, c, c.serveAttestLB(t, "tdx", nil).URL, "json")
		oc := decodeOutcome(t, rawJSON)
		if code != exitFailed || oc.Partial || !strings.Contains(oc.Error, `is for "sev-snp" but the evidence platform is "tdx"`) || slices.Contains(oc.NotProven, unmeasuredHistoryNote) {
			t.Fatalf("snp nodes vs tdx = %d, oc=%+v; want a failed platform mismatch, not a partial verdict", code, oc)
		}
	})
	t.Run("fetch_allowlists_refused_on_snp", func(t *testing.T) {
		stubTAEvidence(t, c, c.taLaunch)
		cfg := c.config(t, c.serve(t).URL, testutil.TestMeasurement)
		cfg.mode, cfg.fetchAllowlists = "attest-lb", t.TempDir()
		var out, errOut bytes.Buffer
		if code := runFromLog(t.Context(), cfg, &out, &errOut); code != exitUsage || !strings.Contains(errOut.String(), "--fetch-allowlists requires") {
			t.Fatalf("fetch-allowlists on snp = %d, err=%q; want exitUsage naming --fetch-allowlists", code, errOut.String())
		}
	})
}

func TestDemoteUnmeasuredHistory(t *testing.T) {
	t.Parallel()
	snp := config{unmeasuredPolicyHistory: true}
	for _, tc := range []struct {
		name      string
		cfg       config
		in        Outcome
		wantExit  int
		wantNotes []string
	}{
		{"verified_snp", snp, Outcome{Verified: true}, exitPartial, []string{unmeasuredHistoryNote}},
		{"partial_snp", snp, Outcome{Partial: true, NotProven: []string{"x"}}, exitPartial, []string{"x", unmeasuredHistoryNote}},
		{"failed_snp", snp, Outcome{Error: "e"}, exitFailed, nil},
		{"verified_tdx", config{}, Outcome{Verified: true}, exitVerified, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oc := tc.in
			demoteUnmeasuredHistory(&oc, tc.cfg)
			if got := verdictExitCode(oc); got != tc.wantExit || !slices.Equal(oc.NotProven, tc.wantNotes) || oc.Error != tc.in.Error {
				t.Fatalf("exit %d, outcome %+v; want exit %d, not proven %q", got, oc, tc.wantExit, tc.wantNotes)
			}
		})
	}
}
