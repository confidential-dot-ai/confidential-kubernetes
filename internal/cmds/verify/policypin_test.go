package verify

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/pflag"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/refvalues"
	"github.com/confidential-dot-ai/attestation-go/remote"
	"github.com/confidential-dot-ai/attestation-go/runtimemeasure"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/taattest"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/localverify"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/routing"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/taha"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
	pkgallowlist "github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/published"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/routes"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

// pinFixture is a policy log of cluster "lane": the genesis, a nodes entry
// certifying one worker image, policy A, routes R and policy B.
type pinFixture struct {
	pin        cdschain.Pin
	log        *cdschain.Log
	page       []byte
	entries    []cdschain.Entry
	ca         *ecdsa.PrivateKey
	caCert     *x509.Certificate
	launchFile []byte
	allowlistA []byte
	allowlistB []byte
	routes     []byte
}

func newKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func keyPEM(t *testing.T, k *ecdsa.PrivateKey) string {
	t.Helper()
	p, err := cdschain.PublicKeyPEM(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func canonicalAllowlist(t *testing.T, label string) []byte {
	t.Helper()
	al, err := pkgallowlist.ParseJSON([]byte(`{"schema":"c8s.allowlist/v1","workloads":{"w":{"label":"` + label +
		`","containers":[{"digest":"sha256:` + strings.Repeat("1", 64) + `","command":{"policy":"any"},"args":{"policy":"any"}}]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := al.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return canonical
}

func newPinFixture(t *testing.T, family teetypes.Family) *pinFixture {
	t.Helper()
	return newRoutedPinFixture(t, family, []byte(`{"schema":"c8s.routes/v1"}`))
}

// pinTALaunchFile is the launch file of the Trust Authority build a pin
// fixture accepts.
const pinTALaunchFile = "schemaVersion: c8s-ta/v1"

// newRoutedPinFixture is newPinFixture with routes as the route manifest.
func newRoutedPinFixture(t *testing.T, family teetypes.Family, routes []byte) *pinFixture {
	t.Helper()
	policy := newKey(t, elliptic.P256())
	f := &pinFixture{
		ca:         newKey(t, elliptic.P384()),
		launchFile: []byte("schemaVersion: c8s-worker/v1\n"),
		allowlistA: canonicalAllowlist(t, "ghcr.io/x/a:v1"),
		allowlistB: canonicalAllowlist(t, "ghcr.io/x/b:v1"),
		routes:     routes,
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "c8s Mesh CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &f.ca.PublicKey, f.ca)
	if err != nil {
		t.Fatal(err)
	}
	if f.caCert, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(cdschain.Genesis{
		Endpoints:  []string{"a:1"},
		Members:    []string{keyPEM(t, newKey(t, elliptic.P256()))},
		CAKey:      keyPEM(t, f.ca),
		Accepted:   []cdschain.Build{{Measurements: testutil.TAPinDocument(testutil.TestMeasurement, pinTALaunchFile), Version: "v1.0.0"}},
		PolicyKeys: keyPEM(t, policy),
		Evidence:   []cdschain.Evidence{{Slot: 0, Evidence: []byte("evidence")}},
	})
	genesis, err := cdschain.Sign(policy, cdschain.Body{Cluster: "lane", Type: cdschain.TypeGenesis, Payload: payload})
	if err != nil {
		t.Fatal(err)
	}
	state, err := cdschain.VerifyGenesis(genesis)
	if err != nil {
		t.Fatal(err)
	}
	f.entries = []cdschain.Entry{genesis}
	image := remote.ImagePin{Name: "worker", Digest: hexBytes(t)(testMRTD), LaunchFile: f.launchFile}
	if family == teetypes.FamilyTDX {
		image.Registers = map[int][]byte{1: hexBytes(t)(testRTMR1), 2: hexBytes(t)(testRTMR2)}
	}
	nodes, err := refvalues.Format(refvalues.ReferenceValues{Family: family, Images: []remote.ImagePin{image}})
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		typ     cdschain.Type
		payload any
	}{
		{cdschain.TypeNodes, cdschain.Nodes{Nodes: string(nodes)}},
		{cdschain.TypePolicy, cdschain.Policy{Allowlist: f.allowlistA}},
		{cdschain.TypeRoutes, cdschain.Routes{Manifest: f.routes}},
		{cdschain.TypePolicy, cdschain.Policy{Allowlist: f.allowlistB}},
	} {
		data, _ := json.Marshal(step.payload)
		e, err := state.SignPolicy(policy, step.typ, data)
		if err != nil {
			t.Fatalf("sign %s: %v", step.typ, err)
		}
		if state, err = state.Apply(e); err != nil {
			t.Fatal(err)
		}
		f.entries = append(f.entries, e)
	}
	keys := []byte(keyPEM(t, policy))
	if f.pin, err = cdschain.NewPin("lane", keys); err != nil {
		t.Fatal(err)
	}
	f.page = f.logPage(0)
	if f.log, err = cdschain.VerifyLog(f.pin, f.page); err != nil {
		t.Fatal(err)
	}
	return f
}

// logPage is the public log page of the entries from seq from on.
func (f *pinFixture) logPage(from int) []byte {
	head := f.head()
	page, _ := json.Marshal(cdschain.Page{
		V:       cdschain.Version,
		Cluster: head.Cluster,
		Head:    cdschain.PageHead{Seq: head.Seq, Hash: head.Hash},
		Entries: f.entries[min(from, len(f.entries)):],
	})
	return page
}

// chainPage is the replica's /ha/chain page of the entries from seq from on.
func (f *pinFixture) chainPage(from int) []byte {
	page, _ := json.Marshal(taha.Chain{Entries: f.entries[min(from, len(f.entries)):], Head: f.head()})
	return page
}

// head is the head of f's chain as a replica serves it.
func (f *pinFixture) head() cdschain.Head {
	last := f.entries[len(f.entries)-1]
	return cdschain.Head{V: cdschain.Version, Cluster: "lane", Seq: uint64(len(f.entries) - 1), Hash: last.Hash()}
}

func (f *pinFixture) ref(seq int) cdschain.Ref {
	return cdschain.Ref{Seq: uint64(seq), Hash: f.entries[seq].Hash()}
}

// line is the journal line of entry seq.
func (f *pinFixture) line(seq int) string { return cdschain.EventLine(f.entries[seq].Hash()) }

// leaf is a router leaf the mesh CA of f signed with stamp and allowlist,
// valid for span from notBefore.
func (f *pinFixture) leaf(t *testing.T, stamp *cdschain.Ref, allowlist []byte, notBefore time.Time, span time.Duration) *x509.Certificate {
	t.Helper()
	cert, _ := f.issue(t, stamp, allowlist, notBefore, span)
	return cert
}

// issue is leaf, with the leaf's private key.
func (f *pinFixture) issue(t *testing.T, stamp *cdschain.Ref, allowlist []byte, notBefore time.Time, span time.Duration) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	var extensions []pkix.Extension
	if stamp != nil {
		ext, err := armtls.MarshalHeadStampExtension(armtls.HeadStamp{Seq: stamp.Seq, Hash: stamp.Hash})
		if err != nil {
			t.Fatal(err)
		}
		extensions = append(extensions, ext)
	}
	digest := sha256.Sum256(allowlist)
	ext, err := armtls.MarshalMatchedWorkloadExtension(&armtls.MatchedWorkload{Name: "router", AllowlistVersion: "1", AllowlistDigest: digest[:]})
	if err != nil {
		t.Fatal(err)
	}
	extensions = append(extensions, ext)
	key := newKey(t, elliptic.P384())
	template := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "router"}, NotBefore: notBefore, NotAfter: notBefore.Add(span), ExtraExtensions: extensions}
	der, err := x509.CreateCertificate(rand.Reader, template, f.caCert, &key.PublicKey, f.ca)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// tdxNode is a verified TDX result of the worker image whose register proves
// the lines of entries proven.
func (f *pinFixture) tdxNode(proven ...int) *teetypes.VerificationResult {
	var lines []string
	for _, seq := range proven {
		lines = append(lines, f.line(seq))
	}
	reg := runtimemeasure.FromDigestsSeeded(runtimemeasure.Seed(f.launchFile), lines)
	return tdxResult(testMRTD, map[string]any{"rtmr_1": testRTMR1, "rtmr_2": testRTMR2, "rtmr_3": hex.EncodeToString(reg[:])})
}

// Each row breaks one rule of a policy-pinned verdict; the error must name
// its code. The first row passes.
func TestCheckNodeAgainstLog(t *testing.T) {
	f := newPinFixture(t, teetypes.FamilyTDX)
	now := time.Now()
	head := f.ref(4)
	routes := sha256.Sum256(f.routes)
	other := newPinFixture(t, teetypes.FamilyTDX)
	type input struct {
		issuer    *pinFixture
		stamp     *cdschain.Ref
		allowlist []byte
		notBefore time.Time
		span      time.Duration
		measured  []string
		result    *teetypes.VerificationResult
		route     [sha256.Size]byte
		floor     *cdschain.Ref
		optedIn   bool
	}
	base := func() input {
		return input{
			issuer:    f,
			stamp:     &head,
			allowlist: f.allowlistB,
			notBefore: now.Add(-10 * time.Second),
			span:      time.Minute,
			measured:  []string{f.line(2), f.line(3), f.line(4)},
			result:    f.tdxNode(2, 3, 4),
			route:     routes,
		}
	}
	unknown := cdschain.Ref{Seq: 4, Hash: [32]byte{9}}
	tests := []struct {
		name string
		edit func(*input)
		want cdschain.Code
	}{
		{name: "verified", edit: func(*input) {}},
		{name: "floor_held", edit: func(in *input) { floor := f.ref(3); in.floor = &floor }},
		{name: "leaf_under_another_ca", edit: func(in *input) { in.issuer = other }, want: cdschain.CodeWrongCA},
		{name: "leaf_valid_too_long", edit: func(in *input) { in.span = 2 * time.Minute }, want: cdschain.CodeLeafInvalid},
		{name: "leaf_from_the_future", edit: func(in *input) { in.notBefore = now.Add(10 * time.Minute) }, want: cdschain.CodeLeafInvalid},
		{name: "no_head_stamp", edit: func(in *input) { in.stamp = nil }, want: cdschain.CodeStampUnknown},
		{name: "stamp_not_in_log", edit: func(in *input) { in.stamp = &unknown }, want: cdschain.CodeStampUnknown},
		{name: "stamp_before_policy", edit: func(in *input) { g := f.ref(0); in.stamp = &g }, want: cdschain.CodeStampUnknown},
		{name: "register_proves_nothing", edit: func(in *input) { in.result = f.tdxNode() }, want: cdschain.CodeJournalEmpty},
		{name: "line_of_no_policy_entry", edit: func(in *input) {
			in.measured = []string{testPolicyP}
			reg := runtimemeasure.FromDigestsSeeded(runtimemeasure.Seed(f.launchFile), in.measured)
			in.result = tdxResult(testMRTD, map[string]any{"rtmr_1": testRTMR1, "rtmr_2": testRTMR2, "rtmr_3": hex.EncodeToString(reg[:])})
		}, want: cdschain.CodeJournalUnmapped},
		{name: "lines_out_of_order", edit: func(in *input) {
			in.measured = []string{f.line(4), f.line(2)}
			reg := runtimemeasure.FromDigestsSeeded(runtimemeasure.Seed(f.launchFile), in.measured)
			in.result = tdxResult(testMRTD, map[string]any{"rtmr_1": testRTMR1, "rtmr_2": testRTMR2, "rtmr_3": hex.EncodeToString(reg[:])})
		}, want: cdschain.CodeJournalUnmapped},
		{name: "node_behind_stamp", edit: func(in *input) { in.measured, in.result = in.measured[:1], f.tdxNode(2) }, want: cdschain.CodeNodeStale},
		// The journal claims entry 4 the register never extended: only the
		// proven prefix names the position.
		{name: "unproven_trailing_line", edit: func(in *input) { in.measured, in.result = []string{f.line(2), f.line(4)}, f.tdxNode(2) }, want: cdschain.CodeNodeStale},
		{name: "another_image", edit: func(in *input) {
			in.result = tdxResult(strings.Repeat("ee", 48), in.result.Claims.PlatformData)
		}, want: cdschain.CodeNodeImageDenied},
		{name: "allowlist_not_at_stamp", edit: func(in *input) { in.allowlist = f.allowlistA }, want: cdschain.CodeStateMismatch},
		{name: "routes_not_in_log", edit: func(in *input) { in.route = [32]byte{1} }, want: cdschain.CodeStateMismatch},
		{name: "floor_not_in_log", edit: func(in *input) { in.floor = &unknown }, want: cdschain.CodeBelowFloor},
		// The opt-in is for platforms without a register: a TDX node still
		// replays.
		{name: "opt_in_still_replays", edit: func(in *input) {
			in.optedIn, in.measured, in.result = true, in.measured[:1], f.tdxNode(2)
		}, want: cdschain.CodeNodeStale},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := base()
			tt.edit(&in)
			ev := &evidence{
				platform: "tdx",
				leaf:     in.issuer.leaf(t, in.stamp, in.allowlist, in.notBefore, in.span),
				ca:       in.issuer.caCert,
				measured: in.measured,
				route:    &boundRoute{digest: in.route[:]},
			}
			report := &PolicyLogReport{}
			err := checkNodeAgainstLog(f.log, config{allowUnprovenPosition: in.optedIn}, ev, in.result, in.floor, report, now)
			if got := cdschain.CodeOf(err); got != tt.want || (tt.want == "") != (err == nil) {
				t.Fatalf("checkNodeAgainstLog() = %v, want code %q", err, tt.want)
			}
			if err == nil && (report.Position != head.String() || report.Floor != head.String() || report.Image == "") {
				t.Errorf("report = %+v, want position and floor %s", report, head)
			}
		})
	}
}

// A platform without a runtime register is refused unless the caller opted
// in; then the node is held at the stamped position.
func TestCheckNodeWithoutRegister(t *testing.T) {
	f := newPinFixture(t, teetypes.FamilySNP)
	now := time.Now()
	head := f.ref(4)
	hostData := runtimemeasure.HostData(f.launchFile)
	result := &teetypes.VerificationResult{
		SignatureValid: true,
		Platform:       teetypes.PlatformSNP,
		Claims:         teetypes.Claims{LaunchDigest: testMRTD, InitData: hostData[:]},
	}
	routes := sha256.Sum256(f.routes)
	for _, optedIn := range []bool{false, true} {
		ev := &evidence{
			platform: "snp",
			leaf:     f.leaf(t, &head, f.allowlistB, now.Add(-time.Second), time.Minute),
			ca:       f.caCert,
			route:    &boundRoute{digest: routes[:]},
		}
		report := &PolicyLogReport{}
		err := checkNodeAgainstLog(f.log, config{allowUnprovenPosition: optedIn}, ev, result, nil, report, now)
		want := cdschain.CodePositionUnproven
		if optedIn {
			want = ""
		}
		if got := cdschain.CodeOf(err); got != want || (want == "") != (err == nil) {
			t.Errorf("checkNodeAgainstLog(opted in %v) = %v, want code %q", optedIn, err, want)
		}
		if optedIn && report.Position != head.String() {
			t.Errorf("opted-in position %s, want the stamped %s", report.Position, head)
		}
	}
}

// The register replay matches the golden vectors' rtmr3 block.
func TestPolicyPinReplaysVectorRegister(t *testing.T) {
	data, err := os.ReadFile("../../../pkg/cdschain/testdata/policy_log_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		RTMR3 struct {
			LaunchFile       string   `json:"launch_file_b64"`
			LaunchFileDigest string   `json:"launch_file_digest"`
			Lines            []string `json:"lines"`
			RTMR3            string   `json:"rtmr3"`
		} `json:"rtmr3"`
	}
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	file, err := base64.StdEncoding.DecodeString(v.RTMR3.LaunchFile)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := runtimemeasure.LaunchFileDigest(teetypes.FamilyTDX, file)
	if err != nil || hex.EncodeToString(digest) != v.RTMR3.LaunchFileDigest {
		t.Fatalf("launch file digest %x, %v, want %s", digest, err, v.RTMR3.LaunchFileDigest)
	}
	result := tdxResult(testMRTD, map[string]any{"rtmr_3": v.RTMR3.RTMR3})
	if k, err := runtimemeasure.MatchLaunchFileDigestPrefix(result, digest, v.RTMR3.Lines); err != nil || k != len(v.RTMR3.Lines) {
		t.Errorf("MatchLaunchFileDigestPrefix(vector) = %d, %v, want %d", k, err, len(v.RTMR3.Lines))
	}
}

// Every verify flag is classified: a run with a policy pin takes it, or
// refuses it.
func TestPolicyPinRefusesLegacyTrustFlags(t *testing.T) {
	cmd := NewCmd(Defaults{})
	var refused []string
	cmd.Flags().VisitAll(func(fl *pflag.Flag) {
		if !policyPinFlags[fl.Name] {
			refused = append(refused, fl.Name)
		}
	})
	values := map[string]string{"bool": "true", "duration": "1s", "uint": "1", "int": "1"}
	for _, name := range refused {
		fs := NewCmd(Defaults{}).Flags()
		value, ok := values[fs.Lookup(name).Value.Type()]
		if !ok {
			value = "x"
		}
		if err := fs.Parse([]string{"--policy-pin", "lane:" + strings.Repeat("ab", 32), "--" + name + "=" + value}); err != nil {
			t.Fatalf("parse --%s=%s: %v", name, value, err)
		}
		if err := policyPinConflicts(fs); err == nil || !strings.Contains(err.Error(), "--"+name) {
			t.Errorf("--%s beside --policy-pin = %v, want a refusal", name, err)
		}
	}
	for _, name := range []string{"measurements", "operator-pkey", "image-policy-file", "mesh-ca", "route-digest", "operator-keys", "trust-operator", "pin-policy", "allowlist", "from-file"} {
		if policyPinFlags[name] {
			t.Errorf("--%s is a legacy trust input, but a policy pin takes it", name)
		}
	}
	fs := NewCmd(Defaults{}).Flags()
	if err := fs.Parse([]string{"--policy-pin", "lane:" + strings.Repeat("ab", 32), "--mode", "attest-lb", "--log-floor", "1:" + strings.Repeat("ab", 32)}); err != nil {
		t.Fatal(err)
	}
	if err := policyPinConflicts(fs); err != nil {
		t.Errorf("a pinned run's own flags = %v, want none refused", err)
	}
}

func TestPolicyPinFlagChecks(t *testing.T) {
	pin := "lane:" + strings.Repeat("ab", 32)
	tests := []struct {
		name    string
		args    []string
		wantErr bool
	}{
		{name: "pin", args: []string{"--policy-pin", pin, "--show-log", "--allow-unproven-position"}},
		{name: "no_pin", args: []string{"--measurements", strings.Repeat("ab", 48)}},
		{name: "empty_pin", args: []string{"--policy-pin", ""}, wantErr: true},
		{name: "empty_cluster", args: []string{"--policy-key", "k.pem", "--cluster="}, wantErr: true},
		{name: "show_log_without_pin", args: []string{"--show-log"}, wantErr: true},
		{name: "floor_without_pin", args: []string{"--log-floor", "1:" + strings.Repeat("ab", 32)}, wantErr: true},
		{name: "opt_in_without_pin", args: []string{"--allow-unproven-position"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := NewCmd(Defaults{}).Flags()
			if err := fs.Parse(tt.args); err != nil {
				t.Fatal(err)
			}
			if err := policyPinConflicts(fs); (err != nil) != tt.wantErr {
				t.Errorf("policyPinConflicts(%q) = %v, want error %v", tt.args, err, tt.wantErr)
			}
		})
	}
	var out, errOut bytes.Buffer
	if got := run(context.Background(), config{url: "https://router.example", showLog: true}, &out, &errOut); got != exitUsage {
		t.Errorf("run(--show-log without a pin) = %d, want %d", got, exitUsage)
	}
}

// logServer serves the fixture's log as the router does.
func logServer(t *testing.T, f *pinFixture, status int) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != published.LogPath || status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		var from int
		_, _ = fmt.Sscan(r.URL.Query().Get("from"), &from)
		_, _ = w.Write(f.logPage(from))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// A run reads and verifies the log before it asks for evidence: no log is
// a failed verdict, a log for another pin is too, and --show-log lists every
// entry with its signer role.
func TestRunPolicyPin(t *testing.T) {
	f := newPinFixture(t, teetypes.FamilyTDX)
	otherPin := f.pin
	otherPin.Digest[0] ^= 1
	tests := []struct {
		name     string
		status   int
		pin      cdschain.Pin
		wantExit int
		wantCode cdschain.Code
	}{
		{name: "no_log", status: http.StatusNotFound, pin: f.pin, wantExit: exitFailed, wantCode: cdschain.CodeLogUnavailable},
		{name: "wrong_pin", status: http.StatusOK, pin: otherPin, wantExit: exitFailed, wantCode: cdschain.CodeWrongPin},
		// The log verifies; the router serves no evidence.
		{name: "log_verified", status: http.StatusOK, pin: f.pin, wantExit: exitNoEvidence},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := logServer(t, f, tt.status)
			var out, errOut bytes.Buffer
			cfg := config{url: srv.URL, policyPin: tt.pin.String(), timeout: 5 * time.Second, output: "json", showLog: true}
			if got := run(context.Background(), cfg, &out, &errOut); got != tt.wantExit {
				t.Fatalf("run() = %d, want %d: %s %s", got, tt.wantExit, out.String(), errOut.String())
			}
			if tt.wantCode == "" {
				return
			}
			var oc Outcome
			if err := json.Unmarshal(out.Bytes(), &oc); err != nil {
				t.Fatal(err)
			}
			if oc.Verified || oc.PolicyLog == nil || oc.PolicyLog.Code != string(tt.wantCode) {
				t.Errorf("verdict %+v, want a failure with code %s", oc.PolicyLog, tt.wantCode)
			}
		})
	}
}

func TestShowLogListsEveryEntry(t *testing.T) {
	f := newPinFixture(t, teetypes.FamilyTDX)
	v := cdschain.NewVerifier(f.pin)
	if err := v.AddPage(f.page); err != nil {
		t.Fatal(err)
	}
	entries := logEntries(v)
	if len(entries) != len(f.entries) {
		t.Fatalf("logEntries() = %d entries, want %d", len(entries), len(f.entries))
	}
	if entries[0].Type != "genesis" || entries[0].Signer != "policy key (verified)" || entries[0].Documents != nil {
		t.Errorf("entry 0 = %+v, want the genesis, its policy key signature verified", entries[0])
	}
	if entries[4].Type != "policy" || entries[4].Signer != "policy key (verified)" || entries[4].Documents == nil {
		t.Errorf("entry 4 = %+v, want a policy entry with the documents in force after it", entries[4])
	}
	var out bytes.Buffer
	renderPolicyLog(&PolicyLogReport{Pin: f.pin.String(), Head: f.ref(4).String(), Floor: f.ref(4).String(), Entries: entries}, &out)
	if got := strings.Count(out.String(), " signed by "); got != len(f.entries) {
		t.Errorf("--show-log printed %d entries, want %d:\n%s", got, len(f.entries), out.String())
	}
	for _, line := range []string{"log head:     " + f.ref(4).String(), "new floor:    " + f.ref(4).String()} {
		if !strings.Contains(out.String(), line) {
			t.Errorf("the text report lacks %q:\n%s", line, out.String())
		}
	}
	if strings.Contains(out.String(), "head stamp:") {
		t.Errorf("the text report prints an unset field:\n%s", out.String())
	}
}

func TestParseFloor(t *testing.T) {
	hash := strings.Repeat("ab", 32)
	want := &cdschain.Ref{Seq: 7, Hash: [32]byte(bytes.Repeat([]byte{0xab}, 32))}
	if got, err := parseFloor("7:" + hash); err != nil || *got != *want {
		t.Errorf("parseFloor(7:%s) = %v, %v; want %v", hash, got, err, want)
	}
	for _, s := range []string{
		"7",
		"x:" + hash,
		"-1:" + hash,
		"7:" + hash[2:],
		"7:" + hash + "zz",
		"7:" + strings.ToUpper(hash),
	} {
		if got, err := parseFloor(s); err == nil {
			t.Errorf("parseFloor(%q) = %v, want an error", s, got)
		}
	}
}

func TestPolicyPinUsage(t *testing.T) {
	keys := keyPEM(t, newKey(t, elliptic.P256()))
	path := t.TempDir() + "/keys.pem"
	if err := os.WriteFile(path, []byte(keys), 0o600); err != nil {
		t.Fatal(err)
	}
	pin := "lane:" + strings.Repeat("ab", 32)
	tests := []struct {
		name string
		cfg  config
	}{
		{name: "pin_and_key", cfg: config{policyPin: pin, policyKeyFile: path, policyCluster: "lane"}},
		{name: "key_without_cluster", cfg: config{policyKeyFile: path}},
		{name: "cluster_alone", cfg: config{policyCluster: "lane"}},
		{name: "kind_ta", cfg: config{policyPin: pin, kind: "ta"}},
		{name: "mode_discovery", cfg: config{policyPin: pin, mode: "discovery"}},
		{name: "bad_floor", cfg: config{policyPin: pin, logFloor: "1:xyz"}},
		{name: "bad_tdx_status", cfg: config{policyPin: pin, tdxTCBStatuses: []string{"Revoked"}}},
		{name: "no_timeout", cfg: config{policyPin: pin}},
		{name: "unreadable_ta_images", cfg: config{policyPin: pin, taImages: filepath.Join(t.TempDir(), "missing.json")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.cfg.url = "https://router.example"
			if tt.name != "no_timeout" {
				tt.cfg.timeout = time.Second
			}
			var out, errOut bytes.Buffer
			if got := run(context.Background(), tt.cfg, &out, &errOut); got != exitUsage {
				t.Errorf("run(%+v) = %d, want %d (usage): %s", tt.cfg, got, exitUsage, errOut.String())
			}
		})
	}
	cfg := config{policyKeyFile: path, policyCluster: "lane"}
	got, err := cfg.pin()
	want, _ := cdschain.NewPin("lane", []byte(keys))
	if err != nil || got != want {
		t.Errorf("pin() from --policy-key = %v, %v, want %v", got, err, want)
	}
}

// chainSource serves a fixture's chain as a replica's /ha/chain does, and
// evidence as its mesh CA evidence, which the router copies with it and a
// pinned run reads with --ta-images; nil serves an empty object.
type chainSource struct {
	f        *pinFixture
	evidence *published.CAEvidence
}

func (c chainSource) Get(_ context.Context, path string) (*http.Response, error) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	switch req.URL.Path {
	case taha.ChainPath:
		var from int
		_, _ = fmt.Sscan(req.URL.Query().Get("from"), &from)
		_, _ = rec.Write(c.f.chainPage(from))
	case taha.CAEvidencePath:
		if c.evidence == nil {
			_, _ = rec.WriteString(`{}`)
			break
		}
		_ = json.NewEncoder(rec).Encode(c.evidence)
	default:
		rec.WriteHeader(http.StatusNotFound)
	}
	return rec.Result(), nil
}

// stampedProxy takes the router's own allowlist stamp as synced: the test
// router has no transports to read it from.
type stampedProxy struct{ *routing.Proxy }

func (stampedProxy) SyncRouterDigest(leaf string) (string, error) { return leaf, nil }

// pinnedRouter is the production ta-attest handler on a node of f whose
// journal lists lines, its leaf stamped at head stamp, relaying f's log. It
// counts the requests for the evidence of mode.
func pinnedRouter(t *testing.T, f *pinFixture, operator operatorSigner, source taattest.LogSource, stamp cdschain.Ref, lines []string, mode string) (string, *atomic.Int32) {
	t.Helper()
	body, _ := operator.publish(t, 1)
	var env routes.Envelope
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatal(err)
	}
	state := routing.NewState(routing.StateConfig{MeshCAs: func() ([]*x509.Certificate, error) { return nil, nil }})
	if _, err := state.Accept(env, operator.keys); err != nil {
		t.Fatal(err)
	}
	leaf, key := f.issue(t, &stamp, f.allowlistB, time.Now().Add(-10*time.Second), time.Minute)
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	journal := filepath.Join(t.TempDir(), "journal")
	if err := os.WriteFile(journal, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	meshCertFile := writePEM(t, "mesh.pem", "CERTIFICATE", leaf.Raw)
	bindings := taattest.NewBindings()
	handler := taattest.NewServer(taattest.Config{
		Evidence:             &recordingProvider{},
		FrontDoorMode:        types.FrontDoorModeTA,
		ServingCertFile:      meshCertFile,
		MeshIdentityCertFile: meshCertFile,
		MeshIdentityKeyFile:  writePEM(t, "mesh-key.pem", "EC PRIVATE KEY", keyDER),
		MeshIdentityCAFile:   writePEM(t, "mesh-ca.pem", "CERTIFICATE", f.caCert.Raw),
		MeasuredPoliciesFile: journal,
		Routes:               stampedProxy{routing.NewProxy(routing.ProxyConfig{State: state, Bindings: bindings})},
		Bindings:             bindings,
		Log:                  source,
	}).Handler()
	var attests atomic.Int32
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/c8s/"+mode {
			attests.Add(1)
		}
		handler.ServeHTTP(w, r)
	}))
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.Raw}, PrivateKey: key}}}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts.URL, &attests
}

// A pinned run against the production router and its log relay: the log
// verifies, the evidence binds a route of the log, and the node's register
// proves a fresh position; a stale node fails after one retry with fresh
// evidence.
func TestPolicyPinAgainstProductionRouter(t *testing.T) {
	operator := newOperatorSigner(t)
	body, _ := operator.publish(t, 1)
	var env routes.Envelope
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatal(err)
	}
	f := newRoutedPinFixture(t, teetypes.FamilyTDX, env.Manifest)
	tests := []struct {
		name        string
		proven      []int
		wantExit    int
		wantCode    cdschain.Code
		wantAttests int32
	}{
		{name: "fresh", proven: []int{2, 3, 4}, wantExit: exitVerified, wantAttests: 1},
		{name: "stale", proven: []int{2}, wantExit: exitFailed, wantCode: cdschain.CodeNodeStale, wantAttests: 2},
	}
	for _, mode := range []string{"attest-pq", "attest-lb"} {
		for _, tt := range tests {
			t.Run(mode+"/"+tt.name, func(t *testing.T) {
				var lines []string
				for _, seq := range tt.proven {
					lines = append(lines, f.line(seq))
				}
				url, attests := pinnedRouter(t, f, operator, chainSource{f: f}, f.ref(4), lines, mode)
				stubVerifyLocally(t, func(context.Context, string, json.RawMessage, localverify.Params) (*teetypes.VerificationResult, *time.Time, error) {
					return f.tdxNode(tt.proven...), nil, nil
				})
				var out, errOut bytes.Buffer
				cfg := config{url: url, mode: mode, policyPin: f.pin.String(), timeout: 5 * time.Second, output: "json", tdxOffline: true}
				if got := run(context.Background(), cfg, &out, &errOut); got != tt.wantExit {
					t.Fatalf("run() = %d, want %d: %s %s", got, tt.wantExit, out.String(), errOut.String())
				}
				var oc Outcome
				if err := json.Unmarshal(out.Bytes(), &oc); err != nil {
					t.Fatal(err)
				}
				if oc.PolicyLog == nil || oc.PolicyLog.Code != string(tt.wantCode) {
					t.Fatalf("policy log report %+v, want code %q", oc.PolicyLog, tt.wantCode)
				}
				if tt.wantCode == "" && (oc.PolicyLog.Position != f.ref(4).String() || oc.PolicyLog.Floor != f.ref(4).String()) {
					t.Errorf("position %s, floor %s, want %s", oc.PolicyLog.Position, oc.PolicyLog.Floor, f.ref(4))
				}
				if got := attests.Load(); got != tt.wantAttests {
					t.Errorf("%d attestations, want %d", got, tt.wantAttests)
				}
			})
		}
	}
}

// A pinned run with --ta-images also holds the Trust Authority's mesh CA
// evidence to the log: it verifies when the evidence holds, and fails with
// evidence_invalid and no new floor when it does not.
func TestPolicyPinWithTAImages(t *testing.T) {
	operator := newOperatorSigner(t)
	body, _ := operator.publish(t, 1)
	var env routes.Envelope
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatal(err)
	}
	f := newRoutedPinFixture(t, teetypes.FamilyTDX, env.Manifest)
	lines := []string{f.line(2), f.line(3), f.line(4)}
	for _, tt := range []struct {
		name     string
		edit     func(*published.CAEvidence)
		wantExit int
		wantCode cdschain.Code
	}{
		{name: "holds", wantExit: exitVerified},
		{name: "other_genesis", edit: func(e *published.CAEvidence) { e.Genesis = cdschain.Hash{9} }, wantExit: exitFailed, wantCode: cdschain.CodeEvidenceInvalid},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := f.caEvidence()
			if tt.edit != nil {
				tt.edit(&e)
			}
			url, _ := pinnedRouter(t, f, operator, chainSource{f: f, evidence: &e}, f.ref(4), lines, "attest-pq")
			taReportData, _ := published.ReportData("lane", &f.ca.PublicKey, e.Genesis, e.Head, e.IssuedAt)
			hostData := runtimemeasure.HostData([]byte(pinTALaunchFile))
			stubVerifyLocally(t, func(_ context.Context, _ string, _ json.RawMessage, params localverify.Params) (*teetypes.VerificationResult, *time.Time, error) {
				if bytes.Equal(params.ExpectedReportData, taReportData) {
					return &teetypes.VerificationResult{SignatureValid: true, Platform: teetypes.PlatformSNP, ReportDataMatch: teetypes.Ptr(true),
						Claims: teetypes.Claims{LaunchDigest: testutil.TestMeasurement, InitData: hostData[:]}}, nil, nil
				}
				return f.tdxNode(2, 3, 4), nil, nil
			})
			var out, errOut bytes.Buffer
			cfg := config{url: url, policyPin: f.pin.String(), taImages: writeTAImages(t, testutil.TestMeasurement), timeout: 5 * time.Second, output: "json", tdxOffline: true}
			if got := run(context.Background(), cfg, &out, &errOut); got != tt.wantExit {
				t.Fatalf("run() = %d, want %d: %s %s", got, tt.wantExit, out.String(), errOut.String())
			}
			var oc Outcome
			if err := json.Unmarshal(out.Bytes(), &oc); err != nil {
				t.Fatal(err)
			}
			if oc.PolicyLog == nil || oc.PolicyLog.Code != string(tt.wantCode) {
				t.Fatalf("policy log report %+v, want code %q", oc.PolicyLog, tt.wantCode)
			}
			if verified := tt.wantCode == ""; (oc.PolicyLog.Floor != "") != verified {
				t.Errorf("floor %q on a run verified %v", oc.PolicyLog.Floor, verified)
			}
		})
	}
}

// A pinned run refuses --tdx-tcb-status on SNP evidence, and verifies the
// same node without it.
func TestPolicyPinTDXStatusOnSNP(t *testing.T) {
	operator := newOperatorSigner(t)
	body, _ := operator.publish(t, 1)
	var env routes.Envelope
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatal(err)
	}
	f := newRoutedPinFixture(t, teetypes.FamilySNP, env.Manifest)
	hostData := runtimemeasure.HostData(f.launchFile)
	stubVerifyLocally(t, func(context.Context, string, json.RawMessage, localverify.Params) (*teetypes.VerificationResult, *time.Time, error) {
		return &teetypes.VerificationResult{
			SignatureValid: true,
			Platform:       teetypes.PlatformSNP,
			Claims:         teetypes.Claims{LaunchDigest: testMRTD, InitData: hostData[:]},
		}, nil, nil
	})
	for _, tt := range []struct {
		name     string
		statuses []string
		wantExit int
	}{
		{name: "without the flag", wantExit: exitVerified},
		{name: "with the flag", statuses: []string{"UpToDate"}, wantExit: exitFailed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			url, _ := pinnedRouter(t, f, operator, chainSource{f: f}, f.ref(4), nil, "attest-pq")
			var out, errOut bytes.Buffer
			cfg := config{url: url, policyPin: f.pin.String(), timeout: 5 * time.Second, output: "json", allowUnprovenPosition: true, tdxTCBStatuses: tt.statuses}
			if got := run(context.Background(), cfg, &out, &errOut); got != tt.wantExit {
				t.Fatalf("run() = %d, want %d: %s %s", got, tt.wantExit, out.String(), errOut.String())
			}
			if tt.statuses != nil && !strings.Contains(out.String()+errOut.String(), "--tdx-tcb-status") {
				t.Errorf("the refusal does not name --tdx-tcb-status: %s %s", out.String(), errOut.String())
			}
		})
	}
}

// grownSource serves a fixture's chain without its last entry for the first
// second, as a Trust Authority that took that entry since.
type grownSource struct {
	chainSource
	start time.Time
}

func (g grownSource) Get(ctx context.Context, path string) (*http.Response, error) {
	if time.Since(g.start) > time.Second {
		return g.chainSource.Get(ctx, path)
	}
	short := *g.f
	short.entries = short.entries[:len(short.entries)-1]
	return chainSource{f: &short}.Get(ctx, path)
}

// The router serves a copy of the chain up to 5 s old, so a leaf can stamp a
// head the copy lacks: a run reads the log again only once the copy can have
// caught up.
func TestPolicyPinRetryWaitsForTheRouterCopy(t *testing.T) {
	operator := newOperatorSigner(t)
	body, _ := operator.publish(t, 1)
	var env routes.Envelope
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatal(err)
	}
	f := newRoutedPinFixture(t, teetypes.FamilyTDX, env.Manifest)
	stubVerifyLocally(t, func(context.Context, string, json.RawMessage, localverify.Params) (*teetypes.VerificationResult, *time.Time, error) {
		return f.tdxNode(2, 3, 4), nil, nil
	})
	lines := []string{f.line(2), f.line(3), f.line(4)}
	for _, tt := range []struct {
		name     string
		delay    time.Duration
		wantExit int
	}{
		{name: "no_wait", wantExit: exitFailed},
		{name: "wait", delay: logRetryDelay, wantExit: exitVerified},
	} {
		t.Run(tt.name, func(t *testing.T) {
			url, _ := pinnedRouter(t, f, operator, grownSource{chainSource{f: f}, time.Now()}, f.ref(4), lines, "attest-pq")
			var out, errOut bytes.Buffer
			cfg := config{url: url, policyPin: f.pin.String(), timeout: 5 * time.Second, output: "json", tdxOffline: true, logRetryDelay: tt.delay}
			if got := run(context.Background(), cfg, &out, &errOut); got != tt.wantExit {
				t.Errorf("run() with a %s retry delay = %d, want %d: %s %s", tt.delay, got, tt.wantExit, out.String(), errOut.String())
			}
		})
	}
}

// --ta-images is a check of a pinned run: without a pin it is refused.
func TestTAImagesNeedsAPolicyPin(t *testing.T) {
	pin := "lane:" + strings.Repeat("ab", 32)
	for args, wantErr := range map[string]bool{
		"--ta-images ta.json":                          true,
		"--ta-images ta.json --operator-keys k.pem":    true,
		"--ta-images ta.json --policy-pin " + pin:      false,
		"--policy-pin " + pin + " --ta-images ta.json": false,
	} {
		fs := NewCmd(Defaults{}).Flags()
		if err := fs.Parse(strings.Fields(args)); err != nil {
			t.Fatal(err)
		}
		if err := policyPinConflicts(fs); (err != nil) != wantErr {
			t.Errorf("policyPinConflicts(%s) = %v, want error %v", args, err, wantErr)
		}
	}
}
