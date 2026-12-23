package ta

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/refvalues"
	"github.com/confidential-dot-ai/attestation-go/remote"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/issuer"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/sandboxledger"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/secrets"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/taconfig"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/taha"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
	pkgallowlist "github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlistclient"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdspin"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/operatorauth"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/routes"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/secretbroker"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/workloadclaims"
)

// A replica of a set signs a leaf only while it serves, checked right
// before signing (and the negative control: it signs when serving).
func TestAttestRefusedWhileTheReplicaServesNothing(t *testing.T) {
	t.Parallel()
	stub := newStubAttestationApi(t, testLaunchDigest)
	for _, serving := range []error{nil, errors.New("unconfirmed: no gossip")} {
		h := newTestAttestHandler(t, stub.URL(), nil)
		h.Serving = func(context.Context) error { return serving }
		csrPEM, _ := generateCSR(t)
		w := postAttest(t, h, issueChallenge(t, h), csrPEM)
		if want := map[bool]int{true: http.StatusOK, false: http.StatusServiceUnavailable}[serving == nil]; w.Code != want {
			t.Fatalf("serving=%v: /attest = %d, want %d: %s", serving, w.Code, want, w.Body)
		}
	}
}

// A replica set takes allowlist and routes writes as chain entries: their
// old PUT routes answer 409 whatever the replica's state, and /readyz and
// /ha pass the gate.
func TestHAGateRefusesOldWrites(t *testing.T) {
	t.Parallel()
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	mesh, err := issuer.NewMeshCA("gate", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := taha.New(taha.Config{Cluster: "lane", Endpoints: []string{"a:1"}, Mesh: mesh}, nil)
	if err != nil {
		t.Fatal(err)
	}
	gate := haGate(pending)(next)
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodPut, "/allowlist", http.StatusConflict},
		{http.MethodPut, "/routes", http.StatusConflict},
		// A single replica holds secrets: their PUT is gated on serving.
		{http.MethodPut, "/secrets/app/key", http.StatusServiceUnavailable},
		{http.MethodGet, "/readyz", http.StatusTeapot},
		{http.MethodGet, "/ha/status", http.StatusTeapot},
		{http.MethodGet, "/allowlist", http.StatusServiceUnavailable},
		// A pod's secret release is brokered only while the replica serves.
		{http.MethodPost, secretbroker.PodRoute, http.StatusServiceUnavailable},
		// An allowlist document by digest: the client re-hashes it.
		{http.MethodGet, "/allowlist/objects/sha256/" + strings.Repeat("ab", 32), http.StatusTeapot},
	} {
		w := httptest.NewRecorder()
		gate.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != tc.want {
			t.Errorf("%s %s = %d, want %d", tc.method, tc.path, w.Code, tc.want)
		}
	}
}

// A replica VM's runtime disk may carry the etcd client file of its store.
func TestRuntimeDiskSelectsTheEtcdStore(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "etcd.yaml"), []byte("endpoints: [\"http://127.0.0.1:1\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config{measured: &taconfig.Config{ClusterID: "lane"}, ha: haConfig{runtimeDir: dir}}
	st, err := openChainStore(context.Background(), cfg, 3)
	if _, isEtcd := st.(*taha.Etcd); err != nil || !isEtcd {
		t.Fatalf("store %T, %v", st, err)
	}
	if st, err := openChainStore(context.Background(), config{measured: cfg.measured, ha: haConfig{runtimeDir: t.TempDir()}}, 3); err != nil || st != nil {
		t.Fatalf("without the file: %T %v, want the credential path", st, err)
	}
}

// A replica, alone or of a larger set, may acquire node identities after
// startup.
func TestReplicaSecretsWithoutInitialNodes(t *testing.T) {
	t.Parallel()
	images := []remote.ImagePin{{Name: "node"}}
	hosts, err := workloadclaims.ParseInventoryHosts([]string{"10.0.0.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	if ok, why := haSecrets(&taconfig.HA{Endpoints: []string{"a:1", "b:1", "c:1"}}, images, hosts); !ok {
		t.Fatalf("a set of three refuses secrets: %s", why)
	}
	if ok, why := haSecrets(&taconfig.HA{Endpoints: []string{"a:1"}}, images, hosts); !ok {
		t.Fatalf("a single replica refuses secrets: %s", why)
	}
	for _, tc := range []struct {
		ha    *taconfig.HA
		hosts workloadclaims.CIDRHosts
		want  bool
	}{
		{
			ha:    &taconfig.HA{Endpoints: []string{"a:1"}},
			hosts: hosts,
			want:  true,
		},
		{ha: &taconfig.HA{Endpoints: []string{"a:1"}}},
		{
			ha:    &taconfig.HA{Endpoints: []string{"a:1", "b:1", "c:1"}},
			hosts: hosts,
			want:  true,
		},
		{ha: &taconfig.HA{Endpoints: []string{"a:1", "b:1", "c:1"}}},
		{hosts: hosts},
	} {
		if ok, why := haSecrets(tc.ha, nil, tc.hosts); ok != tc.want {
			t.Fatalf("empty initial nodes: enabled = %v, want %v: %s", ok, tc.want, why)
		}
	}
}

// A replica set of more than one replica keeps no sandbox ledger; a single
// replica keeps the existing rule.
func TestReplicaSetKeepsNoSandboxLedger(t *testing.T) {
	t.Parallel()
	ledger := sandboxledger.New(time.Hour, 10)
	if haLedger(&taconfig.HA{Endpoints: []string{"a:1", "b:1", "c:1"}}, ledger) != nil {
		t.Fatal("a set of three keeps a sandbox ledger")
	}
	if haLedger(&taconfig.HA{Endpoints: []string{"a:1"}}, ledger) == nil || haLedger(nil, ledger) == nil {
		t.Fatal("a single Trust Authority lost its sandbox ledger")
	}
}

// A replica serves each allowlist it serves, the seed and then every policy
// entry, at a version no other document had and above the last, so a node
// that pulled the seed is never answered 304 for the first policy; every
// replica gives it the same version, the chain's.
func TestReplicaServesEachAllowlistAtANewVersion(t *testing.T) {
	t.Parallel()
	store, err := allowlist.OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	seed := parseSeed(t, map[string]string{"attestation-api": digestA})
	if err := seedWorkloads(&store, seed); err != nil {
		t.Fatal(err)
	}
	policy := func(d string) []byte {
		raw, _ := parseSeed(t, map[string]string{"attestation-api": digestA, "web": d}).Canonical()
		return raw
	}
	served, last := map[string][]byte{}, uint64(0)
	for _, s := range []*cdschain.State{{}, {Policy: policy(digestB), PolicySeq: 1}, {Policy: policy(digestA), PolicySeq: 3}} {
		if err := servePolicy(&store, s, seed, s.Policy == nil); err != nil {
			t.Fatal(err)
		}
		al, version, err := store.LoadAll()
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := al.Canonical()
		n, _ := strconv.ParseUint(version, 10, 64)
		if prev, ok := served[version]; (ok && !bytes.Equal(prev, raw)) || n <= last || version != s.CurrentPolicyVersion() {
			t.Fatalf("policy seq %d served at version %s after version %d", s.PolicySeq, version, last)
		}
		served[version], last = raw, n
	}
}

// A replica that settles a fork goes back to the entry both branches share and
// on to the kept branch, whose policy has the version the dropped one had:
// secrets release reads the kept document, with no request in between.
func TestSecretsPolicyFollowsAForkToTheKeptDocument(t *testing.T) {
	t.Parallel()
	store, err := allowlist.OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	seed := parseSeed(t, map[string]string{"attestation-api": digestA})
	doc := func(d string) []byte {
		raw, _ := parseSeed(t, map[string]string{"attestation-api": digestA, "web": d}).Canonical()
		return raw
	}
	serve := chainPolicyServer(&store, seed)
	released := secrets.NewCachedPolicy(&store)
	read := func() []byte {
		t.Helper()
		al, err := released.Allowlist()
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := al.Canonical()
		return raw
	}
	dropped, kept := &cdschain.State{Policy: doc(digestB), PolicySeq: 7}, &cdschain.State{Policy: doc(digestA), PolicySeq: 7}
	if err := serve(dropped); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(read(), dropped.Policy) {
		t.Fatal("the dropped branch's policy was not served before the fork settled")
	}
	for _, s := range []*cdschain.State{{}, kept} {
		if err := serve(s); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(read(), kept.Policy) {
		t.Fatal("secrets release still reads the dropped branch's policy")
	}
	// Straight from one branch's policy to the other's at the same version,
	// as when serving the shared entry failed.
	for _, s := range []*cdschain.State{dropped, kept} {
		if err := serve(s); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(read(), s.Policy) {
			t.Fatal("a policy at a version served before was not served")
		}
	}
}

// The allowlist an operator reads from a replica is the chain's policy, a
// missing workloads section read as an empty one: the document an edit is
// made conditional on (hacli.WritePolicy).
func TestOperatorReadIsTheChainsPolicy(t *testing.T) {
	seed := parseSeed(t, map[string]string{"attestation-api": digestA})
	bare, err := pkgallowlist.ParseJSON([]byte(`{"schema":"` + pkgallowlist.Schema + `"}`))
	if err != nil {
		t.Fatal(err)
	}
	for name, doc := range map[string]*pkgallowlist.Allowlist{
		"workloads":            parseSeed(t, map[string]string{"attestation-api": digestA, "web": digestB}),
		"no workloads section": bare,
	} {
		t.Run(name, func(t *testing.T) {
			store, err := allowlist.OpenInMemory()
			if err != nil {
				t.Fatal(err)
			}
			if err := seedWorkloads(&store, seed); err != nil {
				t.Fatal(err)
			}
			policy, _ := doc.Canonical()
			state := &cdschain.State{Policy: policy, PolicySeq: 7}
			if err := chainPolicyServer(&store, seed)(state); err != nil {
				t.Fatal(err)
			}
			h := allowlist.Handler{Store: &store}
			srv := httptest.NewServer(http.HandlerFunc(h.HandleList))
			defer srv.Close()
			read, version, err := allowlistclient.NewClientWithHTTP(srv.URL, srv.Client()).List(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			want := *doc
			if want.Workloads == nil {
				want.Workloads = map[string]pkgallowlist.Workload{}
			}
			wantRaw, _ := want.Canonical()
			if got, _ := read.Canonical(); !bytes.Equal(got, wantRaw) || version != state.CurrentPolicyVersion() {
				t.Fatalf("an operator read version %s of %s, want version %s of %s", version, got, state.CurrentPolicyVersion(), wantRaw)
			}
		})
	}
}

// A replica that adopts a chain counts a policy it had not served as written
// now: nodes get it only once the router-first delay has passed since then,
// however old the entry, so a restart adds the delay and never skips it. Until
// then a node pull is told to retry, never handed the launch seed the history
// starts with.
func TestAdoptedPolicyWaitsOutTheNodeDelay(t *testing.T) {
	t.Parallel()
	store, err := allowlist.OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	store.SetNodeDelay(30 * time.Second)
	seed := parseSeed(t, map[string]string{"attestation-api": digestA})
	if err := seedWorkloads(&store, seed); err != nil {
		t.Fatal(err)
	}
	if err := store.StartJournal(); err != nil {
		t.Fatal(err)
	}
	serve := chainPolicyServer(&store, seed)
	h := allowlist.Handler{Store: &store}
	nodePull := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.HandleList(w, httptest.NewRequest(http.MethodGet, "/allowlist?"+pkgallowlist.NodeQuery, nil))
		return w
	}
	if w := nodePull(); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("before the replica serves its chain, a node pull = %d, want 503", w.Code)
	}
	raw, _ := parseSeed(t, map[string]string{"attestation-api": digestA, "web": digestB}).Canonical()
	if err := serve(&cdschain.State{Policy: raw, PolicySeq: 7}); err != nil {
		t.Fatal(err)
	}
	adopted := time.Now()
	newest, _, err := store.Served()
	if err != nil {
		t.Fatal(err)
	}
	if w := nodePull(); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("within the delay, a node pull = %d %s, want 503", w.Code, w.Body.String())
	}
	if _, _, err := store.InEffect(adopted.Add(31 * time.Second)); err != nil {
		t.Fatalf("nodes still lack the adopted policy after the delay: %v", err)
	}
	if body, _, _ := store.InEffect(adopted.Add(31 * time.Second)); !bytes.Equal(body, newest) {
		t.Fatal("after the delay nodes get another allowlist than the chain's")
	}
}

// Any replica serves every policy of its chain by digest, not only the one it
// served since it started, and whether or not it serves: a router asks a
// replica for the allowlist a backend's leaf was stamped under, so once every
// replica has restarted, or while one is not confirmed, the stamps must
// still resolve.
func TestReplicaServesEveryChainPolicyByDigest(t *testing.T) {
	t.Parallel()
	store, err := allowlist.OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	seed := parseSeed(t, map[string]string{"attestation-api": digestA})
	if err := seedWorkloads(&store, seed); err != nil {
		t.Fatal(err)
	}
	if err := store.StartJournal(); err != nil {
		t.Fatal(err)
	}
	operator, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mesh, err := issuer.NewMeshCA("lane", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	serve := chainPolicyServer(&store, seed)
	replica, err := taha.New(taha.Config{
		Cluster: "lane", Endpoints: []string{"a:1"},
		OperatorKeys: []*ecdsa.PublicKey{&operator.PublicKey},
		Gossip:       100 * time.Millisecond, PeerTimeout: time.Second, StoreTimeout: time.Second,
		Mesh:      mesh,
		SelfCheck: func(context.Context, string) (bool, error) { return true, nil },
		OnState:   serve,
	}, taha.NewMemory())
	if err != nil {
		t.Fatal(err)
	}
	pending, err := replica.Pending(true)
	if err != nil {
		t.Fatal(err)
	}
	opPEM, _ := cdschain.PublicKeyPEM(&operator.PublicKey)
	genesis, _ := json.Marshal(cdschain.Genesis{
		Endpoints: []string{"a:1"}, Members: []string{pending.Member}, OperatorKeys: opPEM, CAKey: pending.CAKey,
		Accepted: []cdschain.Build{{Measurements: testutil.TAPinDocument(strings.Repeat("a1", 48), "schemaVersion: c8s-ta/v1"), Version: "v1.0.0"}},
	})
	chain := []cdschain.Entry{}
	sign := func(b cdschain.Body) {
		b.Cluster = "lane"
		if len(chain) > 0 {
			b.Seq, b.Prev = uint64(len(chain)), chain[len(chain)-1].Hash()
		}
		e, err := cdschain.Sign(operator, b)
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, e)
	}
	sign(cdschain.Body{Type: cdschain.TypeGenesis, Payload: genesis})
	var policies [][]byte
	for _, workloads := range []map[string]string{
		{"attestation-api": digestA, "web": digestA},
		{"attestation-api": digestA, "web": digestB},
		{"attestation-api": digestA, "web": digestB, "db": digestA},
	} {
		raw, _ := parseSeed(t, workloads).Canonical()
		payload, _ := json.Marshal(cdschain.Policy{Allowlist: raw})
		sign(cdschain.Body{Type: cdschain.TypePolicy, Payload: payload})
		policies = append(policies, raw)
	}
	if err := replica.Start(taha.Handoff{Entries: chain}); err != nil {
		t.Fatal(err)
	}
	router := newRouter(dependencies{
		HA:               replica,
		AllowlistHandler: allowlist.Handler{Store: &store},
		ReadyFn:          func() bool { return true },
		MeshCA:           mesh,
		RateLimiter:      newTestRateLimiter(t),
		ChallengeLimiter: newTestRateLimiter(t),
		MaxRequestSize:   65536,
	})
	get := func(raw []byte) *httptest.ResponseRecorder {
		sum := sha256.Sum256(raw)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/allowlist/objects/sha256/"+hex.EncodeToString(sum[:]), nil))
		return w
	}
	// Before it serves (its build is not checked yet), and after.
	if w := get(policies[0]); w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), policies[0]) {
		t.Errorf("a replica that serves nothing yet answers a document by digest with %d %q", w.Code, w.Body.String())
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go replica.Run(ctx)
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, err := replica.Current(ctx); err == nil {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("the replica does not serve: %v", err)
		}
	}
	seedRaw, _ := seed.Canonical()
	for i, raw := range append(policies, seedRaw) {
		if w := get(raw); w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), raw) {
			t.Errorf("document %d by digest = %d %q, want its bytes", i+1, w.Code, w.Body.String())
		}
	}
	if w := get([]byte("no document")); w.Code != http.StatusNotFound {
		t.Errorf("a digest outside the chain and history = %d, want 404", w.Code)
	}
}

// A replica certifies the node images its chain's newest nodes entry names,
// from the next request on, and the launch file's again once the chain holds
// none (a resolve dropped it).
func TestReplicaCertifiesTheChainsNodeImages(t *testing.T) {
	t.Parallel()
	stub := newStubAttestationApi(t, testLaunchDigest)
	h := newTestAttestHandler(t, stub.URL(), nil)
	launch := refvalues.ReferenceValues{Family: teetypes.FamilySNP, Images: []remote.ImagePin{imagePin(t, "node-next", otherLaunchDigest)}}
	nodes, err := newNodeSet(launch)
	if err != nil {
		t.Fatal(err)
	}
	h.Images = nodes.images
	attest := func() int {
		csrPEM, _ := generateCSR(t)
		return postAttest(t, h, issueChallenge(t, h), csrPEM).Code
	}
	if code := attest(); code == http.StatusOK {
		t.Fatal("a node outside the launch file's set was certified")
	}
	worker, err := refvalues.Format(refvalues.ReferenceValues{Family: teetypes.FamilySNP, Images: []remote.ImagePin{imagePin(t, "worker", testLaunchDigest)}})
	if err != nil {
		t.Fatal(err)
	}
	retired := 0
	served := &chainNodes{set: nodes, launch: launch, retire: func() { retired++ }}
	if err := served.serve(string(worker)); err != nil {
		t.Fatal(err)
	}
	if code := attest(); code != http.StatusOK {
		t.Fatalf("a node the chain's nodes entry names: status %d", code)
	}
	if err := served.serve(string(worker)); err != nil || retired != 1 {
		t.Fatalf("the same nodes entry again: %v, inventory connections retired %d times, want once", err, retired)
	}
	if err := served.serve(""); err != nil {
		t.Fatal(err)
	}
	if code := attest(); code == http.StatusOK {
		t.Fatal("a node certified after the chain dropped its nodes entry")
	}
}

// A replica set's nodes and operator-keys entries are held to the launch
// file's rule that a Pod launch key is no node or operator authority: a write
// naming one is refused, and a nodes entry naming one certifies no node on
// any replica.
func TestAPodLaunchKeyIsNoNodeOrOperatorAuthorityOnTheChain(t *testing.T) {
	t.Parallel()
	keyPEM := func() string {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		p, err := cdschain.PublicKeyPEM(&k.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	podKey, otherKey := keyPEM(), keyPEM()
	pods := []remote.ImagePin{{Name: "pod", Anchor: []byte(podKey)}}
	nodesDoc := func(anchor string) string {
		doc, err := refvalues.Format(refvalues.ReferenceValues{Family: teetypes.FamilyTDX, Images: []remote.ImagePin{{
			Name: "worker", Digest: bytes.Repeat([]byte{0x21}, refvalues.DigestSize), Anchor: []byte(anchor),
			Registers: map[int][]byte{1: bytes.Repeat([]byte{0x22}, refvalues.DigestSize), 2: bytes.Repeat([]byte{0x23}, refvalues.DigestSize)},
		}}})
		if err != nil {
			t.Fatal(err)
		}
		return string(doc)
	}
	body := func(typ cdschain.Type, payload any) cdschain.Body {
		raw, _ := json.Marshal(payload)
		return cdschain.Body{Type: typ, Payload: raw}
	}
	for _, tc := range []struct {
		name    string
		body    cdschain.Body
		refused bool
	}{
		{"nodes naming the Pod launch key", body(cdschain.TypeNodes, cdschain.Nodes{Nodes: nodesDoc(podKey)}), true},
		{"nodes naming another key", body(cdschain.TypeNodes, cdschain.Nodes{Nodes: nodesDoc(otherKey)}), false},
		{"operator keys naming the Pod launch key", body(cdschain.TypeOperatorKeys, cdschain.OperatorKeys{Keys: otherKey + podKey}), true},
		{"operator keys naming other keys", body(cdschain.TypeOperatorKeys, cdschain.OperatorKeys{Keys: otherKey}), false},
	} {
		if err := validateEntry(tc.body, nil, pods, nil, nil); (err != nil) != tc.refused {
			t.Errorf("%s: %v, refused want %v", tc.name, err, tc.refused)
		}
	}
	nodes, err := newNodeSet(refvalues.ReferenceValues{Family: teetypes.FamilyTDX})
	if err != nil {
		t.Fatal(err)
	}
	for anchor, certified := range map[string]int{podKey: 0, otherKey: 1} {
		served := &chainNodes{set: nodes, pods: pods, retire: func() {}}
		if err := served.serve(nodesDoc(anchor)); err != nil {
			t.Fatal(err)
		}
		if got := len(nodes.images()); got != certified {
			t.Errorf("a chain node set naming the %s key certifies %d images, want %d", map[bool]string{true: "Pod launch", false: "other"}[anchor == podKey], got, certified)
		}
	}
}

// A policy entry a newer pinning rule refuses (a grant whose env the host
// chooses) is refused as a new entry, yet a replica still serves it from the
// chain, where release refuses the grant.
func TestPolicyEntryANewerRuleRefuses(t *testing.T) {
	t.Parallel()
	doc, err := pkgallowlist.ParseStoredJSON([]byte(`{"schema":"c8s.allowlist/v1","workloads":{"w":{"containers":[{"digest":"` + digestA +
		`","command":{"policy":"exact","argv":["/app"]},"args":{"policy":"deny"},"env":{"policy":"any"}}],"secrets":{"policy":"allow","read":["/s"]}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := doc.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(cdschain.Policy{Allowlist: legacy})
	if err := validateEntry(cdschain.Body{Type: cdschain.TypePolicy, Payload: payload}, nil, nil, nil, nil); err == nil {
		t.Fatal("validateEntry(legacy policy) = nil, want the grant refused")
	}

	store, err := allowlist.OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	if err := servePolicy(&store, &cdschain.State{Policy: legacy, PolicySeq: 1}, nil, true); err != nil {
		t.Fatalf("servePolicy(legacy policy) = %v, want nil", err)
	}
	served, _, err := store.LoadAll()
	if err != nil {
		t.Fatal(err)
	}
	if err := served.Workloads["w"].PinnedForGrant(); err == nil {
		t.Fatal("served PinnedForGrant = nil, want the grant refused at release")
	}
}

// The replica flags take only values a replica runs with, and only on a Trust Authority
// whose configuration has an ha block.
func TestValidateHAConfig(t *testing.T) {
	t.Parallel()
	valid := haConfig{gossip: 2 * time.Second, peerTimeout: 2 * time.Second, storeTimeout: 5 * time.Second}
	set := &taconfig.Config{HA: &taconfig.HA{Endpoints: []string{"a:1"}}}
	if err := validateHAConfig(config{measured: set, ha: valid}); err != nil {
		t.Fatalf("defaults refused: %v", err)
	}
	if err := validateHAConfig(config{measured: &taconfig.Config{}, ha: haConfig{runtimeDir: "/run/cds/store"}}); err != nil {
		t.Fatalf("a single Trust Authority refuses the runtime disk every Trust Authority VM is given: %v", err)
	}
	for name, tc := range map[string]struct {
		measured *taconfig.Config
		edit     func(*haConfig)
	}{
		"zero gossip interval":                  {set, func(h *haConfig) { h.gossip = 0 }},
		"gossip interval without a half":        {set, func(h *haConfig) { h.gossip = time.Nanosecond; h.peerTimeout = time.Nanosecond }},
		"negative gossip interval":              {set, func(h *haConfig) { h.gossip = -time.Second }},
		"zero peer timeout":                     {set, func(h *haConfig) { h.peerTimeout = 0 }},
		"peer timeout above the interval":       {set, func(h *haConfig) { h.peerTimeout = 3 * time.Second }},
		"zero store timeout":                    {set, func(h *haConfig) { h.storeTimeout = 0 }},
		"negative store timeout":                {set, func(h *haConfig) { h.storeTimeout = -time.Second }},
		"--ha-self without an ha block":         {&taconfig.Config{}, func(h *haConfig) { h.self = "a:1" }},
		"--ha-store-etcd without an ha block":   {&taconfig.Config{}, func(h *haConfig) { h.storeEtcd = "etcd.yaml" }},
		"--ha-store-memory without an ha block": {&taconfig.Config{}, func(h *haConfig) { h.storeMemory = true }},
	} {
		ha := valid
		tc.edit(&ha)
		if err := validateHAConfig(config{measured: tc.measured, ha: ha}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestStartHAUsesTheMeasuredPolicyInput(t *testing.T) {
	t.Parallel()
	mesh, err := issuer.NewMeshCA("input", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{"", "policy-input"} {
		measured := measuredConfig(t, cluster{operatorPEM: operatorKeysPEM(t), workloads: map[string]string{"ta": digestA}})
		measured.HA = &taconfig.HA{
			Endpoints:      []string{"ta.example.com:8443"},
			InputConfigMap: input,
		}
		cfg := withMeasuredConfig(config{ha: haConfig{storeMemory: true, storeTimeout: time.Second, gossip: time.Second}}, measured, teetypes.FamilySNP)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		_, err := startHA(ctx, cfg, mesh, &allowlist.Store{}, nil, nil, nil)
		if input == "" && err != nil {
			t.Fatalf("disabled input stopped memory-backed startup: %v", err)
		}
		if input != "" && (err == nil || !strings.Contains(err.Error(), "requires the Kubernetes chain store")) {
			t.Fatalf("measured input did not reach consumer validation: %v", err)
		}
	}
}

// A replica the Trust Authority starts holds a genesis to the launch file's
// Pod launch keys: one naming such a key as an operator key is refused and
// leaves the replica pending, and one naming another key is taken.
func TestStartHARefusesAGenesisNamingAPodLaunchKey(t *testing.T) {
	t.Parallel()
	mesh, err := issuer.NewMeshCA("lane", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	operator, operatorPEM := operatorKeyPair(t)
	_, podPEM := operatorKeyPair(t)
	_, otherPEM := operatorKeyPair(t)
	measured := measuredConfig(t, cluster{operatorPEM: operatorPEM, workloads: map[string]string{"ta": digestA}})
	measured.HA = &taconfig.HA{Endpoints: []string{"ta.example.com:8443"}}
	measured.PodImages = []remote.ImagePin{{Name: "pod", Anchor: podPEM}}
	cfg := withMeasuredConfig(config{ha: haConfig{storeMemory: true, storeTimeout: time.Second, gossip: time.Second}}, measured, teetypes.FamilySNP)
	store, err := allowlist.OpenInMemory()
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := newNodeSet(measured.Nodes)
	if err != nil {
		t.Fatal(err)
	}
	// The replica's loop still makes one pass under a cancelled context, and
	// may check its own build once the genesis is held: that gets no answer.
	serving := &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return nil, errors.New("no serving certificate")
	}}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	replica, err := startHA(ctx, cfg, mesh, &store, serving, &armtls.CertManager{},
		&chainNodes{set: nodes, launch: measured.Nodes, pods: measured.PodImages, retire: func() {}})
	if err != nil {
		t.Fatal(err)
	}
	pending, err := replica.Pending(true)
	if err != nil {
		t.Fatal(err)
	}
	genesis := func(second []byte) cdschain.Entry {
		payload, _ := json.Marshal(cdschain.Genesis{
			Endpoints: measured.HA.Endpoints, Members: []string{pending.Member}, CAKey: pending.CAKey,
			OperatorKeys: string(operatorPEM) + string(second),
			Accepted:     []cdschain.Build{{Measurements: testutil.TAPinDocument(strings.Repeat("a1", 48), "schemaVersion: c8s-ta/v1"), Version: "v1.0.0"}},
		})
		e, err := cdschain.Sign(operator, cdschain.Body{Cluster: measured.ClusterID, Type: cdschain.TypeGenesis, Payload: payload})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	if err := replica.Start(taha.Handoff{Entries: []cdschain.Entry{genesis(podPEM)}}); !errors.Is(err, taha.ErrInvalid) {
		t.Fatalf("a genesis naming a Pod launch key as an operator key: %v", err)
	}
	if p, _ := replica.Pending(true); p == nil {
		t.Fatal("the refused genesis did not leave the replica pending")
	}
	if err := replica.Start(taha.Handoff{Entries: []cdschain.Entry{genesis(otherPEM)}}); err != nil {
		t.Fatalf("negative control, a genesis naming another key: %v", err)
	}
}

func TestPolicyInputCannotBeOverriddenByRuntimeFlag(t *testing.T) {
	cmd := NewCmd()
	cmd.SetArgs([]string{"--ha-input-configmap", "other-input"})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "unknown flag: --ha-input-configmap") {
		t.Fatalf("runtime policy input override: %v", err)
	}
}

// The serving check before signing runs under the request timeout: a check
// still running when it expires answers 504 and signs nothing.
func TestAttestServingCheckHasTheRequestTimeout(t *testing.T) {
	t.Parallel()
	stub := newStubAttestationApi(t, testLaunchDigest)
	h := newTestAttestHandler(t, stub.URL(), nil)
	h.RequestTimeout = time.Minute
	h.Serving = func(ctx context.Context) error {
		if _, ok := ctx.Deadline(); !ok {
			return errors.New("the serving check has no deadline")
		}
		return nil
	}
	csrPEM, _ := generateCSR(t)
	if w := postAttest(t, h, issueChallenge(t, h), csrPEM); w.Code != http.StatusOK {
		t.Fatalf("/attest = %d: %s", w.Code, w.Body)
	}
	h.RequestTimeout = 50 * time.Millisecond
	h.Serving = func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	}
	if w := postAttest(t, h, issueChallenge(t, h), csrPEM); w.Code != http.StatusGatewayTimeout {
		t.Fatalf("a serving check past the request timeout: /attest = %d, want 504: %s", w.Code, w.Body)
	}
}

// A replica serves its chain's route manifest, also when a resolve moved the
// chain back to a lower revision or to none.
func TestReplicaServesTheChainsRouteManifest(t *testing.T) {
	t.Parallel()
	store := inMemoryStore(t)
	for _, revision := range []int{2, 1, 0} {
		s := &cdschain.State{}
		if revision > 0 {
			s.Routes = &cdschain.Routes{Manifest: manifest(t, revision, ""), Token: "token-" + strconv.Itoa(revision)}
		}
		if err := serveRoutes(store, s); err != nil {
			t.Fatal(err)
		}
		got, err := store.LoadRoutes()
		switch {
		case revision == 0 && !errors.Is(err, allowlist.ErrNoRoutes):
			t.Fatalf("a chain without routes still serves %q (%v)", got.Manifest, err)
		case revision > 0 && (err != nil || !bytes.Equal(got.Manifest, s.Routes.Manifest) || got.Token != s.Routes.Token):
			t.Fatalf("revision %d: the store serves %q %q (%v)", revision, got.Manifest, got.Token, err)
		}
	}
}

// After a resolve moves the route manifest back, a routes entry must still
// go above the highest revision served: a router keeps the highest one it
// accepted and refuses anything at or below it.
func TestRoutesEntryGoesAboveTheRevisionRoutersHold(t *testing.T) {
	t.Parallel()
	store := inMemoryStore(t)
	mesh, err := issuer.NewMeshCA("lane", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, revision := range []int{5, 3} {
		if err := serveRoutes(store, &cdschain.State{Routes: &cdschain.Routes{Manifest: manifest(t, revision, ""), Token: "token"}}); err != nil {
			t.Fatal(err)
		}
	}
	operator := operatorKey(t)
	keys := []*ecdsa.PublicKey{&operator.PublicKey}
	entry := func(revision int) cdschain.Body {
		m := manifest(t, revision, "")
		return routesEntry(t, m, routeToken(t, operator, m))
	}
	if err := validateRoutes(entry(4), keys, mesh, store); !errors.Is(err, allowlist.ErrRevisionNotGreater) {
		t.Fatalf("a routes entry below the revision routers hold: %v", err)
	}
	if err := validateRoutes(entry(6), keys, mesh, store); err != nil {
		t.Fatalf("negative control: %v", err)
	}
}

// A routes entry's token must verify under the launch file's operator keys,
// as a router verifies the envelope the replica serves: a replica refuses one
// another key signed (a chain writer that is no launch key included), or that
// another manifest's bytes bind.
func TestRoutesEntryTokenVerifiesUnderTheOperatorKeys(t *testing.T) {
	store := inMemoryStore(t)
	mesh, err := issuer.NewMeshCA("lane", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	operator, other := operatorKey(t), operatorKey(t)
	keys := []*ecdsa.PublicKey{&operator.PublicKey}
	m, next := manifest(t, 1, ""), manifest(t, 2, "")
	for _, tc := range []struct {
		name  string
		token string
		ok    bool
	}{
		{"signed by an operator key", routeToken(t, operator, m), true},
		{"signed by a key that is no launch key", routeToken(t, other, m), false},
		{"binding another manifest", routeToken(t, operator, next), false},
		{"empty", "", false},
	} {
		err := validateRoutes(routesEntry(t, m, tc.token), keys, mesh, store)
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v, accepted want %v", tc.name, err, tc.ok)
		}
		validate := entryValidator(keys, nil, mesh, store)
		if gotErr := validate(routesEntry(t, m, tc.token)); (gotErr == nil) != tc.ok {
			t.Errorf("%s through the replica's Validate: %v, accepted want %v", tc.name, gotErr, tc.ok)
		}
	}
}

func operatorKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// routeToken is the write token PUT /routes would carry for manifest.
func routeToken(t *testing.T, key *ecdsa.PrivateKey, manifest []byte) string {
	t.Helper()
	signer, err := operatorauth.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := signer.Authorization(http.MethodPut, routes.Path, manifest)
	if err != nil {
		t.Fatal(err)
	}
	token, _ := strings.CutPrefix(auth, "Bearer ")
	return token
}

func routesEntry(t *testing.T, manifest []byte, token string) cdschain.Body {
	t.Helper()
	payload, err := json.Marshal(cdschain.Routes{Manifest: manifest, Token: token})
	if err != nil {
		t.Fatal(err)
	}
	return cdschain.Body{Cluster: "lane", Type: cdschain.TypeRoutes, Payload: payload}
}

// failingStore is a chain store whose head reads fail while down is set.
type failingStore struct {
	taha.Store
	down atomic.Bool
}

func (f *failingStore) GetHead(ctx context.Context) ([]byte, error) {
	if f.down.Load() {
		return nil, errors.New("connection refused")
	}
	return f.Store.GetHead(ctx)
}

// /readyz fails while the replica's store reads fail, as its gated reads do.
func TestReadyzFailsDuringAStoreOutage(t *testing.T) {
	t.Parallel()
	operator, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mesh, err := issuer.NewMeshCA("lane", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	st := &failingStore{Store: taha.NewMemory()}
	replica, err := taha.New(taha.Config{
		Cluster: "lane", Endpoints: []string{"a:1"},
		OperatorKeys: []*ecdsa.PublicKey{&operator.PublicKey},
		Gossip:       100 * time.Millisecond, PeerTimeout: 100 * time.Millisecond, StoreTimeout: time.Second,
		Mesh:      mesh,
		SelfCheck: func(context.Context, string) (bool, error) { return true, nil },
	}, st)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := replica.Pending(true)
	if err != nil {
		t.Fatal(err)
	}
	opPEM, _ := cdschain.PublicKeyPEM(&operator.PublicKey)
	genesis, _ := json.Marshal(cdschain.Genesis{
		Endpoints: []string{"a:1"}, Members: []string{pending.Member}, OperatorKeys: opPEM, CAKey: pending.CAKey,
		Accepted: []cdschain.Build{{Measurements: testutil.TAPinDocument(strings.Repeat("a1", 48), "schemaVersion: c8s-ta/v1"), Version: "v1.0.0"}},
	})
	entry, err := cdschain.Sign(operator, cdschain.Body{Cluster: "lane", Type: cdschain.TypeGenesis, Payload: genesis})
	if err != nil {
		t.Fatal(err)
	}
	if err := replica.Start(taha.Handoff{Entries: []cdschain.Entry{entry}}); err != nil {
		t.Fatal(err)
	}
	router := newRouter(dependencies{
		HA:               replica,
		AllowlistHandler: allowlist.Handler{Store: inMemoryStore(t)},
		ReadyFn:          func() bool { return true },
		MeshCA:           mesh,
		RateLimiter:      newTestRateLimiter(t),
		ChallengeLimiter: newTestRateLimiter(t),
		MaxRequestSize:   65536,
	})
	readyz := func() int {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		return w.Code
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go replica.Run(ctx)
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); !cond(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
		}
	}
	waitFor("the replica to be ready", func() bool { return readyz() == http.StatusOK })
	st.down.Store(true)
	waitFor("the store error", func() bool { return replica.Status().StoreError != "" })
	if code := readyz(); code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz = %d during a store outage, want 503", code)
	}
	st.down.Store(false)
	waitFor("the replica to be ready again", func() bool { return readyz() == http.StatusOK })
}

// A single replica's secrets routes are checked under the keys its HA
// requests are: the launch file's until it holds a chain.
func TestChainOperatorUsesTheReplicasKeys(t *testing.T) {
	t.Parallel()
	mesh, err := issuer.NewMeshCA("keys", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	replica, err := taha.New(taha.Config{Cluster: "lane", Endpoints: []string{"a:1"}, Mesh: mesh, OperatorKeys: []*ecdsa.PublicKey{&key.PublicKey}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []*ecdsa.PublicKey
	refused := errors.New("no")
	write, explain := &secrets.OperatorHandler{}, &secrets.ExplainHandler{}
	secretsFollowChain(replica, func(_ *http.Request, _ []byte, keys []*ecdsa.PublicKey) error { got = keys; return refused }, write, explain)
	for name, authorize := range map[string]func(*http.Request, []byte) error{"write": write.Authorize, "explain": explain.Authorize} {
		got = nil
		if err := authorize(httptest.NewRequest(http.MethodPut, "/secrets/app/key", nil), nil); !errors.Is(err, refused) {
			t.Fatalf("%s: authorize = %v, want the verifier's refusal", name, err)
		}
		if len(got) != 1 || !got[0].Equal(&key.PublicKey) {
			t.Fatalf("%s: checked under %d keys, want the launch key", name, len(got))
		}
	}
	secretsFollowChain(replica, nil, nil, nil) // secrets off: nothing to bind
}

// A pinned client reaches a replica through the real gate: the gate names the
// pin back when the replica's chain holds it, the genesis otherwise, and
// nothing before the replica holds a chain.
func TestPinnedClientThroughTheGate(t *testing.T) {
	t.Parallel()
	operator, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mesh, err := issuer.NewMeshCA("lane", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	replica, err := taha.New(taha.Config{
		Cluster: "lane", Endpoints: []string{"a:1"},
		OperatorKeys: []*ecdsa.PublicKey{&operator.PublicKey},
		Gossip:       100 * time.Millisecond, PeerTimeout: 100 * time.Millisecond, StoreTimeout: time.Second,
		Mesh:      mesh,
		SelfCheck: func(context.Context, string) (bool, error) { return true, nil },
	}, taha.NewMemory())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(haGate(replica)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {})))
	defer srv.Close()
	get := func(pin string) error {
		resp, err := cdspin.Client(srv.Client(), pin).Get(srv.URL + "/healthz")
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	other := "0:" + cdschain.Hash{9}.String()
	if err := get(other); !errors.Is(err, cdspin.ErrOtherGenesis) {
		t.Fatalf("a replica that holds no chain answered a pinned client: %v", err)
	}
	pending, err := replica.Pending(true)
	if err != nil {
		t.Fatal(err)
	}
	opPEM, _ := cdschain.PublicKeyPEM(&operator.PublicKey)
	genesis, _ := json.Marshal(cdschain.Genesis{
		Endpoints: []string{"a:1"}, Members: []string{pending.Member}, OperatorKeys: opPEM, CAKey: pending.CAKey,
		Accepted: []cdschain.Build{{Measurements: testutil.TAPinDocument(strings.Repeat("a1", 48), "schemaVersion: c8s-ta/v1"), Version: "v1.0.0"}},
	})
	entry, err := cdschain.Sign(operator, cdschain.Body{Cluster: "lane", Type: cdschain.TypeGenesis, Payload: genesis})
	if err != nil {
		t.Fatal(err)
	}
	if err := replica.Start(taha.Handoff{Entries: []cdschain.Entry{entry}}); err != nil {
		t.Fatal(err)
	}
	if err := get("0:" + entry.Hash().String()); err != nil {
		t.Fatalf("a pin the chain holds: %v", err)
	}
	if err := get(other); !errors.Is(err, cdspin.ErrOtherGenesis) {
		t.Fatalf("a pin the chain does not hold: %v", err)
	}
	if err := get(""); err != nil {
		t.Fatalf("an unpinned client: %v", err)
	}
}

// After the chain names other operator keys than the launch file, a single
// replica's secrets routes are checked under the chain's keys only.
func TestSecretsRoutesFollowAnOperatorKeyChange(t *testing.T) {
	t.Parallel()
	launch, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	next, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mesh, err := issuer.NewMeshCA("lane", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	replica, err := taha.New(taha.Config{
		Cluster: "lane", Endpoints: []string{"a:1"},
		OperatorKeys: []*ecdsa.PublicKey{&launch.PublicKey},
		Gossip:       100 * time.Millisecond, PeerTimeout: 100 * time.Millisecond, StoreTimeout: time.Second,
		Mesh:      mesh,
		SelfCheck: func(context.Context, string) (bool, error) { return true, nil },
	}, taha.NewMemory())
	if err != nil {
		t.Fatal(err)
	}
	pending, err := replica.Pending(true)
	if err != nil {
		t.Fatal(err)
	}
	launchPEM, _ := cdschain.PublicKeyPEM(&launch.PublicKey)
	nextPEM, _ := cdschain.PublicKeyPEM(&next.PublicKey)
	payload, _ := json.Marshal(cdschain.Genesis{
		Endpoints: []string{"a:1"}, Members: []string{pending.Member}, OperatorKeys: launchPEM, CAKey: pending.CAKey,
		Accepted: []cdschain.Build{{Measurements: testutil.TAPinDocument(strings.Repeat("a1", 48), "schemaVersion: c8s-ta/v1"), Version: "v1.0.0"}},
	})
	genesis, err := cdschain.Sign(launch, cdschain.Body{Cluster: "lane", Type: cdschain.TypeGenesis, Payload: payload})
	if err != nil {
		t.Fatal(err)
	}
	if err := replica.Start(taha.Handoff{Entries: []cdschain.Entry{genesis}}); err != nil {
		t.Fatal(err)
	}
	var got []*ecdsa.PublicKey
	write, explain := &secrets.OperatorHandler{}, &secrets.ExplainHandler{}
	secretsFollowChain(replica, func(_ *http.Request, _ []byte, keys []*ecdsa.PublicKey) error { got = keys; return nil }, write, explain)
	checkedUnder := func(want *ecdsa.PublicKey) {
		t.Helper()
		for name, authorize := range map[string]func(*http.Request, []byte) error{"write": write.Authorize, "explain": explain.Authorize} {
			got = nil
			if err := authorize(httptest.NewRequest(http.MethodPut, "/secrets/app/key", nil), nil); err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || !got[0].Equal(want) {
				t.Fatalf("%s: checked under %d keys, not the one the chain names", name, len(got))
			}
		}
	}
	checkedUnder(&launch.PublicKey)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go replica.Run(ctx)
	rotate, _ := json.Marshal(cdschain.OperatorKeys{Keys: nextPEM})
	entry, err := cdschain.Sign(launch, cdschain.Body{Cluster: "lane", Seq: 1, Prev: genesis.Hash(), Type: cdschain.TypeOperatorKeys, Payload: rotate})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, _, err := replica.Submit(context.Background(), entry)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the operator-keys entry was not written: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	checkedUnder(&next.PublicKey)
}
