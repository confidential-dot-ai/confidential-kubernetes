//go:build !c8s_node

package taha

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/refvalues"
	"github.com/confidential-dot-ai/attestation-go/remote"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/cmdsutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/taconn"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/worker"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/taconfig"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil/certtest"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/operatorauth"
)

// nodeFixture is a one-replica chain whose accepted build pins a real Trust Authority
// configuration, and a worker document that pins that build and the genesis.
type nodeFixture struct {
	key      *ecdsa.PrivateKey
	chain    *verifiedChain
	state    *cdschain.State
	doc      worker.Document
	image    []byte
	launched remote.ImagePin
}

func newNodeFixture(t *testing.T) nodeFixture {
	t.Helper()
	return newNodeFixtureWithNodes(t, nil)
}

func newNodeFixtureWithNodes(t *testing.T, nodes []byte) nodeFixture {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := cdschain.PublicKeyPEM(&key.PublicKey)
	keys, err := operatorauth.ParseKeyBundle([]byte(pub))
	if err != nil {
		t.Fatal(err)
	}
	workloads, err := taconfig.MergeWorkloads([]byte(`{"schema":"c8s.allowlist/v1","workloads":{}}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	launched := remote.ImagePin{Name: "node", Digest: bytes.Repeat([]byte{0x11}, refvalues.DigestSize), Anchor: []byte(pub)}
	if nodes == nil {
		nodes = mustFormat(t, refvalues.ReferenceValues{Family: teetypes.FamilySNP, Images: []remote.ImagePin{launched}})
	}
	config, err := taconfig.Format(taconfig.Document{
		HA:        &taconfig.HA{Endpoints: []string{"a:1"}},
		ClusterID: "lane", OperatorKeys: keys, Workloads: workloads, Nodes: nodes,
		NodeCIDRs: []string{"192.168.0.0/16"}, LeafDNSNames: []string{"c8s.acme.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	pin := mustFormat(t, refvalues.ReferenceValues{Family: teetypes.FamilySNP, Images: []remote.ImagePin{
		{Name: "ta", Digest: bytes.Repeat([]byte{0x50}, refvalues.DigestSize), LaunchFile: config},
	}})
	payload, _ := json.Marshal(cdschain.Genesis{Endpoints: []string{"a:1"}, Members: []string{pub}, OperatorKeys: pub, CAKey: pub,
		Accepted: []cdschain.Build{{Measurements: string(pin), Version: "v1.0.0"}}})
	genesis, err := cdschain.Sign(key, cdschain.Body{Cluster: "lane", Type: cdschain.TypeGenesis, Payload: payload})
	if err != nil {
		t.Fatal(err)
	}
	state, err := cdschain.VerifyGenesis(genesis)
	if err != nil {
		t.Fatal(err)
	}
	return nodeFixture{
		key:   key,
		chain: &verifiedChain{Genesis: genesis, Hashes: []cdschain.Hash{genesis.Hash()}, state: state},
		state: state,
		doc: worker.Document{
			SchemaVersion: worker.SchemaVersion,
			TA:            cmdsutil.TA{Address: "ta.acme.example:8443", Measurements: string(pin), Chain: "0:" + genesis.Hash().String()},
			TLSSAN:        "c8s.acme.example",
			Kubernetes: worker.Kubernetes{
				APIServer:     "acme.k8s.example:443",
				CACertificate: string(certtest.NewCA(t, "kubernetes").PEM),
				PodCIDR:       "10.52.0.0/16",
				ServiceCIDR:   "10.53.0.0/16",
				ClusterDNS:    "10.53.0.10",
			},
		},
		image:    mustFormat(t, refvalues.ReferenceValues{Family: teetypes.FamilySNP, Images: []remote.ImagePin{{Name: "worker", Digest: bytes.Repeat([]byte{0x77}, refvalues.DigestSize)}}}),
		launched: launched,
	}
}

func mustFormat(t *testing.T, values refvalues.ReferenceValues) []byte {
	t.Helper()
	data, err := refvalues.Format(values)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func marshal(t *testing.T, doc worker.Document) []byte {
	t.Helper()
	data, err := yaml.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// A worker document that pins this chain and an accepted build is admitted
// onto the set the chain certifies (the launch file's before a nodes entry,
// the newest entry's after one), the worker image bound to its digest; the
// chain takes the result.
func TestAcceptNodeExtendsTheSetTheChainCertifies(t *testing.T) {
	t.Parallel()
	f := newNodeFixture(t)
	document := marshal(t, f.doc)
	a, err := admitOnChain(f.chain, f.state, document, f.image)
	if err != nil {
		t.Fatal(err)
	}
	set, err := refvalues.Parse(a.Nodes)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(document)
	if len(set.Images) != 2 || set.Images[0].Name != f.launched.Name || !bytes.Equal(set.Images[1].LaunchFileDigest, digest[:]) {
		t.Fatalf("admitted set = %+v, want the launch file's node and the worker bound to the document", set.Images)
	}
	if err := cdschain.CheckNodes(a.Nodes); err != nil {
		t.Fatal(err)
	}

	// After a nodes entry, a second document extends that entry's set.
	f.state.Nodes = string(a.Nodes)
	second := f.doc
	second.TLSSAN = "c8s.acme.example"
	second.Kubernetes.CACertificate = string(certtest.NewCA(t, "kubernetes").PEM)
	b, err := admitOnChain(f.chain, f.state, marshal(t, second), f.image)
	if err != nil {
		t.Fatal(err)
	}
	if set, _ := refvalues.Parse(b.Nodes); len(set.Images) != 3 {
		t.Fatalf("second admission = %d images, want the entry's two and one more", len(set.Images))
	}
}

// The command run again, as for a second group of workers with the same
// document, succeeds, asks nothing and writes nothing.
func TestAcceptNodeTwiceWritesOneEntry(t *testing.T) {
	f := newNodeFixture(t)
	replica := &racedReplica{entries: []cdschain.Entry{f.chain.Genesis}}
	srv := httptest.NewServer(replica)
	defer srv.Close()
	dir := t.TempDir()
	documentPath, imagePath := filepath.Join(dir, "worker.yaml"), filepath.Join(dir, "worker-image.json")
	if err := errors.Join(os.WriteFile(documentPath, marshal(t, f.doc), 0o600), os.WriteFile(imagePath, f.image, 0o600)); err != nil {
		t.Fatal(err)
	}
	o := &options{Options: taconn.Options{URL: srv.URL, Insecure: true, OperatorKey: writeOperatorKey(t, f.key), Timeout: 5 * time.Second}, stateDir: t.TempDir()}
	accept := func(answer string) (stdout, stderr string) {
		t.Helper()
		cmd := newAcceptNodeCmd(o)
		cmd.SetArgs([]string{"--worker-document", documentPath, "--worker-image", imagePath})
		var out, errOut strings.Builder
		cmd.SetIn(strings.NewReader(answer))
		cmd.SetOut(&out)
		cmd.SetErr(&errOut)
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		return out.String(), errOut.String()
	}
	accept("y\n")
	written := replica.head()
	stdout, stderr := accept("")
	if want := fmt.Sprintf("already certified at head 1 (%s): nothing written\n", written.Hash); stdout != want || stderr != "" {
		t.Errorf("the second run printed %q and %q, want %q and nothing to confirm", stdout, stderr, want)
	}
	if head := replica.head(); written.Seq != 1 || head != written {
		t.Errorf("the head went from %+v to %+v, want entry 1 and no other", written, head)
	}
}

// Each row must refuse.
func TestAcceptNodeRefusesADocumentForAnotherSet(t *testing.T) {
	t.Parallel()
	f := newNodeFixture(t)
	other := mustFormat(t, refvalues.ReferenceValues{Family: teetypes.FamilySNP, Images: []remote.ImagePin{
		{Name: "ta", Digest: bytes.Repeat([]byte{0x51}, refvalues.DigestSize), LaunchFile: f.state.Pins().Images[0].LaunchFile},
	}})
	for name, edit := range map[string]func(*worker.Document){
		"no chain pin":          func(d *worker.Document) { d.TA.Chain = "" },
		"another chain's entry": func(d *worker.Document) { d.TA.Chain = "0:" + strings.Repeat("ab", 32) },
		"an entry past the head": func(d *worker.Document) {
			d.TA.Chain = "1:" + f.chain.Hashes[0].String()
		},
		"a Trust Authority build the chain does not accept": func(d *worker.Document) { d.TA.Measurements = string(other) },
	} {
		doc := f.doc
		edit(&doc)
		if _, err := admitOnChain(f.chain, f.state, marshal(t, doc), f.image); err == nil {
			t.Errorf("%s: admitted", name)
		}
	}
	if _, err := admitOnChain(f.chain, f.state, marshal(t, f.doc), f.image); err != nil {
		t.Fatalf("negative control: %v", err)
	}
}

func TestAcceptFirstNodeFromEmptyLaunchSet(t *testing.T) {
	t.Parallel()
	empty, err := refvalues.Render(refvalues.ReferenceValues{Family: teetypes.FamilySNP})
	if err != nil {
		t.Fatal(err)
	}
	f := newNodeFixtureWithNodes(t, empty)
	document := marshal(t, f.doc)
	a, err := admitOnChain(f.chain, f.state, document, f.image)
	if err != nil {
		t.Fatal(err)
	}
	set, err := refvalues.Parse(a.Nodes)
	digest := sha256.Sum256(document)
	if err != nil || len(set.Images) != 1 || !bytes.Equal(set.Images[0].LaunchFileDigest, digest[:]) {
		t.Fatalf("first admission = %+v, %v", set, err)
	}
	apply := func(nodes []byte) (*cdschain.State, error) {
		payload, err := json.Marshal(cdschain.Nodes{Nodes: string(nodes)})
		if err != nil {
			t.Fatal(err)
		}
		entry, err := cdschain.Sign(f.key, cdschain.Body{
			Cluster: f.state.Cluster,
			Seq:     1,
			Prev:    f.state.Head.Hash,
			Type:    cdschain.TypeNodes,
			Payload: payload,
		})
		if err != nil {
			t.Fatal(err)
		}
		return f.state.Apply(entry)
	}
	if _, err := apply(empty); err == nil {
		t.Fatal("chain accepted a signed empty nodes entry")
	}
	if next, err := apply(a.Nodes); err != nil || next.Nodes != string(a.Nodes) {
		t.Fatalf("chain refused first signed admission: %v", err)
	}
}
