package nriimagepolicy

import (
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/confidential-dot-ai/attestation-go/remote/mockapi"
	"github.com/confidential-dot-ai/attestation-go/runtimemeasure"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/attestclient"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdspin"
)

// A pod CVM's secrets client holds Trust Authority to the launch pins until the node has
// followed the replica set's chain, then to the builds the chain accepts:
// after the floor is raised past the launch build it reaches the new build
// and refuses the old.
func TestPodSecretsClientFollowsTheChainPins(t *testing.T) {
	t.Parallel()
	as := mockapi.New(t)
	measA, measB := strings.Repeat("a1", 48), strings.Repeat("b2", 48)
	pinsDoc := func(meas string) []byte {
		return []byte(`{"schema_version":"2","tee":"sev-snp","measurements":[{"name":"ta-` + strconv.Itoa(len(meas)) + `","measurement":"` + meas + `","launch_file":"schemaVersion: c8s-ta/v1"}]}`)
	}
	dir := t.TempDir()
	launch, followed := filepath.Join(dir, "launch.json"), filepath.Join(dir, "chain.json")
	for path, doc := range map[string][]byte{launch: pinsDoc(measA), followed: pinsDoc(measB)} {
		if err := os.WriteFile(path, doc, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	serverTLS, _, err := armtls.NewServerTLSConfig(&armtls.ServerConfig{
		Platform: "sev-snp", CertTTL: time.Hour,
		AttestFunc: attestclient.MakeSNPARMTLSAttestFunc(attestclient.NewClient(""), as.URL()),
	})
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS)
	if err != nil {
		t.Fatal(err)
	}
	var namesChain atomic.Bool
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if namesChain.Load() {
			w.Header().Set(cdspin.Header, r.Header.Get(cdspin.Header))
		}
	}), ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(l) }()
	defer srv.Close()

	chain := &chainPins{path: followed}
	client, err := taHTTPClientWithLeaf(pullConfig{TAMeasurementsConfig: launch, AttestationApiURL: as.URL(), Timeout: 5 * time.Second}, testClusterDNS, chain, nil)
	if err != nil {
		t.Fatal(err)
	}
	reaches := func(meas string) bool {
		verdict := mockapi.PassingVerdict(meas)
		binding := runtimemeasure.HostData([]byte("schemaVersion: c8s-ta/v1"))
		verdict.Claims.InitData = binding[:]
		as.SetVerdict(verdict)
		client.CloseIdleConnections()
		resp, err := client.Get("https://" + l.Addr().String() + "/")
		if err == nil {
			resp.Body.Close()
		}
		return err == nil
	}
	if !reaches(measA) || reaches(measB) {
		t.Fatal("before the chain is followed, the client must reach the launch build and no other")
	}
	chain.known = testState(t)
	if !reaches(measB) {
		t.Fatal("after the chain is followed, the client does not reach the build it accepts")
	}
	if reaches(measA) {
		t.Fatal("after the chain is followed, the client still reaches the evicted launch build")
	}

	// A client that pins a chain takes no answer that does not name it.
	pinned, err := taHTTPClientWithLeaf(pullConfig{TAMeasurementsConfig: launch, AttestationApiURL: as.URL(), Timeout: 5 * time.Second, CDSChain: "0:" + strings.Repeat("ab", 32)}, testClusterDNS, chain, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reaches(measB) {
		t.Fatal("the accepted build is not reachable")
	}
	if _, err := pinned.Get("https://" + l.Addr().String() + "/"); !errors.Is(err, cdspin.ErrOtherGenesis) {
		t.Fatalf("an answer naming no chain: %v, want ErrOtherGenesis", err)
	}
	namesChain.Store(true)
	resp, err := pinned.Get("https://" + l.Addr().String() + "/")
	if err != nil {
		t.Fatalf("an answer naming the pinned chain: %v", err)
	}
	resp.Body.Close()
}

// A connection the pod secrets client made under the launch pins carries no
// request once the chain it followed accepts other builds.
func TestPodSecretsClientLeavesAConnectionOfARetiredBuild(t *testing.T) {
	t.Parallel()
	as := mockapi.New(t)
	measA, measB := strings.Repeat("a1", 48), strings.Repeat("b2", 48)
	pinsDoc := func(meas string) []byte {
		return []byte(`{"schema_version":"2","tee":"sev-snp","measurements":[{"name":"ta","measurement":"` + meas + `","launch_file":"schemaVersion: c8s-ta/v1"}]}`)
	}
	dir := t.TempDir()
	launch, followed := filepath.Join(dir, "launch.json"), filepath.Join(dir, "chain.json")
	for path, doc := range map[string][]byte{launch: pinsDoc(measA), followed: pinsDoc(measB)} {
		if err := os.WriteFile(path, doc, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	serverTLS, _, err := armtls.NewServerTLSConfig(&armtls.ServerConfig{
		Platform: "sev-snp", CertTTL: time.Hour,
		AttestFunc: attestclient.MakeSNPARMTLSAttestFunc(attestclient.NewClient(""), as.URL()),
	})
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(l) }()
	defer srv.Close()

	verdict := mockapi.PassingVerdict(measA)
	binding := runtimemeasure.HostData([]byte("schemaVersion: c8s-ta/v1"))
	verdict.Claims.InitData = binding[:]
	as.SetVerdict(verdict)

	chain := &chainPins{path: followed}
	client, err := taHTTPClientWithLeaf(pullConfig{TAMeasurementsConfig: launch, AttestationApiURL: as.URL(), Timeout: 5 * time.Second}, testClusterDNS, chain, nil)
	if err != nil {
		t.Fatal(err)
	}
	get := func() error {
		resp, err := client.Get("https://" + l.Addr().String() + "/")
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		return err
	}
	if err := get(); err != nil {
		t.Fatalf("the launch build under the launch pins: %v", err)
	}
	chain.known = testState(t)
	if err := get(); err == nil {
		t.Fatal("a request ran on the connection made to a build the chain no longer accepts")
	}
}
