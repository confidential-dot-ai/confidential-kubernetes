package routing

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/routes"
)

// poolCount returns the number of cached pools in the active generation.
func poolCount(t *Transports) int {
	n := 0
	t.gen.Load().pools.Range(func(_, _ any) bool {
		n++
		return true
	})
	return n
}

func TestWorkloadOnlyRetireKeepsAddressPoolsAndLeafExpiry(t *testing.T) {
	ca := newCA(t, "mesh")
	leaf1 := issueStampedLeaf(t, ca, "router", testDigest)
	leaf2 := issueStampedLeaf(t, ca, "router", digestOf(0x43))
	var current atomic.Pointer[tls.Certificate]
	current.Store(&leaf1)

	tr := NewTransports(TransportConfig{
		MeshIdentity: func() (MeshCredential, error) {
			return MeshCredential{Certificate: current.Load(), MeshCAs: []*x509.Certificate{ca.Cert}}, nil
		},
	})
	if err := tr.syncRouterDigest(); err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().Add(time.Hour)
	tr.presented(MeshCredential{Certificate: &tls.Certificate{Leaf: &x509.Certificate{NotAfter: expiry}}})

	workloadBackend := routes.Backend{Address: "10.0.0.1:8443", Workload: "web"}
	addrBackend := routes.Backend{Address: "10.0.0.2:8443", ServerName: "ext.example"}
	beforeWorkload := tr.For(workloadBackend)
	beforeAddr := tr.For(addrBackend)

	current.Store(&leaf2)
	if err := tr.syncRouterDigest(); err != nil {
		t.Fatal(err)
	}

	if tr.For(workloadBackend) == beforeWorkload {
		t.Fatal("workload pool survived router digest change")
	}
	if tr.For(addrBackend) != beforeAddr {
		t.Fatal("address pool was dropped on workload-only retirement")
	}
	gotExp := tr.gen.Load().leafExpiry.Load()
	if gotExp == nil || !gotExp.Equal(expiry) {
		t.Fatalf("leafExpiry after workload-only retire = %v, want %v", gotExp, expiry)
	}
}

func TestLeafExpiryBoundaries(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name        string
		expiry      *time.Time
		wantRetired bool
	}{
		{name: "unset", expiry: nil, wantRetired: false},
		{name: "future", expiry: ptrTime(now.Add(time.Hour)), wantRetired: false},
		{name: "far future year 9999", expiry: ptrTime(time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)), wantRetired: false},
		{name: "past", expiry: ptrTime(now.Add(-time.Second)), wantRetired: true},
		{name: "unix epoch zero", expiry: ptrTime(time.Unix(0, 0).UTC()), wantRetired: true},
		{name: "pre-1970", expiry: ptrTime(time.Date(1969, 1, 1, 0, 0, 0, 0, time.UTC)), wantRetired: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr := NewTransports(TransportConfig{})
			b := routes.Backend{Address: "10.0.0.1:8443", Workload: "web"}
			before := tr.For(b)
			oldGen := tr.gen.Load()
			if tc.expiry != nil {
				tr.presented(MeshCredential{Certificate: &tls.Certificate{Leaf: &x509.Certificate{NotAfter: *tc.expiry}}})
			}

			// Drive concurrent lookups across the expiry boundary and confirm
			// retired calls populate the new generation rather than leaking into oldGen.
			const callers = 8
			got := make([]*http.Transport, callers)
			var wg sync.WaitGroup
			start := make(chan struct{})
			for i := range callers {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					<-start
					got[i] = tr.For(b)
				}(i)
			}
			close(start)
			wg.Wait()

			if tc.wantRetired {
				if tr.gen.Load() == oldGen {
					t.Fatal("expired generation was not replaced")
				}
				for i, p := range got {
					if p == before {
						t.Fatalf("caller %d got retired pool", i)
					}
					if p != got[0] {
						t.Fatalf("caller %d got distinct pool after retirement", i)
					}
				}
				if got[0] != tr.For(b) {
					t.Fatal("new pool was not stored in active generation")
				}
				return
			}
			for i, p := range got {
				if p != before {
					t.Fatalf("caller %d retired non-expired pool", i)
				}
			}
		})
	}
}

func ptrTime(t time.Time) *time.Time { return &t }

func TestRetireChangedUnchangedPreservesGeneration(t *testing.T) {
	ca := newCA(t, "mesh")
	leaf := issueStampedLeaf(t, ca, "router", testDigest)
	cred := MeshCredential{Certificate: &leaf, MeshCAs: []*x509.Certificate{ca.Cert}}
	tr := NewTransports(TransportConfig{
		MeshIdentity: func() (MeshCredential, error) { return cred, nil },
	})
	if err := tr.syncRouterDigest(); err != nil {
		t.Fatal(err)
	}
	b := routes.Backend{Address: "10.0.0.1:8443", Workload: "web"}
	pool := tr.For(b)
	genBefore := tr.gen.Load()

	if err := tr.syncRouterDigest(); err != nil {
		t.Fatal(err)
	}
	if tr.gen.Load() != genBefore {
		t.Fatal("unchanged syncRouterDigest replaced generation")
	}
	if tr.For(b) != pool {
		t.Fatal("unchanged syncRouterDigest dropped pool")
	}
	if digest, known := tr.knownRouterDigest(); !known || digest != string(testDigest) {
		t.Fatalf("knownRouterDigest = (%x, %v), want (%x, true)", digest, known, testDigest)
	}
}

func TestTransportsConcurrentAccess(t *testing.T) {
	ca1 := newCA(t, "mesh-1")
	ca2 := newCA(t, "mesh-2")
	leaf1 := issueStampedLeaf(t, ca1, "router", testDigest)
	leaf2 := issueStampedLeaf(t, ca1, "router", digestOf(0x43))
	leaf3 := issueStampedLeaf(t, ca2, "router", digestOf(0x44))
	creds := []MeshCredential{
		{Certificate: &leaf1, MeshCAs: []*x509.Certificate{ca1.Cert}},
		{Certificate: &leaf2, MeshCAs: []*x509.Certificate{ca1.Cert}},
		{Certificate: &leaf3, MeshCAs: []*x509.Certificate{ca2.Cert}},
	}
	var idx atomic.Uint64
	tr := NewTransports(TransportConfig{
		MeshIdentity: func() (MeshCredential, error) {
			return creds[idx.Load()%uint64(len(creds))], nil
		},
	})
	backends := []routes.Backend{
		{Address: "10.0.0.1:8443", Workload: "web"},
		{Address: "10.0.0.2:8443", Workload: "api"},
		{Address: "10.0.0.3:8443", ServerName: "ext.example"},
	}
	manifest := &routes.Manifest{
		Hosts: map[string]routes.Host{
			"app.example": {Routes: []routes.Route{{Backend: backends[0]}, {Backend: backends[2]}}},
		},
	}

	var wg sync.WaitGroup
	start := make(chan struct{})
	for w := range 6 {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			<-start
			for i := range 80 {
				b := backends[(w+i)%len(backends)]
				_ = tr.For(b)
				d, _ := tr.knownRouterDigest()
				_, _ = tr.ForRouterDigest(b, d)
				if i%7 == 0 {
					idx.Add(1)
					_ = tr.syncRouterDigest()
				}
				if i%13 == 0 {
					_ = tr.dropMeshPools()
				}
				if i%11 == 0 {
					tr.Retain(manifest)
				}
				if i%17 == 0 {
					tr.presented(creds[i%len(creds)])
				}
			}
		}(w)
	}
	close(start)
	wg.Wait()
}

func BenchmarkTransportsForParallel(b *testing.B) {
	tr := NewTransports(TransportConfig{})
	tr.presented(MeshCredential{Certificate: &tls.Certificate{Leaf: &x509.Certificate{NotAfter: time.Now().Add(time.Hour)}}})
	backends := make([]routes.Backend, 32)
	for i := range backends {
		backends[i] = routes.Backend{Address: fmt.Sprintf("10.0.0.%d:8443", i+1), Workload: fmt.Sprintf("svc-%d", i)}
		tr.For(backends[i])
	}

	b.Run("spread", func(b *testing.B) {
		var worker atomic.Uint64
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			i := worker.Add(1) * 7
			for pb.Next() {
				_ = tr.For(backends[i&31])
				i++
			}
		})
	})

	b.Run("hot", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				_ = tr.For(backends[0])
			}
		})
	})
}

func BenchmarkForRouterDigestParallel(b *testing.B) {
	ca := newCA(b, "mesh")
	leaf := issueStampedLeaf(b, ca, "router", testDigest)
	cred := MeshCredential{Certificate: &leaf, MeshCAs: []*x509.Certificate{ca.Cert}}
	tr := NewTransports(TransportConfig{
		MeshIdentity: func() (MeshCredential, error) { return cred, nil },
	})
	if err := tr.syncRouterDigest(); err != nil {
		b.Fatal(err)
	}
	tr.presented(cred)
	digest := tr.RouterDigest()
	backends := make([]routes.Backend, 32)
	for i := range backends {
		backends[i] = routes.Backend{Address: fmt.Sprintf("10.0.0.%d:8443", i+1), Workload: fmt.Sprintf("svc-%d", i)}
		if _, ok := tr.ForRouterDigest(backends[i], digest); !ok {
			b.Fatal("warmup failed")
		}
	}

	b.Run("spread", func(b *testing.B) {
		var worker atomic.Uint64
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			i := worker.Add(1) * 7
			for pb.Next() {
				if _, ok := tr.ForRouterDigest(backends[i&31], digest); !ok {
					b.Error("pool rejected current digest")
					return
				}
				i++
			}
		})
	})

	b.Run("hot", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				if _, ok := tr.ForRouterDigest(backends[0], digest); !ok {
					b.Error("pool rejected current digest")
					return
				}
			}
		})
	})
}

func BenchmarkSyncRouterDigestUnchangedParallel(b *testing.B) {
	ca := newCA(b, "mesh")
	leaf := issueStampedLeaf(b, ca, "router", testDigest)
	cred := MeshCredential{Certificate: &leaf, MeshCAs: []*x509.Certificate{ca.Cert}}
	tr := NewTransports(TransportConfig{
		MeshIdentity: func() (MeshCredential, error) { return cred, nil },
	})
	if err := tr.syncRouterDigest(); err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if err := tr.syncRouterDigest(); err != nil {
				b.Error(err)
				return
			}
		}
	})
}
