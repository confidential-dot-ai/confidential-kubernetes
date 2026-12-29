package taha

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.etcd.io/etcd/api/v3/v3rpc/rpctypes"
	clientv3 "go.etcd.io/etcd/client/v3"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// TestStoreContract runs the four calls' contract on every backend; etcd
// runs against a real etcd at C8S_TEST_ETCD_URL.
func TestStoreContract(t *testing.T) {
	t.Parallel()
	stores := map[string]Store{
		"memory": NewMemory(),
		"kube":   &Kube{ConfigMaps: fake.NewClientset().CoreV1().ConfigMaps("c8s-cds"), Cluster: "lane"},
	}
	if url := os.Getenv("C8S_TEST_ETCD_URL"); url != "" {
		e, err := OpenEtcd(clientv3.Config{Endpoints: []string{url}, DialTimeout: 5 * time.Second}, "contract-"+strings.ToLower(time.Now().Format("150405.000000")))
		if err != nil {
			t.Fatal(err)
		}
		stores["etcd"] = e
	}
	ctx := context.Background()
	for name, st := range stores {
		t.Run(name, func(t *testing.T) {
			if head, err := st.GetHead(ctx); err != nil || head != nil {
				t.Fatalf("empty store head = %q, %v", head, err)
			}
			if err := st.CASHead(ctx, []byte("x"), []byte("a")); !errors.Is(err, ErrConflict) {
				t.Fatalf("CAS on an absent head from a value: %v", err)
			}
			if err := st.CASHead(ctx, nil, []byte("a")); err != nil {
				t.Fatal(err)
			}
			if err := st.CASHead(ctx, nil, []byte("b")); !errors.Is(err, ErrConflict) {
				t.Fatalf("create over a head: %v", err)
			}
			if err := st.CASHead(ctx, []byte("b"), []byte("c")); !errors.Is(err, ErrConflict) {
				t.Fatalf("CAS from another head: %v", err)
			}
			if err := st.CASHead(ctx, []byte("a"), []byte("c")); err != nil {
				t.Fatal(err)
			}
			if head, _ := st.GetHead(ctx); string(head) != "c" {
				t.Fatalf("head = %q", head)
			}
			h := cdschain.Hash{9}
			if data, err := st.GetEntry(ctx, h); err != nil || data != nil {
				t.Fatalf("absent entry = %q, %v", data, err)
			}
			for range 2 {
				if err := st.PutEntry(ctx, h, []byte("entry")); err != nil {
					t.Fatalf("put (idempotent): %v", err)
				}
			}
			// Two encodings of one signed body share a hash: the first stays.
			if err := st.PutEntry(ctx, h, []byte("other")); err != nil {
				t.Fatalf("put of other data under a stored hash: %v", err)
			}
			if data, _ := st.GetEntry(ctx, h); string(data) != "entry" {
				t.Fatalf("entry = %q, want the first data stored", data)
			}
		})
	}
}

func deterministicRandomBytes(size int) []byte {
	rng := rand.NewChaCha8([32]byte{1, 2, 3, 4})
	buf := make([]byte, size)
	_, _ = rng.Read(buf)
	return buf
}

// The Kubernetes store enforces uncompressed and compressed size bounds before
// contacting the API server, and requires UTF-8 head bytes.
func TestKubeRefusesWhatAConfigMapCannotHold(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	client := fake.NewClientset()
	st := &Kube{ConfigMaps: client.CoreV1().ConfigMaps("c8s-cds"), Cluster: "lane"}

	maxCompressible := make([]byte, cdschain.MaxEntryBytes)
	if err := st.PutEntry(ctx, cdschain.Hash{1}, maxCompressible); err != nil {
		t.Fatalf("compressible entry at MaxEntryBytes: %v", err)
	}
	client.ClearActions()

	if err := st.PutEntry(ctx, cdschain.Hash{2}, nil); err == nil {
		t.Fatal("empty entry was accepted")
	}
	if err := st.PutEntry(ctx, cdschain.Hash{3}, make([]byte, cdschain.MaxEntryBytes+1)); !errors.Is(err, ErrEntryTooLarge) {
		t.Fatalf("compressible entry above MaxEntryBytes = %v, want %v", err, ErrEntryTooLarge)
	}
	incompressible := deterministicRandomBytes(MaxKubeEntry)
	if err := st.PutEntry(ctx, cdschain.Hash{1}, incompressible); !errors.Is(err, ErrEntryTooLarge) {
		t.Fatalf("incompressible entry exceeding MaxKubeEntry gzipped = %v, want %v", err, ErrEntryTooLarge)
	}
	if actions := client.Actions(); len(actions) != 0 {
		t.Fatalf("refused writes contacted Kubernetes: %v", actions)
	}
	if err := st.CASHead(ctx, nil, []byte{0xff}); err == nil {
		t.Fatal("a head that is not UTF-8 was stored")
	}
	if head, err := st.GetHead(ctx); err != nil || head != nil {
		t.Fatalf("head after the refused write = %q, %v", head, err)
	}
}

// tooSmallStore holds no entry once armed.
type tooSmallStore struct {
	Store
	armed atomic.Bool
}

func (s *tooSmallStore) PutEntry(ctx context.Context, h cdschain.Hash, data []byte) error {
	if s.armed.Load() {
		return fmt.Errorf("%w: %d bytes", ErrEntryTooLarge, len(data))
	}
	return s.Store.PutEntry(ctx, h, data)
}

// An entry the store cannot hold is the writer's to change: the replica
// refuses it, and does not report a store to wait for.
func TestSubmitRefusesAnEntryTheStoreCannotHold(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	st := &tooSmallStore{Store: NewMemory()}
	s.node(0).setStore(st)
	s.waitFor("the store written forward", func() bool { raw, _ := st.GetHead(context.Background()); return raw != nil })
	if _, done, err := s.node(0).Submit(context.Background(), s.entry(s.node(0).State().Head, 1)); err != nil || !done {
		t.Fatalf("negative control: done=%v %v", done, err)
	}
	st.armed.Store(true)
	_, done, err := s.node(0).Submit(context.Background(), s.entry(s.node(0).State().Head, 2))
	if done || !errors.Is(err, ErrInvalid) || errors.Is(err, ErrUnavailable) {
		t.Fatalf("done=%v err=%v, want the entry refused as invalid", done, err)
	}
}

// Etcd refuses a request above its size limit whatever the retries; other
// failures of a put stay failures of the store.
func TestEtcdNamesARequestAboveTheServerLimit(t *testing.T) {
	t.Parallel()
	if err := etcdPutError(rpctypes.ErrGRPCRequestTooLarge); !errors.Is(err, ErrEntryTooLarge) {
		t.Fatalf("the server's refusal as gRPC returns it = %v, want %v", err, ErrEntryTooLarge)
	}
	if err := etcdPutError(rpctypes.ErrRequestTooLarge); !errors.Is(err, ErrEntryTooLarge) {
		t.Fatalf("the server's refusal as the client returns it = %v, want %v", err, ErrEntryTooLarge)
	}
	if err := etcdPutError(context.DeadlineExceeded); err == nil || errors.Is(err, ErrEntryTooLarge) {
		t.Fatalf("a timeout = %v, want a failure that is not %v", err, ErrEntryTooLarge)
	}
	if err := etcdPutError(nil); err != nil {
		t.Fatalf("a stored entry = %v", err)
	}
}
