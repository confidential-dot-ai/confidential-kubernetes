package taha

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.etcd.io/etcd/api/v3/v3rpc/rpctypes"
	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// TestStoreContract runs the store's contract on every backend; etcd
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
			checkHeadContract(t, st.GetHead, st.CASHead)
			checkHeadContract(t, st.GetPrivateHead, st.CASPrivateHead)
			if err := st.CASPrivateHead(ctx, []byte("c"), []byte("private")); err != nil {
				t.Fatal(err)
			}
			if head, _ := st.GetHead(ctx); string(head) != "c" {
				t.Fatalf("public head after a private write = %q", head)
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
			checkObjectContract(t, st)
		})
	}
}

// checkHeadContract runs one head's contract from absent to "c"; an empty head is present.
func checkHeadContract(t *testing.T, get func(context.Context) ([]byte, error), cas func(ctx context.Context, old, next []byte) error) {
	t.Helper()
	ctx := context.Background()
	if head, err := get(ctx); err != nil || head != nil {
		t.Fatalf("empty store head = %q, %v", head, err)
	}
	if err := cas(ctx, []byte("x"), []byte("a")); !errors.Is(err, ErrConflict) {
		t.Fatalf("CAS on an absent head from a value: %v", err)
	}
	if err := cas(ctx, []byte{}, []byte("a")); !errors.Is(err, ErrConflict) {
		t.Fatalf("CAS on an absent head from an empty head: %v", err)
	}
	if err := cas(ctx, nil, nil); err != nil {
		t.Fatal(err)
	}
	if head, err := get(ctx); err != nil || head == nil || len(head) != 0 {
		t.Fatalf("empty head = %q (nil: %v), %v", head, head == nil, err)
	}
	if err := cas(ctx, nil, []byte("a")); !errors.Is(err, ErrConflict) {
		t.Fatalf("create over a head: %v", err)
	}
	if err := cas(ctx, []byte{}, []byte("a")); err != nil {
		t.Fatal(err)
	}
	if err := cas(ctx, []byte("b"), []byte("c")); !errors.Is(err, ErrConflict) {
		t.Fatalf("CAS from another head: %v", err)
	}
	if err := cas(ctx, []byte("a"), []byte("c")); err != nil {
		t.Fatal(err)
	}
	if head, _ := get(ctx); string(head) != "c" {
		t.Fatalf("head = %q", head)
	}
}

// checkObjectContract stores one object twice; an entry under its digest is not the object.
func checkObjectContract(t *testing.T, st Store) {
	t.Helper()
	ctx := context.Background()
	body := []byte(`{"schema":"object"}`)
	want := cdschain.Hash(sha256.Sum256(body))
	if err := st.PutEntry(ctx, want, body); err != nil {
		t.Fatal(err)
	}
	if data, err := st.GetObject(ctx, want); err != nil || data != nil {
		t.Fatalf("absent object = %q, %v; want none beside the entry", data, err)
	}
	for _, empty := range [][]byte{nil, {}} {
		if _, err := st.PutObject(ctx, empty); err == nil {
			t.Fatal("an empty object was stored")
		}
	}
	if _, err := st.PutObject(ctx, bytes.Repeat([]byte{'b'}, cdschain.MaxEntryBytes+1)); !errors.Is(err, ErrEntryTooLarge) {
		t.Fatalf("object above MaxEntryBytes = %v, want %v", err, ErrEntryTooLarge)
	}
	for range 2 {
		if digest, err := st.PutObject(ctx, body); err != nil || digest != want {
			t.Fatalf("put (idempotent) = %s, %v; want the SHA-256 of the bytes", digest, err)
		}
	}
	if data, err := st.GetObject(ctx, want); err != nil || !bytes.Equal(data, body) {
		t.Fatalf("object = %q, %v", data, err)
	}
	// A store may hold less: etcd's default request limit is 1.5 MiB.
	atLimit := bytes.Repeat([]byte{'l'}, cdschain.MaxEntryBytes)
	if digest, err := st.PutObject(ctx, atLimit); err == nil {
		if data, err := st.GetObject(ctx, digest); err != nil || !bytes.Equal(data, atLimit) {
			t.Fatalf("object of MaxEntryBytes = %d bytes, %v", len(data), err)
		}
	} else if !errors.Is(err, ErrEntryTooLarge) {
		t.Fatalf("object of MaxEntryBytes = %v", err)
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
	if _, err := st.PutObject(ctx, maxCompressible); err != nil {
		t.Fatalf("compressible object at MaxEntryBytes: %v", err)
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
	if err := st.CASPrivateHead(ctx, nil, []byte{0xff}); err == nil {
		t.Fatal("a private head that is not UTF-8 was stored")
	}
	if head, err := st.GetHead(ctx); err != nil || head != nil {
		t.Fatalf("head after the refused write = %q, %v", head, err)
	}
	if head, err := st.GetPrivateHead(ctx); err != nil || head != nil {
		t.Fatalf("private head after the refused write = %q, %v", head, err)
	}
}

// Each head and each object is its own ConfigMap; the public head's
// ConfigMap holds the public head alone.
func TestKubeKeepsEachChainInItsOwnConfigMap(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	client := fake.NewClientset()
	st := &Kube{ConfigMaps: client.CoreV1().ConfigMaps("c8s-cds"), Cluster: "lane"}
	if err := st.CASHead(ctx, nil, []byte("public")); err != nil {
		t.Fatal(err)
	}
	if err := st.CASPrivateHead(ctx, nil, []byte("private")); err != nil {
		t.Fatal(err)
	}
	digest, err := st.PutObject(ctx, []byte(`{"schema":"object"}`))
	if err != nil {
		t.Fatal(err)
	}
	list, err := st.ConfigMaps.List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]corev1.ConfigMap{}
	for _, cm := range list.Items {
		got[cm.Name] = cm
	}
	public, private, object := got["cds-lane-head"], got["cds-lane-head-private"], got["cds-lane-obj-"+digest.String()]
	if len(got) != 3 || !maps.Equal(public.Data, map[string]string{"head": "public"}) || !maps.Equal(private.Data, map[string]string{"head": "private"}) {
		t.Fatalf("ConfigMaps = %v, want the public head, the private head and one object", slices.Sorted(maps.Keys(got)))
	}
	if object.Immutable == nil || !*object.Immutable || len(object.Data) != 0 || len(object.BinaryData[kubeEntryGzipKey]) == 0 {
		t.Fatal("the object ConfigMap is not one immutable gzipped value")
	}
}

// Clusters sharing a namespace keep their heads apart, whatever their names.
func TestKubeHeadsOfClustersInOneNamespaceStayApart(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	configMaps := fake.NewClientset().CoreV1().ConfigMaps("c8s-cds")
	lane := &Kube{ConfigMaps: configMaps, Cluster: "lane"}
	lanePrivate := &Kube{ConfigMaps: configMaps, Cluster: "lane-private"}
	for _, st := range []*Kube{lane, lanePrivate} {
		if err := st.CASHead(ctx, nil, []byte(st.Cluster+" public")); err != nil {
			t.Fatalf("%s public head: %v", st.Cluster, err)
		}
		if err := st.CASPrivateHead(ctx, nil, []byte(st.Cluster+" private")); err != nil {
			t.Fatalf("%s private head: %v", st.Cluster, err)
		}
	}
	for _, st := range []*Kube{lane, lanePrivate} {
		public, _ := st.GetHead(ctx)
		private, _ := st.GetPrivateHead(ctx)
		if string(public) != st.Cluster+" public" || string(private) != st.Cluster+" private" {
			t.Fatalf("%s heads = %q, %q", st.Cluster, public, private)
		}
	}
}

// The store is untrusted: an object whose bytes do not hash to the digest
// it is stored under is refused, and the refusal does not carry the bytes.
func TestKubeRefusesAnObjectThatIsNotItsDigest(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := &Kube{ConfigMaps: fake.NewClientset().CoreV1().ConfigMaps("c8s-cds"), Cluster: "lane"}
	named := cdschain.Hash(sha256.Sum256([]byte("named")))
	planted, err := CompressKubeEntry([]byte("planted-bytes"))
	if err != nil {
		t.Fatal(err)
	}
	immutable := true
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "cds-lane-obj-" + named.String()},
		BinaryData: map[string][]byte{kubeEntryGzipKey: planted},
		Immutable:  &immutable,
	}
	if _, err := st.ConfigMaps.Create(ctx, cm, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	data, err := st.GetObject(ctx, named)
	if !errors.Is(err, errObjectDigest) || data != nil || strings.Contains(err.Error(), "planted") {
		t.Fatalf("planted object = %d bytes, %v; want %v", len(data), err, errObjectDigest)
	}
}

// A read refuses stored bytes above MaxEntryBytes, even under their digest.
func TestMemoryRefusesAPlantedOversizedObject(t *testing.T) {
	t.Parallel()
	m := NewMemory()
	planted := bytes.Repeat([]byte{'b'}, cdschain.MaxEntryBytes+1)
	digest := cdschain.Hash(sha256.Sum256(planted))
	m.objects[digest] = planted
	if data, err := m.GetObject(context.Background(), digest); !errors.Is(err, errObjectDigest) || data != nil {
		t.Fatalf("planted object = %d bytes, %v; want %v", len(data), err, errObjectDigest)
	}
}

// Writers racing from one private head: exactly one swap wins. The fake
// clientset ignores resourceVersion, so only memory and etcd race.
func TestPrivateHeadSwapsRaceToOneWinner(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	stores := map[string]Store{"memory": NewMemory()}
	if url := os.Getenv("C8S_TEST_ETCD_URL"); url != "" {
		e, err := OpenEtcd(clientv3.Config{Endpoints: []string{url}, DialTimeout: 5 * time.Second}, "race-"+time.Now().Format("150405.000000"))
		if err != nil {
			t.Fatal(err)
		}
		stores["etcd"] = e
	}
	for name, st := range stores {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := st.CASPrivateHead(ctx, nil, []byte("0")); err != nil {
				t.Fatal(err)
			}
			var wins atomic.Int64
			var wg sync.WaitGroup
			for i := range 8 {
				wg.Go(func() {
					switch err := st.CASPrivateHead(ctx, []byte("0"), fmt.Appendf(nil, "%d", i+1)); {
					case err == nil:
						wins.Add(1)
					case !errors.Is(err, ErrConflict):
						t.Errorf("writer %d: %v", i, err)
					}
				})
			}
			wg.Wait()
			if wins.Load() != 1 {
				t.Fatalf("%d writers swapped the private head from one value, want 1", wins.Load())
			}
		})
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
	if err := etcdPutError("put", rpctypes.ErrGRPCRequestTooLarge); !errors.Is(err, ErrEntryTooLarge) {
		t.Fatalf("the server's refusal as gRPC returns it = %v, want %v", err, ErrEntryTooLarge)
	}
	if err := etcdPutError("put", rpctypes.ErrRequestTooLarge); !errors.Is(err, ErrEntryTooLarge) {
		t.Fatalf("the server's refusal as the client returns it = %v, want %v", err, ErrEntryTooLarge)
	}
	if err := etcdPutError("put", status.Error(codes.ResourceExhausted, "grpc: received message larger than max (2 vs. 1)")); !errors.Is(err, ErrEntryTooLarge) {
		t.Fatalf("the server's gRPC refusal of a message = %v, want %v", err, ErrEntryTooLarge)
	}
	for _, cause := range []error{context.DeadlineExceeded, rpctypes.ErrGRPCNoSpace, rpctypes.ErrGRPCRequestTooManyRequests} {
		if err := etcdPutError("put", cause); err == nil || errors.Is(err, ErrEntryTooLarge) {
			t.Fatalf("%v = %v, want a failure that is not %v", cause, err, ErrEntryTooLarge)
		}
	}
	if err := etcdPutError("put", nil); err != nil {
		t.Fatalf("a stored entry = %v", err)
	}
}
