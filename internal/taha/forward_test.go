package taha

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// refusingStore refuses every PutEntry after the first allow ones.
type refusingStore struct {
	Store
	allow, puts atomic.Int64
}

func (r *refusingStore) PutEntry(ctx context.Context, h cdschain.Hash, data []byte) error {
	if r.puts.Add(1) > r.allow.Load() {
		return errors.New("403: exceeded quota")
	}
	return r.Store.PutEntry(ctx, h, data)
}

func (s *set) chainOf(slot int) []cdschain.Entry {
	n := s.node(slot)
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]cdschain.Entry(nil), n.chain...)
}

// A re-seed of a Kubernetes store that still holds most entries creates
// only the missing ones and the head: admission charges every create, a
// refused one too, against any quota.
func TestKubeReseedCreatesOnlyMissingEntries(t *testing.T) {
	ctx := context.Background()
	s := newSet(t, 1)
	s.bootstrap()
	for range 4 {
		s.write(0)
	}
	client := fake.NewClientset()
	var creates atomic.Int64
	client.PrependReactor("create", "configmaps", func(k8stesting.Action) (bool, runtime.Object, error) {
		creates.Add(1)
		return false, nil, nil
	})
	kube := &Kube{ConfigMaps: client.CoreV1().ConfigMaps("c8s-cds"), Cluster: "lane"}
	chain := s.chainOf(0)
	for _, e := range chain[:len(chain)-2] {
		data, _ := e.Encode()
		if err := kube.PutEntry(ctx, e.Hash(), data); err != nil {
			t.Fatal(err)
		}
		if err := kube.PutEntry(ctx, e.Hash(), data); err != nil {
			t.Fatal(err)
		}
	}
	if got := creates.Load(); got != int64(len(chain)-2) {
		t.Fatalf("%d creates for %d entries, each put twice", got, len(chain)-2)
	}
	creates.Store(0)
	s.node(0).setStore(kube)
	want, _ := json.Marshal(s.node(0).State().Head)
	s.waitFor("the store written forward", func() bool { raw, _ := kube.GetHead(ctx); return bytes.Equal(raw, want) })
	if got := creates.Load(); got != 3 {
		t.Fatalf("%d creates, want the 2 missing entries and the head", got)
	}
}

// A store that refuses writes is written forward again only after a
// backoff, not on every read, and once it takes writes the replica catches
// it up.
func TestWriteForwardBacksOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSet(t, 1)
		s.bootstrap()
		s.write(0)
		st := &refusingStore{Store: NewMemory()}
		s.node(0).setStore(st)
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			_, _ = s.serves(0)
			time.Sleep(T / 10)
		}
		// Without a backoff: one attempt per gossip tick (T/2) and per read.
		if got := st.puts.Load(); got > 6 {
			t.Fatalf("%d puts refused in 2 s", got)
		}
		st.allow.Store(1 << 30)
		s.waitFor("the store written forward", func() bool { raw, _ := st.GetHead(context.Background()); return raw != nil })
	})
}

// A write-forward cut short keeps what it wrote: the store's head moves
// after every full batch, to an entry whose whole chain the store holds.
func TestForwardKeepsFullBatches(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	entries := make([]cdschain.Entry, 2*forwardBatch+forwardBatch/2)
	for i := range entries {
		entries[i] = cdschain.Entry{Body: []byte(strconv.Itoa(i))}
	}
	last := len(entries) - 1
	head := cdschain.Head{V: cdschain.Version, Cluster: "lane", Seq: uint64(last), Hash: entries[last].Hash()}
	st := &refusingStore{Store: NewMemory()}
	st.allow.Store(int64(last))
	if _, err := forward(ctx, st, nil, entries, head); err == nil {
		t.Fatal("negative control: a refused put went unnoticed")
	}
	raw, _ := st.GetHead(ctx)
	var got cdschain.Head
	if err := json.Unmarshal(raw, &got); err != nil || got.Seq != 2*forwardBatch-1 || got.Hash != entries[got.Seq].Hash() {
		t.Fatalf("store head %s after %d of %d puts, want seq %d", raw, last, len(entries), 2*forwardBatch-1)
	}
	st.allow.Store(1 << 30)
	if raw, err := forward(ctx, st, raw, entries[got.Seq+1:], head); err != nil {
		t.Fatalf("the rest: %v", err)
	} else if want, _ := json.Marshal(head); !bytes.Equal(raw, want) {
		t.Fatalf("store head %s, want %s", raw, want)
	}
}

func TestKubeMixedFormatWriteForwardAndCatchUp(t *testing.T) {
	ctx := context.Background()
	s := newSet(t, 3)
	s.bootstrap()
	genesisHead := s.node(0).State().Head
	s.fault(2, true, 0)
	s.mute(2, true)
	s.node(2).setStore(s.store.Clone())
	for range 4 {
		s.write(0)
	}
	if got := s.node(2).State().Head; got != genesisHead {
		t.Fatalf("isolated replica 2 advanced before kube catch-up: got %+v, want %+v", got, genesisHead)
	}
	chain := s.chainOf(0)
	client := fake.NewClientset()
	kube := &Kube{ConfigMaps: client.CoreV1().ConfigMaps("c8s-cds"), Cluster: "lane"}

	immutable := true
	prefix := len(chain) - 2
	for _, e := range chain[:prefix] {
		raw, _ := e.Encode()
		cm := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "cds-lane-e-" + e.Hash().String()},
			BinaryData: map[string][]byte{kubeEntryKey: raw},
			Immutable:  &immutable,
		}
		if _, err := kube.ConfigMaps.Create(ctx, cm, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	client.ClearActions()

	s.node(0).setStore(kube)
	wantHead, _ := json.Marshal(s.node(0).State().Head)
	s.waitFor("mixed kube store written forward", func() bool {
		raw, _ := kube.GetHead(ctx)
		return bytes.Equal(raw, wantHead)
	})
	for _, action := range client.Actions() {
		if action.GetVerb() == "update" || action.GetVerb() == "delete" {
			t.Fatalf("writeForward mutated existing ConfigMap: %v", action)
		}
	}
	for _, e := range chain[:prefix] {
		cm, err := kube.ConfigMaps.Get(ctx, "cds-lane-e-"+e.Hash().String(), metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := cm.BinaryData[kubeEntryKey]; !ok || len(cm.BinaryData) != 1 {
			t.Fatalf("legacy entry %s was rewritten: keys=%v", e.Hash(), cm.BinaryData)
		}
	}
	for _, e := range chain[prefix:] {
		cm, err := kube.ConfigMaps.Get(ctx, "cds-lane-e-"+e.Hash().String(), metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if cm.Immutable == nil || !*cm.Immutable || len(cm.BinaryData[kubeEntryGzipKey]) == 0 || len(cm.BinaryData) != 1 {
			t.Fatalf("tail entry %s was not written as entry.gz: %+v", e.Hash(), cm)
		}
	}

	s.node(2).setStore(kube)
	s.waitFor("replica 2 catches up across mixed chain", func() bool {
		return s.node(2).State().Head == s.node(0).State().Head
	})
}
