package taha

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	goruntime "runtime"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	corev1client "k8s.io/client-go/kubernetes/typed/core/v1"
	ktesting "k8s.io/client-go/testing"

	pkgallowlist "github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

func inputStore(t *testing.T, s *set) (*Kube, *fake.Clientset) {
	t.Helper()
	client := fake.NewClientset()
	store := &Kube{ConfigMaps: client.CoreV1().ConfigMaps("c8s-cds"), Cluster: "lane"}
	for _, e := range s.chainOf(0) {
		raw, _ := e.Encode()
		if err := store.PutEntry(context.Background(), e.Hash(), raw); err != nil {
			t.Fatal(err)
		}
	}
	head, _ := json.Marshal(s.node(0).State().Head)
	if err := store.CASHead(context.Background(), nil, head); err != nil {
		t.Fatal(err)
	}
	s.node(0).setStore(store)
	return store, client
}

func setInput(t *testing.T, store *Kube, raw []byte) {
	t.Helper()
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "policy-input"},
		BinaryData: map[string][]byte{"entry": raw},
	}
	if _, err := store.ConfigMaps.Create(context.Background(), cm, metav1.CreateOptions{}); err != nil {
		if _, err := store.ConfigMaps.Update(context.Background(), cm, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestInputPolicyAndHistoricalRetry(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	store, client := inputStore(t, s)
	p := inputPoller{name: "policy-input"}
	e, policy := s.policyEntry(s.node(0).State().Head, "app")
	raw, _ := e.Encode()
	// The limit covers the entire encoded file, including JSON whitespace.
	raw = append(raw, bytes.Repeat([]byte{' '}, MaxKubeEntry-len(raw))...)
	setInput(t, store, raw)
	client.ClearActions()
	for range 3 {
		if got, retry := p.poll(context.Background(), s.node(0).Replica); got.outcome != "confirmed" || retry {
			t.Fatalf("poll = %+v, retry=%v", got, retry)
		}
	}
	if state := s.node(0).State(); state.Head.Seq != 1 || !bytes.Equal(state.Policy, policy) {
		t.Fatalf("policy was not applied once: %+v", state.Head)
	}
	later, _ := s.policyEntry(s.node(0).State().Head, "new")
	if _, done, err := s.node(0).Submit(context.Background(), later); err != nil || !done {
		t.Fatalf("later write: %v, done=%v", err, done)
	}
	// A new poller models a consumer restart; old input must not reactivate policy.
	p = inputPoller{name: "policy-input"}
	if got, _ := p.poll(context.Background(), s.node(0).Replica); got.outcome != "confirmed" || s.node(0).State().Head.Hash != later.Hash() {
		t.Fatalf("historical retry: %+v", got)
	}
	// PrependReactor does not lock against the replica's background store reads.
	client.Lock()
	client.PrependReactor("get", "configmaps", func(a ktesting.Action) (bool, runtime.Object, error) {
		if a.(ktesting.GetAction).GetName() == "cds-lane-head" {
			return true, nil, errors.New("a cached result must not submit again")
		}
		return false, nil, nil
	})
	client.Unlock()
	if got, retry := p.poll(context.Background(), s.node(0).Replica); got.outcome != "confirmed" || retry {
		t.Fatalf("confirmed input was resubmitted: %+v", got)
	}
	for _, action := range client.Actions() {
		if a, ok := action.(interface{ GetName() string }); ok && a.GetName() == "policy-input" && action.GetVerb() != "get" {
			t.Fatalf("consumer modified its input: %v", action)
		}
		if a, ok := action.(interface{ GetObject() runtime.Object }); ok && a.GetObject().(*corev1.ConfigMap).Name == "policy-input" {
			t.Fatalf("consumer wrote its input: %v", action)
		}
		if action.GetVerb() == "list" || action.GetVerb() == "watch" {
			t.Fatalf("unexpected broad input access: %v", action)
		}
	}
}

func TestInputRefusesInvalidArtifacts(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	store, _ := inputStore(t, s)
	head := s.node(0).State().Head
	e, _ := s.policyEntry(head, "app")
	raw, _ := e.Encode()
	badSig := e
	badSig.Sig = "bad"
	bad, _ := badSig.Encode()
	body, _ := e.Decode()
	body.Cluster = "other"
	foreign, _ := s.sign(body).Encode()
	genesis, _ := s.genesis.Encode()
	keys, _ := s.entry(head, 0).Encode()
	for name, data := range map[string][]byte{
		"signature": bad,
		"cluster":   foreign,
		"genesis":   genesis,
		"keys":      keys,
		"trailing":  append(bytes.Clone(raw), []byte(` {}`)...),
		"unknown":   append([]byte(`{"unknown":1,`), raw[1:]...),
		"duplicate": append([]byte(`{"sig":"other",`), raw[1:]...),
		"oversize":  bytes.Repeat([]byte{' '}, MaxKubeEntry+1),
	} {
		t.Run(name, func(t *testing.T) {
			setInput(t, store, data)
			p := inputPoller{name: "policy-input"}
			if got, retry := p.poll(context.Background(), s.node(0).Replica); got.outcome != "invalid" || retry {
				t.Fatalf("poll = %+v, retry=%v", got, retry)
			}
			if s.node(0).State().Head != head {
				t.Fatal("invalid input changed accepted state")
			}
		})
	}
	setInput(t, store, raw)
	cm, _ := store.ConfigMaps.Get(context.Background(), "policy-input", metav1.GetOptions{})
	cm.Data = map[string]string{"entry": string(raw)}
	if _, err := store.ConfigMaps.Update(context.Background(), cm, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	p := inputPoller{name: "policy-input"}
	if got, _ := p.poll(context.Background(), s.node(0).Replica); got.reason != "input_shape_or_size" {
		t.Fatalf("accepted ambiguous input: %+v", got)
	}
}

func TestInputRetriesLagAndUsesReplacementStore(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	store, _ := inputStore(t, s)
	first, _ := s.policyEntry(s.node(0).State().Head, "first")
	b, _ := first.Decode()
	second, _ := s.policyEntry(cdschain.Head{V: b.V, Cluster: b.Cluster, Seq: b.Seq, Hash: first.Hash()}, "second")
	raw, _ := second.Encode()
	setInput(t, store, raw)
	p := inputPoller{name: "policy-input"}
	if got, retry := p.poll(context.Background(), s.node(0).Replica); got.outcome != "unconfirmed" || !retry {
		t.Fatalf("lag was terminal: %+v, retry=%v", got, retry)
	}
	if _, _, err := s.node(0).Submit(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	if got, retry := p.poll(context.Background(), s.node(0).Replica); got.outcome != "confirmed" || retry {
		t.Fatalf("unchanged input did not recover: %+v, retry=%v", got, retry)
	}
	// Credential replacement swaps the Kube client; the next poll must use it.
	replacement, _ := inputStore(t, s)
	third := s.routes(s.node(0).State().Head, 1)
	raw, _ = third.Encode()
	setInput(t, replacement, raw)
	if got, _ := p.poll(context.Background(), s.node(0).Replica); got.outcome != "confirmed" || s.node(0).State().Head.Hash != third.Hash() {
		t.Fatalf("replacement store was ignored: %+v", got)
	}
}

type unavailableInput struct {
	corev1client.ConfigMapInterface
	polled chan struct{}
}

func (c unavailableInput) Get(_ context.Context, name string, _ metav1.GetOptions) (*corev1.ConfigMap, error) {
	if name == "policy-input" {
		select {
		case c.polled <- struct{}{}:
		default:
		}
	}
	return nil, context.DeadlineExceeded
}

func TestInputWaitsForServingAndCancels(t *testing.T) {
	s := newSet(t, 1)
	p := inputPoller{name: "policy-input"}
	if got, retry := p.poll(context.Background(), s.node(0).Replica); got.reason != "replica_not_serving" || !retry {
		t.Fatalf("pending replica consumed input: %+v", got)
	}
	s.bootstrap()
	polled := make(chan struct{}, 1)
	s.node(0).setStore(&Kube{ConfigMaps: unavailableInput{polled: polled}, Cluster: "lane"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { s.node(0).consumeInput(ctx, "policy-input"); close(done) }()
	<-polled
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("input backoff ignored cancellation")
	}
}

func TestInputConfiguration(t *testing.T) {
	t.Parallel()
	cfg := Config{Cluster: "lane", InputConfigMap: "policy-input", StoreTimeout: time.Second}
	if err := validateInput(cfg, nil); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Bad_Name", "cds-lane-head", "cds-lane-e-" + strings.Repeat("a", 64)} {
		bad := cfg
		bad.InputConfigMap = name
		if err := validateInput(bad, nil); err == nil {
			t.Errorf("accepted input name %q", name)
		}
	}
	if err := validateInput(cfg, NewMemory()); err == nil {
		t.Fatal("accepted non-Kubernetes store")
	}
	cfg.StoreTimeout = 0
	if err := validateInput(cfg, nil); err == nil {
		t.Fatal("accepted unbounded input calls")
	}
}

func TestInputRetriesUncertainCommit(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	store, client := inputStore(t, s)
	e, _ := s.policyEntry(s.node(0).State().Head, "app")
	raw, _ := e.Encode()
	setInput(t, store, raw)
	client.Lock()
	client.PrependReactor("update", "configmaps", func(a ktesting.Action) (bool, runtime.Object, error) {
		obj := a.(ktesting.UpdateAction).GetObject()
		if err := client.Tracker().Update(corev1.SchemeGroupVersion.WithResource("configmaps"), obj, "c8s-cds"); err != nil {
			return true, nil, err
		}
		return true, nil, errors.New("lost write response")
	})
	client.Unlock()
	p := inputPoller{name: "policy-input"}
	if got, retry := p.poll(context.Background(), s.node(0).Replica); got.outcome != "unconfirmed" || !retry {
		t.Fatalf("uncertain commit cached: %+v, retry=%v", got, retry)
	}
	if got, retry := p.poll(context.Background(), s.node(0).Replica); got.outcome != "confirmed" || retry {
		t.Fatalf("unchanged artifact did not confirm: %+v, retry=%v", got, retry)
	}
	if s.node(0).State().Head.Seq != 1 {
		t.Fatal("retry appended the entry twice")
	}
}

func TestInputCacheUsesPreSubmissionHead(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	store, _ := inputStore(t, s)
	head := s.node(0).State().Head
	e, _ := s.policyEntry(head, "app")
	raw, _ := e.Encode()
	setInput(t, store, raw)
	p := inputPoller{name: "policy-input"}
	if got, _ := p.poll(context.Background(), s.node(0).Replica); got.outcome != "confirmed" || p.last.head != head {
		t.Fatalf("result cached under a later head: %+v", got)
	}
	if got, _ := p.poll(context.Background(), s.node(0).Replica); got.outcome != "confirmed" || p.last.head != s.node(0).State().Head {
		t.Fatalf("cache did not reach the current head: %+v", got)
	}
	// Same body, different signature has the same entry hash, but is a conflict.
	body, _ := e.Decode()
	raw, _ = s.sign(body).Encode()
	setInput(t, store, raw)
	if got, _ := p.poll(context.Background(), s.node(0).Replica); got.outcome != "conflicting" {
		t.Fatalf("new signature bypassed validation: %+v", got)
	}
}

// A policy input behind a store head this replica refuses waits: the
// unchanged artifact is applied once the store's head is one the replica holds.
func TestInputRetriesBehindARefusedStoreHead(t *testing.T) {
	s := newSet(t, 1)
	forbidden := newKey(t)
	s.node(0).cfg.Writers = refusing(forbidden)
	s.bootstrap()
	store, _ := inputStore(t, s)
	// No rounds: a background read of the refused head, adopted after the
	// input lands at its seq, would be a fork.
	s.node(0).cancel()
	time.Sleep(T)
	ctx := context.Background()
	head := s.node(0).State().Head
	e, _ := s.policyEntry(head, "app")
	raw, _ := e.Encode()
	setInput(t, store, raw)
	// A writer no replica checked puts a refused operator-keys entry at the head.
	badPEM, _ := cdschain.PublicKeyPEM(&forbidden.PublicKey)
	refused := operatorKeys(t, s.operator, head.Hash, head.Seq+1, s.opPEM+badPEM)
	data, _ := refused.Encode()
	held, _ := store.GetHead(ctx)
	moved, _ := json.Marshal(cdschain.Head{V: head.V, Cluster: head.Cluster, Seq: head.Seq + 1, Hash: refused.Hash()})
	if err := errors.Join(store.PutEntry(ctx, refused.Hash(), data), store.CASHead(ctx, held, moved)); err != nil {
		t.Fatal(err)
	}
	p := inputPoller{name: "policy-input"}
	if got, retry := p.poll(ctx, s.node(0).Replica); got.outcome != "unconfirmed" || !retry {
		t.Fatalf("the refused store head rejected the input: %+v, retry=%v", got, retry)
	}
	if moved, _ = store.GetHead(ctx); store.CASHead(ctx, moved, held) != nil {
		t.Fatal("the store head did not move back")
	}
	if got, retry := p.poll(ctx, s.node(0).Replica); got.outcome != "confirmed" || retry {
		t.Fatalf("the unchanged input did not recover: %+v, retry=%v", got, retry)
	}
}

func TestInputConfirmationOutlivesInputReadDeadline(t *testing.T) {
	t.Parallel()
	// A poll waits unless a peer answered within the gossip interval, and each
	// peer answers 40ms late: a long interval keeps a slow machine serving.
	s := newSetWith(t, 3, 10*time.Millisecond, 10*T)
	s.bootstrap()
	store, _ := inputStore(t, s)
	for _, n := range s.nodes[1:] {
		n.setStore(store)
	}
	s.fault(1, false, 40*time.Millisecond)
	s.fault(2, false, 40*time.Millisecond)
	n := s.node(0)
	e, _ := s.policyEntry(n.State().Head, "app")
	raw, _ := e.Encode()
	setInput(t, store, raw)
	for range 2 {
		p := inputPoller{name: "policy-input"}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		got, retry := p.poll(ctx, n.Replica)
		cancel()
		if got.outcome != "confirmed" || retry || n.State().Head.Hash != e.Hash() {
			t.Fatalf("confirmation used the input read deadline: %+v, retry=%v", got, retry)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p := inputPoller{name: "policy-input"}
	if got, _ := p.poll(ctx, n.Replica); got.outcome == "confirmed" {
		t.Fatal("cancelled polling reported confirmation")
	}
}

func setInputConfigMap(t *testing.T, store *Kube, cm *corev1.ConfigMap) {
	t.Helper()
	cm.Name = "policy-input"
	if _, err := store.ConfigMaps.Create(context.Background(), cm, metav1.CreateOptions{}); err != nil {
		if _, err := store.ConfigMaps.Update(context.Background(), cm, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestInputCompressedConfigMapAndDedup(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	store, client := inputStore(t, s)
	s.node(0).cancel()
	time.Sleep(T)
	ctx := context.Background()

	doc, err := pkgallowlist.ParseJSON([]byte(`{"schema":"c8s.allowlist/v1","workloads":{"app":{"label":"ghcr.io/x/app:v1","containers":[{"digest":"sha256:` + strings.Repeat("ab", 32) + `","command":{"policy":"exact","argv":["/app","` + strings.Repeat("w", 850000) + `"]},"args":{"policy":"any"}}]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	policy, err := doc.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(cdschain.Policy{Allowlist: policy})
	head := s.node(0).State().Head
	e := s.sign(cdschain.Body{Cluster: "lane", Seq: head.Seq + 1, Prev: head.Hash, Type: cdschain.TypePolicy, Payload: payload})
	rawCompact, _ := e.Encode()
	rawPadded := append(append([]byte(" \n"), rawCompact...), '\n')
	if len(rawPadded) <= MaxKubeEntry || len(rawPadded) > cdschain.MaxEntryBytes {
		t.Fatalf("padded entry len = %d, want (%d, %d]", len(rawPadded), MaxKubeEntry, cdschain.MaxEntryBytes)
	}
	gz, err := CompressKubeEntry(rawPadded)
	if err != nil {
		t.Fatal(err)
	}
	setInputConfigMap(t, store, &corev1.ConfigMap{BinaryData: map[string][]byte{kubeEntryGzipKey: gz}})
	p := inputPoller{name: "policy-input"}
	got, retry := p.poll(ctx, s.node(0).Replica)
	if got.outcome != "confirmed" || retry || got.encoding != kubeEntryGzipKey || got.digest != sha256.Sum256(rawPadded) {
		t.Fatalf("compressed poll 1 = %+v, retry=%v", got, retry)
	}
	if !bytes.Equal(s.node(0).State().Policy, policy) {
		t.Fatal("large compressed policy was not applied")
	}

	headHits := 0
	client.PrependReactor("get", "configmaps", func(a ktesting.Action) (bool, runtime.Object, error) {
		if a.(ktesting.GetAction).GetName() == "cds-lane-head" {
			headHits++
		}
		return false, nil, nil
	})
	// Poll 1 cached under pre-Submit head 0; poll 2 confirms under head 1 and caches it.
	if got, retry := p.poll(ctx, s.node(0).Replica); got.outcome != "confirmed" || retry {
		t.Fatalf("compressed poll 2 = %+v, retry=%v", got, retry)
	}
	headHits = 0
	if got, retry := p.poll(ctx, s.node(0).Replica); got.outcome != "confirmed" || retry || headHits != 0 {
		t.Fatalf("compressed poll 3 = %+v, retry=%v, headHits=%d", got, retry, headHits)
	}
}

func TestInputEncodingTransitionsBombDedupAndShapes(t *testing.T) {
	ctx := context.Background()

	t.Run("same entry switches entry to entry.gz", func(t *testing.T) {
		s := newSet(t, 1)
		s.bootstrap()
		store, _ := inputStore(t, s)
		s.node(0).cancel()
		time.Sleep(T)
		e, _ := s.policyEntry(s.node(0).State().Head, "same")
		raw, _ := e.Encode()
		gz, err := CompressKubeEntry(raw)
		if err != nil {
			t.Fatal(err)
		}
		p := inputPoller{name: "policy-input"}
		setInput(t, store, raw)
		r1, retry := p.poll(ctx, s.node(0).Replica)
		if r1.outcome != "confirmed" || retry || r1.encoding != kubeEntryKey || r1.digest != sha256.Sum256(raw) {
			t.Fatalf("legacy poll = %+v, retry=%v", r1, retry)
		}
		setInputConfigMap(t, store, &corev1.ConfigMap{BinaryData: map[string][]byte{kubeEntryGzipKey: gz}})
		r2, retry := p.poll(ctx, s.node(0).Replica)
		if r2.outcome != "confirmed" || retry || r2.encoding != kubeEntryGzipKey || r2.digest != r1.digest {
			t.Fatalf("switched encoding poll = %+v, retry=%v (want digest %x)", r2, retry, r1.digest)
		}
	})

	t.Run("moving gzip from entry to entry.gz invalidates dedup", func(t *testing.T) {
		s := newSet(t, 1)
		s.bootstrap()
		store, _ := inputStore(t, s)
		s.node(0).cancel()
		time.Sleep(T)
		e, _ := s.policyEntry(s.node(0).State().Head, "renamed")
		raw, _ := e.Encode()
		gz, err := CompressKubeEntry(raw)
		if err != nil {
			t.Fatal(err)
		}
		p := inputPoller{name: "policy-input"}
		setInput(t, store, gz)
		bad, retry := p.poll(ctx, s.node(0).Replica)
		if bad.outcome != "invalid" || bad.reason != "invalid_encoding" || bad.encoding != kubeEntryKey || retry {
			t.Fatalf("misnamed gzip under entry = %+v, retry=%v", bad, retry)
		}
		setInputConfigMap(t, store, &corev1.ConfigMap{BinaryData: map[string][]byte{kubeEntryGzipKey: gz}})
		okRes, retry := p.poll(ctx, s.node(0).Replica)
		if okRes.outcome != "confirmed" || okRes.encoding != kubeEntryGzipKey || okRes.digest != sha256.Sum256(raw) || retry {
			t.Fatalf("corrected key entry.gz = %+v, retry=%v", okRes, retry)
		}
	})

	t.Run("bomb skips gunzip on second poll", func(t *testing.T) {
		s := newSet(t, 1)
		s.bootstrap()
		store, _ := inputStore(t, s)
		s.node(0).cancel()
		time.Sleep(T)
		bomb := gzipBomb(t, 128<<20)
		setInputConfigMap(t, store, &corev1.ConfigMap{BinaryData: map[string][]byte{kubeEntryGzipKey: bomb}})
		p := inputPoller{name: "policy-input"}
		b1, retry := p.poll(ctx, s.node(0).Replica)
		if b1.outcome != "invalid" || b1.reason != "invalid_encoding" || b1.encoding != kubeEntryGzipKey || b1.digest != sha256.Sum256(bomb) || retry {
			t.Fatalf("bomb poll 1 = %+v, retry=%v", b1, retry)
		}
		var before, after goruntime.MemStats
		goruntime.ReadMemStats(&before)
		b2, retry := p.poll(ctx, s.node(0).Replica)
		goruntime.ReadMemStats(&after)
		if b2 != b1 || retry {
			t.Fatalf("bomb poll 2 = %+v, retry=%v", b2, retry)
		}
		if delta := after.TotalAlloc - before.TotalAlloc; delta >= 512<<10 {
			t.Fatalf("bomb poll 2 allocated %d bytes; expected gunzip to be skipped", delta)
		}
	})

	t.Run("lagging entry.gz retries and recovers", func(t *testing.T) {
		s := newSet(t, 1)
		s.bootstrap()
		store, _ := inputStore(t, s)
		s.node(0).cancel()
		time.Sleep(T)
		pre, _ := s.policyEntry(s.node(0).State().Head, "pre")
		preBody, _ := pre.Decode()
		next, _ := s.policyEntry(cdschain.Head{V: preBody.V, Cluster: preBody.Cluster, Seq: preBody.Seq, Hash: pre.Hash()}, "next")
		nextRaw, _ := next.Encode()
		nextGz, _ := CompressKubeEntry(nextRaw)
		setInputConfigMap(t, store, &corev1.ConfigMap{BinaryData: map[string][]byte{kubeEntryGzipKey: nextGz}})
		p := inputPoller{name: "policy-input"}
		if got, retry := p.poll(ctx, s.node(0).Replica); got.outcome != "unconfirmed" || !retry || got.encoding != kubeEntryGzipKey {
			t.Fatalf("lagging entry.gz = %+v, retry=%v", got, retry)
		}
		if _, _, err := s.node(0).Submit(ctx, pre); err != nil {
			t.Fatal(err)
		}
		if got, retry := p.poll(ctx, s.node(0).Replica); got.outcome != "confirmed" || retry || s.node(0).State().Head.Hash != next.Hash() {
			t.Fatalf("lagging entry.gz recovery = %+v, retry=%v", got, retry)
		}
	})

	t.Run("invalid shapes", func(t *testing.T) {
		s := newSet(t, 1)
		s.bootstrap()
		store, _ := inputStore(t, s)
		s.node(0).cancel()
		time.Sleep(T)
		e, _ := s.policyEntry(s.node(0).State().Head, "shape")
		raw, _ := e.Encode()
		gz, _ := CompressKubeEntry(raw)
		emptyDigest := sha256.Sum256(nil)
		oversizeGz := make([]byte, MaxKubeEntry+1)
		shapeCases := []struct {
			name   string
			cm     *corev1.ConfigMap
			digest [sha256.Size]byte
		}{
			{"both keys", &corev1.ConfigMap{BinaryData: map[string][]byte{kubeEntryKey: raw, kubeEntryGzipKey: gz}}, emptyDigest},
			{"neither key", &corev1.ConfigMap{BinaryData: map[string][]byte{}}, emptyDigest},
			{"extra key", &corev1.ConfigMap{BinaryData: map[string][]byte{kubeEntryGzipKey: gz, "extra": []byte("x")}}, emptyDigest},
			{"data present", &corev1.ConfigMap{Data: map[string]string{"x": "y"}, BinaryData: map[string][]byte{kubeEntryGzipKey: gz}}, sha256.Sum256(gz)},
			{"empty entry.gz", &corev1.ConfigMap{BinaryData: map[string][]byte{kubeEntryGzipKey: nil}}, emptyDigest},
			{"oversize entry.gz", &corev1.ConfigMap{BinaryData: map[string][]byte{kubeEntryGzipKey: oversizeGz}}, sha256.Sum256(oversizeGz)},
		}
		p := inputPoller{name: "policy-input"}
		for _, tc := range shapeCases {
			setInputConfigMap(t, store, tc.cm)
			got, retry := p.poll(ctx, s.node(0).Replica)
			if got.outcome != "invalid" || got.reason != "input_shape_or_size" || got.encoding != "" || got.digest != tc.digest || retry {
				t.Fatalf("%s: got %+v, retry=%v, want digest %x", tc.name, got, retry, tc.digest)
			}
		}
	})
}

func TestInputLogsEncodingField(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	store, _ := inputStore(t, s)
	e, _ := s.policyEntry(s.node(0).State().Head, "logged")
	raw, _ := e.Encode()
	gz := gzipWith(t, gzip.DefaultCompression, raw, nil)
	setInputConfigMap(t, store, &corev1.ConfigMap{BinaryData: map[string][]byte{kubeEntryGzipKey: gz}})

	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	defer slog.SetDefault(prev)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.node(0).consumeInput(ctx, "policy-input"); close(done) }()
	s.waitFor("input policy applied", func() bool { return s.node(0).State().Head.Hash == e.Hash() })
	cancel()
	<-done
	if !strings.Contains(logs.String(), `"encoding":"entry.gz"`) {
		t.Fatalf("expected encoding field in logs, got %s", logs.String())
	}
}

func TestInputRejectsEntryTooLargeFromStore(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	st := &tooSmallStore{Store: NewMemory()}
	s.node(0).setStore(st)
	s.waitFor("store written forward", func() bool { raw, _ := st.GetHead(context.Background()); return raw != nil })
	st.armed.Store(true)

	e, _ := s.policyEntry(s.node(0).State().Head, "oversize")
	res, retry := submitInputEntry(context.Background(), s.node(0).Replica, e, inputResult{encoding: kubeEntryGzipKey})
	if retry || res.outcome != "invalid" || res.reason != "entry_rejected" {
		t.Fatalf("submitInputEntry(ErrEntryTooLarge) = %+v, retry=%v; want invalid/entry_rejected", res, retry)
	}
}
