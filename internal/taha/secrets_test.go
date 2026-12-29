package taha

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/secrets"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// putSecret seals value through slot and writes the operator's secret entry
// naming it, nil deleting the secret; it returns the sealed hash.
func (s *set) putSecret(slot int, path string, value []byte) *cdschain.Hash {
	s.t.Helper()
	n := s.node(slot)
	var sealed *cdschain.Hash
	if value != nil {
		hex, err := n.Seal(context.Background(), path, value)
		if err != nil {
			s.t.Fatal(err)
		}
		h, err := cdschain.ParseHash(hex)
		if err != nil {
			s.t.Fatal(err)
		}
		sealed = &h
	}
	payload, _ := json.Marshal(cdschain.Secret{Path: path, Sealed: sealed})
	head := n.State().Head
	e := s.sign(cdschain.Body{Cluster: "lane", Seq: head.Seq + 1, Prev: head.Hash, Type: cdschain.TypeSecret, Payload: payload})
	if _, done, err := n.Submit(context.Background(), e); err != nil || !done {
		s.t.Fatalf("secret entry through slot %d: done=%v %v", slot, done, err)
	}
	return sealed
}

// released requires every replica to release want at path.
func (s *set) released(path string, want []byte) {
	s.t.Helper()
	for slot := range s.nodes {
		if got, err := s.node(slot).Secrets().Get(context.Background(), path); err != nil || !bytes.Equal(got, want) {
			s.t.Fatalf("slot %d released %q, %v; want %q", slot, got, err, want)
		}
	}
}

// A secret the operator writes through one replica is released by every
// replica, a replacement that joined by handoff included, and the store holds
// only ciphertext. A rotation releases only the new value; a delete, none.
func TestASetReleasesTheSecretItsChainNames(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrap()
	ctx := context.Background()
	old := []byte("operator-database-password")
	first := s.putSecret(0, "/app/db", old)
	s.released("/app/db", old)
	s.boot(2, buildA)
	s.waitServing(2)
	s.released("/app/db", old)
	stored, _ := s.store.GetEntry(ctx, *first)
	if len(stored) == 0 || bytes.Contains(stored, old) {
		t.Fatalf("the store holds %q", stored)
	}

	rotated := []byte("rotated-password")
	s.putSecret(1, "/app/db", rotated)
	s.released("/app/db", rotated)
	s.putSecret(2, "/app/db", nil)
	for slot := range s.nodes {
		if got, err := s.node(slot).Secrets().Get(ctx, "/app/db"); !errors.Is(err, secrets.ErrNotFound) {
			t.Fatalf("slot %d after the delete: %q, %v", slot, got, err)
		}
	}
}

// A store that serves an older sealed value under the newest entry's hash,
// or withholds it, gets a refusal, never the older value.
func TestASetRefusesARolledBackSecret(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrap()
	ctx := context.Background()
	old := []byte("old-value")
	first := s.putSecret(0, "/app/db", old)
	second := s.putSecret(0, "/app/db", []byte("new-value"))
	s.store.mu.Lock()
	s.store.entries[*second] = s.store.entries[*first]
	s.store.mu.Unlock()
	for slot := range s.nodes {
		if got, err := s.node(slot).Secrets().Get(ctx, "/app/db"); err == nil || bytes.Equal(got, old) {
			t.Fatalf("slot %d released %q, %v after the rollback", slot, got, err)
		}
	}
	s.store.mu.Lock()
	delete(s.store.entries, *second)
	s.store.mu.Unlock()
	if got, err := s.node(1).Secrets().Get(ctx, "/app/db"); err == nil {
		t.Fatalf("released %q with the value withheld", got)
	}
}

// A secret entry naming a value the store does not hold, or one sealed for
// another path, is refused: the path keeps the value it had.
func TestASetRefusesASecretEntryItCannotRelease(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrap()
	ctx := context.Background()
	held := []byte("held-value")
	s.putSecret(0, "/app/db", held)
	n := s.node(0)
	other, err := n.Seal(ctx, "/app/other", []byte("for-another-path"))
	if err != nil {
		t.Fatal(err)
	}
	elsewhere, err := cdschain.ParseHash(other)
	if err != nil {
		t.Fatal(err)
	}
	for name, sealed := range map[string]cdschain.Hash{"a value the store does not hold": {7}, "a value sealed for another path": elsewhere} {
		payload, _ := json.Marshal(cdschain.Secret{Path: "/app/db", Sealed: &sealed})
		head := n.State().Head
		e := s.sign(cdschain.Body{Cluster: "lane", Seq: head.Seq + 1, Prev: head.Hash, Type: cdschain.TypeSecret, Payload: payload})
		if _, done, err := n.Submit(ctx, e); done || !errors.Is(err, ErrInvalid) {
			t.Fatalf("an entry naming %s: done=%v %v, want ErrInvalid", name, done, err)
		}
	}
	s.released("/app/db", held)
}

// A set generates no secret: a workload's create finds the operator's value
// or is refused.
func TestASetGeneratesNoSecret(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrap()
	st := s.node(1).Secrets()
	ctx := context.Background()
	if _, _, err := st.PutIfAbsent(ctx, "/app/key", []byte("generated"), secrets.WorkloadHolder("app")); !errors.Is(err, secrets.ErrOperatorOnly) {
		t.Fatalf("a workload's create: %v", err)
	}
	s.putSecret(0, "/app/key", []byte("operator"))
	if _, held, err := st.PutIfAbsent(ctx, "/app/key", []byte("generated"), secrets.WorkloadHolder("app")); err != nil || !held.Exists {
		t.Fatalf("a create over the operator's value: %+v %v", held, err)
	}
	s.released("/app/key", []byte("operator"))

	// The condition is asked once the path was looked up, and a failed one
	// answers for neither a held path nor a missing one.
	asked := 0
	late := func() bool { asked++; s.putSecret(0, "/app/late", []byte("operator")); return true }
	if _, err := st.PutIfAbsentWhile(ctx, "/app/late", []byte("generated"), secrets.WorkloadHolder("app"), late); !errors.Is(err, secrets.ErrOperatorOnly) || asked != 1 {
		t.Fatalf("a create whose condition was asked %d times, the path written as it was: %v, want the answer of the lookup before it", asked, err)
	}
	for _, path := range []string{"/app/key", "/app/none"} {
		if held, err := st.PutIfAbsentWhile(ctx, path, []byte("generated"), secrets.WorkloadHolder("app"), func() bool { return false }); !errors.Is(err, secrets.ErrNotCurrent) || held.Exists {
			t.Fatalf("a create at %s whose condition failed: %+v %v", path, held, err)
		}
	}
}

// A replica that does not serve, here cut off from a majority, releases
// nothing.
func TestAReplicaThatDoesNotServeReleasesNoSecret(t *testing.T) {
	s := newSet(t, 3)
	s.bootstrap()
	s.putSecret(0, "/app/db", []byte("value"))
	s.fault(1, true, 0)
	s.fault(2, true, 0)
	s.waitFor("slot 0 to refuse", func() bool { _, err := s.serves(0); return err != nil })
	if got, err := s.node(0).Secrets().Get(context.Background(), "/app/db"); err == nil {
		t.Fatalf("released %q", got)
	}
}

func sealWithPrefixNonce(t *testing.T, r *Replica, path string, value, noncePrefix []byte) ([]byte, cdschain.Hash) {
	t.Helper()
	ca, err := r.cfg.Mesh.Current().CA.Key.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	key, err := hkdf.Key(sha256.New, ca.Bytes(), nil, secretKeyLabel+r.cfg.Cluster, 32)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, gcm.NonceSize())
	copy(nonce, noncePrefix)
	sealed := gcm.Seal(nonce, nonce, value, []byte(path))
	return sealed, sealedHash(sealed)
}

func TestKubeSealedSecretsCompressionAndLegacy(t *testing.T) {
	s := newSet(t, 1)
	s.bootstrap()
	ctx := context.Background()
	client := fake.NewClientset()
	kube := &Kube{ConfigMaps: client.CoreV1().ConfigMaps("c8s-cds"), Cluster: "lane"}
	s.node(0).setStore(kube)
	s.waitFor("kube store written forward", func() bool { raw, _ := kube.GetHead(ctx); return raw != nil })

	val := []byte("kube-compressed-secret")
	h := s.putSecret(0, "/app/kube", val)
	cm, err := kube.ConfigMaps.Get(ctx, "cds-lane-e-"+h.String(), metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if cm.Immutable == nil || !*cm.Immutable || len(cm.BinaryData[kubeEntryGzipKey]) == 0 || len(cm.BinaryData) != 1 {
		t.Fatalf("unexpected sealed secret ConfigMap: %+v", cm)
	}
	if bytes.Contains(cm.BinaryData[kubeEntryGzipKey], val) {
		t.Fatal("compressed secret ConfigMap contains plaintext")
	}
	s.released("/app/kube", val)

	legacyVal := []byte("legacy-magic-prefix-secret")
	sealed, legacyHash := sealWithPrefixNonce(t, s.node(0).Replica, "/app/legacy", legacyVal, []byte{0x1f, 0x8b})
	immutable := true
	legacyCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "cds-lane-e-" + legacyHash.String()},
		BinaryData: map[string][]byte{kubeEntryKey: sealed},
		Immutable:  &immutable,
	}
	if _, err := kube.ConfigMaps.Create(ctx, legacyCM, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(cdschain.Secret{Path: "/app/legacy", Sealed: &legacyHash})
	head := s.node(0).State().Head
	e := s.sign(cdschain.Body{Cluster: "lane", Seq: head.Seq + 1, Prev: head.Hash, Type: cdschain.TypeSecret, Payload: payload})
	if _, done, err := s.node(0).Submit(ctx, e); err != nil || !done {
		t.Fatalf("submitting legacy secret entry: done=%v %v", done, err)
	}
	s.released("/app/legacy", legacyVal)

	if err := kube.ConfigMaps.Delete(ctx, cm.Name, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	corruptCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: cm.Name},
		BinaryData: map[string][]byte{kubeEntryGzipKey: {0x1f, 0x8b, 0x08, 0x00, 0x00}},
	}
	if _, err := kube.ConfigMaps.Create(ctx, corruptCM, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.node(0).Secrets().Get(ctx, "/app/kube"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("corrupt entry.gz secret returned %q, %v; want %v", got, err, ErrUnavailable)
	}
}
