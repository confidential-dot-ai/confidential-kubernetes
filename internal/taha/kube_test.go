package taha

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/issuer"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/readutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// The store credential is a kubeconfig cut down to data; anything that
// runs a program, reads a file or skips TLS verification is refused.
func TestKubeCredentialRefusesKubeconfigFeatures(t *testing.T) {
	t.Parallel()
	mesh, err := issuer.NewMeshCA("store-ca", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ca := base64.StdEncoding.EncodeToString(mesh.Current().CertPEM)
	ok := strings.ReplaceAll(`apiVersion: v1
kind: Config
clusters:
- name: c
  cluster:
    server: https://10.0.0.1:6443
    certificate-authority-data: Y2E=
users:
- name: u
  user:
    token: secret
contexts:
- name: x
  context: {cluster: c, user: u, namespace: c8s-cds}
current-context: x
`, "Y2E=", ca)
	if _, err := OpenKube([]byte(ok), "lane"); err != nil {
		t.Fatalf("negative control: %v", err)
	}
	for name, bad := range map[string]string{
		"exec plugin":   strings.Replace(ok, "    token: secret", "    exec: {command: /bin/sh}", 1),
		"token file":    strings.Replace(ok, "    token: secret", "    tokenFile: /proc/self/mem", 1),
		"client key":    strings.Replace(ok, "    token: secret", "    token: secret\n    client-key: /etc/key", 1),
		"CA file":       strings.Replace(ok, "certificate-authority-data: "+ca, "certificate-authority: /etc/ca", 1),
		"skip verify":   strings.Replace(ok, "    certificate-authority-data: "+ca, "    certificate-authority-data: "+ca+"\n    insecure-skip-tls-verify: true", 1),
		"proxy":         strings.Replace(ok, "    certificate-authority-data: "+ca, "    certificate-authority-data: "+ca+"\n    proxy-url: http://x", 1),
		"plain http":    strings.Replace(ok, "https://", "http://", 1),
		"bad namespace": strings.Replace(ok, "c8s-cds", "Not_A_Label", 1),
	} {
		if _, err := OpenKube([]byte(bad), "lane"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// An API server answer is capped: one past the cap fails whole instead of
// reaching the decoder cut short.
func TestKubeAnswersAreCapped(t *testing.T) {
	size := MaxStoreAnswer
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, size))
	}))
	defer srv.Close()
	get := func() ([]byte, error) {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := capped{http.DefaultTransport}.RoundTrip(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		return io.ReadAll(resp.Body)
	}
	if data, err := get(); err != nil || len(data) != MaxStoreAnswer {
		t.Fatalf("negative control: an answer at the cap read %d bytes, %v", len(data), err)
	}
	size = MaxStoreAnswer + 1
	if data, err := get(); !errors.Is(err, readutil.ErrTooLarge) {
		t.Fatalf("an answer past the cap read %d bytes, %v; want %v", len(data), err, readutil.ErrTooLarge)
	}
}

func gzipWith(t *testing.T, level int, data []byte, configure func(*gzip.Writer)) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, level)
	if err != nil {
		t.Fatal(err)
	}
	if configure != nil {
		configure(zw)
	}
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestKubeRoundTripCompressedEntry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	client := fake.NewClientset()
	st := &Kube{ConfigMaps: client.CoreV1().ConfigMaps("c8s-cds"), Cluster: "lane"}

	large := []byte(`{"entries":"` + strings.Repeat("allowlist-workload-entry-", 64000) + `"}`)
	if len(large) <= MaxKubeEntry || len(large) > cdschain.MaxEntryBytes {
		t.Fatalf("large fixture length = %d, want (%d, %d]", len(large), MaxKubeEntry, cdschain.MaxEntryBytes)
	}
	gz1, err := CompressKubeEntry(large)
	if err != nil {
		t.Fatal(err)
	}
	gz2, err := CompressKubeEntry(large)
	if err != nil || !bytes.Equal(gz1, gz2) {
		t.Fatalf("CompressKubeEntry not deterministic: err=%v", err)
	}
	if len(gz1) < gzipHeaderBytes || gz1[3] != 0 {
		t.Fatalf("unexpected gzip FLG byte: %#x", gz1[3])
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz1))
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	if !zr.ModTime.IsZero() || zr.Name != "" || zr.Comment != "" || len(zr.Extra) != 0 {
		t.Fatalf("non-zero gzip header metadata: %+v", zr.Header)
	}

	for i, payload := range [][]byte{[]byte(`{"small":true}`), large} {
		h := cdschain.Hash{byte(i + 1)}
		if err := st.PutEntry(ctx, h, payload); err != nil {
			t.Fatalf("case %d PutEntry: %v", i, err)
		}
		cm, err := st.ConfigMaps.Get(ctx, "cds-lane-e-"+h.String(), metav1.GetOptions{})
		if err != nil {
			t.Fatalf("case %d Get ConfigMap: %v", i, err)
		}
		if cm.Immutable == nil || !*cm.Immutable || len(cm.Data) != 0 || len(cm.BinaryData) != 1 {
			t.Fatalf("case %d unexpected ConfigMap metadata: immutable=%v data=%d bin=%d", i, cm.Immutable, len(cm.Data), len(cm.BinaryData))
		}
		stored, ok := cm.BinaryData[kubeEntryGzipKey]
		if !ok || len(stored) == 0 || len(stored) > MaxKubeEntry {
			t.Fatalf("case %d unexpected entry.gz value: ok=%v len=%d", i, ok, len(stored))
		}
		got, err := st.GetEntry(ctx, h)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("case %d round-trip mismatch: err=%v len=%d want=%d", i, err, len(got), len(payload))
		}
	}
}

func TestKubeReadsLegacyEntryVerbatim(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	client := fake.NewClientset()
	st := &Kube{ConfigMaps: client.CoreV1().ConfigMaps("c8s-cds"), Cluster: "lane"}

	validGzip := gzipWith(t, gzip.DefaultCompression, []byte("not-unpacked"), nil)
	cases := map[string][]byte{
		"json":           []byte(`{"body":"e30=","sig":"x"}`),
		"gzip magic":     {0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef},
		"real gzip blob": validGzip,
	}
	var idx byte = 10
	for name, raw := range cases {
		idx++
		h := cdschain.Hash{idx}
		immutable := true
		cm := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "cds-lane-e-" + h.String()},
			BinaryData: map[string][]byte{kubeEntryKey: raw},
			Immutable:  &immutable,
		}
		if _, err := st.ConfigMaps.Create(ctx, cm, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
		client.ClearActions()
		got, err := st.GetEntry(ctx, h)
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("%s: got %x, %v; want %x", name, got, err, raw)
		}
		for _, a := range client.Actions() {
			if a.GetVerb() != "get" {
				t.Fatalf("%s: unexpected action %s", name, a.GetVerb())
			}
		}
	}
}

func TestKubeRejectsInvalidConfigMapShape(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	validGz := gzipWith(t, gzip.DefaultCompression, []byte("ok"), nil)
	cases := map[string]*corev1.ConfigMap{
		"both keys":        {BinaryData: map[string][]byte{kubeEntryKey: []byte("a"), kubeEntryGzipKey: validGz}},
		"neither key":      {BinaryData: map[string][]byte{}},
		"unknown key":      {BinaryData: map[string][]byte{"other": []byte("a")}},
		"extra key":        {BinaryData: map[string][]byte{kubeEntryGzipKey: validGz, "extra": []byte("x")}},
		"non-empty data":   {Data: map[string]string{"k": "v"}, BinaryData: map[string][]byte{kubeEntryGzipKey: validGz}},
		"empty entry":      {BinaryData: map[string][]byte{kubeEntryKey: nil}},
		"empty entry.gz":   {BinaryData: map[string][]byte{kubeEntryGzipKey: {}}},
		"oversize entry":   {BinaryData: map[string][]byte{kubeEntryKey: make([]byte, MaxKubeEntry+1)}},
		"oversize gzipped": {BinaryData: map[string][]byte{kubeEntryGzipKey: make([]byte, MaxKubeEntry+1)}},
	}
	for name, cm := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			client := fake.NewClientset()
			st := &Kube{ConfigMaps: client.CoreV1().ConfigMaps("c8s-cds"), Cluster: "lane"}
			h := cdschain.Hash{1}
			cm.Name = "cds-lane-e-" + h.String()
			if _, err := st.ConfigMaps.Create(ctx, cm, metav1.CreateOptions{}); err != nil {
				t.Fatal(err)
			}
			if _, err := st.GetEntry(ctx, h); err == nil {
				t.Fatalf("accepted invalid ConfigMap shape (%s)", name)
			}
		})
	}
}

func TestKubeGunzipEnforcement(t *testing.T) {
	t.Parallel()
	exactMax := make([]byte, cdschain.MaxEntryBytes)
	exactMaxGz := gzipWith(t, gzip.DefaultCompression, exactMax, nil)
	if got, err := decodeEntryBytes(kubeEntryGzipKey, exactMaxGz); err != nil || len(got) != cdschain.MaxEntryBytes {
		t.Fatalf("exact MaxEntryBytes: len=%d err=%v", len(got), err)
	}
	for name, gz := range map[string][]byte{
		"BestSpeed":       gzipWith(t, gzip.BestSpeed, []byte("fast"), nil),
		"BestCompression": gzipWith(t, gzip.BestCompression, []byte("small"), nil),
		"NoCompression":   gzipWith(t, gzip.NoCompression, []byte("stored"), nil),
		"with FNAME":      gzipWith(t, gzip.DefaultCompression, []byte("cli"), func(zw *gzip.Writer) { zw.Name = "policy.entry" }),
	} {
		if got, err := decodeEntryBytes(kubeEntryGzipKey, gz); err != nil || len(got) == 0 {
			t.Fatalf("%s: unexpected error %v", name, err)
		}
	}

	overMaxGz := gzipWith(t, gzip.DefaultCompression, make([]byte, cdschain.MaxEntryBytes+1), nil)
	bomb128MiB := gzipBomb(t, 128<<20)
	for name, gz := range map[string][]byte{"MaxEntryBytes+1": overMaxGz, "128MiB bomb": bomb128MiB} {
		if _, err := decodeEntryBytes(kubeEntryGzipKey, gz); !errors.Is(err, readutil.ErrTooLarge) {
			t.Fatalf("%s: err=%v, want %v", name, err, readutil.ErrTooLarge)
		}
	}

	smallGz := gzipWith(t, gzip.DefaultCompression, []byte("hello"), nil)
	const (
		gzipTrailerBytes = 8
		gzipISIZELast    = 1
	)
	corruptCRC := bytes.Clone(exactMaxGz)
	corruptCRC[len(corruptCRC)-gzipTrailerBytes] ^= 0xff
	corruptISIZE := bytes.Clone(exactMaxGz)
	corruptISIZE[len(corruptISIZE)-gzipISIZELast] ^= 0xff
	withNonEmptyExtra := gzipWith(t, gzip.DefaultCompression, []byte("hello"), func(zw *gzip.Writer) { zw.Extra = []byte("abc") })

	badCases := map[string][]byte{
		"multistream":          append(bytes.Clone(smallGz), smallGz...),
		"trailing zero":        append(bytes.Clone(smallGz), 0x00),
		"corrupt CRC32 at cap": corruptCRC,
		"corrupt ISIZE at cap": corruptISIZE,
		"truncated":            smallGz[:len(smallGz)-2],
		"reserved FLG 0x20":    withFLG(smallGz, 0x20),
		"reserved FLG 0x40":    withFLG(smallGz, 0x40),
		"reserved FLG 0x80":    withFLG(smallGz, 0x80),
		"empty FEXTRA":         withFLG(smallGz, gzipFlagExtra),
		"non-empty FEXTRA":     withNonEmptyExtra,
		"short 1B":             {0x1f},
		"short 9B":             smallGz[:9],
		"raw non-gzip":         []byte("plain-json-entry-not-gzipped"),
		"raw zero FLG":         {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
		"gzip of empty":        gzipWith(t, gzip.DefaultCompression, nil, nil),
	}
	for name, gz := range badCases {
		if _, err := decodeEntryBytes(kubeEntryGzipKey, gz); err == nil {
			t.Errorf("%s: accepted malformed gzip stream", name)
		}
	}
}

func withFLG(gz []byte, bit byte) []byte {
	out := bytes.Clone(gz)
	out[3] |= bit
	return out
}

func gzipBomb(t *testing.T, uncompressedBytes int) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	chunk := make([]byte, 1<<20)
	for remaining := uncompressedBytes; remaining > 0; {
		n := min(remaining, len(chunk))
		if _, err := zw.Write(chunk[:n]); err != nil {
			t.Fatal(err)
		}
		remaining -= n
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestKubePutEntryIdempotentOnAlreadyExistsAndConcurrent(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	client := fake.NewClientset()
	client.PrependReactor("create", "configmaps", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewAlreadyExists(schema.GroupResource{Resource: "configmaps"}, "dup")
	})
	st := &Kube{ConfigMaps: client.CoreV1().ConfigMaps("c8s-cds"), Cluster: "lane"}
	if err := st.PutEntry(ctx, cdschain.Hash{7}, []byte("entry")); err != nil {
		t.Fatalf("409 AlreadyExists failed: %v", err)
	}

	concurrent := &Kube{ConfigMaps: fake.NewClientset().CoreV1().ConfigMaps("c8s-cds"), Cluster: "lane"}
	shared := cdschain.Hash{42}
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			payload := fmt.Appendf(nil, "payload-%d", id)
			if err := concurrent.PutEntry(ctx, shared, []byte("shared")); err != nil {
				t.Errorf("shared put %d: %v", id, err)
			}
			if got, err := concurrent.GetEntry(ctx, shared); err != nil || string(got) != "shared" {
				t.Errorf("shared get %d: %q, %v", id, got, err)
			}
			distinct := cdschain.Hash{byte(id + 100)}
			if err := concurrent.PutEntry(ctx, distinct, payload); err != nil {
				t.Errorf("distinct put %d: %v", id, err)
			}
			if got, err := concurrent.GetEntry(ctx, distinct); err != nil || !bytes.Equal(got, payload) {
				t.Errorf("distinct get %d: %q, %v", id, got, err)
			}
		}(i)
	}
	wg.Wait()
}

func TestKubeCappedRoundTripsMaxCompressedConfigMap(t *testing.T) {
	t.Parallel()
	raw := deterministicRandomBytes(MaxKubeEntry - 1024)
	gz, err := CompressKubeEntry(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(gz) <= MaxKubeEntry-2048 || len(gz) > MaxKubeEntry {
		t.Fatalf("compressed fixture len = %d, want near %d", len(gz), MaxKubeEntry)
	}
	h := cdschain.Hash{99}
	immutable := true
	cm := corev1.ConfigMap{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"},
		ObjectMeta: metav1.ObjectMeta{Name: "cds-lane-e-" + h.String(), Namespace: "c8s-cds"},
		BinaryData: map[string][]byte{kubeEntryGzipKey: gz},
		Immutable:  &immutable,
	}
	body, err := json.Marshal(cm)
	if err != nil {
		t.Fatal(err)
	}
	if len(body) <= MaxKubeEntry || len(body) > MaxStoreAnswer {
		t.Fatalf("serialized ConfigMap JSON len = %d, want (%d, %d]", len(body), MaxKubeEntry, MaxStoreAnswer)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/namespaces/c8s-cds/configmaps/cds-lane-e-"+h.String() {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	cred := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: c
  cluster:
    server: %s
    certificate-authority-data: %s
users:
- name: u
  user:
    token: secret
contexts:
- name: x
  context: {cluster: c, user: u, namespace: c8s-cds}
current-context: x
`, srv.URL, base64.StdEncoding.EncodeToString(caPEM))
	st, err := OpenKube([]byte(cred), "lane")
	if err != nil {
		t.Fatal(err)
	}
	got, err := st.GetEntry(context.Background(), h)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("round-trip through capped OpenKube failed: err=%v len=%d want=%d", err, len(got), len(raw))
	}
}
