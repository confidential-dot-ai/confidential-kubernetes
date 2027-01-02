package bootstrap

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/strictjson"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/operatorauth"
)

// Bump: re-copy test-vectors/bootstrap.json and boot-schemas.json from the spec repo at a new commit, then update all three.
const (
	specCommit          = "0c56475593261e5c5c97decb8aa2ac47d0c2f415"
	specVectorsSHA256   = "e8ecb855f9d22ff6017a26df4b6c83004022f68926a4ce17df5f68ef8bb32192"
	schemaVectorsSHA256 = "3650f7021012c2e2245e2a232dd888971546b301b1f8cd03d96748cb59410259"
)

type vectorCase struct {
	Name  string `json:"name"`
	Input struct {
		Anchor struct {
			ClusterID string `json:"cluster_id"`
			Role      string `json:"role"`
		} `json:"anchor"`
		RawYAML        string `json:"raw_yaml"`
		SignatureValid bool   `json:"signature_valid"`
	} `json:"input"`
	Expected struct {
		Accepted  bool   `json:"accepted"`
		Error     string `json:"error"`
		ParseYAML bool   `json:"parse_yaml"`
		Preimage  []byte `json:"preimage_b64"`
		SHA256    string `json:"sha256"`
	} `json:"expected"`
}

const testClusterID = "demo"

const testTA = `schema: c8s-bootstrap/v1
cluster_id: demo
role: ta
ha_endpoints: ["r0.example:8443"]
node_cidrs: ["192.0.2.0/24"]
pod_cidr: 198.51.100.0/24
service_cidr: 203.0.113.0/24
input_configmap: demo
`

const testWorker = `schema: c8s-bootstrap/v1
cluster_id: demo
role: worker
ta_address: ta.example:8443
kubernetes:
  api_server: api.example:443
  ca_certificate: "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n"
  pod_cidr: 198.51.100.0/24
  service_cidr: 203.0.113.0/24
  cluster_dns: 203.0.113.10
registry_mirrors:
  - registry: docker.io
    endpoint: https://mirror.example:5000
`

// Each case runs with a signature over the vector's preimage as signature_valid says, then with a
// bad signature, which must be refused before anything is parsed.
func TestVerifyMatchesSpecVectors(t *testing.T) {
	key := newOperatorKey(t)
	for _, vc := range readSpecVectors(t) {
		t.Run(vc.Name, func(t *testing.T) {
			anchor, raw := vc.Input.Anchor, []byte(vc.Input.RawYAML)
			preimage := signedMessage(anchor.ClusterID, anchor.Role, raw)
			digest := sha256.Sum256(preimage)
			if !bytes.Equal(preimage, vc.Expected.Preimage) || hex.EncodeToString(digest[:]) != vc.Expected.SHA256 {
				t.Fatal("signed message differs from the vector's preimage")
			}
			badSignature := sign(t, key, append([]byte("changed "), preimage...))
			signature := map[bool][]byte{true: sign(t, key, vc.Expected.Preimage), false: badSignature}[vc.Input.SignatureValid]
			decodedClusterID, err := verifyAs(t, anchor.Role, anchor.ClusterID, raw, signature, key)
			if accepted := err == nil; accepted != vc.Expected.Accepted {
				t.Fatalf("accepted = %v, want %v (err %v)", accepted, vc.Expected.Accepted, err)
			}
			if vc.Expected.Accepted && decodedClusterID != anchor.ClusterID {
				t.Errorf("decoded cluster_id = %q, want %q", decodedClusterID, anchor.ClusterID)
			}
			if !vc.Expected.Accepted && !matchesErrorClass(t, err, vc.Expected.Error) {
				t.Errorf("err = %v, want class %q", err, vc.Expected.Error)
			}
			if _, err := verifyAs(t, anchor.Role, anchor.ClusterID, raw, badSignature, key); !errors.Is(err, ErrSignature) {
				t.Errorf("bad signature: err = %v, want ErrSignature", err)
			}
		})
	}
}

// The signer is the second initial operator key, so every key in the set is tried.
func TestVerifyDecodesRoleFields(t *testing.T) {
	key, other := newOperatorKey(t), newOperatorKey(t)
	keys := []*ecdsa.PublicKey{&other.PublicKey, &key.PublicKey}
	ta, err := VerifyTA(testClusterID, keys, []byte(testTA), signBootstrap(t, key, testClusterID, roleTA, testTA))
	if err != nil || ta.InputConfigMap != "demo" || len(ta.NodeCIDRs) != 1 || ta.NodeCIDRs[0] != "192.0.2.0/24" {
		t.Errorf("VerifyTA = %+v, %v", ta, err)
	}
	worker, err := VerifyWorker(testClusterID, keys, []byte(testWorker), signBootstrap(t, key, testClusterID, roleWorker, testWorker))
	if err != nil || worker.TAAddress != "ta.example:8443" || worker.Kubernetes.ClusterDNS != "203.0.113.10" ||
		len(worker.RegistryMirrors) != 1 || worker.RegistryMirrors[0].Registry != "docker.io" {
		t.Errorf("VerifyWorker = %+v, %v", worker, err)
	}
}

func TestVerifyRefusesSignatures(t *testing.T) {
	key, other := newOperatorKey(t), newOperatorKey(t)
	p384 := newKey(t, elliptic.P384())
	valid := paddedSignatureWithPlusOrSlash(t, key)
	der, err := base64.StdEncoding.DecodeString(valid)
	if err != nil {
		t.Fatal(err)
	}
	keys := []*ecdsa.PublicKey{&key.PublicKey}
	for name, c := range map[string]struct {
		keys []*ecdsa.PublicKey
		sig  string
	}{
		"trailing LF":      {keys, valid + "\n"},
		"trailing CRLF":    {keys, valid + "\r\n"},
		"inner LF":         {keys, valid[:8] + "\n" + valid[8:]},
		"leading space":    {keys, " " + valid},
		"unpadded":         {keys, strings.TrimRight(valid, "=")},
		"base64url":        {keys, base64.URLEncoding.EncodeToString(der)},
		"raw DER":          {keys, string(der)},
		"DER and one byte": {keys, base64.StdEncoding.EncodeToString(append(der, 0))},
		"empty":            {keys, ""},
		"other key":        {keys, string(signBootstrap(t, other, testClusterID, roleTA, testTA))},
		"worker scope":     {keys, string(signBootstrap(t, key, testClusterID, roleWorker, testTA))},
		"other cluster":    {keys, string(signBootstrap(t, key, "other", roleTA, testTA))},
		"no keys":          {nil, valid},
		"nil key":          {[]*ecdsa.PublicKey{&key.PublicKey, nil}, valid},
		"P-384 key":        {[]*ecdsa.PublicKey{&p384.PublicKey}, string(signBootstrap(t, p384, testClusterID, roleTA, testTA))},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := VerifyTA(testClusterID, c.keys, []byte(testTA), []byte(c.sig))
			if !errors.Is(err, ErrSignature) {
				t.Errorf("err = %v, want ErrSignature", err)
			}
		})
	}
}

func TestVerifyRefusesInvalidClusterID(t *testing.T) {
	key := newOperatorKey(t)
	for clusterID, quoted := range map[string]string{"": `""`, "de\x00mo": `"de\0mo"`} {
		raw := strings.Replace(testTA, "cluster_id: demo", "cluster_id: "+quoted, 1)
		sig := signBootstrap(t, key, clusterID, roleTA, raw)
		if _, err := VerifyTA(clusterID, []*ecdsa.PublicKey{&key.PublicKey}, []byte(raw), sig); err == nil {
			t.Errorf("cluster ID %q accepted", clusterID)
		}
	}
}

func TestVerifyRefusesSignedDocumentsOfAnotherShape(t *testing.T) {
	documents := map[string]string{
		"TA unknown field":         testTA + "replicas: 3\n",
		"TA other schema":          strings.Replace(testTA, "c8s-bootstrap/v1", "c8s-bootstrap/v2", 1),
		"TA missing schema":        withoutLine(testTA, "schema:"),
		"TA two documents":         testTA + "---\n" + testTA,
		"TA alias":                 strings.Replace(testTA, "input_configmap: demo", "input_configmap: &a demo\nkms_url: *a", 1),
		"TA header only":           "schema: c8s-bootstrap/v1\ncluster_id: demo\nrole: ta\n",
		"TA empty node_cidrs":      strings.Replace(testTA, `["192.0.2.0/24"]`, "[]", 1),
		"TA node overlaps service": strings.Replace(testTA, `["192.0.2.0/24"]`, `["203.0.113.128/25"]`, 1),
		"TA v4-mapped node":        strings.Replace(testTA, `["192.0.2.0/24"]`, `["::ffff:203.0.113.0/120"]`, 1),
		"worker header only":       "schema: c8s-bootstrap/v1\ncluster_id: demo\nrole: worker\n",
		"worker nested unknown":    strings.Replace(testWorker, "kubernetes:\n", "kubernetes:\n  token: x\n", 1),
		"TA empty endpoint":        strings.Replace(testTA, `["r0.example:8443"]`, `[""]`, 1),
		"worker mirror endpoint":   withoutLine(testWorker, "endpoint:"),
		"worker mirror registry":   strings.Replace(testWorker, "- registry: docker.io\n    endpoint:", "- endpoint:", 1),
	}
	for _, field := range []string{"ha_endpoints", "node_cidrs", "pod_cidr", "service_cidr", "input_configmap"} {
		documents["TA missing "+field] = withoutLine(testTA, field+":")
	}
	for _, field := range []string{"ta_address", "api_server", "ca_certificate", "pod_cidr", "service_cidr", "cluster_dns"} {
		documents["worker missing "+field] = withoutLine(testWorker, field+":")
	}
	assertDocumentsRefused(t, documents)
}

// assertDocumentsRefused signs each document for the role its name starts with, TA or worker.
func assertDocumentsRefused(t *testing.T, documents map[string]string) {
	t.Helper()
	key := newOperatorKey(t)
	for name, raw := range documents {
		t.Run(name, func(t *testing.T) {
			role := roleOf(name)
			sig := signBootstrap(t, key, testClusterID, role, raw)
			decodedClusterID, err := verifyAs(t, role, testClusterID, []byte(raw), sig, key)
			if err == nil || errors.Is(err, ErrSignature) || errors.Is(err, ErrScope) || decodedClusterID != "" {
				t.Errorf("got %q, %v; want the zero value and a refusal of the document", decodedClusterID, err)
			}
		})
	}
}

func roleOf(documentName string) string {
	return map[bool]string{true: roleTA, false: roleWorker}[strings.HasPrefix(documentName, "TA")]
}

// verifyAs verifies raw as role and returns the decoded cluster_id.
func verifyAs(
	t *testing.T,
	role string,
	clusterID string,
	raw []byte,
	sig []byte,
	key *ecdsa.PrivateKey,
) (string, error) {
	t.Helper()
	keys := []*ecdsa.PublicKey{&key.PublicKey}
	switch role {
	case roleTA:
		ta, err := VerifyTA(clusterID, keys, raw, sig)
		return ta.ClusterID, err
	case roleWorker:
		worker, err := VerifyWorker(clusterID, keys, raw, sig)
		return worker.ClusterID, err
	}
	t.Fatalf("unknown role %q", role)
	return "", nil
}

func matchesErrorClass(t *testing.T, err error, class string) bool {
	t.Helper()
	switch class {
	case "signature":
		return errors.Is(err, ErrSignature)
	case "scope":
		return errors.Is(err, ErrScope)
	case "duplicate_key":
		return strings.Contains(err.Error(), "duplicate YAML key")
	case "overlap":
		return strings.Contains(err.Error(), "overlaps pod_cidr or service_cidr")
	}
	t.Fatalf("unknown error class %q", class)
	return false
}

func readSpecVectors(t *testing.T) []vectorCase {
	t.Helper()
	var vectors struct {
		Cases []vectorCase `json:"cases"`
	}
	readPinnedVectors(t, "bootstrap.json", specVectorsSHA256, &vectors)
	if len(vectors.Cases) == 0 {
		t.Fatal("testdata/bootstrap.json has no cases")
	}
	return vectors.Cases
}

// readPinnedVectors decodes testdata/name after checking it is the copy from specCommit.
func readPinnedVectors(t *testing.T, name, wantSHA256 string, out any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	if hex.EncodeToString(digest[:]) != wantSHA256 {
		t.Fatalf("testdata/%s is not the copy from spec commit %s", name, specCommit)
	}
	if err := strictjson.Unmarshal(data, out); err != nil {
		t.Fatalf("decode testdata/%s: %v", name, err)
	}
}

func newOperatorKey(t *testing.T) *ecdsa.PrivateKey {
	return newKey(t, elliptic.P256())
}

func newKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// signBootstrap signs the section 2 preimage as the spec writes it.
func signBootstrap(
	t *testing.T,
	key *ecdsa.PrivateKey,
	clusterID string,
	role string,
	raw string,
) []byte {
	t.Helper()
	return sign(t, key, []byte("c8s-bootstrap/v1\x00"+clusterID+"\x00"+role+"\x00"+raw))
}

func sign(t *testing.T, key *ecdsa.PrivateKey, message []byte) []byte {
	t.Helper()
	sig, err := operatorauth.SignDetached(key, message)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(sig)
}

// paddedSignatureWithPlusOrSlash signs testTA until the encoding differs from its unpadded and base64url forms.
func paddedSignatureWithPlusOrSlash(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	for {
		sig := string(signBootstrap(t, key, testClusterID, roleTA, testTA))
		if strings.HasSuffix(sig, "=") && strings.ContainsAny(sig, "+/") {
			return sig
		}
	}
}

func withoutLine(doc, prefix string) string {
	var kept []string
	for _, line := range strings.SplitAfter(doc, "\n") {
		if !strings.HasPrefix(strings.TrimLeft(line, " "), prefix) {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "")
}
