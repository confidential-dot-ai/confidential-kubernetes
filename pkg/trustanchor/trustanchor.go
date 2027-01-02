// Package trustanchor parses c8s-trust-anchor/v1 documents. A node boots with
// one as a measured launch file, whose digest its runtime log and attestation
// cover. The anchor fixes the node's cluster, initial operator keys and role:
// a Trust Authority (TA) replica, which issues mesh certificates, or a worker.
package trustanchor

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/confidential-dot-ai/attestation-go/runtimemeasure"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/launchfiles"
)

const (
	schema         = "c8s-trust-anchor/v1"
	maxAnchorBytes = 64 << 10 // the spec's trust-anchor.json maximum
)

// FrontDoorMode is how clients reach a worker's router, its client-facing
// service: FrontDoorTA pins the router's attested TLS leaf instead of WebPKI,
// FrontDoorACME requires both, FrontDoorWebPKI attests only inside PQ sessions,
// and FrontDoorNone marks a worker that runs no router.
type FrontDoorMode string

const (
	FrontDoorTA     FrontDoorMode = "ta"
	FrontDoorACME   FrontDoorMode = "acme"
	FrontDoorWebPKI FrontDoorMode = "webpki"
	FrontDoorNone   FrontDoorMode = "none"
)

var frontDoorModes = []FrontDoorMode{FrontDoorTA, FrontDoorACME, FrontDoorWebPKI, FrontDoorNone}

// TA is a Trust Authority anchor. OperatorIdentity and KMSTLSSPKISHA256 are
// empty when absent; the document may not hold them as "" or null.
// KMSTLSSPKISHA256 is sha256:<hex> of the KMS TLS key's SPKI.
type TA struct {
	ClusterID        string
	OperatorIdentity string
	OperatorKeys     []*ecdsa.PublicKey
	ReplicaSlots     int
	KMSTLSSPKISHA256 string
}

// Worker is a worker anchor. OperatorIdentity is empty when absent. TAGenesis
// is the genesis hash of the TA's public chain. NVIDIAGPUModels nil allows
// attested confidential-mode GPUs or none, empty forbids NVIDIA devices, and a
// list requires attested confidential-mode GPUs of those models.
type Worker struct {
	ClusterID        string
	OperatorIdentity string
	OperatorKeys     []*ecdsa.PublicKey
	Pool             string
	TAGenesis        [32]byte
	FrontDoorMode    FrontDoorMode
	NVIDIAGPUModels  *[]string
}

type sharedFields struct {
	Schema           string   `json:"schema"`
	ClusterID        string   `json:"cluster_id"`
	OperatorIdentity string   `json:"operator_identity,omitempty"`
	OperatorKeys     []string `json:"operator_keys"`
	Role             string   `json:"role"`
}

// taDocument has no worker field, so jcs.UnmarshalExact refuses a worker section.
type taDocument struct {
	sharedFields
	TA taFields `json:"ta"`
}

// workerDocument has no ta field, so jcs.UnmarshalExact refuses a TA section.
type workerDocument struct {
	sharedFields
	Worker workerFields `json:"worker"`
}

type taFields struct {
	ReplicaSlots     int    `json:"replica_slots"`
	KMSTLSSPKISHA256 string `json:"kms_tls_spki_sha256,omitempty"`
}

type workerFields struct {
	Pool            string        `json:"pool"`
	TAGenesis       string        `json:"ta_genesis"`
	FrontDoorMode   FrontDoorMode `json:"front_door_mode"`
	NVIDIAGPUModels *[]string     `json:"nvidia_gpu_models,omitempty"`
}

var (
	// The spec schema's patterns.
	// INVARIANT: URL characters are visible ASCII other than backslash (spec format uri).
	httpsURL     = regexp.MustCompile(`^https://(?:\[[a-fA-F0-9:.]+\]|[a-zA-Z0-9.-]+)(?::[0-9]{1,5})?(?:[/?#][!-\[\]-~]*)?$`)
	pemPublicKey = regexp.MustCompile(`^-----BEGIN PUBLIC KEY-----\r?\n(?:[A-Za-z0-9+/]+\r?\n)*[A-Za-z0-9+/]+={0,2}\r?\n-----END PUBLIC KEY-----(?:\r?\n)?$`)
	taggedSHA256 = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	hex256       = regexp.MustCompile(`^[0-9a-f]{64}$`) // 256 bits as lowercase hex
)

// ParseTA parses a Trust Authority anchor and refuses any other role.
func ParseTA(raw []byte) (TA, error) {
	var doc taDocument
	if err := jcs.UnmarshalExact(raw, maxAnchorBytes, &doc); err != nil {
		return TA{}, err
	}
	keys, err := doc.parse(launchfiles.TA)
	if err != nil {
		return TA{}, err
	}
	if err := doc.TA.validate(); err != nil {
		return TA{}, err
	}
	return TA{
		ClusterID:        doc.ClusterID,
		OperatorIdentity: doc.OperatorIdentity,
		OperatorKeys:     keys,
		ReplicaSlots:     doc.TA.ReplicaSlots,
		KMSTLSSPKISHA256: doc.TA.KMSTLSSPKISHA256,
	}, nil
}

// ParseWorker parses a worker anchor and refuses any other role.
func ParseWorker(raw []byte) (Worker, error) {
	var doc workerDocument
	if err := jcs.UnmarshalExact(raw, maxAnchorBytes, &doc); err != nil {
		return Worker{}, err
	}
	keys, err := doc.parse(launchfiles.Worker)
	if err != nil {
		return Worker{}, err
	}
	genesis, err := doc.Worker.parse()
	if err != nil {
		return Worker{}, err
	}
	return Worker{
		ClusterID:        doc.ClusterID,
		OperatorIdentity: doc.OperatorIdentity,
		OperatorKeys:     keys,
		Pool:             doc.Worker.Pool,
		TAGenesis:        genesis,
		FrontDoorMode:    doc.Worker.FrontDoorMode,
		NVIDIAGPUModels:  doc.Worker.NVIDIAGPUModels,
	}, nil
}

// Digest is sha256:<hex> of the exact bytes, the anchor's runtime log value.
func Digest(raw []byte) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
}

// parse checks the fields both roles share and returns the operator keys.
func (s sharedFields) parse(role string) ([]*ecdsa.PublicKey, error) {
	if s.Schema != schema || s.Role != role {
		return nil, fmt.Errorf("trust anchor must have schema %s and role %s", schema, role)
	}
	if !isNonEmptyWithoutNUL(s.ClusterID) {
		return nil, errors.New("cluster_id must be non-empty and hold no NUL")
	}
	if s.OperatorIdentity != "" && !isHTTPSURL(s.OperatorIdentity) {
		return nil, errors.New("operator_identity must be an https URL")
	}
	return parseOperatorKeys(s.OperatorKeys)
}

func (t taFields) validate() error {
	if t.ReplicaSlots != 1 && t.ReplicaSlots != 3 && t.ReplicaSlots != 5 {
		return errors.New("replica_slots must be 1, 3 or 5")
	}
	if t.KMSTLSSPKISHA256 != "" && !taggedSHA256.MatchString(t.KMSTLSSPKISHA256) {
		return errors.New("kms_tls_spki_sha256 must be a tagged SHA-256")
	}
	return nil
}

// parse checks the worker section and returns the decoded ta_genesis.
func (w workerFields) parse() ([32]byte, error) {
	if !isNonEmptyWithoutNUL(w.Pool) {
		return [32]byte{}, errors.New("pool must be non-empty and hold no NUL")
	}
	if !slices.Contains(frontDoorModes, w.FrontDoorMode) {
		return [32]byte{}, errors.New("front_door_mode must be ta, acme, webpki or none")
	}
	if w.NVIDIAGPUModels != nil && !areDistinctModels(*w.NVIDIAGPUModels) {
		return [32]byte{}, errors.New("nvidia_gpu_models must be distinct, non-empty and hold no NUL")
	}
	genesis, err := hex.DecodeString(w.TAGenesis)
	if err != nil || !hex256.MatchString(w.TAGenesis) {
		return [32]byte{}, errors.New("ta_genesis must be 64 lowercase hex characters")
	}
	return [32]byte(genesis), nil
}

func areDistinctModels(models []string) bool {
	seen := map[string]bool{}
	for _, model := range models {
		if !isNonEmptyWithoutNUL(model) || seen[model] {
			return false
		}
		seen[model] = true
	}
	return true
}

func isNonEmptyWithoutNUL(s string) bool {
	return s != "" && !strings.ContainsRune(s, 0)
}

// isHTTPSURL also requires url.Parse to accept text: a bracketed host must be IPv6,
// and escapes in the path and fragment must be valid.
func isHTTPSURL(text string) bool {
	_, err := url.Parse(text)
	return httpsURL.MatchString(text) && err == nil
}

// parseOperatorKeys refuses two texts that decode to one public key.
func parseOperatorKeys(texts []string) ([]*ecdsa.PublicKey, error) {
	if len(texts) == 0 {
		return nil, errors.New("trust anchor must hold at least one operator key")
	}
	keys := make([]*ecdsa.PublicKey, 0, len(texts))
	for i, text := range texts {
		key, err := parseP256PublicKey(text)
		if err != nil {
			return nil, fmt.Errorf("operator key %d is not a headerless PEM ECDSA P-256 key", i)
		}
		if slices.ContainsFunc(keys, func(earlier *ecdsa.PublicKey) bool { return earlier.Equal(key) }) {
			return nil, fmt.Errorf("operator key %d repeats an earlier key", i)
		}
		keys = append(keys, key)
	}
	return keys, nil
}

// parseP256PublicKey requires the schema's text form, then parses the key's DER
// and requires it to be the key's one SPKI encoding.
func parseP256PublicKey(text string) (*ecdsa.PublicKey, error) {
	if !pemPublicKey.MatchString(text) {
		return nil, errors.New("key text does not match the schema")
	}
	key, err := runtimemeasure.ParsePublicKeyPEM([]byte(text))
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode([]byte(text))
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil || !bytes.Equal(der, block.Bytes) {
		return nil, errors.New("key DER is not its SPKI encoding")
	}
	return key, nil
}
