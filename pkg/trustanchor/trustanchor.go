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
	"encoding/pem"
	"errors"
	"fmt"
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

type taFields struct {
	ReplicaSlots     int    `json:"replica_slots"`
	KMSTLSSPKISHA256 string `json:"kms_tls_spki_sha256,omitempty"`
}

var (
	// The spec schema's patterns; [^\s\v\p{Z}\x{feff}\\] spells ECMA-262 [^\s\\].
	httpsURL     = regexp.MustCompile(`^https://(?:\[[a-fA-F0-9:.]+\]|[a-zA-Z0-9.-]+)(?::[0-9]{1,5})?(?:[/?#][^\s\v\p{Z}\x{feff}\\]*)?$`)
	pemPublicKey = regexp.MustCompile(`^-----BEGIN PUBLIC KEY-----\r?\n(?:[A-Za-z0-9+/]+\r?\n)*[A-Za-z0-9+/]+={0,2}\r?\n-----END PUBLIC KEY-----(?:\r?\n)?$`)
	taggedSHA256 = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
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
	if s.OperatorIdentity != "" && !httpsURL.MatchString(s.OperatorIdentity) {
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

func isNonEmptyWithoutNUL(s string) bool {
	return s != "" && !strings.ContainsRune(s, 0)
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
