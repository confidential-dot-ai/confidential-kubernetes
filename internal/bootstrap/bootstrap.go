// Package bootstrap authenticates and decodes bootstrap.yaml, the private
// operator-signed launch configuration of a Trust Authority (TA) or worker VM.
// The contract is section 2, "Launch and bootstrap", of PROTOCOL.md in
// github.com/confidential-dot-ai/attestation-spec.
package bootstrap

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/yamlutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/operatorauth"
)

const schema = "c8s-bootstrap/v1"

const (
	roleTA     = "ta"
	roleWorker = "worker"
)

var (
	ErrSignature = errors.New("bootstrap.yaml.sig is not a valid signature by an initial operator key")
	ErrScope     = errors.New("bootstrap.yaml names a cluster or role other than the trust anchor's")
)

type header struct {
	Schema    string `yaml:"schema"`
	ClusterID string `yaml:"cluster_id"`
	Role      string `yaml:"role"`
}

// TA is the bootstrap of a Trust Authority VM.
type TA struct {
	header         `yaml:",inline"`
	HAEndpoints    []string `yaml:"ha_endpoints"`
	NodeCIDRs      []string `yaml:"node_cidrs"`
	PodCIDR        string   `yaml:"pod_cidr"`
	ServiceCIDR    string   `yaml:"service_cidr"`
	InputConfigMap string   `yaml:"input_configmap"`
	KMSURL         string   `yaml:"kms_url"`
}

// Worker is the bootstrap of a worker VM.
type Worker struct {
	header          `yaml:",inline"`
	TAAddress       string           `yaml:"ta_address"`
	Kubernetes      Kubernetes       `yaml:"kubernetes"`
	RegistryMirrors []RegistryMirror `yaml:"registry_mirrors"`
}

// Kubernetes is the cluster a worker VM joins.
type Kubernetes struct {
	APIServer     string `yaml:"api_server"`
	CACertificate string `yaml:"ca_certificate"`
	PodCIDR       string `yaml:"pod_cidr"`
	ServiceCIDR   string `yaml:"service_cidr"`
	ClusterDNS    string `yaml:"cluster_dns"`
}

// RegistryMirror is an endpoint a worker VM pulls one registry's images from.
type RegistryMirror struct {
	Registry string `yaml:"registry"`
	Endpoint string `yaml:"endpoint"`
}

type document interface {
	TA | Worker
	validate() error
}

// VerifyTA verifies sig over raw for the TA of clusterID under one of
// initialOperatorKeys, then decodes raw. clusterID and initialOperatorKeys
// must come from the measured trust anchor.
func VerifyTA(
	clusterID string,
	initialOperatorKeys []*ecdsa.PublicKey,
	raw []byte,
	sig []byte,
) (TA, error) {
	return verifyThenDecode[TA](clusterID, roleTA, initialOperatorKeys, raw, sig)
}

// VerifyWorker verifies sig over raw for a worker of clusterID under one of
// initialOperatorKeys, then decodes raw. clusterID and initialOperatorKeys
// must come from the measured trust anchor.
func VerifyWorker(
	clusterID string,
	initialOperatorKeys []*ecdsa.PublicKey,
	raw []byte,
	sig []byte,
) (Worker, error) {
	return verifyThenDecode[Worker](clusterID, roleWorker, initialOperatorKeys, raw, sig)
}

func verifyThenDecode[T document](
	clusterID string,
	role string,
	initialOperatorKeys []*ecdsa.PublicKey,
	raw []byte,
	sig []byte,
) (T, error) {
	var zero T
	if !isValidClusterID(clusterID) {
		return zero, errors.New("trust anchor cluster_id must be non-empty and must not contain NUL")
	}
	if err := verifySignature(initialOperatorKeys, signedMessage(clusterID, role, raw), sig); err != nil {
		return zero, err
	}
	// INVARIANT: raw is parsed only after its signature verified.
	if err := checkSchemaAndScope(clusterID, role, raw); err != nil {
		return zero, err
	}
	return decodeDocument[T](raw)
}

func isValidClusterID(clusterID string) bool {
	return clusterID != "" && !strings.Contains(clusterID, "\x00")
}

func signedMessage(clusterID, role string, raw []byte) []byte {
	message := []byte(schema + "\x00" + clusterID + "\x00" + role + "\x00")
	return append(message, raw...)
}

func verifySignature(initialOperatorKeys []*ecdsa.PublicKey, message, sig []byte) error {
	if !areP256Keys(initialOperatorKeys) {
		return fmt.Errorf("%w: operator keys must be P-256", ErrSignature)
	}
	if !isPaddedBase64WithoutWhitespace(sig) {
		return fmt.Errorf("%w: not padded base64 without whitespace", ErrSignature)
	}
	if err := operatorauth.VerifyDetached(initialOperatorKeys, message, string(sig)); err != nil {
		return fmt.Errorf("%w: %v", ErrSignature, err)
	}
	return nil
}

func areP256Keys(keys []*ecdsa.PublicKey) bool {
	for _, key := range keys {
		if key == nil || key.Curve != elliptic.P256() {
			return false
		}
	}
	return true
}

func isPaddedBase64WithoutWhitespace(text []byte) bool {
	decoded, err := base64.StdEncoding.DecodeString(string(text))
	return err == nil && base64.StdEncoding.EncodeToString(decoded) == string(text)
}

// checkSchemaAndScope reads only the schema, cluster and role, so a document
// for the other role fails on its scope rather than on its fields.
func checkSchemaAndScope(clusterID, role string, raw []byte) error {
	tree, err := yamlutil.DecodeTree(raw)
	if err != nil {
		return fmt.Errorf("bootstrap.yaml: %w", err)
	}
	var h header
	if err := tree.Decode(&h); err != nil {
		return fmt.Errorf("bootstrap.yaml: %w", err)
	}
	if h.Schema != schema {
		return fmt.Errorf("bootstrap.yaml: schema must be %s", schema)
	}
	if h.ClusterID != clusterID || h.Role != role {
		return ErrScope
	}
	return nil
}

func decodeDocument[T document](raw []byte) (T, error) {
	var zero, doc T
	if err := yamlutil.Decode(raw, &doc); err != nil {
		return zero, fmt.Errorf("bootstrap.yaml: %w", err)
	}
	if err := doc.validate(); err != nil {
		return zero, fmt.Errorf("bootstrap.yaml: %w", err)
	}
	return doc, nil
}

func (ta TA) validate() error {
	if !ta.hasRequiredFields() {
		return errors.New("a TA needs ha_endpoints, node_cidrs, pod_cidr, service_cidr and input_configmap")
	}
	return checkNodeCIDRsDisjoint(ta.NodeCIDRs, ta.PodCIDR, ta.ServiceCIDR)
}

func (ta TA) hasRequiredFields() bool {
	return len(ta.HAEndpoints) > 0 && !slices.Contains(ta.HAEndpoints, "") && len(ta.NodeCIDRs) > 0 &&
		ta.PodCIDR != "" && ta.ServiceCIDR != "" && ta.InputConfigMap != ""
}

func (w Worker) validate() error {
	if !w.hasRequiredFields() {
		return errors.New("a worker needs ta_address, kubernetes with all five fields, and a registry and endpoint per mirror")
	}
	return nil
}

func (w Worker) hasRequiredFields() bool {
	k := w.Kubernetes
	return w.TAAddress != "" && k.APIServer != "" && k.CACertificate != "" && k.PodCIDR != "" &&
		k.ServiceCIDR != "" && k.ClusterDNS != "" && !slices.ContainsFunc(w.RegistryMirrors, isIncompleteMirror)
}

func isIncompleteMirror(mirror RegistryMirror) bool {
	return mirror.Registry == "" || mirror.Endpoint == ""
}

func checkNodeCIDRsDisjoint(nodeCIDRs []string, podCIDR, serviceCIDR string) error {
	pod, err := parseIPv4Prefix("pod_cidr", podCIDR)
	if err != nil {
		return err
	}
	service, err := parseIPv4Prefix("service_cidr", serviceCIDR)
	if err != nil {
		return err
	}
	for _, cidr := range nodeCIDRs {
		node, err := parseIPv4Prefix("node_cidrs", cidr)
		if err != nil {
			return err
		}
		if node.Overlaps(pod) || node.Overlaps(service) {
			return fmt.Errorf("node_cidrs entry %s overlaps pod_cidr or service_cidr", cidr)
		}
	}
	return nil
}

func parseIPv4Prefix(field, cidr string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%s: %w", field, err)
	}
	if !prefix.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("%s: %s is not an IPv4 CIDR", field, cidr)
	}
	return prefix, nil
}
