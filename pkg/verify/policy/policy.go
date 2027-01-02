// Package policy parses c8s.verify-policy/v1 documents: which checks a verifier
// runs and what each check pins. Parsing does no I/O.
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
)

// Schema identifies a verify policy document.
const Schema = "c8s.verify-policy/v1"

const maxPolicyBytes = 64 << 10

// Patterns of github.com/confidential-dot-ai/attestation-spec schemas/common.schema.json; httpsURL spells ECMAScript \s out.
var (
	httpsURL     = regexp.MustCompile(`^https://(?:\[[a-fA-F0-9:.]+\]|[a-zA-Z0-9.-]+)(?::[0-9]{1,5})?(?:[/?#][^\s\v\p{Z}\x{feff}\\]*)?$`)
	pemPublicKey = regexp.MustCompile(`^-----BEGIN PUBLIC KEY-----\r?\n(?:[A-Za-z0-9+/]+\r?\n)*[A-Za-z0-9+/]+={0,2}\r?\n-----END PUBLIC KEY-----(?:\r?\n)?$`)
)

// Platform is a CPU TEE.
type Platform string

const (
	PlatformTDX Platform = "tdx"
	PlatformSNP Platform = "snp"
)

// TDXStatus is an Intel TCB status.
type TDXStatus string

const (
	TDXUpToDate                          TDXStatus = "UpToDate"
	TDXSWHardeningNeeded                 TDXStatus = "SWHardeningNeeded"
	TDXConfigurationNeeded               TDXStatus = "ConfigurationNeeded"
	TDXConfigurationAndSWHardeningNeeded TDXStatus = "ConfigurationAndSWHardeningNeeded"
	TDXOutOfDate                         TDXStatus = "OutOfDate"
	TDXOutOfDateConfigurationNeeded      TDXStatus = "OutOfDateConfigurationNeeded"
)

var (
	platforms   = []Platform{PlatformTDX, PlatformSNP}
	tdxStatuses = []TDXStatus{
		TDXUpToDate,
		TDXSWHardeningNeeded,
		TDXConfigurationNeeded,
		TDXConfigurationAndSWHardeningNeeded,
		TDXOutOfDate,
		TDXOutOfDateConfigurationNeeded,
	}
)

// Policy is a c8s.verify-policy/v1 document that Parse accepted.
type Policy struct {
	TEE      TEE
	Boot     BootCheck
	Cluster  ClusterCheck
	Workload WorkloadCheck
	Operator OperatorCheck
}

// BootCheck is how the boot check pins launch measurements.
type BootCheck interface{ isBootCheck() }

// ClusterCheck is how the cluster check pins c8s releases.
type ClusterCheck interface{ isClusterCheck() }

// WorkloadCheck is how the workload check pins allowlists.
type WorkloadCheck interface{ isWorkloadCheck() }

// OperatorCheck is Omitted, OperatorKeys or OperatorIdentities.
type OperatorCheck interface{ isOperatorCheck() }

// TEE lists the accepted platforms and the TCB each must meet.
type TEE struct {
	Platforms      []Platform  `json:"platforms"`
	TDXTCBStatuses []TDXStatus `json:"tdx_tcb_statuses,omitempty"`
	SNPMinTCB      *SNPMinTCB  `json:"snp_min_tcb,omitempty"`
}

// SNPMinTCB holds the TCB floor of each accepted AMD generation.
type SNPMinTCB struct {
	Milan *SNPFloor   `json:"milan,omitempty"`
	Genoa *SNPFloor   `json:"genoa,omitempty"`
	Turin *TurinFloor `json:"turin,omitempty"`
}

// SNPFloor is a minimum SEV-SNP TCB version.
type SNPFloor struct {
	Bootloader uint8 `json:"bootloader"`
	TEE        uint8 `json:"tee"`
	SNP        uint8 `json:"snp"`
	Microcode  uint8 `json:"microcode"`
}

// TurinFloor adds the FMC component that Turin reports.
type TurinFloor struct {
	SNPFloor
	FMC uint8 `json:"fmc"`
}

// Omitted is a check the verifier skips.
type Omitted struct {
	Mode string `json:"mode"`
}

// OperatorKeys trusts the listed operator public keys under a local ID.
type OperatorKeys struct {
	Mode        string   `json:"mode"`
	ID          string   `json:"id"`
	Keys        []string `json:"keys"`
	MinChainSeq *uint64  `json:"min_chain_seq,omitempty"`
}

// OperatorIdentities lists the operator identity URLs that the measured anchors must name.
type OperatorIdentities struct {
	Mode        string             `json:"mode"`
	Identities  []OperatorIdentity `json:"identities"`
	MinChainSeq *uint64            `json:"min_chain_seq,omitempty"`
}

// OperatorIdentity is the URL of an operator identity.
type OperatorIdentity struct {
	URL string `json:"url"`
}

func (Omitted) isBootCheck()                {}
func (Omitted) isClusterCheck()             {}
func (Omitted) isWorkloadCheck()            {}
func (Omitted) isOperatorCheck()            {}
func (OperatorKeys) isOperatorCheck()       {}
func (OperatorIdentities) isOperatorCheck() {}

// Parse decodes a verify policy that a person wrote, refusing whatever the schema refuses.
// Errors do not quote values.
func Parse(raw []byte) (*Policy, error) {
	p, err := parse(raw)
	if err != nil {
		return nil, fmt.Errorf("verify policy: %w", err)
	}
	return p, nil
}

func parse(raw []byte) (*Policy, error) {
	if len(raw) > maxPolicyBytes {
		return nil, jcs.ErrTooLarge
	}
	canonical, err := jcs.Canonicalize(raw)
	if err != nil {
		return nil, err
	}
	doc, err := decodeExact[document](canonical)
	if err != nil {
		return nil, err
	}
	if doc.Schema != Schema {
		return nil, fmt.Errorf("schema: want %q", Schema)
	}
	return doc.Checks.parse()
}

type document struct {
	Schema string    `json:"schema"`
	Checks rawChecks `json:"checks"`
}

type rawChecks struct {
	TEE      json.RawMessage `json:"tee"`
	Boot     json.RawMessage `json:"boot"`
	Cluster  json.RawMessage `json:"cluster"`
	Policy   json.RawMessage `json:"policy"`
	Operator json.RawMessage `json:"operator"`
}

func (c rawChecks) parse() (*Policy, error) {
	tee, teeErr := decode[TEE](c.TEE)
	boot, bootErr := parseBoot(c.Boot)
	cluster, clusterErr := parseCluster(c.Cluster)
	workload, workloadErr := parseWorkload(c.Policy)
	operator, operatorErr := parseOperator(c.Operator)
	err := errors.Join(
		inField("checks.tee", teeErr),
		inField("checks.boot", bootErr),
		inField("checks.cluster", clusterErr),
		inField("checks.policy", workloadErr),
		inField("checks.operator", operatorErr),
	)
	if err != nil {
		return nil, err
	}
	return &Policy{
		TEE:      tee,
		Boot:     boot,
		Cluster:  cluster,
		Workload: workload,
		Operator: operator,
	}, nil
}

func parseBoot(raw json.RawMessage) (BootCheck, error) {
	switch modeOf(raw) {
	case "omit":
		return decode[Omitted](raw)
	}
	return nil, errUnknownMode
}

func parseCluster(raw json.RawMessage) (ClusterCheck, error) {
	switch modeOf(raw) {
	case "omit":
		return decode[Omitted](raw)
	}
	return nil, errUnknownMode
}

func parseWorkload(raw json.RawMessage) (WorkloadCheck, error) {
	switch modeOf(raw) {
	case "omit":
		return decode[Omitted](raw)
	}
	return nil, errUnknownMode
}

func parseOperator(raw json.RawMessage) (OperatorCheck, error) {
	switch modeOf(raw) {
	case "omit":
		return decode[Omitted](raw)
	case "set":
		return parseKeysOrIdentities(raw)
	}
	return nil, errors.New("mode: want omit or set")
}

func parseKeysOrIdentities(raw json.RawMessage) (OperatorCheck, error) {
	if keys, err := decodeExact[OperatorKeys](raw); err == nil {
		return keys, keys.validate()
	}
	return decode[OperatorIdentities](raw)
}

var errUnknownMode = errors.New("mode: want omit")

// modeOf reads the mode a check selects; decode then requires the check to match that mode's type exactly.
func modeOf(raw json.RawMessage) string {
	var check struct {
		Mode string `json:"mode"`
	}
	if json.Unmarshal(raw, &check) != nil {
		return ""
	}
	return check.Mode
}

// decodeExact decodes a canonical JSON value into T, refusing unknown, missing and reformatted fields.
func decodeExact[T any](raw json.RawMessage) (T, error) {
	var v T
	err := jcs.UnmarshalExact(raw, maxPolicyBytes, &v)
	return v, err
}

func decode[T interface{ validate() error }](raw json.RawMessage) (T, error) {
	v, err := decodeExact[T](raw)
	if err != nil {
		return v, err
	}
	return v, v.validate()
}

// checkList refuses an empty or null list, an element that valid refuses and a repeated element.
func checkList[T comparable](items []T, valid func(T) bool) error {
	if len(items) == 0 {
		return errors.New("must not be empty")
	}
	seen := make(map[T]bool, len(items))
	for i, item := range items {
		if !valid(item) {
			return fmt.Errorf("[%d]: invalid", i)
		}
		if seen[item] {
			return fmt.Errorf("[%d]: duplicate", i)
		}
		seen[item] = true
	}
	return nil
}

func member[T comparable](set []T) func(T) bool {
	return func(v T) bool { return slices.Contains(set, v) }
}

func inField(name string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", name, err)
}

func (t TEE) validate() error {
	if err := checkList(t.Platforms, member(platforms)); err != nil {
		return inField("platforms", err)
	}
	if slices.Contains(t.Platforms, PlatformTDX) && t.TDXTCBStatuses == nil {
		return errors.New("tdx_tcb_statuses: required for tdx")
	}
	if slices.Contains(t.Platforms, PlatformSNP) && t.SNPMinTCB == nil {
		return errors.New("snp_min_tcb: required for snp")
	}
	if t.TDXTCBStatuses != nil {
		if err := checkList(t.TDXTCBStatuses, member(tdxStatuses)); err != nil {
			return inField("tdx_tcb_statuses", err)
		}
	}
	if t.SNPMinTCB != nil && !t.SNPMinTCB.namesGeneration() {
		return errors.New("snp_min_tcb: must name a generation")
	}
	return nil
}

func (m SNPMinTCB) namesGeneration() bool {
	return m.Milan != nil || m.Genoa != nil || m.Turin != nil
}

func (Omitted) validate() error { return nil }

func (k OperatorKeys) validate() error {
	if k.ID == "" {
		return errors.New("id: must not be empty")
	}
	return inField("keys", checkList(k.Keys, pemPublicKey.MatchString))
}

func (o OperatorIdentities) validate() error {
	return inField("identities", checkList(o.Identities, isHTTPSIdentity))
}

func isHTTPSIdentity(i OperatorIdentity) bool {
	return httpsURL.MatchString(i.URL)
}
