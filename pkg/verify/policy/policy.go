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
	taggedSHA256 = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	hex384       = regexp.MustCompile(`^[0-9a-f]{96}$`)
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

// BootName names the launch measurements of a Trust Authority or of a worker.
type BootName string

const (
	BootTA     BootName = "boot-ta"
	BootWorker BootName = "boot-worker"
)

// History selects which allowlist history the workload check verifies.
type History string

const (
	HistoryStrict History = "strict"
	HistoryActive History = "active"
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
	bootNames = []BootName{BootTA, BootWorker}
	histories = []History{HistoryStrict, HistoryActive}
)

// Policy is a c8s.verify-policy/v1 document that Parse accepted.
type Policy struct {
	TEE      TEE
	Boot     BootCheck
	Cluster  ClusterCheck
	Workload WorkloadCheck
	Operator OperatorCheck
}

// BootCheck is Omitted, Delegated, BootSet or BootChannel.
type BootCheck interface{ isBootCheck() }

// ClusterCheck is Omitted, Delegated, ClusterSet or ClusterChannel.
type ClusterCheck interface{ isClusterCheck() }

// WorkloadCheck is Omitted, WorkloadDelegated, WorkloadSet or WorkloadChannel.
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

// Delegated relies on the proven operator's signed policy.
type Delegated struct {
	Mode string `json:"mode"`
}

// SignedChannel accepts releases with Sigstore provenance from a workflow and a version range.
type SignedChannel struct {
	Mode             string `json:"mode"`
	URLPrefix        string `json:"url_prefix"`
	SigstoreWorkflow string `json:"sigstore_workflow"`
	SemverRange      string `json:"semver_range"`
}

// BootChannel is a signed boot channel limited to AllowedNames.
type BootChannel struct {
	SignedChannel
	AllowedNames []BootName `json:"allowed_names"`
}

// ClusterChannel is a signed channel of c8s releases.
type ClusterChannel struct {
	SignedChannel
}

// WorkloadChannel is a signed allowlist channel of one product.
type WorkloadChannel struct {
	SignedChannel
	Product string  `json:"product"`
	Channel string  `json:"channel"`
	History History `json:"history,omitempty"`
}

// BootSet pins boot manifests and named launch measurements.
type BootSet struct {
	Manifests []ManifestDigest
	Inline    []InlineBoot
}

// ClusterSet pins c8s manifests and root hashes with a component set.
type ClusterSet struct {
	Manifests []ManifestDigest
	Inline    []InlineCluster
}

// WorkloadSet pins allowlist bodies.
type WorkloadSet struct {
	Mode    string            `json:"mode"`
	Refs    []AllowlistDigest `json:"refs"`
	History History           `json:"history,omitempty"`
}

// WorkloadDelegated relies on the proven operator's signed allowlist.
type WorkloadDelegated struct {
	Mode    string  `json:"mode"`
	History History `json:"history,omitempty"`
}

// ManifestDigest pins a manifest by its SHA-256, optionally with the URL it is fetched from.
type ManifestDigest struct {
	URL    string `json:"url,omitempty"`
	SHA256 string `json:"sha256"`
}

// InlineBoot pins the launch measurements of one boot name.
type InlineBoot struct {
	Name BootName `json:"name"`
	TDX  *TDXBoot `json:"tdx,omitempty"`
	SNP  *SNPBoot `json:"snp,omitempty"`
}

// TDXBoot is a TDX launch measurement.
type TDXBoot struct {
	MRTD  string `json:"mrtd"`
	RTMR1 string `json:"rtmr1"`
	RTMR2 string `json:"rtmr2"`
}

// SNPBoot lists accepted SEV-SNP launch measurements.
type SNPBoot struct {
	Measurements []string `json:"measurements"`
}

// InlineCluster pins the root hashes of both roles and a component set.
type InlineCluster struct {
	TARootfs           string `json:"ta_rootfs"`
	WorkerRootfs       string `json:"worker_rootfs"`
	ComponentSetSHA256 string `json:"component_set_sha256"`
}

// AllowlistDigest pins an allowlist body by its SHA-256.
type AllowlistDigest struct {
	SHA256 string `json:"sha256"`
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
func (Delegated) isBootCheck()              {}
func (Delegated) isClusterCheck()           {}
func (BootSet) isBootCheck()                {}
func (BootChannel) isBootCheck()            {}
func (ClusterSet) isClusterCheck()          {}
func (ClusterChannel) isClusterCheck()      {}
func (WorkloadDelegated) isWorkloadCheck()  {}
func (WorkloadSet) isWorkloadCheck()        {}
func (WorkloadChannel) isWorkloadCheck()    {}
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
	p, err := doc.Checks.parse()
	if err != nil {
		return nil, err
	}
	if p.delegatesWithoutOperator() {
		return nil, errors.New("checks: a check in mode operator needs checks.operator in mode set")
	}
	return p, nil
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

func (p *Policy) delegatesWithoutOperator() bool {
	_, operatorOmitted := p.Operator.(Omitted)
	_, bootDelegated := p.Boot.(Delegated)
	_, clusterDelegated := p.Cluster.(Delegated)
	_, workloadDelegated := p.Workload.(WorkloadDelegated)
	return operatorOmitted && (bootDelegated || clusterDelegated || workloadDelegated)
}

func parseBoot(raw json.RawMessage) (BootCheck, error) {
	switch modeOf(raw) {
	case "omit":
		return decode[Omitted](raw)
	case "operator":
		return decode[Delegated](raw)
	case "set":
		manifests, inline, err := parseSet[InlineBoot](raw)
		return BootSet{
			Manifests: manifests,
			Inline:    inline,
		}, err
	case "signed_channel":
		return decode[BootChannel](raw)
	}
	return nil, errUnknownMode
}

func parseCluster(raw json.RawMessage) (ClusterCheck, error) {
	switch modeOf(raw) {
	case "omit":
		return decode[Omitted](raw)
	case "operator":
		return decode[Delegated](raw)
	case "set":
		manifests, inline, err := parseSet[InlineCluster](raw)
		return ClusterSet{
			Manifests: manifests,
			Inline:    inline,
		}, err
	case "signed_channel":
		return decode[ClusterChannel](raw)
	}
	return nil, errUnknownMode
}

func parseWorkload(raw json.RawMessage) (WorkloadCheck, error) {
	switch modeOf(raw) {
	case "omit":
		return decode[Omitted](raw)
	case "operator":
		return parseWorkloadDelegated(raw)
	case "set":
		return parseWorkloadSet(raw)
	case "signed_channel":
		return parseWorkloadChannel(raw)
	}
	return nil, errUnknownMode
}

func parseWorkloadDelegated(raw json.RawMessage) (WorkloadCheck, error) {
	d, err := decode[WorkloadDelegated](raw)
	if err != nil {
		return nil, err
	}
	d.History = strictByDefault(d.History)
	return d, nil
}

func parseWorkloadSet(raw json.RawMessage) (WorkloadCheck, error) {
	s, err := decode[WorkloadSet](raw)
	if err != nil {
		return nil, err
	}
	s.History = strictByDefault(s.History)
	return s, nil
}

func parseWorkloadChannel(raw json.RawMessage) (WorkloadCheck, error) {
	c, err := decode[WorkloadChannel](raw)
	if err != nil {
		return nil, err
	}
	c.History = strictByDefault(c.History)
	return c, nil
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

var errUnknownMode = errors.New("mode: want omit, operator, set or signed_channel")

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

func strictByDefault(h History) History {
	if h == "" {
		return HistoryStrict
	}
	return h
}

type refsDocument struct {
	Mode string            `json:"mode"`
	Refs []json.RawMessage `json:"refs"`
}

// setRefs returns the refs of a set check, refusing an empty list and a repeated ref.
func setRefs(raw json.RawMessage) ([]json.RawMessage, error) {
	set, err := decodeExact[refsDocument](raw)
	if err != nil {
		return nil, err
	}
	canonicalRefs := make([]string, len(set.Refs))
	for i, ref := range set.Refs {
		canonicalRefs[i] = string(ref)
	}
	return set.Refs, inField("refs", checkList(canonicalRefs, func(string) bool { return true }))
}

// parseSet splits the refs of a set check into manifest digests and inline pins.
func parseSet[Inline interface{ validate() error }](raw json.RawMessage) ([]ManifestDigest, []Inline, error) {
	refs, err := setRefs(raw)
	if err != nil {
		return nil, nil, err
	}
	var manifests []ManifestDigest
	var inline []Inline
	for i, ref := range refs {
		if digest, exactErr := decodeExact[ManifestDigest](ref); exactErr == nil {
			err = digest.validate()
			manifests = append(manifests, digest)
		} else {
			var pin Inline
			pin, err = decode[Inline](ref)
			inline = append(inline, pin)
		}
		if err != nil {
			return nil, nil, inField(fmt.Sprintf("refs[%d]", i), err)
		}
	}
	return manifests, inline, nil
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

func (Delegated) validate() error { return nil }

func (c SignedChannel) validate() error {
	switch {
	case !httpsURL.MatchString(c.URLPrefix):
		return errors.New("url_prefix: not an https URL")
	case !httpsURL.MatchString(c.SigstoreWorkflow):
		return errors.New("sigstore_workflow: not an https URL")
	case c.SemverRange == "":
		return errors.New("semver_range: must not be empty")
	}
	return nil
}

func (c BootChannel) validate() error {
	if err := c.SignedChannel.validate(); err != nil {
		return err
	}
	return inField("allowed_names", checkList(c.AllowedNames, member(bootNames)))
}

func (c WorkloadChannel) validate() error {
	switch {
	case c.Product == "":
		return errors.New("product: must not be empty")
	case c.Channel == "":
		return errors.New("channel: must not be empty")
	}
	return errors.Join(c.History.validate(), c.SignedChannel.validate())
}

func (d WorkloadDelegated) validate() error {
	return d.History.validate()
}

func (s WorkloadSet) validate() error {
	return errors.Join(s.History.validate(), inField("refs", checkList(s.Refs, isAllowlistDigest)))
}

func isAllowlistDigest(d AllowlistDigest) bool {
	return taggedSHA256.MatchString(d.SHA256)
}

// validate accepts an absent history, which means strict.
func (h History) validate() error {
	if h != "" && !slices.Contains(histories, h) {
		return errors.New("history: want strict or active")
	}
	return nil
}

func (d ManifestDigest) validate() error {
	switch {
	case d.URL != "" && !httpsURL.MatchString(d.URL):
		return errors.New("url: not an https URL")
	case !taggedSHA256.MatchString(d.SHA256):
		return errors.New("sha256: not a tagged SHA-256")
	}
	return nil
}

func (b InlineBoot) validate() error {
	switch {
	case !slices.Contains(bootNames, b.Name):
		return errors.New("name: want boot-ta or boot-worker")
	case b.TDX == nil && b.SNP == nil:
		return errors.New("needs tdx or snp")
	case b.TDX != nil && !b.TDX.isHex384():
		return errors.New("tdx: mrtd, rtmr1 and rtmr2 must be 96 lowercase hex digits")
	case b.SNP != nil:
		return inField("snp.measurements", checkList(b.SNP.Measurements, hex384.MatchString))
	}
	return nil
}

func (t TDXBoot) isHex384() bool {
	return hex384.MatchString(t.MRTD) && hex384.MatchString(t.RTMR1) && hex384.MatchString(t.RTMR2)
}

func (c InlineCluster) validate() error {
	if !taggedSHA256.MatchString(c.TARootfs) || !taggedSHA256.MatchString(c.WorkerRootfs) || !taggedSHA256.MatchString(c.ComponentSetSHA256) {
		return errors.New("ta_rootfs, worker_rootfs and component_set_sha256 must be tagged SHA-256 digests")
	}
	return nil
}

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
