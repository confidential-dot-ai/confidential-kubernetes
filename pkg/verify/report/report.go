// Package report builds and reads c8s.verify-report/v1 documents: the outcome of
// each verification check and the verdict that follows from them.
package report

import (
	"errors"
	"fmt"
	"regexp"
	"slices"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/verify/policy"
)

// Schema identifies a verify report document.
const Schema = "c8s.verify-report/v1"

const maxReportBytes = 1 << 20

const maxJSONInteger = 1<<53 - 1

// Patterns of github.com/confidential-dot-ai/attestation-spec schemas/common.schema.json.
var (
	hex256       = regexp.MustCompile(`^[0-9a-f]{64}$`)
	taggedSHA256 = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	gitCommit    = regexp.MustCompile(`^[0-9a-f]{40}$`)
	pemPublicKey = regexp.MustCompile(`^-----BEGIN PUBLIC KEY-----\r?\n(?:[A-Za-z0-9+/]+\r?\n)*[A-Za-z0-9+/]+={0,2}\r?\n-----END PUBLIC KEY-----(?:\r?\n)?$`)
)

// Verdict summarizes the checks of a report.
type Verdict string

const (
	VerdictVerified             Verdict = "verified"
	VerdictVerifiedWithWarnings Verdict = "verified_with_warnings"
	VerdictFailed               Verdict = "failed"
)

// Status is the outcome of one check.
type Status string

const (
	StatusProven     Status = "proven"
	StatusDelegated  Status = "delegated"
	StatusActiveOnly Status = "active_only"
	StatusUnverified Status = "unverified"
	StatusUngrounded Status = "ungrounded"
	StatusFailed     Status = "failed"
)

// ErrorCode names why a check failed or is ungrounded.
type ErrorCode string

// ErrUngrounded is the code of every ungrounded check.
const ErrUngrounded ErrorCode = "ERR_UNGROUNDED"

// Codes of a failed check; failureCodes lists each of them.
const (
	ErrQuoteInvalid            ErrorCode = "ERR_QUOTE_INVALID"
	ErrCollateralExpired       ErrorCode = "ERR_COLLATERAL_EXPIRED"
	ErrCollateralRevoked       ErrorCode = "ERR_COLLATERAL_REVOKED"
	ErrTCBRejected             ErrorCode = "ERR_TCB_REJECTED"
	ErrTranscriptMismatch      ErrorCode = "ERR_TRANSCRIPT_MISMATCH"
	ErrLeafNotRouter           ErrorCode = "ERR_LEAF_NOT_ROUTER"
	ErrChainInvalid            ErrorCode = "ERR_CHAIN_INVALID"
	ErrRTLogMismatch           ErrorCode = "ERR_RTLOG_MISMATCH"
	ErrManifestSigstoreInvalid ErrorCode = "ERR_MANIFEST_SIGSTORE_INVALID"
	ErrCrossLayerMismatch      ErrorCode = "ERR_CROSS_LAYER_MISMATCH"
	ErrPolicyMismatch          ErrorCode = "ERR_POLICY_MISMATCH"
)

// WarningCode names a weaker guarantee that a successful check gives.
type WarningCode string

const (
	WarningSNPKMRUngrounded  WarningCode = "SNP_KMR_UNGROUNDED"
	WarningActiveOnlyHistory WarningCode = "ACTIVE_ONLY_HISTORY"
)

var (
	failureCodes = []ErrorCode{
		ErrQuoteInvalid,
		ErrCollateralExpired,
		ErrCollateralRevoked,
		ErrTCBRejected,
		ErrTranscriptMismatch,
		ErrLeafNotRouter,
		ErrChainInvalid,
		ErrRTLogMismatch,
		ErrManifestSigstoreInvalid,
		ErrCrossLayerMismatch,
		ErrPolicyMismatch,
	}
	tdxStatuses = []policy.TDXStatus{
		policy.TDXUpToDate,
		policy.TDXSWHardeningNeeded,
		policy.TDXConfigurationNeeded,
		policy.TDXConfigurationAndSWHardeningNeeded,
		policy.TDXOutOfDate,
		policy.TDXOutOfDateConfigurationNeeded,
	}
	bootNames = map[string]policy.BootName{
		"ta":     policy.BootTA,
		"worker": policy.BootWorker,
	}
	teeStatuses      = []Status{StatusProven, StatusFailed}
	releaseStatuses  = []Status{StatusProven, StatusDelegated, StatusUnverified, StatusFailed, StatusUngrounded}
	workloadStatuses = []Status{StatusProven, StatusDelegated, StatusActiveOnly, StatusUnverified, StatusFailed, StatusUngrounded}
	operatorStatuses = []Status{StatusProven, StatusUnverified, StatusFailed}
)

// Report is a c8s.verify-report/v1 document; its verdict follows from Checks.
type Report struct {
	EvalTime uint64           `json:"eval_time"`
	Cluster  *ClusterIdentity `json:"cluster,omitempty"`
	Checks   Checks           `json:"checks"`
}

// ClusterIdentity names the cluster and the chain head that a proven TEE check verified.
type ClusterIdentity struct {
	ClusterID               string `json:"cluster_id"`
	TAGenesis               string `json:"ta_genesis"`
	HeadSeq                 uint64 `json:"head_seq"`
	HeadHash                string `json:"head_hash"`
	HeadSignerPubkeyPEM     string `json:"head_signer_pubkey_pem"`
	TATrustAnchorSHA256     string `json:"ta_trust_anchor_sha256"`
	RouterTrustAnchorSHA256 string `json:"router_trust_anchor_sha256"`
}

// Checks holds one row per check.
type Checks struct {
	TEE      TEECheck      `json:"tee"`
	Boot     BootCheck     `json:"boot"`
	Cluster  ClusterCheck  `json:"cluster"`
	Workload WorkloadCheck `json:"policy"`
	Operator OperatorCheck `json:"operator"`
}

// Outcome is the status, error code and warnings that every row carries.
type Outcome struct {
	Status       Status        `json:"status"`
	ErrorCode    ErrorCode     `json:"error_code,omitempty"`
	WarningCodes []WarningCode `json:"warning_codes"`
}

// TEECheck is the hardware check; a proven row names the TCB of both TEEs.
type TEECheck struct {
	Outcome
	RouterTCB *TCB `json:"router_tcb,omitempty"`
	TATCB     *TCB `json:"ta_tcb,omitempty"`
}

// TCB is the platform of a TEE and, for TDX only, its Intel TCB status.
type TCB struct {
	Platform policy.Platform  `json:"platform"`
	Status   policy.TDXStatus `json:"status,omitempty"`
}

// BootCheck is the launch measurement check.
type BootCheck struct {
	Outcome
	Matched []BootMatch `json:"matched,omitempty"`
}

// BootMatch is an authenticated boot manifest that the role ta or worker matched.
type BootMatch struct {
	Role    string          `json:"role"`
	Name    policy.BootName `json:"name"`
	Version string          `json:"version"`
	SHA256  string          `json:"sha256"`
	Commit  string          `json:"commit"`
}

// ClusterCheck is the cluster software check.
type ClusterCheck struct {
	Outcome
	Matched []ReleaseMatch `json:"matched,omitempty"`
}

// ReleaseMatch is an authenticated c8s release manifest that matched.
type ReleaseMatch struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
	Commit  string `json:"commit"`
}

// WorkloadCheck is the workload policy check.
type WorkloadCheck struct {
	Outcome
	HistoryMode     policy.History  `json:"history_mode,omitempty"`
	ActiveSHA256    string          `json:"active_sha256,omitempty"`
	UnpinnedHistory []string        `json:"unpinned_history,omitzero"` // omitzero writes [] on success and omits nil.
	Matched         *AllowlistMatch `json:"matched,omitempty"`
}

// AllowlistMatch is the authenticated release of the active allowlist.
type AllowlistMatch struct {
	Product string `json:"product"`
	Channel string `json:"channel"`
	Version string `json:"version"`
	Commit  string `json:"commit"`
}

// OperatorCheck is the operator check; a proven row names the operator and the verified chain sequence.
type OperatorCheck struct {
	Outcome
	ID       string  `json:"id,omitempty"`
	ChainSeq *uint64 `json:"chain_seq,omitempty"`
}

// Unverified is the outcome of a check that the policy omits or that a failed TEE check skips.
func Unverified() Outcome {
	return Outcome{
		Status:       StatusUnverified,
		WarningCodes: []WarningCode{},
	}
}

// Failed is the outcome of a check that failed with code.
func Failed(code ErrorCode) Outcome {
	return Outcome{
		Status:       StatusFailed,
		ErrorCode:    code,
		WarningCodes: []WarningCode{},
	}
}

// Ungrounded is the outcome of a requested check whose prerequisite did not succeed.
func Ungrounded() Outcome {
	return Outcome{
		Status:       StatusUngrounded,
		ErrorCode:    ErrUngrounded,
		WarningCodes: []WarningCode{},
	}
}

// Succeeded is the outcome of a check that passed with status and warnings.
func Succeeded(status Status, warnings ...WarningCode) Outcome {
	return Outcome{
		Status:       status,
		WarningCodes: append([]WarningCode{}, warnings...),
	}
}

// ProvenTEE is the row of a passed TEE check; it warns when an SNP TEE runs without a boot check.
func ProvenTEE(router, ta TCB, boot BootCheck) TEECheck {
	outcome := Succeeded(StatusProven)
	if snpRegistersUngrounded(&router, &ta, boot) {
		outcome = Succeeded(StatusProven, WarningSNPKMRUngrounded)
	}
	return TEECheck{
		Outcome:   outcome,
		RouterTCB: &router,
		TATCB:     &ta,
	}
}

// TEEFailed is the report of a bundle that failed the TEE check with code.
func TEEFailed(code ErrorCode, evalTime uint64) Report {
	return Report{
		EvalTime: evalTime,
		Checks: Checks{
			TEE:      TEECheck{Outcome: Failed(code)},
			Boot:     BootCheck{Outcome: Unverified()},
			Cluster:  ClusterCheck{Outcome: Unverified()},
			Workload: WorkloadCheck{Outcome: Unverified()},
			Operator: OperatorCheck{Outcome: Unverified()},
		},
	}
}

// Verdict is failed if r does not validate or a check failed or is ungrounded, else verified_with_warnings if a check warns, else verified.
func (r Report) Verdict() Verdict {
	outcomes := r.Checks.outcomes()
	switch {
	case r.validate() != nil, slices.ContainsFunc(outcomes, Outcome.hasError):
		return VerdictFailed
	case slices.ContainsFunc(outcomes, Outcome.hasWarning):
		return VerdictVerifiedWithWarnings
	}
	return VerdictVerified
}

type document struct {
	Schema  string  `json:"schema"`
	Verdict Verdict `json:"verdict"`
	Report
}

// Encode returns the canonical bytes of r and its verdict, refusing a report that does not validate.
// Errors do not quote values.
func Encode(r Report) ([]byte, error) {
	if err := r.validate(); err != nil {
		return nil, fmt.Errorf("verify report: %w", err)
	}
	raw, err := jcs.Marshal(document{
		Schema:  Schema,
		Verdict: r.Verdict(),
		Report:  r,
	})
	if err != nil {
		return nil, errors.New("verify report: not encodable as canonical JSON")
	}
	if len(raw) > maxReportBytes {
		return nil, errors.New("verify report: above the size cap")
	}
	return raw, nil
}

// Parse decodes the canonical bytes of a verify report and validates it as Encode does.
// Errors do not quote values.
func Parse(raw []byte) (Report, error) {
	var doc document
	if err := jcs.UnmarshalExact(raw, maxReportBytes, &doc); err != nil {
		return Report{}, fmt.Errorf("verify report: %w", err)
	}
	if doc.Schema != Schema {
		return Report{}, fmt.Errorf("verify report: schema: want %q", Schema)
	}
	if err := doc.validate(); err != nil {
		return Report{}, fmt.Errorf("verify report: %w", err)
	}
	if doc.Verdict != doc.Report.Verdict() {
		return Report{}, errors.New("verify report: verdict: does not follow from the checks")
	}
	return doc.Report, nil
}

func (r Report) validate() error {
	return errors.Join(
		inField("eval_time", checkJSONInteger(r.EvalTime)),
		inField("checks", r.Checks.validate()),
		inField("cluster", r.validateIdentity()),
	)
}

// validateIdentity requires the cluster identity exactly when the TEE check is proven.
func (r Report) validateIdentity() error {
	teeProven := r.Checks.TEE.Status == StatusProven
	switch {
	case teeProven && r.Cluster == nil:
		return errors.New("required when checks.tee is proven")
	case !teeProven && r.Cluster != nil:
		return errors.New("present when checks.tee is not proven")
	case r.Cluster != nil:
		return r.Cluster.validate()
	}
	return nil
}

func (c ClusterIdentity) validate() error {
	switch {
	case c.ClusterID == "":
		return errors.New("cluster_id: must not be empty")
	case c.HeadSeq > maxJSONInteger:
		return errors.New("head_seq: above 2^53-1")
	case !hex256.MatchString(c.TAGenesis) || !hex256.MatchString(c.HeadHash):
		return errors.New("ta_genesis and head_hash must be 64 lowercase hex digits")
	case !pemPublicKey.MatchString(c.HeadSignerPubkeyPEM):
		return errors.New("head_signer_pubkey_pem: not a PEM public key")
	case !taggedSHA256.MatchString(c.TATrustAnchorSHA256) || !taggedSHA256.MatchString(c.RouterTrustAnchorSHA256):
		return errors.New("ta_trust_anchor_sha256 and router_trust_anchor_sha256 must be tagged SHA-256 digests")
	}
	return nil
}

func (c Checks) outcomes() []Outcome {
	return []Outcome{c.TEE.Outcome, c.Boot.Outcome, c.Cluster.Outcome, c.Workload.Outcome, c.Operator.Outcome}
}

func (c Checks) validate() error {
	err := errors.Join(
		inField("tee", c.TEE.validate()),
		inField("boot", c.Boot.validate()),
		inField("cluster", c.Cluster.validate()),
		inField("policy", c.Workload.validate()),
		inField("operator", c.Operator.validate()),
	)
	if err != nil {
		return err
	}
	return c.validatePrerequisites()
}

// validatePrerequisites checks each row against the rows it depends on.
func (c Checks) validatePrerequisites() error {
	switch {
	case !c.teeWarningsFollowBoot():
		return errors.New("tee: SNP_KMR_UNGROUNDED is required exactly when an SNP TEE runs without a boot check")
	case c.TEE.Status == StatusFailed && !c.dependentsUnverified():
		return errors.New("a failed tee check leaves every other check unverified")
	case c.delegates() && c.Operator.Status != StatusProven:
		return errors.New("a delegated check needs a proven operator")
	case c.ungroundedAfterGroundedPrerequisite() && c.Operator.Status != StatusFailed:
		return errors.New("a check ungrounded after a grounded prerequisite needs a failed operator")
	case !c.clusterFollowsBoot():
		return errors.New("cluster: status does not follow from boot")
	case !c.workloadFollowsCluster():
		return errors.New("policy: status does not follow from cluster")
	}
	return nil
}

func (c Checks) teeWarningsFollowBoot() bool {
	want := []WarningCode{}
	if snpRegistersUngrounded(c.TEE.RouterTCB, c.TEE.TATCB, c.Boot) {
		want = []WarningCode{WarningSNPKMRUngrounded}
	}
	return slices.Equal(c.TEE.WarningCodes, want)
}

// snpRegistersUngrounded reports an SNP TEE whose KMR measurement registers no boot check grounds.
func snpRegistersUngrounded(router, ta *TCB, boot BootCheck) bool {
	return boot.Status == StatusUnverified && (router.isSNP() || ta.isSNP())
}

func (c Checks) dependentsUnverified() bool {
	return c.Boot.Status == StatusUnverified &&
		c.Cluster.Status == StatusUnverified &&
		c.Workload.Status == StatusUnverified &&
		c.Operator.Status == StatusUnverified
}

func (c Checks) delegates() bool {
	return c.Boot.Status == StatusDelegated || c.Cluster.Status == StatusDelegated || c.Workload.Status == StatusDelegated
}

func (c Checks) ungroundedAfterGroundedPrerequisite() bool {
	return (c.TEE.isGrounded() && c.Boot.Status == StatusUngrounded) ||
		(c.Boot.isGrounded() && c.Cluster.Status == StatusUngrounded) ||
		(c.Cluster.isGrounded() && c.Workload.Status == StatusUngrounded)
}

func (c Checks) clusterFollowsBoot() bool {
	switch c.Cluster.Status {
	case StatusProven:
		return c.Boot.Status == StatusProven
	case StatusDelegated, StatusFailed:
		return c.Boot.isGrounded()
	case StatusUnverified, StatusUngrounded:
		return true
	}
	return false
}

func (c Checks) workloadFollowsCluster() bool {
	switch c.Workload.Status {
	case StatusProven, StatusActiveOnly:
		return c.Cluster.Status == StatusProven
	case StatusDelegated, StatusFailed:
		return c.Cluster.isGrounded()
	case StatusUnverified, StatusUngrounded:
		return true
	}
	return false
}

func (o Outcome) hasError() bool {
	return o.Status == StatusFailed || o.Status == StatusUngrounded
}

func (o Outcome) hasWarning() bool {
	return len(o.WarningCodes) > 0
}

func (o Outcome) isGrounded() bool {
	return o.Status == StatusProven || o.Status == StatusDelegated
}

func (o Outcome) succeeded() bool {
	return o.isGrounded() || o.Status == StatusActiveOnly
}

// validateOutcome requires a status of statuses, the error code that status needs, and at most one
// warning of warnings, only on success.
func (o Outcome) validateOutcome(statuses []Status, warnings ...WarningCode) error {
	switch {
	case !slices.Contains(statuses, o.Status):
		return errors.New("status: not allowed for this check")
	case !o.codeMatchesStatus():
		return errors.New("error_code: does not match the status")
	case o.WarningCodes == nil:
		return errors.New("warning_codes: must be an array")
	case len(o.WarningCodes) > 0 && !o.warnsOneOf(warnings):
		return errors.New("warning_codes: not allowed for this outcome")
	}
	return nil
}

func (o Outcome) codeMatchesStatus() bool {
	switch o.Status {
	case StatusFailed:
		return slices.Contains(failureCodes, o.ErrorCode)
	case StatusUngrounded:
		return o.ErrorCode == ErrUngrounded
	}
	return o.ErrorCode == ""
}

func (o Outcome) warnsOneOf(warnings []WarningCode) bool {
	return o.succeeded() && len(o.WarningCodes) == 1 && slices.Contains(warnings, o.WarningCodes[0])
}

func (c TEECheck) validate() error {
	if err := c.validateOutcome(teeStatuses, WarningSNPKMRUngrounded); err != nil {
		return err
	}
	if c.Status == StatusFailed {
		return refuseDetail(c.RouterTCB != nil || c.TATCB != nil)
	}
	return errors.Join(inField("router_tcb", c.RouterTCB.validate()), inField("ta_tcb", c.TATCB.validate()))
}

func (t *TCB) validate() error {
	switch {
	case t == nil:
		return errors.New("required")
	case t.isSNP() && t.Status == "":
		return nil
	case t.Platform == policy.PlatformTDX && slices.Contains(tdxStatuses, t.Status):
		return nil
	}
	return errors.New("want snp without a status, or tdx with an Intel TCB status")
}

func (t *TCB) isSNP() bool {
	return t != nil && t.Platform == policy.PlatformSNP
}

func (c BootCheck) validate() error {
	if err := c.validateOutcome(releaseStatuses); err != nil {
		return err
	}
	if !c.isGrounded() {
		return refuseDetail(c.Matched != nil)
	}
	return inField("matched", checkValidAndDistinct(c.Matched, BootMatch.valid))
}

func (m BootMatch) valid() bool {
	name, known := bootNames[m.Role]
	return known && name == m.Name && m.Version != "" && taggedSHA256.MatchString(m.SHA256) && gitCommit.MatchString(m.Commit)
}

func (c ClusterCheck) validate() error {
	if err := c.validateOutcome(releaseStatuses); err != nil {
		return err
	}
	if !c.isGrounded() {
		return refuseDetail(c.Matched != nil)
	}
	return inField("matched", checkValidAndDistinct(c.Matched, ReleaseMatch.valid))
}

func (m ReleaseMatch) valid() bool {
	return m.Version != "" && taggedSHA256.MatchString(m.SHA256) && gitCommit.MatchString(m.Commit)
}

func (c WorkloadCheck) validate() error {
	if err := c.validateOutcome(workloadStatuses, WarningActiveOnlyHistory); err != nil {
		return err
	}
	if !c.succeeded() {
		return refuseDetail(c.HistoryMode != "" || c.ActiveSHA256 != "" || c.UnpinnedHistory != nil || c.Matched != nil)
	}
	switch {
	case !taggedSHA256.MatchString(c.ActiveSHA256):
		return errors.New("active_sha256: not a tagged SHA-256")
	case c.UnpinnedHistory == nil:
		return errors.New("unpinned_history: must be an array")
	case !c.followsHistoryMode():
		return errors.New("history_mode: status, warnings or unpinned_history do not match it")
	case c.Matched != nil && !c.Matched.valid():
		return errors.New("matched: product, channel, version or commit invalid")
	}
	return inField("unpinned_history", checkValidAndDistinct(c.UnpinnedHistory, taggedSHA256.MatchString))
}

// followsHistoryMode requires strict history to be proven or delegated with nothing unpinned, and
// active history to be active_only or delegated with its warning.
func (c WorkloadCheck) followsHistoryMode() bool {
	switch c.HistoryMode {
	case policy.HistoryStrict:
		return c.isGrounded() && !c.hasWarning() && len(c.UnpinnedHistory) == 0
	case policy.HistoryActive:
		return (c.Status == StatusActiveOnly || c.Status == StatusDelegated) && c.hasWarning()
	}
	return false
}

func (m AllowlistMatch) valid() bool {
	return m.Product != "" && m.Channel != "" && m.Version != "" && gitCommit.MatchString(m.Commit)
}

func (c OperatorCheck) validate() error {
	if err := c.validateOutcome(operatorStatuses); err != nil {
		return err
	}
	if c.Status != StatusProven {
		return refuseDetail(c.ID != "" || c.ChainSeq != nil)
	}
	if c.ID == "" || c.ChainSeq == nil {
		return errors.New("id and chain_seq: required when proven")
	}
	return inField("chain_seq", checkJSONInteger(*c.ChainSeq))
}

func refuseDetail(hasDetail bool) error {
	if hasDetail {
		return errors.New("a row that did not succeed holds only status, error_code and warning_codes")
	}
	return nil
}

func checkValidAndDistinct[T comparable](items []T, valid func(T) bool) error {
	seen := make(map[T]bool, len(items))
	for i, item := range items {
		switch {
		case !valid(item):
			return fmt.Errorf("[%d]: invalid", i)
		case seen[item]:
			return fmt.Errorf("[%d]: repeated", i)
		}
		seen[item] = true
	}
	return nil
}

func checkJSONInteger(n uint64) error {
	if n > maxJSONInteger {
		return errors.New("above 2^53-1")
	}
	return nil
}

func inField(name string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", name, err)
}
