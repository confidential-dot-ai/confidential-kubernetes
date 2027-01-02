package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"slices"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/verify/policy"
)

// attestation-spec 0c56475593261e5c5c97decb8aa2ac47d0c2f415; to bump, copy test-vectors/layer-failures.json and update both.
const (
	layerFailuresSHA256 = "cd02abe7f4ba59eb65d6a8c9c1a736336f787325a5130b190691ad9ab26e641d"
	layerFailureCases   = 4
)

var (
	// evaluateRejectedPolicies are refused by policy.Parse, so they produce no report.
	evaluateRejectedPolicies = []string{
		"operator-genesis-pin-rejected",
		"operator-keys-same-key-twice",
		"operator-keys-p384-key",
		"operator-keys-undecodable-key",
		"operator-keys-compressed-point",
	}
	// evaluateDuplicateKeyCases fail chain replay: two chain keys decode to one public key.
	evaluateDuplicateKeyCases = []string{
		"operator-keys-signer-listed-twice-before-head",
		"operator-keys-head-rotation-lists-other-key-twice",
		"operator-keys-pre-head-set-lists-key-compressed-and-uncompressed",
	}
	evaluateLocalFailures = map[string]ErrorCode{
		"nonce_mismatch":      ErrTranscriptMismatch,
		"ta_evidence_expired": ErrChainInvalid,
		"routes_expired":      ErrChainInvalid,
	}
	evaluatePassed = OwnEvidence{
		ManifestsAuthentic: true,
		MeetsPolicy:        true,
		ReferencesMatch:    true,
	}
)

type evaluateInput struct {
	EvalTime uint64 `json:"eval_time"`
	Modes    struct {
		Boot    string         `json:"boot"`
		Cluster string         `json:"cluster"`
		Policy  string         `json:"policy"`
		History policy.History `json:"history"`
	} `json:"modes"`
	Cluster           *ClusterIdentity     `json:"cluster"`
	RouterTCB         *TCB                 `json:"router_tcb"`
	TATCB             *TCB                 `json:"ta_tcb"`
	RouterEvents      []string             `json:"rtlog"`
	PublicActivations []string             `json:"public_log"`
	RouterLeaf        string               `json:"mesh_leaf"`
	Admitted          []string             `json:"admitted"`
	BootMatches       []BootMatch          `json:"boot_matches"`
	ReleaseMatches    []ReleaseMatch       `json:"c8s_matches"`
	ActiveMatch       *AllowlistMatch      `json:"active_match"`
	LocalFailure      string               `json:"local_failure"`
	HardwareError     ErrorCode            `json:"hardware_error"`
	HardwareErrors    map[string]ErrorCode `json:"hardware_errors"`
}

// evaluateCase is one reports.json case, read both as checked facts and as operator inputs.
type evaluateCase struct {
	name     string
	in       evaluateInput
	operator operatorInput
}

// INVARIANT: the vector file is canonical JSON, so equal release references have equal raw bytes.
type layerFailureInput struct {
	ReportsCase string `json:"reports_case"`
	Release     struct {
		Ref      json.RawMessage `json:"ref"`
		BootRefs struct {
			Worker json.RawMessage `json:"worker"`
		} `json:"boot_refs"`
		SignatureValid bool `json:"signature_valid"`
		PolicyMatch    bool `json:"policy_match"`
	} `json:"release"`
	Worker         releaseRefs `json:"worker"`
	ActiveManifest releaseRefs `json:"active_manifest"`
}

type releaseRefs struct {
	C8sRef  json.RawMessage `json:"c8s_ref"`
	BootRef json.RawMessage `json:"boot_ref"`
}

func decodeEvaluateCase(t *testing.T, c vectorCase) evaluateCase {
	t.Helper()
	var in evaluateInput
	var operator operatorInput
	if json.Unmarshal(c.Input, &in) != nil || json.Unmarshal(c.Input, &operator) != nil {
		t.Fatalf("%s: input does not decode", c.Name)
	}
	return evaluateCase{
		name:     c.Name,
		in:       in,
		operator: operator,
	}
}

func evaluateVector(t *testing.T, name string) evaluateCase {
	t.Helper()
	for _, c := range readCases(t, "testdata/reports.json", reportsSHA256) {
		if c.Name == name {
			return decodeEvaluateCase(t, c)
		}
	}
	t.Fatalf("%s: no such reports case", name)
	return evaluateCase{}
}

func (c evaluateCase) report(t *testing.T, e Evidence) []byte {
	t.Helper()
	raw, err := c.encodeReport(t, e)
	if err != nil {
		t.Errorf("%s: no report", c.name)
	}
	return raw
}

// encodeReport is the TEEFailed report of a case that fails the TEE check, else the report Evaluate gives with e.
func (c evaluateCase) encodeReport(t *testing.T, e Evidence) ([]byte, error) {
	if code, failed := c.teeFailure(t); failed {
		return Encode(TEEFailed(code, c.in.EvalTime))
	}
	return Evaluate(c.parsedPolicy(t), c.facts(t), e)
}

func (c evaluateCase) teeFailure(t *testing.T) (ErrorCode, bool) {
	code, failed := c.firstTEEFailure()
	if failed && code == "" {
		t.Fatalf("%s: the TEE failure has no known code", c.name)
	}
	return code, failed
}

// firstTEEFailure is the code of the first failed TEE step; router hardware is checked before TA hardware.
func (c evaluateCase) firstTEEFailure() (ErrorCode, bool) {
	switch {
	case slices.Contains(evaluateDuplicateKeyCases, c.name):
		return ErrChainInvalid, true
	case c.in.LocalFailure != "":
		return evaluateLocalFailures[c.in.LocalFailure], true
	case c.in.HardwareError != "":
		return c.in.HardwareError, true
	case c.in.HardwareErrors != nil:
		return c.in.HardwareErrors["router"], true
	}
	return "", false
}

// parsedPolicy parses the boot, cluster and workload checks of the case's modes and takes its operator check.
func (c evaluateCase) parsedPolicy(t *testing.T) *policy.Policy {
	modes := groundingModes{
		Boot:     c.in.Modes.Boot,
		Cluster:  c.in.Modes.Cluster,
		Operator: "set",
	}
	p, err := policy.Parse(groundingPolicy(modes, c.in.Modes.Policy+":"+string(c.in.Modes.History)))
	if err != nil {
		t.Fatalf("%s: policy refused", c.name)
	}
	p.Operator = c.operator.policyCheck(t, c.name)
	return p
}

func (c evaluateCase) facts(t *testing.T) SessionFacts {
	return SessionFacts{
		EvalTimeUnix:            c.in.EvalTime,
		ClusterID:               c.in.Cluster.ClusterID,
		TAGenesis:               c.in.Cluster.TAGenesis,
		HeadHash:                c.in.Cluster.HeadHash,
		TATrustAnchorSHA256:     c.in.Cluster.TATrustAnchorSHA256,
		RouterTrustAnchorSHA256: c.in.Cluster.RouterTrustAnchorSHA256,
		RouterTCB:               *c.in.RouterTCB,
		TATCB:                   *c.in.TATCB,
		OperatorChain:           c.operator.chain(),
		ActiveHistory:           c.activeHistory(t),
	}
}

// activeHistory is zero for a case without allowlist history inputs.
func (c evaluateCase) activeHistory(t *testing.T) ActiveHistory {
	t.Helper()
	active, err := AllowlistHistory{
		RouterEvents:      c.in.RouterEvents,
		PublicActivations: c.in.PublicActivations,
		RouterLeafDigest:  c.in.RouterLeaf,
	}.Active()
	if err != nil && c.hasAllowlistHistory() {
		t.Fatalf("%s: the active allowlist rule does not hold", c.name)
	}
	return active
}

// evidence passes every own step and serves every allowlist body of the history.
func (c evaluateCase) evidence() Evidence {
	return Evidence{
		OperatorAnchors: c.operator.anchors(),
		Boot:            evaluatePassed,
		BootMatches:     c.in.BootMatches,
		Cluster:         evaluatePassed,
		ReleaseMatches:  c.in.ReleaseMatches,
		Workload:        evaluatePassed,
		AllowlistAcceptance: AllowlistAcceptance{
			Admitted:     c.in.Admitted,
			VerifiedBody: slices.Concat(c.in.RouterEvents, c.in.PublicActivations),
		},
		AllowlistMatches: c.allowlistMatches(),
	}
}

func (c evaluateCase) hasAllowlistHistory() bool {
	return c.in.RouterEvents != nil || c.in.PublicActivations != nil || c.in.RouterLeaf != ""
}

// allowlistMatches keys the case's active match by the active digest, the latest public activation.
func (c evaluateCase) allowlistMatches() map[string]AllowlistMatch {
	if c.in.ActiveMatch == nil {
		return nil
	}
	return map[string]AllowlistMatch{
		lastDigest(c.in.PublicActivations): *c.in.ActiveMatch,
	}
}

// evidence projects the release signature and policy results and both release references onto base.
func (l layerFailureInput) evidence(base Evidence) Evidence {
	base.Cluster = OwnEvidence{
		ManifestsAuthentic: l.Release.SignatureValid,
		MeetsPolicy:        l.Release.PolicyMatch,
		ReferencesMatch:    bytes.Equal(l.Worker.C8sRef, l.Release.Ref) && bytes.Equal(l.Worker.BootRef, l.Release.BootRefs.Worker),
	}
	base.Workload.ReferencesMatch = bytes.Equal(l.ActiveManifest.C8sRef, l.Release.Ref)
	return base
}

func checkEvaluated(t *testing.T, name string, got []byte, expected json.RawMessage) {
	t.Helper()
	var want struct {
		Report json.RawMessage `json:"report"`
		SHA256 string          `json:"sha256"`
	}
	if json.Unmarshal(expected, &want) != nil {
		t.Fatalf("%s: expected does not decode", name)
	}
	sum := sha256.Sum256(got)
	switch {
	case string(got) != string(canonical(t, name, want.Report)):
		t.Errorf("%s: report bytes differ", name)
	case "sha256:"+hex.EncodeToString(sum[:]) != want.SHA256:
		t.Errorf("%s: report digest differs", name)
	}
}

func TestEvaluateReportVectors(t *testing.T) {
	ran, skipped := 0, 0
	for _, c := range readCases(t, "testdata/reports.json", reportsSHA256) {
		if slices.Contains(evaluateRejectedPolicies, c.Name) {
			skipped++
			t.Run(c.Name, func(t *testing.T) { t.Skip("policy.Parse refuses the policy") })
			continue
		}
		ran++
		ec := decodeEvaluateCase(t, c)
		e := ec.evidence()
		checkEvaluated(t, c.Name, ec.report(t, e), c.Expected)
		if !reflect.DeepEqual(e, decodeEvaluateCase(t, c).evidence()) {
			t.Errorf("%s: Evaluate changes its evidence", c.Name)
		}
	}
	if ran != reportCases || skipped != len(evaluateRejectedPolicies) {
		t.Fatalf("ran %d report cases and skipped %d, want %d and %d", ran, skipped, reportCases, len(evaluateRejectedPolicies))
	}
}

func TestEvaluateLayerFailureVectors(t *testing.T) {
	ran := 0
	for _, c := range readCases(t, "testdata/layer-failures.json", layerFailuresSHA256) {
		ran++
		var l layerFailureInput
		if json.Unmarshal(c.Input, &l) != nil {
			t.Fatalf("%s: input does not decode", c.Name)
		}
		ec := evaluateVector(t, l.ReportsCase)
		checkEvaluated(t, c.Name, ec.report(t, l.evidence(ec.evidence())), c.Expected)
	}
	if ran != layerFailureCases {
		t.Fatalf("ran %d layer failure cases, want %d", ran, layerFailureCases)
	}
}

func TestEvaluateFailures(t *testing.T) {
	ec := evaluateVector(t, "grounded")
	unadmitted := ec.evidence()
	unadmitted.AllowlistAcceptance.Admitted = nil
	if r, err := Parse(ec.report(t, unadmitted)); err != nil || !reflect.DeepEqual(r.Checks.Workload.Outcome, Failed(ErrPolicyMismatch)) {
		t.Error("a history the policy does not admit does not fail the policy check with ERR_POLICY_MISMATCH")
	}
	s := ec.facts(t)
	s.OperatorChain.PreHeadKeyPEMs = nil
	got, err := Evaluate(ec.parsedPolicy(t), s, ec.evidence())
	if want, _ := Encode(TEEFailed(ErrChainInvalid, s.EvalTimeUnix)); err != nil || string(got) != string(want) {
		t.Error("a head signer outside the pre-head keys does not fail the TEE check with ERR_CHAIN_INVALID")
	}
	p := ec.parsedPolicy(t)
	p.Boot = nil
	if raw, err := Evaluate(p, ec.facts(t), ec.evidence()); err == nil || raw != nil {
		t.Error("a policy without a boot check gives a report")
	}
}

func TestEvaluateOwnEvidenceSteps(t *testing.T) {
	proven, delegated, ungrounded := Succeeded(StatusProven), Succeeded(StatusDelegated), Ungrounded()
	tests := []struct {
		name     string
		vector   string
		edit     func(*Evidence)
		boot     Outcome
		cluster  Outcome
		workload Outcome
	}{
		{
			name:     "boot manifests are not authentic",
			vector:   "grounded",
			edit:     func(e *Evidence) { e.Boot.ManifestsAuthentic = false },
			boot:     Failed(ErrManifestSigstoreInvalid),
			cluster:  ungrounded,
			workload: ungrounded,
		},
		{
			name:     "boot does not meet the policy",
			vector:   "grounded",
			edit:     func(e *Evidence) { e.Boot.MeetsPolicy = false },
			boot:     Failed(ErrPolicyMismatch),
			cluster:  ungrounded,
			workload: ungrounded,
		},
		{
			name:     "boot references do not match",
			vector:   "grounded",
			edit:     func(e *Evidence) { e.Boot.ReferencesMatch = false },
			boot:     Failed(ErrCrossLayerMismatch),
			cluster:  ungrounded,
			workload: ungrounded,
		},
		{
			name:     "policy manifests are not authentic",
			vector:   "grounded",
			edit:     func(e *Evidence) { e.Workload.ManifestsAuthentic = false },
			boot:     proven,
			cluster:  proven,
			workload: Failed(ErrManifestSigstoreInvalid),
		},
		{
			name:     "policy does not meet the policy with its history admitted",
			vector:   "grounded",
			edit:     func(e *Evidence) { e.Workload.MeetsPolicy = false },
			boot:     proven,
			cluster:  proven,
			workload: Failed(ErrPolicyMismatch),
		},
		{
			name:     "delegated boot manifests are not authentic",
			vector:   "delegated",
			edit:     func(e *Evidence) { e.Boot.ManifestsAuthentic = false },
			boot:     Failed(ErrManifestSigstoreInvalid),
			cluster:  ungrounded,
			workload: ungrounded,
		},
		{
			name:     "policy above a delegated boot does not meet the policy",
			vector:   "delegated",
			edit:     func(e *Evidence) { e.Workload.MeetsPolicy = false },
			boot:     delegated,
			cluster:  delegated,
			workload: Failed(ErrPolicyMismatch),
		},
	}
	for _, tt := range tests {
		ec := evaluateVector(t, tt.vector)
		e := ec.evidence()
		tt.edit(&e)
		r, err := Parse(ec.report(t, e))
		got := []Outcome{r.Checks.Boot.Outcome, r.Checks.Cluster.Outcome, r.Checks.Workload.Outcome}
		if err != nil || !reflect.DeepEqual(got, []Outcome{tt.boot, tt.cluster, tt.workload}) {
			t.Errorf("%s: boot, cluster and policy rows differ", tt.name)
		}
	}
}

func TestEvaluateReportsOnlyTheActiveAllowlistMatch(t *testing.T) {
	ec := evaluateVector(t, "grounded")
	e := ec.evidence()
	e.AllowlistMatches = map[string]AllowlistMatch{
		testSHA: *ec.in.ActiveMatch,
	}
	r, err := Parse(ec.report(t, e))
	if err != nil || !r.Checks.Workload.succeeded() || r.Checks.Workload.Matched != nil {
		t.Error("a policy row reports the match of an allowlist that is not active")
	}
}
