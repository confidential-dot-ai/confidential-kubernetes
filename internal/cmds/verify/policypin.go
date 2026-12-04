package verify

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/pflag"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/refvalues"
	"github.com/confidential-dot-ai/attestation-go/remote"
	"github.com/confidential-dot-ai/attestation-go/runtimemeasure"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/published"
)

const (
	// maxLogPages bounds the pages one log read follows.
	maxLogPages = 1 << 16
	// logRetryDelay is how long a run waits before it reads the log and the
	// evidence again: the router refreshes its copy of the chain, and a node
	// reads the log, at most this often.
	logRetryDelay = 5 * time.Second
)

// policyPinFlags are the flags a run with a policy pin takes. Every other
// flag supplies a trust input the pin replaces, or a mode it does not
// verify, and is refused beside it.
var policyPinFlags = map[string]bool{
	"url": true, "kind": true, "mode": true, "server-name": true, "timeout": true,
	"allow-debug": true, "min-tcb-bootloader": true, "min-tcb-tee": true, "min-tcb-snp": true, "min-tcb-microcode": true,
	"tdx-tcb-status": true, "tdx-collateral-profile": true, "tdx-offline": true,
	"output": true, "show-evidence": true, "help": true,
	"policy-pin": true, "policy-key": true, "cluster": true, "log-floor": true, "allow-unproven-position": true, "show-log": true,
	"ta-images": true,
}

// bindPolicyPinFlags registers the flags of a run that trusts a cluster by
// its policy pin.
func bindPolicyPinFlags(f *pflag.FlagSet, cfg *config) {
	f.StringVar(&cfg.policyPin, "policy-pin", "", "trust the cluster by its policy pin, <cluster>:<policy key set digest hex> as 'c8s ta ha genesis' printed: verify its public policy log (/.well-known/c8s/log) from the genesis, then the router's attest-pq or attest-lb evidence against it. Refuses every other trust input (measurements, keys, digests, --mesh-ca)")
	f.StringVar(&cfg.policyKeyFile, "policy-key", "", "PEM file of the cluster's genesis policy public keys; with --cluster, in place of --policy-pin")
	f.StringVar(&cfg.policyCluster, "cluster", "", "the cluster ID, with --policy-key")
	f.StringVar(&cfg.logFloor, "log-floor", "", "with a policy pin: <seq>:<hash hex> of the position this client last accepted; a node at an older position, or a log without that entry, fails (below_floor). A verified run prints the new floor")
	f.BoolVar(&cfg.allowUnprovenPosition, "allow-unproven-position", false, "with a policy pin: accept a node on a platform without a runtime register (SEV-SNP) at the position the Trust Authority stamped into the router leaf, which no register proves; refused without it (position_unproven)")
	f.BoolVar(&cfg.showLog, "show-log", false, "with a policy pin: list every entry of the verified log (seq, type, signer role, digests of the documents in force after each policy entry)")
}

// policyPinConflicts refuses, beside a policy pin, every flag set that the
// pin does not take; an empty pin; and a pin-only flag without a pin.
func policyPinConflicts(fs *pflag.FlagSet) error {
	var pinned, pinOnly []string
	for _, name := range []string{"policy-pin", "policy-key", "cluster"} {
		if f := fs.Lookup(name); f.Changed {
			if f.Value.String() == "" {
				return fmt.Errorf("--%s is empty", name)
			}
			pinned = append(pinned, name)
		}
	}
	for _, name := range []string{"log-floor", "allow-unproven-position", "show-log", "ta-images"} {
		if fs.Changed(name) {
			pinOnly = append(pinOnly, "--"+name)
		}
	}
	if len(pinned) == 0 {
		if len(pinOnly) > 0 {
			return fmt.Errorf("%s need a policy pin (--policy-pin, or --policy-key with --cluster)", strings.Join(pinOnly, ", "))
		}
		return nil
	}
	var refused []string
	fs.Visit(func(f *pflag.Flag) {
		if !policyPinFlags[f.Name] {
			refused = append(refused, "--"+f.Name)
		}
	})
	if len(refused) > 0 {
		return fmt.Errorf("%s cannot be combined with a policy pin: the pin and the cluster's verified log are the only trust inputs", strings.Join(refused, ", "))
	}
	return nil
}

// usesPolicyPin reports whether the run trusts the cluster by its policy pin.
func (cfg config) usesPolicyPin() bool {
	return cfg.policyPin != "" || cfg.policyKeyFile != "" || cfg.policyCluster != ""
}

// pin is the policy pin the flags name.
func (cfg config) pin() (cdschain.Pin, error) {
	switch {
	case cfg.policyPin != "" && (cfg.policyKeyFile != "" || cfg.policyCluster != ""):
		return cdschain.Pin{}, errors.New("pass --policy-pin, or --policy-key with --cluster, not both")
	case cfg.policyPin != "":
		return cdschain.ParsePolicyPin(cfg.policyPin)
	case cfg.policyKeyFile == "" || cfg.policyCluster == "":
		return cdschain.Pin{}, errors.New("--policy-key and --cluster go together")
	}
	keys, err := os.ReadFile(cfg.policyKeyFile)
	if err != nil {
		return cdschain.Pin{}, fmt.Errorf("--policy-key: %w", err)
	}
	return cdschain.NewPin(cfg.policyCluster, keys)
}

// parseFloor reads --log-floor, nil when unset.
func parseFloor(s string) (*cdschain.Ref, error) {
	if s == "" {
		return nil, nil
	}
	seq, hash, ok := strings.Cut(s, ":")
	n, err := strconv.ParseUint(seq, 10, 64)
	if !ok || err != nil {
		return nil, fmt.Errorf("--log-floor %q is not <seq>:<hash>", s)
	}
	h, err := hex.DecodeString(hash)
	if err != nil || len(h) != sha256.Size || strings.ToLower(hash) != hash {
		return nil, fmt.Errorf("--log-floor %q: a hash is 64 lowercase hex characters", s)
	}
	return &cdschain.Ref{Seq: n, Hash: [sha256.Size]byte(h)}, nil
}

// PolicyLogReport is what a policy-pinned verdict proved about the
// cluster's log, and the code of the check that failed, if one did.
type PolicyLogReport struct {
	Pin      string           `json:"pin"`
	Head     string           `json:"head,omitempty"`
	Stamp    string           `json:"stamp,omitempty"`
	Position string           `json:"position,omitempty"`
	Image    string           `json:"node_image,omitempty"`
	Floor    string           `json:"floor,omitempty"`
	Code     string           `json:"code,omitempty"`
	Entries  []LogEntryReport `json:"entries,omitempty"`
}

// LogEntryReport is one entry of the verified log, for --show-log.
type LogEntryReport struct {
	Seq    uint64 `json:"seq"`
	Hash   string `json:"hash"`
	Type   string `json:"type"`
	Signer string `json:"signer"`
	// Documents are the digests of the documents in force after a policy
	// entry, which the log derives.
	Documents *cdschain.Digests `json:"documents,omitempty"`
}

// signerRoles names who signs each entry type. The client verifies every
// signature, as replicas do; a policy entry's signer is the one the pin names.
var signerRoles = map[cdschain.Type]string{
	cdschain.TypeGenesis:      "operator key (verified)",
	cdschain.TypeOperatorKeys: "operator key (verified)",
	cdschain.TypeSecret:       "operator key (verified)",
	cdschain.TypeMember:       "member key (verified)",
}

// runPolicyPin verifies the router at cfg.url against the policy log of the
// cluster cfg's pin names, and renders the verdict.
func runPolicyPin(ctx context.Context, cfg config, out, errOut io.Writer) int {
	pin, floor, images, err := checkPolicyPinRun(cfg)
	if err != nil {
		fmt.Fprintf(errOut, "error: %v\n", err)
		return exitUsage
	}
	_, base, err := normalizeTarget(cfg.url, defaultPort(cfg))
	if err != nil {
		fmt.Fprintf(errOut, "error: %v\n", err)
		return exitUsage
	}
	logs := &logReader{get: publishedGetter(cfg), base: base, verifier: cdschain.NewVerifier(pin)}
	report := &PolicyLogReport{Pin: pin.String()}
	oc := Outcome{Backend: "attestation-go", Source: base + published.LogPath, PolicyLog: report}
	err = logs.read(ctx)
	for attempt := 0; err == nil; attempt++ {
		oc, err = verifyAgainstLog(ctx, cfg, logs, floor, images, report)
		code := cdschain.CodeOf(err)
		if attempt > 0 || code != cdschain.CodeStampUnknown && code != cdschain.CodeNodeStale {
			break
		}
		// The log or the node may have moved since they were read: read the
		// rest of the log and fresh evidence once more, once the router's
		// copy and the node can have caught up.
		if err = sleep(ctx, cfg.logRetryDelay); err == nil {
			err = logs.read(ctx)
		}
	}
	if isConnectError(err) {
		fmt.Fprintf(errOut, "error: could not obtain evidence: %v\n", err)
		return exitNoEvidence
	}
	if err != nil {
		oc.Verified, oc.Partial = false, false
		oc.Error = err.Error()
		report.Code = string(cdschain.CodeOf(err))
	}
	if oc.VerifiedAt.IsZero() {
		oc.VerifiedAt = time.Now().UTC()
	}
	if cfg.showLog {
		report.Entries = logEntries(logs.verifier)
	}
	render(cfg, oc, out)
	if cfg.output != "json" {
		renderPolicyLog(report, out)
	}
	return verdictExitCode(oc)
}

// checkPolicyPinRun reads the pin, the floor and the --ta-images of a pinned
// run, nil images when it names none.
func checkPolicyPinRun(cfg config) (cdschain.Pin, *cdschain.Ref, *refvalues.ReferenceValues, error) {
	pin, err := cfg.pin()
	if err != nil {
		return pin, nil, nil, err
	}
	floor, err := parseFloor(cfg.logFloor)
	if err != nil {
		return pin, nil, nil, err
	}
	switch {
	case cfg.url == "":
		return pin, nil, nil, errors.New("no target: pass the router's URL")
	case cfg.timeout <= 0:
		return pin, nil, nil, errors.New("a policy pin requires a positive --timeout")
	case cfg.kind != "" && cfg.kind != "auto" && cfg.kind != "lb":
		return pin, nil, nil, fmt.Errorf("a policy pin verifies a router: --kind %s is refused", cfg.kind)
	case policyPinMode(cfg) == "":
		return pin, nil, nil, fmt.Errorf("a policy pin verifies attest-pq or attest-lb evidence: --mode %s is refused", cfg.mode)
	}
	if _, err := cfg.acceptedTDXStatuses(); err != nil {
		return pin, nil, nil, err
	}
	if cfg.taImages == "" {
		return pin, floor, nil, nil
	}
	images, err := loadTAImages(cfg.taImages)
	return pin, floor, &images, err
}

// policyPinMode is the evidence mode of a pinned run: attest-pq unless
// --mode names attest-lb.
func policyPinMode(cfg config) string {
	switch cfg.mode {
	case "", "auto", "attest-pq":
		return "attest-pq"
	case "attest-lb":
		return "attest-lb"
	}
	return ""
}

// logReader reads the cluster's public log into a verifier, page by page.
type logReader struct {
	get      published.Getter
	base     string
	verifier *cdschain.Verifier
}

// read reads and verifies the log from the verifier's next seq to the end.
func (r *logReader) read(ctx context.Context) error {
	err := published.ReadLog(ctx, r.page, r.base, r.verifier, maxLogPages)
	if _, ok := errors.AsType[*published.PageLimitError](err); ok {
		return &cdschain.Error{Code: cdschain.CodeLogInvalid, Err: err}
	}
	return err
}

// page reads one log page, telling a log the router does not publish from a
// router that answered none.
func (r *logReader) page(ctx context.Context, url string) ([]byte, error) {
	data, err := r.get(ctx, url)
	switch {
	case errors.Is(err, errNotFound):
		return nil, &cdschain.Error{Code: cdschain.CodeLogUnavailable, Err: fmt.Errorf("GET %s answered 404: the cluster publishes no policy log", url)}
	case err != nil && !isConnectError(err):
		// An error status or an oversized page: the router answered no log.
		return nil, &connectError{err: fmt.Errorf("GET %s: %w", url, err)}
	}
	return data, err
}

// sleep waits for d, or returns the error of ctx.
func sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// verifyAgainstLog fetches the router's evidence and verifies it, and the
// node it runs on, against the verified log; with images, also the evidence
// of the Trust Authority holding the mesh CA key.
func verifyAgainstLog(ctx context.Context, cfg config, logs *logReader, floor *cdschain.Ref, images *refvalues.ReferenceValues, report *PolicyLogReport) (Outcome, error) {
	l, err := logs.verifier.Log()
	if err != nil {
		return Outcome{}, err
	}
	report.Head = l.Head.String()
	route, err := logRoutes(l)
	if err != nil {
		return Outcome{}, err
	}
	gather := gatherFromEndpoint
	if policyPinMode(cfg) == "attest-lb" {
		gather = gatherFromAttestLB
	}
	ev, err := gather(ctx, logs.base, cfg.server, cfg.timeout, route)
	if err != nil && !isSecurityError(err) {
		return Outcome{}, &connectError{err: err}
	}
	if err != nil {
		return Outcome{}, err
	}
	statuses, _ := cfg.acceptedTDXStatuses()
	plan := &verifyPlan{
		policy:               &armtls.VerifyPolicy{Policy: remote.Policy{AllowDebug: cfg.allowDebug}},
		tdxTCBStatuses:       statuses,
		tdxCollateralProfile: cfg.tdxCollateralProfile,
	}
	verifyCtx, cancel := context.WithTimeout(ctx, cfg.timeout)
	defer cancel()
	result, expiresAt, err := verifyInProcess(verifyCtx, ev, plan, minTCBFromCfg(cfg))
	oc := baseOutcome(cfg, ev, plan)
	oc.PolicyLog = report
	if err != nil {
		return oc, err
	}
	oc = withVerifiedClaims(oc, ev, result)
	oc.Pinned = true
	oc.RouteDigest = hex.EncodeToString(ev.route.digest)
	oc.RouteNote = "a route manifest of the verified policy log"
	if err := enforceMinTCB(oc.Platform, cfg, result); err != nil {
		return oc, err
	}
	if len(cfg.tdxTCBStatuses) > 0 && !isTDX(oc.Platform) {
		return oc, fmt.Errorf("--tdx-tcb-status is set but the evidence platform is %q", oc.Platform)
	}
	if err := checkNodeAgainstLog(l, cfg, ev, result, floor, report, time.Now()); err != nil {
		return oc, err
	}
	if images != nil {
		if err := checkTAEvidence(ctx, cfg, logs, l, *images); err != nil {
			return oc, err
		}
	}
	oc.Verified = true
	oc.MeasuredPolicies = nil
	applyTDXTCBStatus(&oc, result, expiresAt, cfg)
	return oc, nil
}

// logRoutes is a route check that accepts the digest of any route manifest
// in force at a policy entry of the log; the node's position then narrows it
// (Log.CheckState).
func logRoutes(l *cdschain.Log) (*boundRoute, error) {
	var digests [][]byte
	for _, e := range l.Policy {
		d, _ := l.Documents(e.Seq)
		if len(d.Routes) == 0 {
			continue
		}
		sum := sha256.Sum256(d.Routes)
		if slices.ContainsFunc(digests, func(have []byte) bool { return string(have) == string(sum[:]) }) {
			continue
		}
		digests = append(digests, sum[:])
	}
	if len(digests) == 0 {
		return nil, &cdschain.Error{Code: cdschain.CodeStateMismatch, Err: errors.New("the log names no route manifest")}
	}
	return &boundRoute{digest: digests[0], alternatives: digests[1:], note: "a route manifest of the verified policy log"}, nil
}

// checkNodeAgainstLog runs the client checks of a policy-pinned verdict on
// verified evidence: the leaf, its head stamp, the node's position and
// image, freshness, state and the floor. now is the client's clock.
func checkNodeAgainstLog(l *cdschain.Log, cfg config, ev *evidence, result *teetypes.VerificationResult, floor *cdschain.Ref, report *PolicyLogReport, now time.Time) error {
	caKey, _ := ev.ca.PublicKey.(*ecdsa.PublicKey)
	if err := l.CheckCA(caKey); err != nil {
		return err
	}
	if err := cdschain.CheckLeaf(ev.leaf.NotBefore, ev.leaf.NotAfter, now); err != nil {
		return err
	}
	head, found, err := armtls.HeadStampFromCert(ev.leaf)
	switch {
	case err != nil:
		return &cdschain.Error{Code: cdschain.CodeStampUnknown, Err: err}
	case !found:
		return &cdschain.Error{Code: cdschain.CodeStampUnknown, Err: errors.New("the router leaf carries no head stamp")}
	}
	stamp := cdschain.Ref{Seq: head.Seq, Hash: head.Hash}
	report.Stamp = stamp.String()
	if err := l.CheckStamp(stamp); err != nil {
		return err
	}
	position, image, err := nodePosition(l, ev, result, stamp, cfg.allowUnprovenPosition)
	if err != nil {
		return err
	}
	report.Position, report.Image = position.String(), image.Name
	if err := l.CheckNodeImage(position.Seq, image); err != nil {
		return err
	}
	if err := l.CheckFresh(position.Seq, stamp); err != nil {
		return err
	}
	workload, err := armtls.MatchedWorkloadFromCert(ev.leaf)
	if err != nil || workload == nil {
		return &cdschain.Error{Code: cdschain.CodeStateMismatch, Err: fmt.Errorf("the router leaf carries no readable allowlist stamp: %v", err)}
	}
	if err := l.CheckState(position.Seq, stamp, [sha256.Size]byte(workload.AllowlistDigest), [sha256.Size]byte(ev.route.digest)); err != nil {
		return err
	}
	if floor != nil {
		if err := l.CheckFloor(position.Seq, *floor); err != nil {
			return err
		}
	}
	report.Floor = position.String()
	return nil
}

// nodePosition finds the node image of the nodes document in force at stamp
// that the evidence matches, and the node's position: the last policy entry
// its runtime register proves, or, on a platform without one and only when
// optedIn, the newest policy entry at or before stamp.
func nodePosition(l *cdschain.Log, ev *evidence, result *teetypes.VerificationResult, stamp cdschain.Ref, optedIn bool) (cdschain.Ref, cdschain.NodeImage, error) {
	images, err := l.NodeImages(stamp)
	if err != nil {
		return cdschain.Ref{}, cdschain.NodeImage{}, err
	}
	if err := checkMeasuredList(ev.measured); err != nil {
		return cdschain.Ref{}, cdschain.NodeImage{}, &cdschain.Error{Code: cdschain.CodeJournalUnmapped, Err: err}
	}
	platform := teetypes.NormalizePlatform(string(result.Platform))
	if platform == "" {
		platform = teetypes.NormalizePlatform(ev.platform)
	}
	response := remote.VerifyResponse{Result: *result}
	var lastErr error
	for _, image := range images {
		pin, err := imagePin(image)
		if err != nil {
			lastErr = err
			continue
		}
		if pin.Family != platform.Family() {
			continue
		}
		if err := remote.EnforceImagesWithRuntimeLog(response, []remote.ImagePin{pin.ImagePin}, platform, ev.measured); err != nil {
			lastErr = err
			continue
		}
		if image.Origin == nil {
			position, err := l.UnprovenPosition(stamp, optedIn)
			return position, image, err
		}
		k, err := runtimemeasure.MatchLaunchFileDigestPrefix(result, image.LaunchFileDigest, ev.measured)
		if err != nil {
			return cdschain.Ref{}, image, &cdschain.Error{Code: cdschain.CodeJournalUnmapped, Err: err}
		}
		// Only the lines the register proves name the position: a line past
		// them was never extended.
		position, err := l.Position(ev.measured[:k])
		return position, image, err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no image of the %s family", platform.Family())
	}
	return cdschain.Ref{}, cdschain.NodeImage{}, &cdschain.Error{Code: cdschain.CodeNodeImageDenied, Err: fmt.Errorf("the evidence matches no node image in force at head stamp %s: %w", stamp, lastErr)}
}

// familyPin is an image pin and its TEE family.
type familyPin struct {
	remote.ImagePin
	Family teetypes.Family
}

// imagePin is image as a pin that binds the digest of its launch file and
// lets the runtime register carry any extension, which Log.Position then
// maps to the log.
func imagePin(image cdschain.NodeImage) (familyPin, error) {
	document, err := json.Marshal(map[string]any{
		"schema_version": "2",
		"tee":            image.TEE,
		"measurements":   []json.RawMessage{image.Image},
	})
	if err != nil {
		return familyPin{}, err
	}
	values, err := refvalues.Parse(document)
	if err != nil || len(values.Images) != 1 {
		return familyPin{}, fmt.Errorf("node image %q: %v", image.Name, err)
	}
	pin := values.Images[0]
	pin.LaunchFile, pin.LaunchFileDigest = nil, image.LaunchFileDigest
	pin.AcceptExtension = func(string) error { return nil }
	return familyPin{ImagePin: pin, Family: values.Family}, nil
}

func logEntries(v *cdschain.Verifier) []LogEntryReport {
	l, err := v.Log()
	if err != nil {
		return nil
	}
	policy := map[uint64]bool{}
	for _, e := range l.Policy {
		policy[e.Seq] = true
	}
	var entries []LogEntryReport
	for _, e := range l.Entries() {
		r := LogEntryReport{Seq: e.Seq, Hash: hex.EncodeToString(e.Hash[:]), Type: string(e.Type), Signer: signerRoles[e.Type]}
		if policy[e.Seq] {
			d, _ := l.Documents(e.Seq)
			digests := d.Digests()
			r.Signer, r.Documents = "policy key (verified)", &digests
		}
		entries = append(entries, r)
	}
	return entries
}

func renderPolicyLog(r *PolicyLogReport, out io.Writer) {
	fmt.Fprintf(out, "  policy pin:   %s\n", r.Pin)
	for _, f := range []struct{ name, value string }{
		{"log head:     ", r.Head},
		{"head stamp:   ", r.Stamp},
		{"position:     ", r.Position},
		{"node image:   ", r.Image},
		{"new floor:    ", r.Floor},
		{"code:         ", r.Code},
	} {
		if f.value != "" {
			fmt.Fprintf(out, "  %s%s\n", f.name, f.value)
		}
	}
	if len(r.Entries) == 0 {
		return
	}
	fmt.Fprintf(out, "  log:\n")
	for _, e := range r.Entries {
		fmt.Fprintf(out, "    %d %s %s  signed by %s\n", e.Seq, e.Type, e.Hash, e.Signer)
		if m := e.Documents; m != nil {
			fmt.Fprintf(out, "      allowlist=%q routes=%q nodes=%q accepted=%q policy_keys=%q\n", m.Allowlist, m.Routes, m.Nodes, m.Accepted, m.PolicyKeys)
		}
	}
}
