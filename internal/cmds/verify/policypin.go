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
	"net/http"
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
)

const (
	logPath = "/.well-known/c8s/log"
	// maxLogPageBytes bounds one log page answer: a page holds at most
	// 4 MiB of entries.
	maxLogPageBytes = 8 << 20
	// maxLogPages bounds the pages one log read follows.
	maxLogPages = 1 << 16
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
	"ta-images": true, "ta-evidence-max-age": true,
}

// bindPolicyPinFlags registers the flags of a run that trusts a cluster by
// its policy pin.
func bindPolicyPinFlags(f *pflag.FlagSet, cfg *config) {
	f.StringVar(&cfg.policyPin, "policy-pin", "", "trust the cluster by its policy pin, <cluster>:<policy key set digest hex> as 'c8s ta ha genesis' printed: verify its public policy log (/.well-known/c8s/log) from the genesis, then the router's attest-pq or attest-lb evidence against it. Refuses every other trust input (measurements, keys, digests, --mesh-ca)")
	f.StringVar(&cfg.policyKeyFile, "policy-key", "", "PEM file of the cluster's genesis policy public keys; with --cluster, in place of --policy-pin")
	f.StringVar(&cfg.policyCluster, "cluster", "", "the cluster ID, with --policy-key")
	f.StringVar(&cfg.logFloor, "log-floor", "", "with a policy pin: <seq>:<hash hex> of the position this client last accepted; a node at an older position, or a log without that entry, fails (below_floor). A verified run prints the new floor")
	f.BoolVar(&cfg.allowUnprovenPosition, "allow-unproven-position", false, "with a policy pin: accept a node on a platform without a runtime register (SEV-SNP) at the position the Trust Authority stamped into the router leaf, which no register proves; refused without it (position_unproven)")
	f.BoolVar(&cfg.showLog, "show-log", false, "with a policy pin: list every entry of the verified log (seq, type, signer role, manifest)")
	f.StringVar(&cfg.taImages, "ta-images", "", "measurements config of the Trust Authority images you accept, as 'c8s measurements derive' writes it from a release's ta-guest manifest: verify the router against its public log with or without a policy pin. The Trust Authority's evidence over the log's genesis CA key (/.well-known/c8s/ca-evidence) must verify against a build the log accepts that runs one of these images")
	f.DurationVar(&cfg.taEvidenceMaxAge, "ta-evidence-max-age", 30*time.Minute, "with --ta-images: refuse Trust Authority evidence taken longer ago than this")
}

// policyPinConflicts refuses, beside a policy pin, every flag set that the
// pin does not take; an empty pin; and a pin-only flag without a pin.
func policyPinConflicts(fs *pflag.FlagSet) error {
	var pinned, pinOnly []string
	for _, name := range []string{"policy-pin", "policy-key", "cluster", "ta-images"} {
		if f := fs.Lookup(name); f.Changed {
			if f.Value.String() == "" {
				return fmt.Errorf("--%s is empty", name)
			}
			pinned = append(pinned, name)
		}
	}
	for _, name := range []string{"log-floor", "allow-unproven-position", "show-log", "ta-evidence-max-age"} {
		if fs.Changed(name) {
			pinOnly = append(pinOnly, "--"+name)
		}
	}
	if len(pinned) == 0 {
		if len(pinOnly) > 0 {
			return fmt.Errorf("%s need a policy pin (--policy-pin, or --policy-key with --cluster) or --ta-images", strings.Join(pinOnly, ", "))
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
		return fmt.Errorf("%s cannot be combined with a policy pin or --ta-images: they and the cluster's verified log are the only trust inputs", strings.Join(refused, ", "))
	}
	return nil
}

// usesPolicyPin reports whether the run trusts the cluster by its policy pin.
func (cfg config) usesPolicyPin() bool {
	return cfg.policyPin != "" || cfg.policyKeyFile != "" || cfg.policyCluster != ""
}

// usesLog reports whether the run verifies the router against the cluster's
// public log: by a policy pin, by the Trust Authority's evidence, or both.
func (cfg config) usesLog() bool { return cfg.usesPolicyPin() || cfg.taImages != "" }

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
	// TAEvidence is what the Trust Authority's evidence proved, with --ta-images.
	TAEvidence string `json:"ta_evidence,omitempty"`
}

// LogEntryReport is one entry of the verified log, for --show-log.
type LogEntryReport struct {
	Seq      uint64             `json:"seq"`
	Hash     string             `json:"hash"`
	Type     string             `json:"type"`
	Signer   string             `json:"signer"`
	Manifest *cdschain.Manifest `json:"manifest,omitempty"`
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
	pin, floor, err := checkPolicyPinRun(cfg)
	if err != nil {
		fmt.Fprintf(errOut, "error: %v\n", err)
		return exitUsage
	}
	_, base, err := normalizeTarget(cfg.url, defaultPort(cfg))
	if err != nil {
		fmt.Fprintf(errOut, "error: %v\n", err)
		return exitUsage
	}
	verifier, report := cdschain.NewLogVerifier(), &PolicyLogReport{Pin: "none"}
	if pin != nil {
		verifier, report.Pin = cdschain.NewVerifier(*pin), pin.String()
	}
	logs := &logReader{client: insecureClient(cfg.server, cfg.timeout), base: base, verifier: verifier}
	oc := Outcome{Backend: "attestation-go", Source: base + logPath, PolicyLog: report}
	err = logs.read(ctx)
	for attempt := 0; err == nil; attempt++ {
		oc, err = verifyAgainstLog(ctx, cfg, logs, floor, report)
		code := cdschain.CodeOf(err)
		if attempt > 0 || code != cdschain.CodeStampUnknown && code != cdschain.CodeNodeStale {
			break
		}
		// The log or the node may have moved since they were read: read the
		// rest of the log and fresh evidence once more.
		err = logs.read(ctx)
	}
	if isConnectError(err) {
		fmt.Fprintf(errOut, "error: could not obtain evidence: %v\n", err)
		return exitNoEvidence
	}
	// A check that failed before the evidence was read leaves no outcome.
	if oc.Source == "" {
		oc.Backend, oc.Source = "attestation-go", base+logPath
	}
	oc.PolicyLog = report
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

func checkPolicyPinRun(cfg config) (*cdschain.Pin, *cdschain.Ref, error) {
	var pin *cdschain.Pin
	if cfg.usesPolicyPin() {
		p, err := cfg.pin()
		if err != nil {
			return nil, nil, err
		}
		pin = &p
	}
	if cfg.taImages != "" {
		if _, err := loadTAImages(cfg.taImages); err != nil {
			return nil, nil, err
		}
		if cfg.taEvidenceMaxAge <= 0 {
			return nil, nil, errors.New("--ta-evidence-max-age must be positive")
		}
	}
	floor, err := parseFloor(cfg.logFloor)
	if err != nil {
		return nil, nil, err
	}
	switch {
	case cfg.url == "":
		return nil, nil, errors.New("no target: pass the router's URL")
	case cfg.timeout <= 0:
		return nil, nil, errors.New("verifying against the log requires a positive --timeout")
	case cfg.kind != "" && cfg.kind != "auto" && cfg.kind != "lb":
		return nil, nil, fmt.Errorf("verifying against the log verifies a router: --kind %s is refused", cfg.kind)
	case policyPinMode(cfg) == "":
		return nil, nil, fmt.Errorf("verifying against the log takes attest-pq or attest-lb evidence: --mode %s is refused", cfg.mode)
	}
	if _, err := cfg.acceptedTDXStatuses(); err != nil {
		return nil, nil, err
	}
	return pin, floor, nil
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
	client   *http.Client
	base     string
	verifier *cdschain.Verifier
}

// read reads and verifies the log from the verifier's next seq to the end.
func (r *logReader) read(ctx context.Context) error {
	for range maxLogPages {
		from := r.verifier.Next()
		page, err := r.page(ctx, from)
		if err != nil {
			return err
		}
		if err := r.verifier.AddPage(page); err != nil {
			return err
		}
		if r.verifier.Next() == from {
			return nil
		}
	}
	return &cdschain.Error{Code: cdschain.CodeLogInvalid, Err: fmt.Errorf("the log runs past %d pages", maxLogPages)}
}

func (r *logReader) page(ctx context.Context, from uint64) ([]byte, error) {
	url := r.base + logPath + "?from=" + strconv.FormatUint(from, 10)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, &connectError{err: fmt.Errorf("GET %s: %w", url, err)}
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, &cdschain.Error{Code: cdschain.CodeLogUnavailable, Err: fmt.Errorf("GET %s answered 404: the cluster publishes no policy log", url)}
	case resp.StatusCode != http.StatusOK:
		return nil, &connectError{err: fmt.Errorf("GET %s answered %d", url, resp.StatusCode)}
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxLogPageBytes+1))
	if err != nil {
		return nil, &connectError{err: fmt.Errorf("GET %s: %w", url, err)}
	}
	if len(data) > maxLogPageBytes {
		return nil, &cdschain.Error{Code: cdschain.CodeLogInvalid, Err: fmt.Errorf("GET %s answered more than %d bytes", url, maxLogPageBytes)}
	}
	return data, nil
}

// verifyAgainstLog fetches the router's evidence and verifies it, and the
// node it runs on, against the verified log.
func verifyAgainstLog(ctx context.Context, cfg config, logs *logReader, floor *cdschain.Ref, report *PolicyLogReport) (Outcome, error) {
	l, err := logs.verifier.Log()
	if err != nil {
		return Outcome{}, err
	}
	report.Head = l.Head.String()
	if cfg.taImages != "" {
		if err := checkTAEvidence(ctx, cfg, logs, l, report, time.Now()); err != nil {
			return Outcome{}, err
		}
	}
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
	oc.Verified = true
	oc.MeasuredPolicies = nil
	applyTDXTCBStatus(&oc, result, expiresAt, cfg)
	return oc, nil
}

// logRoutes is a route check that accepts the route digest of any manifest
// in the log; the node's position then narrows it (Log.CheckState).
func logRoutes(l *cdschain.Log) (*boundRoute, error) {
	var digests [][]byte
	for _, e := range l.Policy {
		d, ok := strings.CutPrefix(e.Manifest.Routes, "sha256:")
		b, err := hex.DecodeString(d)
		if !ok || err != nil || slices.ContainsFunc(digests, func(have []byte) bool { return string(have) == string(b) }) {
			continue
		}
		digests = append(digests, b)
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
	manifests := map[uint64]cdschain.Manifest{}
	for _, e := range l.Policy {
		manifests[e.Seq] = e.Manifest
	}
	var entries []LogEntryReport
	for _, e := range l.Entries() {
		r := LogEntryReport{Seq: e.Seq, Hash: hex.EncodeToString(e.Hash[:]), Type: string(e.Type), Signer: signerRoles[e.Type]}
		if m, ok := manifests[e.Seq]; ok {
			r.Signer, r.Manifest = "policy key (verified)", &m
		}
		entries = append(entries, r)
	}
	return entries
}

func renderPolicyLog(r *PolicyLogReport, out io.Writer) {
	fmt.Fprintf(out, "  policy pin:   %s\n", r.Pin)
	for _, f := range []struct{ name, value string }{
		{"log head:     ", r.Head},
		{"ta evidence:  ", r.TAEvidence},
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
		if m := e.Manifest; m != nil {
			fmt.Fprintf(out, "      allowlist=%q routes=%q nodes=%q accepted=%q policy_keys=%q\n", m.Allowlist, m.Routes, m.Nodes, m.Accepted, m.PolicyKeys)
		}
	}
}
