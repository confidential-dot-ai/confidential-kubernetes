package verify

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/pflag"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/refvalues"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/cmdsutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/taconn"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/localverify"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/certutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/operatorauth"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/published"
)

// fromLogRefused are the inputs --ta-images derives from the cluster, refused
// beside it.
var fromLogRefused = []string{"mesh-ca", "measurements", "measurements-file", "image-manifest", "image-policy-file",
	"allowlist", "route-digest", "from-file", "pin-policy", "trust-operator", "trust-operator-keys", "operator-pkey"}

// fromLogConflicts refuses, beside --ta-images, a flag supplying an input it
// derives, and refuses --cluster-pin/--log-floor without --ta-images or
// --cluster-pin alongside --operator-keys.
func fromLogConflicts(fs *pflag.FlagSet) error {
	if !fs.Changed("ta-images") {
		if fs.Changed("cluster-pin") {
			return errors.New("--cluster-pin requires --ta-images")
		}
		if fs.Changed("log-floor") {
			return errors.New("--log-floor requires --ta-images")
		}
		return nil
	}
	var refused []string
	for _, name := range fromLogRefused {
		if fs.Changed(name) {
			refused = append(refused, "--"+name)
		}
	}
	if len(refused) > 0 {
		return fmt.Errorf("%s cannot be combined with --ta-images, which derives them from the cluster", strings.Join(refused, ", "))
	}
	if fs.Changed("cluster-pin") && fs.Changed("operator-keys") {
		return errors.New("--cluster-pin and --operator-keys are mutually exclusive: pass one to identify the cluster")
	}
	return nil
}

// runFromLog verifies the router at cfg.url with only the Trust Authority
// images the client accepts: it derives every other input from what the
// router publishes, then runs the same check as with those inputs given.
func runFromLog(ctx context.Context, cfg config, out, errOut io.Writer) int {
	derived, cleanup, err := deriveFromLog(ctx, cfg, errOut)
	if cleanup != nil {
		defer cleanup()
	}
	if err != nil {
		fmt.Fprintf(errOut, "error: %v\n", err)
		if isConnectError(err) {
			return exitNoEvidence
		}
		return exitFailed
	}
	return run(ctx, derived, out, errOut)
}

// deriveFromLog reads the router's published chain and its Trust Authority's
// mesh CA evidence, verifies them, and returns cfg with the inputs an operator
// would otherwise send filled in: the mesh CA, the node image pins, the
// allowlist, the policies a node may have applied and the route digest, from
// files in a private directory cleanup removes.
func deriveFromLog(ctx context.Context, cfg config, status io.Writer) (config, func(), error) {
	switch {
	case cfg.url == "":
		return cfg, nil, errors.New("no target: pass the router's URL")
	case cfg.timeout <= 0:
		return cfg, nil, errors.New("--ta-images requires a positive --timeout")
	case cfg.operatorKeys != "" && cfg.clusterPin != "":
		return cfg, nil, errors.New("--cluster-pin and --operator-keys are mutually exclusive: pass one to identify the cluster")
	case cfg.operatorKeys == "" && cfg.clusterPin == "":
		return cfg, nil, errors.New("--ta-images requires --operator-keys or --cluster-pin: any genuine Trust Authority can hold a chain, and only your operator's signature on its genesis or a cluster pin makes it your cluster's")
	case cfg.kind != "" && cfg.kind != "auto" && cfg.kind != "lb":
		return cfg, nil, fmt.Errorf("--ta-images verifies a router: --kind %s is refused", cfg.kind)
	}
	images, err := loadTAImages(cfg.taImages)
	if err != nil {
		return cfg, nil, err
	}
	var (
		clusterPin published.ClusterPin
		keys       []*ecdsa.PublicKey
		logFloor   published.HeadRef
	)
	if cfg.clusterPin != "" {
		clusterPin, err = published.ParseClusterPin(cfg.clusterPin)
		if err != nil {
			return cfg, nil, fmt.Errorf("--cluster-pin: %w", err)
		}
	} else {
		operatorKeys, err := os.ReadFile(cfg.operatorKeys)
		if err != nil {
			return cfg, nil, fmt.Errorf("read --operator-keys: %w", err)
		}
		keys, err = operatorauth.ParsePublicKeysPEM(operatorKeys)
		if err != nil {
			return cfg, nil, fmt.Errorf("--operator-keys: %w", err)
		}
	}
	if cfg.logFloor != "" {
		logFloor, err = published.ParseHeadRef(cfg.logFloor)
		if err != nil {
			return cfg, nil, fmt.Errorf("--log-floor: %w", err)
		}
	}
	_, base, err := normalizeTarget(cfg.url, defaultPort(cfg))
	if err != nil {
		return cfg, nil, err
	}
	client := policyClient(cfg.server, cfg.timeout)
	get := func(ctx context.Context, url string) ([]byte, error) { return fetchPolicy(ctx, client, url) }
	chain, err := published.ReadChain(ctx, get, base)
	if err != nil {
		return cfg, nil, err
	}
	if cfg.clusterPin != "" {
		if err := chain.MatchesPin(clusterPin); err != nil {
			return cfg, nil, fmt.Errorf("--cluster-pin: %w", err)
		}
	} else {
		if err := chain.SignedBy(keys); err != nil {
			return cfg, nil, err
		}
	}
	e, err := published.ReadCAEvidence(ctx, get, base)
	if err != nil {
		return cfg, nil, err
	}
	caCert, err := verifyTAEvidence(ctx, cfg, chain, e, images)
	if err != nil {
		return cfg, nil, err
	}
	if cfg.logFloor != "" {
		if err := chain.CheckFloor(e.Head, logFloor); err != nil {
			return cfg, nil, fmt.Errorf("--log-floor: %w", err)
		}
	}
	state := chain.State
	if state.Nodes == "" {
		return cfg, nil, errors.New("the chain holds no nodes entry: no node image is pinned by it")
	}
	// The policies a node applied count only as replayed on its launch seed.
	if nodes, err := refvalues.Parse([]byte(state.Nodes)); err != nil || !slices.ContainsFunc(nodes.Images, anchored) {
		return cfg, nil, errors.New("no node image of the chain binds a launch file digest or approver key, so no node's policy history can be replayed")
	}
	if state.Routes == nil {
		return cfg, nil, errors.New("the chain holds no routes entry: no route digest is pinned by it")
	}
	dir, err := os.MkdirTemp("", "c8s-verify-")
	if err != nil {
		return cfg, nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	// Only the certificate the evidence verified: a served PEM could carry more.
	files := map[string][]byte{"mesh-ca.pem": certutil.EncodeCertPEM(caCert.Raw), "nodes.json": []byte(state.Nodes), "allowlist.json": chain.Allowlist}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			return cfg, cleanup, err
		}
	}
	routeDigest := sha256.Sum256(state.Routes.Manifest)
	cfg.taImages = ""
	// The chain carries the route manifest the operator signed.
	cfg.operatorKeys = ""
	cfg.clusterPin = ""
	cfg.logFloor = ""
	cfg.meshCA = filepath.Join(dir, "mesh-ca.pem")
	cfg.allowlistFile = filepath.Join(dir, "allowlist.json")
	cfg.measurementsConfig = filepath.Join(dir, "nodes.json")
	cfg.routeDigests = []string{hex.EncodeToString(routeDigest[:])}
	cfg.pinPolicies = chain.Policies
	fmt.Fprintf(status, "log: cluster %s, genesis %s, pin %s, head %d %s; mesh CA held by a Trust Authority of an accepted image, evidence taken %s\n",
		state.Cluster, chain.Hashes[0], chain.Pin(), state.Head.Seq, state.Head.Hash, time.Unix(e.IssuedAt, 0).UTC().Format(time.RFC3339))
	return cfg, cleanup, nil
}

// verifyTAEvidence requires e to hold to the chain and to be evidence of a
// Trust Authority running a build the chain accepts whose image is one of
// images, and returns the mesh CA certificate it vouches for.
func verifyTAEvidence(ctx context.Context, cfg config, chain *published.Chain, e published.CAEvidence, images refvalues.ReferenceValues) (*x509.Certificate, error) {
	caCert, reportData, err := e.Check(chain, time.Now())
	if err != nil {
		return nil, err
	}
	accepted := published.AcceptedImages(chain.State, images)
	if len(accepted) == 0 {
		return nil, errors.New("no Trust Authority build the chain accepts runs an image --ta-images names")
	}
	var envelope teetypes.AttestationEvidence
	if err := json.Unmarshal(e.Evidence, &envelope); err != nil {
		return nil, fmt.Errorf("the Trust Authority's evidence envelope: %w", err)
	}
	statuses, err := cfg.acceptedTDXStatuses()
	if err != nil {
		return nil, err
	}
	digests := make([][]byte, len(accepted))
	for i, image := range accepted {
		digests[i] = image.Digest
	}
	params := localverify.Params{Measurements: digests, TDXTCBStatuses: statuses, TDXCollateralProfile: cfg.tdxCollateralProfile}
	params.ExpectedReportData = reportData
	check := taconn.ImagePinVerifier{Verifier: localPinVerifier{}, Images: accepted}
	result, err := check.Verify(ctx, string(envelope.Platform), envelope.Evidence, params)
	if err != nil {
		if _, ok := errors.AsType[*localverify.CollateralError](err); ok {
			return nil, &connectError{err: err}
		}
		return nil, fmt.Errorf("the Trust Authority's evidence: %w", err)
	}
	if err := enforceMinTCB(string(envelope.Platform), cfg, result); err != nil {
		return nil, fmt.Errorf("the Trust Authority's evidence: %w", err)
	}
	return caCert, nil
}

// loadTAImages reads --ta-images, accepting either a measurements config
// (from 'c8s measurements derive') or a release's image manifest
// (ta-manifest.json) directly.
func loadTAImages(path string) (refvalues.ReferenceValues, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return refvalues.ReferenceValues{}, fmt.Errorf("--ta-images: %w", err)
	}
	var probe struct {
		SchemaVersion string `json:"schema_version"`
		Version       int    `json:"version"`
	}
	var images refvalues.ReferenceValues
	if json.Unmarshal(data, &probe) == nil && probe.SchemaVersion == "" && probe.Version > 0 {
		images, err = published.LoadTAImagesFromManifest(path, "", teetypes.FamilyUnknown)
	} else {
		images, err = cmdsutil.ImagePolicySource{File: path}.Values()
	}
	if err == nil && images.Empty() {
		err = errors.New("it names no image")
	}
	if err != nil {
		return refvalues.ReferenceValues{}, fmt.Errorf("--ta-images: %w", err)
	}
	return images, nil
}

// localPinVerifier verifies evidence in process, as the router's is.
type localPinVerifier struct{}

func (localPinVerifier) Verify(ctx context.Context, platform string, evidence json.RawMessage, params localverify.Params) (*teetypes.VerificationResult, error) {
	result, _, err := verifyLocally(ctx, platform, evidence, params)
	return result, err
}
