package ta

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	etcdyaml "go.etcd.io/etcd/client/v3/yaml"

	agarmtls "github.com/confidential-dot-ai/attestation-go/armtls"
	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/refvalues"
	"github.com/confidential-dot-ai/attestation-go/remote"
	"github.com/confidential-dot-ai/attestation-go/runtimemeasure"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/issuer"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/pendingattestation"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/sandboxledger"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/secrets"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/taconfig"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/taha"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/yamlutil"
	pkgallowlist "github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/attestclient"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdspin"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/operatorauth"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/routes"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/workloadclaims"
)

// haConfig is a replica's flags: none of it is measured, and a wrong value
// costs availability, not safety.
type haConfig struct {
	self         string
	runtimeDir   string
	storeEtcd    string
	storeMemory  bool
	gossip       time.Duration
	peerTimeout  time.Duration
	storeTimeout time.Duration
	warnEntries  int
	warnBytes    int64
}

// startHA builds this replica of the configured set over the Trust Authority's mesh CA,
// allowlist store and serving certificate, and starts its gossip.
func startHA(ctx context.Context, cfg config, mesh *issuer.MeshCA, store *allowlist.Store, serving *tls.Config, meshPeers *armtls.CertManager, nodes *chainNodes) (*taha.Replica, error) {
	endpoints := cfg.measured.HA.Endpoints
	self := cfg.ha.self
	slot := slices.Index(endpoints, self)
	switch {
	case self == "" && len(endpoints) == 1:
		slot = 0
	case self == "":
		slot = -1 // the replica asks the endpoints which one it is
	case slot < 0:
		return nil, fmt.Errorf("--ha-self %q is not one of the configured endpoints %v", self, endpoints)
	}
	chainStore, err := openChainStore(ctx, cfg, len(endpoints))
	if err != nil {
		return nil, err
	}
	policy := chainPolicyServer(store, cfg.measured.Workloads)
	replica, err := taha.New(taha.Config{
		Attested: func(pins armtls.Pins) (*http.Client, error) {
			return armtls.NewVerifyingHTTPClient(pins, cfg.attestationApiURL)
		},
		Cluster:   cfg.measured.ClusterID,
		Endpoints: endpoints,
		Gossip:    cfg.ha.gossip,
		Mesh:      mesh,
		OnState: func(s *cdschain.State) error {
			if err := checkRouterLeafSpan(s, cfg.routerCertTTL); err != nil {
				return err
			}
			meshPeers.UpdateClientCA(mesh.Current().CA.Cert)
			if err := policy(s); err != nil {
				return fmt.Errorf("serving the chain's allowlist (version %s): %w", s.CurrentPolicyVersion(), err)
			}
			if err := nodes.serve(s.Nodes, s.PolicyKeys != nil); err != nil {
				return fmt.Errorf("certifying the chain's node images: %w", err)
			}
			if err := serveRoutes(store, s); err != nil {
				return fmt.Errorf("serving the chain's route manifest: %w", err)
			}
			return nil
		},
		OperatorKeys: cfg.measured.OperatorKeys.Keys(),
		// Gossip is authenticated by member signatures, not by the channel.
		Peer:        &http.Client{Transport: &http.Transport{TLSClientConfig: pendingattestation.TLSConfig("")}},
		PeerTimeout: cfg.ha.peerTimeout,
		Self:        slot,
		SelfCheck: func(_ context.Context, measurements string) (bool, error) {
			return ownBuildPasses(serving, measurements, cfg.attestationApiURL)
		},
		StoreTimeout:   cfg.ha.storeTimeout,
		InputConfigMap: cfg.measured.HA.InputConfigMap,
		Validate:       func(b cdschain.Body) error { return validateEntry(b, cfg.measured.PodImages, mesh, store) },
		WarnBytes:      cfg.ha.warnBytes,
		WarnEntries:    cfg.ha.warnEntries,
		Attest:         genesisAttest(cfg.attestationApiURL),
		VerifyEvidence: verifyEvidence(cfg.attestationApiURL),
		LaunchChain:    launchChain,
	}, chainStore)
	if err != nil {
		return nil, err
	}
	go replica.Run(ctx)
	return replica, nil
}

// checkRouterLeafSpan refuses a chain with policy keys while router leaves
// may outlive cdschain.MaxRouterLeafSpan, the span a client of such a
// cluster accepts. Only the chain says whether it has policy keys, so a
// replica checks each state it adopts, and serves nothing while this fails.
func checkRouterLeafSpan(s *cdschain.State, routerCertTTL time.Duration) error {
	if len(s.PolicyKeys) > 0 && routerCertTTL > cdschain.MaxRouterLeafSpan {
		return fmt.Errorf("--router-cert-ttl (%v) must be at most %v in a cluster with policy keys", routerCertTTL, cdschain.MaxRouterLeafSpan)
	}
	return nil
}

// validateHAConfig holds the replica flags to values a replica can run with,
// and refuses them on a Trust Authority whose configuration has no ha block.
func validateHAConfig(cfg config) error {
	ha := cfg.ha
	if cfg.measured.HA == nil {
		if ha.self != "" || ha.storeEtcd != "" || ha.storeMemory {
			return errors.New("--ha-self, --ha-store-etcd and --ha-store-memory require a configuration with an ha block")
		}
		return nil
	}
	switch {
	case ha.gossip/2 <= 0:
		return fmt.Errorf("--ha-gossip-interval (%v) must be positive", ha.gossip)
	case ha.peerTimeout <= 0 || ha.peerTimeout > ha.gossip:
		return fmt.Errorf("--ha-peer-timeout (%v) must be positive and at most --ha-gossip-interval (%v)", ha.peerTimeout, ha.gossip)
	case ha.storeTimeout <= 0:
		return fmt.Errorf("--ha-store-timeout (%v) must be positive", ha.storeTimeout)
	}
	return nil
}

func openChainStore(ctx context.Context, cfg config, replicas int) (taha.Store, error) {
	if onDisk := filepath.Join(cfg.ha.runtimeDir, "etcd.yaml"); cfg.ha.storeEtcd == "" && cfg.ha.runtimeDir != "" {
		if _, err := os.Stat(onDisk); err == nil {
			cfg.ha.storeEtcd = onDisk
		}
	}
	switch {
	case cfg.ha.storeEtcd != "":
		etcdCfg, err := etcdyaml.NewConfig(cfg.ha.storeEtcd)
		if err != nil {
			return nil, fmt.Errorf("--ha-store-etcd: %w", err)
		}
		etcdCfg.Context = ctx
		return taha.OpenEtcd(*etcdCfg, cfg.measured.ClusterID)
	case cfg.ha.storeMemory && replicas == 1:
		slog.Warn("Trust Authority chain store is in memory: the chain dies with this replica")
		return taha.NewMemory(), nil
	case cfg.ha.storeMemory:
		return nil, errors.New("--ha-store-memory serves a single replica")
	}
	slog.Warn("Trust Authority chain store waits for its credential (c8s ta ha store-credential)")
	return nil, nil
}

// chainPolicyServer serves each state's allowlist once (servePolicy). Nodes
// get nothing until the first one is served: before it, the store holds only
// what the replica started with. A version does not name a policy: the kept
// branch of a fork can hold another one at the version the dropped branch had.
func chainPolicyServer(store *allowlist.Store, seed *pkgallowlist.Allowlist) func(*cdschain.State) error {
	store.HoldNodes()
	served, policy := "", []byte(nil)
	return func(s *cdschain.State) error {
		v := s.CurrentPolicyVersion()
		if v == served && bytes.Equal(s.Policy, policy) {
			return nil
		}
		if err := servePolicy(store, s, seed, served == ""); err != nil {
			return err
		}
		served, policy = v, s.Policy
		return nil
	}
}

// servePolicy serves the chain's allowlist, or seed before a policy entry, at
// the version every replica gives it. The first one a replica serves is
// written now, so nodes get it once the node delay has passed (a restart adds
// the delay, never skips it), and nothing older: until then they are told to
// ask again (allowlist.ErrNotYetInEffect).
func servePolicy(store *allowlist.Store, s *cdschain.State, seed *pkgallowlist.Allowlist, first bool) error {
	doc := seed
	if s.Policy != nil {
		var err error
		if doc, err = pkgallowlist.ParseJSON(s.Policy); err != nil {
			return err
		}
	}
	if err := store.ReplaceAll(doc, allowlist.OperatorWrite{SetVersion: s.CurrentPolicyVersion()}); err != nil {
		return err
	}
	if first {
		return store.FloorNodesAtHead()
	}
	return nil
}

// chainNodes certifies the node images of the chain's nodes entry, the
// launch file's while the chain holds none, and on a change retires the
// inventory connections made under the images it certified before.
type chainNodes struct {
	set    *nodeSet
	launch refvalues.ReferenceValues
	pods   []remote.ImagePin
	retire func()
	// served and servedPolicyKeys are what the last serve set: at start,
	// the launch file's set of a chain without policy keys.
	served           string
	servedPolicyKeys bool
}

// serve makes measurements, a state's nodes entry ("" for none), the set
// this Trust Authority certifies, when it changed. policyKeys says whether
// the chain names policy keys.
func (c *chainNodes) serve(measurements string, policyKeys bool) error {
	if measurements == c.served && policyKeys == c.servedPolicyKeys {
		return nil
	}
	values, err := c.values(measurements)
	if err != nil {
		return err
	}
	if policyKeys {
		if values.Images, err = replayLaunchFiles(values.Family, values.Images); err != nil {
			return err
		}
	}
	if err := c.set.set(values); err != nil {
		return err
	}
	c.served, c.servedPolicyKeys = measurements, policyKeys
	c.retire()
	return nil
}

// values is the set measurements names. A set that names a Pod launch key
// as a node authority certifies no node, on every replica alike.
func (c *chainNodes) values(measurements string) (refvalues.ReferenceValues, error) {
	if measurements == "" {
		return c.launch, nil
	}
	values, err := refvalues.Parse([]byte(measurements))
	if err != nil {
		return values, err
	}
	if err := taconfig.ValidatePodNodeAuthorities(c.pods, values.Images); err != nil {
		slog.Error("Trust Authority replica certifies no node: the chain's node images name a Pod launch key", "error", err)
		return refvalues.ReferenceValues{Family: values.Family}, nil
	}
	slog.Info("Trust Authority certifies the chain's node images", "images", len(values.Images))
	return values, nil
}

// replayLaunchFiles pins each image that embeds its launch file by the
// digest of that file instead. A chain with policy keys makes every node
// image embed its launch file, and a measuring worker extends its runtime
// register over that file's binding: as an embedded file the pin would
// refuse the worker after its first extension, as a digest it replays them
// (armtls.EnforceImages).
func replayLaunchFiles(family teetypes.Family, images []remote.ImagePin) ([]remote.ImagePin, error) {
	out := slices.Clone(images)
	for i, image := range out {
		if image.LaunchFile == nil || image.LaunchFileInInitData {
			continue
		}
		digest, err := runtimemeasure.LaunchFileDigest(family, image.LaunchFile)
		if err != nil {
			return nil, fmt.Errorf("node image %q: %w", image.Name, err)
		}
		out[i].LaunchFile, out[i].LaunchFileDigest = nil, digest
	}
	return out, nil
}

// validateEntry checks an entry's payload beyond the chain's own rules
// before any replica takes it.
func validateEntry(b cdschain.Body, pods []remote.ImagePin, mesh *issuer.MeshCA, store *allowlist.Store) error {
	if err := validatePodAuthorities(b, pods); err != nil {
		return err
	}
	return validateRoutes(b, mesh, store)
}

// validatePodAuthorities refuses a nodes or operator-keys entry naming a Pod
// launch key of the launch file as a node or operator authority.
func validatePodAuthorities(b cdschain.Body, pods []remote.ImagePin) error {
	switch b.Type {
	case cdschain.TypeNodes:
		var p cdschain.Nodes
		if err := cdschain.DecodeStrict(b.Payload, &p); err != nil {
			return err
		}
		values, err := refvalues.Parse([]byte(p.Nodes))
		if err != nil {
			return err
		}
		return taconfig.ValidatePodNodeAuthorities(pods, values.Images)
	case cdschain.TypeOperatorKeys:
		var p cdschain.OperatorKeys
		if err := cdschain.DecodeStrict(b.Payload, &p); err != nil {
			return err
		}
		keys, err := operatorauth.ParsePublicKeysPEM([]byte(p.Keys))
		if err != nil {
			return err
		}
		return taconfig.ValidatePodOperatorAuthorities(pods, keys)
	}
	return nil
}

// serveRoutes serves the chain's route manifest, none before a routes entry:
// a resolve that drops a routes entry moves the manifest back. Routers keep
// the highest revision they took until an operator publishes one above it.
func serveRoutes(store *allowlist.Store, s *cdschain.State) error {
	if s.Routes == nil {
		warnRoutesBelowFloor(store, 0)
		return store.SetRoutes(nil)
	}
	m, err := routes.Parse(s.Routes.Manifest)
	if err != nil {
		return err
	}
	warnRoutesBelowFloor(store, m.Revision)
	return store.SetRoutes(&routes.Envelope{Manifest: s.Routes.Manifest, Token: s.Routes.Token})
}

func warnRoutesBelowFloor(store *allowlist.Store, revision uint64) {
	if floor := store.RoutesFloor(); revision < floor {
		slog.Error("Trust Authority route manifest moved back below a revision routers took; publish a routes entry above it", "revision", revision, "routers", floor)
	}
}

// validateRoutes holds a routes entry to what PUT /routes checks.
func validateRoutes(b cdschain.Body, mesh *issuer.MeshCA, store *allowlist.Store) error {
	if b.Type != cdschain.TypeRoutes {
		return nil
	}
	var p cdschain.Routes
	if err := cdschain.DecodeStrict(b.Payload, &p); err != nil {
		return err
	}
	m, err := routes.Parse(p.Manifest)
	if err != nil {
		return err
	}
	if err := m.CheckAnchorsExclude([]*x509.Certificate{mesh.Current().CA.Cert}); err != nil {
		return err
	}
	// Not just above the stored manifest: a router keeps the highest one
	// served, also after a resolve moved the stored one back.
	if m.Revision <= store.RoutesFloor() {
		return allowlist.ErrRevisionNotGreater
	}
	return nil
}

// genesisAttest returns this replica's evidence over report data from its
// attestation API, as a platform-tagged evidence envelope.
func genesisAttest(attestationAPI string) func(context.Context, []byte) ([]byte, error) {
	client := attestclient.NewClient("")
	return func(ctx context.Context, reportData []byte) ([]byte, error) {
		resp, err := client.GenerateEvidenceContext(ctx, attestationAPI, reportData)
		if err != nil {
			return nil, err
		}
		envelope := teetypes.AttestationEvidence{
			Platform: teetypes.NormalizePlatform(string(resp.Platform)),
			Evidence: resp.Evidence,
		}
		if envelope.Platform.Family() == teetypes.FamilyTDX && !envelope.Platform.HasVTPMQuote() {
			// Without the event log, as in a certificate: the quote carries
			// the registers, and a genesis carries one item per slot.
			return agarmtls.EvidenceForExtension(envelope)
		}
		return json.Marshal(envelope)
	}
}

// verifyEvidence checks an evidence envelope genesisAttest wrote against
// pins and report data, through this replica's attestation API as a peer's
// armTLS evidence is.
func verifyEvidence(attestationAPI string) func(context.Context, armtls.Pins, []byte, []byte) error {
	client := armtls.NewAttestationClient(attestationAPI)
	return func(ctx context.Context, pins armtls.Pins, evidence, reportData []byte) error {
		policy := remote.Policy(pins)
		if len(policy.Images) == 0 && len(policy.Measurements) == 0 {
			return armtls.ErrUnpinned
		}
		var envelope teetypes.AttestationEvidence
		if err := json.Unmarshal(evidence, &envelope); err != nil {
			return fmt.Errorf("evidence envelope: %w", err)
		}
		policy.ExpectedReportData = reportData
		_, err := client.VerifyEvidence(ctx, envelope, policy)
		return err
	}
}

// workerSchema is worker.SchemaVersion: a command package is not imported
// here (test/workflows).
const workerSchema = "c8s-worker/v1"

// launchChain is the ta.chain pin of a worker document. It reads only the
// fields it needs: a node holds the rest of the document to its own rules.
func launchChain(launchFile []byte) (string, error) {
	tree, err := yamlutil.DecodeTree(launchFile)
	if err != nil {
		return "", err
	}
	var doc struct {
		SchemaVersion string `yaml:"schemaVersion"`
		TA            struct {
			Chain string `yaml:"chain"`
		} `yaml:"ta"`
	}
	if err := tree.Decode(&doc); err != nil {
		return "", err
	}
	switch {
	case doc.SchemaVersion != workerSchema:
		return "", fmt.Errorf("the launch file is no %s worker document", workerSchema)
	case doc.TA.Chain == "":
		return "", errors.New("the worker document pins no chain entry (ta.chain)")
	}
	return doc.TA.Chain, nil
}

// ownBuildPasses holds this replica's own serving certificate to one build's
// pins. A verifier that does not answer is an error, not a verdict.
func ownBuildPasses(serving *tls.Config, measurements, attestationAPI string) (bool, error) {
	values, err := refvalues.Parse([]byte(measurements))
	if err != nil {
		return false, nil
	}
	cert, err := serving.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		return false, err
	}
	leaf := cert.Leaf
	if leaf == nil {
		if leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			return false, err
		}
	}
	_, err = armtls.VerifyCert(leaf, armtls.Pins(values.Policy()).VerifyPolicy(attestationAPI), nil)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, armtls.ErrPolicyViolation):
		return false, nil
	}
	return false, err
}

// haAuthorizer checks an HA operator request under the keys the replica
// names, with the single-use token rule of every other operator write.
func haAuthorizer(store *allowlist.Store, started time.Time, skew time.Duration) taha.Authorizer {
	return func(r *http.Request, body []byte, keys []*ecdsa.PublicKey) error {
		v := operatorauth.Verifier{Keys: keys, ClockSkew: skew}
		return singleUse(v.AuthorizeIssuedAt, store, started, skew)(r, body)
	}
}

// chainOperator checks an operator request to a replica's other routes under
// the same keys as its HA requests, so a key the chain dropped writes nothing.
func chainOperator(replica *taha.Replica, authorize taha.Authorizer) func(*http.Request, []byte) error {
	return func(r *http.Request, body []byte) error {
		return authorize(r, body, replica.OperatorKeys())
	}
}

// secretsFollowChain binds a replica's secrets routes to chainOperator.
func secretsFollowChain(replica *taha.Replica, authorize taha.Authorizer, write *secrets.OperatorHandler, explain *secrets.ExplainHandler) {
	if write != nil {
		write.Authorize = chainOperator(replica, authorize)
	}
	if explain != nil {
		explain.Authorize = chainOperator(replica, authorize)
	}
}

// haGate serves a replica's Trust Authority routes only while it serves. A
// replica set takes allowlist and routes writes as chain entries, never
// through the old PUT routes; a single replica's PUT /secrets stays. An
// allowlist document by digest is served whatever the replica's state: the
// client checks the bytes against the digest it asked for.
const objectsPath = "/allowlist/objects/sha256/"

func haGate(replica *taha.Replica) func(http.Handler) http.Handler {
	open := []string{"/healthz", "/readyz", "/metrics", "/ca", "/operator-keys", "/measurements"}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if id := replica.Identity(r.Header.Get(cdspin.Header)); id != "" {
				w.Header().Set(cdspin.Header, id)
			}
			switch {
			case strings.HasPrefix(r.URL.Path, "/ha/") || slices.Contains(open, r.URL.Path):
			case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, objectsPath):
			case r.Method == http.MethodPut && (r.URL.Path == "/allowlist" || r.URL.Path == routes.Path):
				http.Error(w, "a Trust Authority replica set takes writes as chain entries (c8s ta ha, POST "+taha.EntriesPath+")", http.StatusConflict)
				return
			default:
				if _, err := replica.Current(r.Context()); err != nil {
					http.Error(w, err.Error(), http.StatusServiceUnavailable)
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// haSet reports a replica set of more than one replica.
func haSet(ha *taconfig.HA) bool { return ha != nil && len(ha.Endpoints) > 1 }

// haLedger is the sandbox ledger issuance records into: none for a replica
// set, whose replicas could not share it.
func haLedger(ha *taconfig.HA, ledger *sandboxledger.Ledger) sandboxBinder {
	if haSet(ha) {
		return nil
	}
	return ledger
}

// haSecrets is secretsEnabled, except that a replica can acquire its first
// node pins from the chain; secret release still authorizes each request
// against the current node set.
func haSecrets(ha *taconfig.HA, images []remote.ImagePin, hosts workloadclaims.CIDRHosts) (bool, string) {
	if ha != nil && len(hosts) > 0 {
		return true, ""
	}
	return secretsEnabled(images, hosts)
}
