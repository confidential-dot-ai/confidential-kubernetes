package taattest

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/time/rate"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/cmdsutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/nodeservices"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/routing"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/server"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/overenc"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/workloadclaims"
)

type config struct {
	host              string
	port              int
	logLevel          string
	frontDoorMode     types.FrontDoorMode
	servingCertFile   string
	expectedWorkload  string
	measuredPolicies  string
	attestationAPIURL string
	platform          string
	generation        string
	sessionTTL        time.Duration
	sessionMaxAge     time.Duration
	readHeaderTimeout time.Duration
	tunnelIOTimeout   time.Duration
	establishRate     float64
	establishBurst    int
	sessionRate       float64
	sessionBurst      int
	clientRate        float64
	clientBurst       int
	relayPort         int
	relayPeers        string
	acmeChallengePort int

	// Launch-driven inputs (node image): each file overrides its flag.
	frontDoorModeFile   string
	acmeServingCertFile string

	routing routingConfig
}

// NewCmd returns the `ta-attest` subcommand: a sidecar that runs inside the
// router pod, routes application requests by the operator-signed route
// manifest, and serves the *dynamic* client-facing attestation +
// over-encryption endpoints (the c8s-verify protocol). The router nginx
// front-end terminates public TLS, serves the static Trust Authority/mesh-CA certs, and
// reverse-proxies /.well-known/c8s/ and every application request to this
// sidecar on loopback.
func NewCmd() *cobra.Command {
	var cfg config
	cmd := &cobra.Command{
		Use:   "ta-attest",
		Short: "Run the router routing, attestation and over-encryption sidecar",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return run(cmd.Context(), cfg)
		},
	}
	f := cmd.Flags()
	f.StringVar(&cfg.host, "host", "127.0.0.1", "listen host (loopback: nginx proxies to it)")
	f.IntVarP(&cfg.port, "port", "p", 8800, "listen port")
	f.StringVar(&cfg.logLevel, "log-level", "info", "log level: debug, info, warn, error")
	f.StringVar((*string)(&cfg.frontDoorMode), "front-door-mode", "", "REQUIRED: which credential terminates public TLS in front of this sidecar: ta (TEE-held mesh-issued serving key; attest-lb served), acme (TEE-held in-guest ACME serving key; attest-lb served), or webpki (host-visible Secret; attest-lb refused with external_tls)")
	f.StringVar(&cfg.servingCertFile, "serving-cert-file", "", "path to the LB serving-leaf PEM (the cert nginx presents). In acme front-door mode, GET /.well-known/c8s/attest-lb binds report_data to this exact leaf DER and refuses it outside its validity window; ta mode binds the mesh identity leaf and ignores this file. Re-read per request to follow renewal.")
	f.StringVar(&cfg.expectedWorkload, "expected-workload", "", "gate /readyz, attest-pq and attest-lb on the mesh identity leaf carrying a matched-workload stamp with this exact name; empty leaves the leaf out of /readyz and permits an unstamped one")
	f.StringVar(&cfg.measuredPolicies, "measured-policies-file", "", "the node's journal of allowlist policies extended into TDX RTMR[3]; attest-pq and attest-lb bundles carry it as measured_policies. Empty omits the list")
	f.StringVar(&cfg.attestationAPIURL, "attestation-api-url", "", "attestation-api URL (production evidence source)")
	f.StringVar(&cfg.platform, "platform", "", "REQUIRED: TEE platform: snp|az-snp|az-tdx|tdx")
	f.StringVar(&cfg.generation, "generation", "genoa", "AMD processor generation for the browser's bare-SNP verifier (platform snp only, ignored otherwise): milan|genoa|turin")
	f.DurationVar(&cfg.sessionTTL, "session-ttl", 5*time.Minute, "established-session idle TTL")
	f.DurationVar(&cfg.sessionMaxAge, "session-max-age", defaultSessionMaxAge, "absolute session lifetime: a session's keys retire this long after establishment, however busy it is")
	f.DurationVar(&cfg.readHeaderTimeout, "read-header-timeout", 5*time.Second, "HTTP read-header timeout")
	f.DurationVar(&cfg.tunnelIOTimeout, "tunnel-io-timeout", defaultTunnelIOTimeout, "how long a tunnel upload, or its sealed response download, may make no progress")
	f.Float64Var(&cfg.establishRate, "establish-rate", defaultEstablishRate, "attest-pq and attest-lb requests per second each client address may make")
	f.IntVar(&cfg.establishBurst, "establish-burst", defaultEstablishBurst, "attest-pq and attest-lb requests a client address may make at once before --establish-rate applies")
	f.Float64Var(&cfg.sessionRate, "session-rate", defaultSessionRate, "authenticated tunnel requests per second one attest-pq session may make; also sizes the session's replay window")
	f.IntVar(&cfg.sessionBurst, "session-burst", defaultSessionBurst, "authenticated tunnel requests one session may make at once before --session-rate applies")
	f.Float64Var(&cfg.clientRate, "client-rate", defaultClientRate, "tunnel, route publication and chain requests per second each client address may make, across its sessions and router key requests; also sizes the router key's replay window")
	f.IntVar(&cfg.clientBurst, "client-burst", defaultClientBurst, "tunnel, route publication and chain requests a client address may make at once before --client-rate applies")
	f.IntVar(&cfg.relayPort, "relay-port", 0, "port the relay listener answers other replicas on, on every pod address; a tunnel request for a session another replica issued is relayed to it. 0 turns relaying off")
	f.StringVar(&cfg.relayPeers, "relay-peers", "", "HOST:PORT: a name that resolves to every replica's address, and the port their relay listeners answer on; required with --relay-port")
	f.IntVar(&cfg.acmeChallengePort, "acme-challenge-port", 0, "loopback port of this pod's acme sidecar; replicas then answer the HTTP-01 challenges of each other's sidecars over the relay, in acme front-door mode only. 0 answers none; needs --relay-port")
	f.StringVar(&cfg.frontDoorModeFile, "front-door-mode-file", "", "file holding the front-door mode, read at start instead of --front-door-mode")
	f.StringVar(&cfg.acmeServingCertFile, "acme-serving-cert-file", "", "serving-leaf PEM nginx presents in acme front-door mode; used instead of --serving-cert-file when --front-door-mode-file reads acme")
	bindRoutingFlags(f, &cfg.routing)
	return cmd
}

// checkRateFlags refuses a non-positive limit, a session limit whose
// replay window would take more than its share of the replica's pool, and a
// client limit under which one client could keep more than half the router
// key's window.
func checkRateFlags(cfg config) error {
	if cfg.establishRate <= 0 || cfg.establishBurst <= 0 {
		return errors.New("--establish-rate and --establish-burst must be positive")
	}
	if cfg.sessionRate <= 0 || cfg.sessionBurst <= 0 {
		return errors.New("--session-rate and --session-burst must be positive")
	}
	if cfg.clientRate <= 0 || cfg.clientBurst <= 0 {
		return errors.New("--client-rate and --client-burst must be positive")
	}
	if ids := cfg.sessionRate*overenc.ReplayWindowSeconds + float64(cfg.sessionBurst); ids > maxReplayIDsPerSession {
		return fmt.Errorf("--session-rate and --session-burst admit %.0f requests in a %ds replay window, over the %d one session's window may hold",
			ids, overenc.ReplayWindowSeconds, maxReplayIDsPerSession)
	}
	if ids := keyReplayIDsPerClient(rate.Limit(cfg.clientRate), cfg.clientBurst); !(ids <= maxKeyReplayIDsPerClient) { // also catches NaN
		return fmt.Errorf("--client-rate and --client-burst let one client keep %.0f request IDs in the router key's window, over the %d one client may hold",
			ids, maxKeyReplayIDsPerClient)
	}
	return nil
}

// loadFiles applies the launch-driven file inputs over their flags.
func loadFiles(cfg *config) error {
	if path := cfg.routing.longKeepAliveFile; path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("--long-keep-alive-workloads-file: %w", err)
		}
		var names []string
		if len(data) != 0 {
			names = strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
		}
		if err := nodeservices.ValidateLongKeepAliveWorkloads(names); err != nil {
			return fmt.Errorf("--long-keep-alive-workloads-file: %w", err)
		}
		cfg.routing.longKeepAliveWorkloads = names
	}
	if cfg.frontDoorModeFile != "" {
		if cfg.frontDoorMode != "" {
			return fmt.Errorf("--front-door-mode and --front-door-mode-file are mutually exclusive")
		}
		data, err := os.ReadFile(cfg.frontDoorModeFile)
		if err != nil {
			return fmt.Errorf("--front-door-mode-file: %w", err)
		}
		cfg.frontDoorMode = types.FrontDoorMode(strings.TrimSpace(string(data)))
		if cfg.frontDoorMode == types.FrontDoorModeACME && cfg.acmeServingCertFile != "" {
			cfg.servingCertFile = cfg.acmeServingCertFile
		}
	}
	return nil
}

// run serves until ctx is cancelled.
func run(ctx context.Context, cfg config) error {
	logger := newLogger(cfg.logLevel)
	slog.SetDefault(logger)
	if err := loadFiles(&cfg); err != nil {
		return err
	}
	if cfg.sessionMaxAge > maxSessionMaxAge {
		return fmt.Errorf("--session-max-age %s exceeds %s", cfg.sessionMaxAge, maxSessionMaxAge)
	}
	if cfg.tunnelIOTimeout <= 0 {
		return errors.New("--tunnel-io-timeout must be positive")
	}
	if err := checkRateFlags(cfg); err != nil {
		return err
	}
	if err := checkRelayFlags(cfg); err != nil {
		return err
	}
	taURL, fromNode, err := cmdsutil.ResolveTAURL(workloadclaims.TAAddressPath, cfg.routing.taURL)
	if err != nil {
		return err
	}
	cfg.routing.taURL = taURL
	logger.Info("Trust Authority endpoint resolved", "ta_url", cfg.routing.taURL, "from_node", fromNode)
	if err := checkRoutingFlags(cfg); err != nil {
		return err
	}
	if err := checkNodeVerifier(cfg.attestationAPIURL); err != nil {
		return err
	}

	provider, err := attestProvider(cfg)
	if err != nil {
		return err
	}

	ctx, stop := context.WithCancel(ctx)
	defer stop()

	bindings := NewBindings()
	engine, err := newRoutingEngine(cfg, bindings, logger)
	if err != nil {
		return err
	}

	srvCfg := Config{
		Logger:               logger,
		Evidence:             provider,
		FrontDoorMode:        cfg.frontDoorMode,
		ServingCertFile:      cfg.servingCertFile,
		MeshIdentityCertFile: memberCertPath,
		MeshIdentityKeyFile:  memberKeyPath,
		MeshIdentityCAFile:   workloadclaims.MemberCAPath,
		ExpectedWorkload:     cfg.expectedWorkload,
		MeasuredPoliciesFile: cfg.measuredPolicies,
		Routes:               engine.proxy,
		Bindings:             bindings,
		PublishRoutes:        cfg.routing.publish,
		RoutesSettled:        engine.poller.Settled,
		Log:                  engine.ta,
		SessionTTL:           cfg.sessionTTL,
		SessionMaxAge:        cfg.sessionMaxAge,
		TunnelIOTimeout:      cfg.tunnelIOTimeout,
		EstablishRate:        rate.Limit(cfg.establishRate),
		EstablishBurst:       cfg.establishBurst,
		SessionRate:          rate.Limit(cfg.sessionRate),
		SessionBurst:         cfg.sessionBurst,
		ClientRate:           rate.Limit(cfg.clientRate),
		ClientBurst:          cfg.clientBurst,
	}
	if cfg.relayPort != 0 {
		identity, err := memberCredentials()
		if err != nil {
			return err
		}
		srvCfg.Relay = &RelayConfig{
			Peers:   cfg.relayPeers,
			Dial:    routing.ReplicaDialer(identity.Credential),
			Timeout: cfg.routing.backendTimeout + cfg.tunnelIOTimeout,

			ChallengePort: cfg.acmeChallengePort,
			DialMember:    routing.MemberDialer(identity.Credential),
		}
	}
	srv := NewServer(srvCfg)

	addr := cfg.host + ":" + strconv.Itoa(cfg.port)
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: cfg.readHeaderTimeout,
		ErrorLog:          server.NewErrorLog(logger),
	}

	errc := make(chan error, 3)
	if err := engine.start(ctx, cfg.readHeaderTimeout, errc); err != nil {
		return err
	}
	if cfg.relayPort != 0 {
		relayAddr := ":" + strconv.Itoa(cfg.relayPort)
		relaySrv := &http.Server{
			Addr:              relayAddr,
			Handler:           srv.RelayHandler(),
			ReadHeaderTimeout: cfg.readHeaderTimeout,
			ErrorLog:          server.NewErrorLog(logger),
		}
		logger.Info("relay listener listening", "addr", relayAddr, "peers", cfg.relayPeers)
		go func() { errc <- srv.ServeRelay(ctx, relaySrv) }()
	}
	logger.Info("LB browser-facing endpoints listening", "addr", addr)
	go func() { errc <- srv.Serve(ctx, httpSrv) }()
	err = <-errc
	stop()
	return err
}

// checkRelayFlags requires --relay-port and --relay-peers together.
func checkRelayFlags(cfg config) error {
	if cfg.relayPort < 0 || cfg.relayPort > 65535 {
		return fmt.Errorf("--relay-port must be between 0 and 65535, got %d", cfg.relayPort)
	}
	if (cfg.relayPort == 0) != (cfg.relayPeers == "") {
		return errors.New("--relay-port and --relay-peers go together: set both to relay, or neither")
	}
	if cfg.acmeChallengePort < 0 || cfg.acmeChallengePort > 65535 {
		return fmt.Errorf("--acme-challenge-port must be between 0 and 65535, got %d", cfg.acmeChallengePort)
	}
	if cfg.acmeChallengePort != 0 && cfg.relayPort == 0 {
		return errors.New("--acme-challenge-port needs --relay-port: replicas ask each other over the relay")
	}
	if cfg.relayPeers == "" {
		return nil
	}
	if host, port, err := net.SplitHostPort(cfg.relayPeers); err != nil || host == "" || port == "" {
		return fmt.Errorf("--relay-peers %q is not HOST:PORT", cfg.relayPeers)
	}
	return nil
}

// attestProvider checks the flags the attestation endpoints need and returns
// their evidence source.
func attestProvider(cfg config) (EvidenceProvider, error) {
	// No default: serving attest-lb is a trust decision about where the
	// serving key lives, so the deployer must state it.
	switch cfg.frontDoorMode {
	case types.FrontDoorModeTA, types.FrontDoorModeWebPKI, types.FrontDoorModeACME:
	default:
		return nil, fmt.Errorf("--front-door-mode must be %q, %q, or %q, got %q", types.FrontDoorModeTA, types.FrontDoorModeWebPKI, types.FrontDoorModeACME, cfg.frontDoorMode)
	}
	// Same rule as front-door-mode: the advertised TEE is a trust statement,
	// so the deployer must state it.
	if cfg.platform == "" {
		return nil, fmt.Errorf("--platform is required: snp, az-snp, az-tdx, or tdx")
	}
	return LiveEvidenceProvider{
		Client:     armtls.NewAttestationClient(cfg.attestationAPIURL),
		Platform:   teetypes.NormalizePlatform(cfg.platform),
		Generation: cfg.generation,
	}, nil
}

func newLogger(level string) *slog.Logger {
	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(level)); err != nil {
		slog.Error("unrecognized log level, defaulting to Info", "requested_level", level, "error", err)
		lvl = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
}
