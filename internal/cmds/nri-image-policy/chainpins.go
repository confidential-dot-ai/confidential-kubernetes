package nriimagepolicy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/confidential-dot-ai/attestation-go/refvalues"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/pendingattestation"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/taha"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdspin"
)

// chainPins holds this node's Trust Authority pins to the builds a replica set's chain
// accepts: the chain must hold the pinned entry, and every chain read
// later must extend the one verified before.
type chainPins struct {
	raw   string
	known *cdschain.State
	// followPolicy reads and verifies the chain after known, returning the
	// policy entries it verified; when nil, follow does without them.
	followPolicy func(ctx context.Context, known *cdschain.State) (*cdschain.State, []cdschain.PolicyEntry, error)
	follow       func(ctx context.Context, known *cdschain.State) (*cdschain.State, error)
	// log adopts every followed state before anything of it is applied; nil
	// adopts none.
	log *logPolicy
	// events maps the event line of every policy entry followed to its seq.
	events map[string]uint64
	// path is the pins document this node's own Trust Authority clients load; podPins,
	// once set, the copy injected pods mount and read per handshake.
	path, podPins string
	// pullTransport builds the allowlist pull's transport over path; pull is
	// swapped when the pins change.
	pullTransport func() (*http.Transport, error)
	pull          atomic.Pointer[http.Transport]
	// mu guards known, the pins documents and digests: the sandbox-digests
	// listener, whose Trust Authority client pins follow the chain too, verified at
	// attestationAPI.
	mu             sync.Mutex
	digests        *armtls.CertManager
	attestationAPI string
}

func newChainPins(cfg pullConfig, url string, clusterDNS netip.Addr) (*chainPins, error) {
	pin, err := cdschain.ParsePin(cfg.CDSChain)
	if err != nil {
		return nil, fmt.Errorf("allowlist.pull.cds_chain: %w", err)
	}
	dial := clusterFirstDialer(netip.AddrPortFrom(clusterDNS, clusterDNSPort)).DialContext
	// Entries verify by signature; the head by the attested call.
	plain := &http.Transport{TLSClientConfig: pendingattestation.TLSConfig(""), DialContext: dial}
	attested := func(pins armtls.Pins) (*http.Client, error) {
		client, err := armtls.NewVerifyingHTTPClient(pins, cfg.AttestationApiURL)
		if err != nil {
			return nil, err
		}
		client.Transport.(*http.Transport).DialContext = dial
		client.Timeout = cfg.Timeout
		return cdspin.Client(client, cfg.CDSChain), nil
	}
	path := filepath.Join(enforcerRuntimeDir, "cds.json")
	pullCfg := cfg
	pullCfg.TAMeasurementsConfig = path
	return &chainPins{
		raw:            cfg.CDSChain,
		attestationAPI: cfg.AttestationApiURL,
		path:           path,
		followPolicy: func(ctx context.Context, known *cdschain.State) (*cdschain.State, []cdschain.PolicyEntry, error) {
			return taha.FollowPolicy(ctx, url, &pin, known, cdspin.Client(&http.Client{Transport: plain, Timeout: cfg.Timeout}, cfg.CDSChain), attested)
		},
		pullTransport: func() (*http.Transport, error) {
			client, err := allowlistPullHTTPClient(pullCfg, clusterDNS)
			if err != nil {
				return nil, err
			}
			return client.Transport.(*http.Transport), nil
		},
	}, nil
}

// refresh follows the chain, has log adopt it, and, when the accepted builds
// changed, rewrites the pins documents in place and moves the pull and the
// digests listener to them; it reports whether they changed. The chain counts
// as followed only once all of that is done, so any failed step is retried.
func (c *chainPins) refresh(ctx context.Context) (bool, error) {
	c.mu.Lock()
	known := c.known
	c.mu.Unlock()
	// The follow reads the chain over the network, so it runs unlocked.
	state, policy, err := c.read(ctx, known)
	if err != nil {
		return false, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.known != known {
		// Another refresh applied a chain meanwhile, which state may predate.
		return false, nil
	}
	// events joins c.events only with state: a failed step leaves no event of
	// an unadopted chain to vouch for a position on another branch.
	events := map[string]uint64{}
	if known != nil {
		// A read from genesis may be of another branch.
		maps.Copy(events, c.events)
	}
	for _, e := range policy {
		events[cdschain.EventLine(e.Hash)] = e.Seq
	}
	if c.log != nil {
		if err := c.log.adopt(state, events); err != nil {
			return false, err
		}
	}
	if known != nil && slices.Equal(known.Accepted, state.Accepted) {
		c.known, c.events = state, events
		return false, nil
	}
	document, err := refvalues.Format(state.Pins())
	if err != nil {
		return false, err
	}
	if err := os.MkdirAll(filepath.Dir(c.path), 0o700); err != nil {
		return false, err
	}
	// In place, not by rename: pods bind-mount the rendered file by inode.
	if err := writeInPlace(c.path, document, 0o644); err != nil {
		return false, err
	}
	if c.podPins != "" {
		if err := writeInPlace(c.podPins, document, 0o644); err != nil {
			return false, err
		}
	}
	if c.pullTransport != nil {
		pull, err := c.pullTransport()
		if err != nil {
			return false, err
		}
		c.pull.Store(pull)
	}
	c.known, c.events = state, events
	c.pushDigestsLocked()
	slog.Info("Trust Authority pins follow the replica set's chain", "head", state.Head.Seq, "builds", len(state.Accepted))
	return true, nil
}

func (c *chainPins) read(ctx context.Context, known *cdschain.State) (*cdschain.State, []cdschain.PolicyEntry, error) {
	if c.followPolicy != nil {
		return c.followPolicy(ctx, known)
	}
	state, err := c.follow(ctx, known)
	return state, nil, err
}

// mode is where the node takes its allowlist from; modeUnknown without a
// chain.
func (c *chainPins) mode() chainMode {
	if c == nil {
		return modeUnknown
	}
	return c.log.chainMode()
}

// followed reports whether the chain has been followed once.
func (c *chainPins) followed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.known != nil
}

// pinsPath is the pins document a Trust Authority client of this node loads: the chain's
// once it has been followed, else launch.
func (c *chainPins) pinsPath(launch string) string {
	if c == nil {
		return launch
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.known == nil {
		return launch
	}
	return c.path
}

// attachDigests makes the sandbox-digests listener admit the Trust Authority builds the
// chain accepts, now and after every change.
func (c *chainPins) attachDigests(m *armtls.CertManager) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.digests = m
	c.pushDigestsLocked()
}

// pushDigestsLocked hands the known chain's builds to the digests listener.
// INVARIANT: the listener admits a Trust Authority replica exactly when the node's Trust Authority
// clients would accept it.
func (c *chainPins) pushDigestsLocked() {
	if c.digests == nil || c.known == nil {
		return
	}
	if err := c.digests.UpdateClientPolicy(armtls.Pins(c.known.Pins().Policy()).VerifyPolicy(c.attestationAPI)); err != nil {
		slog.Error("the sandbox-digests endpoint cannot follow the Trust Authority builds", "error", err)
	}
}

// RoundTrip lets the allowlist pull follow the pins as they change, held
// to the pinned chain (C-ID).
func (c *chainPins) RoundTrip(r *http.Request) (*http.Response, error) {
	pull := c.pull.Load()
	if pull == nil {
		return nil, errors.New("the Trust Authority pull transport not ready")
	}
	return cdspin.Client(&http.Client{Transport: pull}, c.raw).Transport.RoundTrip(r)
}

// followChainAtStart follows the chain once before the plugin serves, with
// the node's one policy measurer. It never fails on the Trust Authority: a node whose
// Trust Authority cannot answer yet admits only its base allowlist, on its launch pins,
// until awaitChain follows the chain.
func followChainAtStart(cfg *config, logger *slog.Logger) (*chainPins, error) {
	chain, err := newChainPins(cfg.Allowlist.Pull, cfg.pullURL(), cfg.Mesh.Resolver)
	if err != nil {
		return nil, err
	}
	chain.log = newLogPolicy(cfg, policyMeasurer(cfg, logger), logger)
	ctx, cancel := context.WithTimeout(context.Background(), cfg.Allowlist.Pull.Timeout)
	defer cancel()
	if _, err := chain.refresh(ctx); err != nil {
		logger.Warn("Trust Authority chain not followed yet; admitting the base allowlist alone and retrying", "error", err)
	} else {
		cfg.Allowlist.Pull.TAMeasurementsConfig = chain.path
	}
	return chain, nil
}

// createRefreshFn is the pull loop's hook: it follows the chain once per pull. The
// timeout is per request, not on the whole follow: a node with no chain yet
// reads it from genesis, which on a long chain takes longer than one pull.
func (c *chainPins) createRefreshFn() func(context.Context) {
	if c == nil {
		return nil
	}
	return func(ctx context.Context) {
		if _, err := c.refresh(ctx); err != nil {
			slog.Warn("Trust Authority chain follow failed; keeping the pins verified before", "error", err)
		}
	}
}

// awaitChain follows the chain until it has been followed once, retrying
// with backoff: until then the node knows neither its allowlist source nor
// its pins, and admits only its base allowlist. It returns early on a plugin
// death (errPluginDied) or ctx's end.
func awaitChain(ctx context.Context, chain *chainPins, pluginErrCh <-chan error, logger *slog.Logger) error {
	delay := nodeRetryMinDelay
	for !chain.followed() {
		select {
		case err := <-pluginErrCh:
			return fmt.Errorf("%w: %w", errPluginDied, err)
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
		if _, err := chain.refresh(ctx); err != nil {
			logger.Error("Trust Authority chain not followed: this node admits only its base allowlist until it is", "error", err, "retry_in", delay)
		}
		delay = min(2*delay, nodeRetryMaxDelay)
	}
	return nil
}
