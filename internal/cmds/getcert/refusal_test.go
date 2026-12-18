package getcert

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlistclient"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/attestclient"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/workloadclaims"
)

func TestRefused(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{fmt.Errorf("attestation failed: %w", &attestclient.StatusError{Status: 403, Body: `{"code":"csr_denied"}`}), true},
		{fmt.Errorf("authenticate: %w", &attestclient.StatusError{Status: 429, Body: "rate limit exceeded"}), true},
		{fmt.Errorf("fetch sandbox token: %w", workloadclaims.ErrSandboxRefused), true},
		{fmt.Errorf("authenticate: %w", &attestclient.StatusError{Status: 503}), false},
		{errors.New("dial tcp 10.0.2.2:30808: connect: connection refused"), false},
		{nil, false},
	} {
		if got := refused(tc.err); got != tc.want {
			t.Errorf("refused(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

// errTARefusal is a refusal by the Trust Authority.
var errTARefusal = fmt.Errorf("attestation failed: %w", &attestclient.StatusError{Status: http.StatusForbidden})

func TestRefusedRetryInterval(t *testing.T) {
	t.Parallel()
	cfg := config{InitialRetryInterval: 2 * time.Second, UnnamedRenewInterval: 30 * time.Second}
	for refusals, want := range map[int]time.Duration{
		1:  2 * time.Second,
		2:  4 * time.Second,
		5:  32 * time.Second,
		9:  maxRefusedRetryInterval,
		50: maxRefusedRetryInterval,
	} {
		for range 50 {
			if got := refusedRetryInterval(cfg, refusals, errTARefusal); got < want/2 || got > want {
				t.Fatalf("retry after %d refusals = %v, want within [%v, %v]", refusals, got, want/2, want)
			}
		}
	}
	if got := refusedRetryInterval(config{}, 1, errTARefusal); got < defaultInitialRetryInterval/2 || got > defaultInitialRetryInterval {
		t.Fatalf("retry without an initial interval = %v, want within [%v, %v]", got, defaultInitialRetryInterval/2, defaultInitialRetryInterval)
	}
}

// A refusal by the node's inventory backs off to --unnamed-renew-interval at
// most: it lasts only until the node admits the pod's containers.
func TestInventoryRefusalRetriesOnTheUnnamedCadence(t *testing.T) {
	cfg := config{InitialRetryInterval: 2 * time.Second, UnnamedRenewInterval: 30 * time.Second, RenewInterval: 2 * time.Hour}
	inventory := fmt.Errorf("fetch sandbox token: %w", workloadclaims.ErrSandboxRefused)
	for refusals := 1; refusals <= 50; refusals++ {
		if got := refusedRetryInterval(cfg, refusals, inventory); got > cfg.UnnamedRenewInterval {
			t.Fatalf("retry after %d inventory refusals = %v, want at most %v", refusals, got, cfg.UnnamedRenewInterval)
		}
	}
	if got := refusedRetryInterval(cfg, 50, inventory); got < cfg.UnnamedRenewInterval/2 {
		t.Fatalf("retry after 50 inventory refusals = %v, want at least %v", got, cfg.UnnamedRenewInterval/2)
	}
	unnamed := paced(pacing{leaf: &x509.Certificate{}, leafTTL: 24 * time.Hour, caTTL: 24 * time.Hour})
	if got := renewalRetryInterval(cfg, unnamed, 20, 20, inventory); got > cfg.UnnamedRenewInterval {
		t.Fatalf("renewal retry after 20 inventory refusals = %v, want at most %v", got, cfg.UnnamedRenewInterval)
	}
	if got := renewalRetryInterval(cfg, unnamed, 20, 20, errTARefusal); got < maxRefusedRetryInterval/2 {
		t.Fatalf("renewal retry after 20 Trust Authority refusals = %v, want at least %v", got, maxRefusedRetryInterval/2)
	}
}

// #1068: a pod whose leaf is unnamed, as one refused right after issuance
// stays, retried a failed renewal at the unnamed fast poll forever.
func TestRenewalRetryIntervalUnnamedBacksOff(t *testing.T) {
	cfg := config{
		RenewInterval:        2 * time.Hour,
		UnnamedRenewInterval: 30 * time.Second,
		InitialRetryInterval: 2 * time.Second,
	}
	unnamed := paced(pacing{leaf: &x509.Certificate{}, leafTTL: 24 * time.Hour, caTTL: 24 * time.Hour})
	if got := renewalRetryInterval(cfg, unnamed, 5, 0, nil); got != 16*renewalRetryBase {
		t.Fatalf("retry after 5 failures on an unnamed leaf = %v, want %v", got, 16*renewalRetryBase)
	}
	if got := renewalRetryInterval(cfg, unnamed, 20, 20, errTARefusal); got < maxRefusedRetryInterval/2 {
		t.Fatalf("retry after 20 refusals on an unnamed leaf = %v, want at least %v", got, maxRefusedRetryInterval/2)
	}
	// A refusal never waits past the generation's remaining lifetime.
	short := paced(pacing{leaf: namedLeaf(t), leafTTL: 12 * time.Second, caTTL: 24 * time.Hour})
	if got := renewalRetryInterval(cfg, short, 20, 20, errTARefusal); got > 12*time.Second {
		t.Fatalf("retry = %v, want under the leaf's remaining 12s", got)
	}
}

func TestObtainCertWithRetryBacksOffOnRefusal(t *testing.T) {
	attempts := stubObtainCertMinting(t, func(*credentials, int) (*generation, error) {
		return nil, fmt.Errorf("authenticate: %w", &attestclient.StatusError{Status: 429, Body: "rate limit exceeded"})
	})
	cfg := config{InitialRetryTimeout: 400 * time.Millisecond, InitialRetryInterval: 10 * time.Millisecond}
	if err := obtainCertWithRetry(t.Context(), cfg, attestclient.Client{}, testCredentials(t)); !refused(err) {
		t.Fatalf("obtainCertWithRetry = %v, want the refusal", err)
	}
	// At the constant 10ms pace this is ~40 attempts; doubling from 10ms
	// fits at most 8 in 400ms.
	if n := len(attempts()); n < 2 || n > 8 {
		t.Fatalf("%d attempts in %v, want 2-8 on a doubling backoff", n, cfg.InitialRetryTimeout)
	}
}

// A refusal of the measured image withdraws the published generation at once;
// csr_denied, which the TA also gives before it authenticates a requester, a
// rate limit or an outage keeps it while it validates.
func TestRenewalWithdrawsOnRefusal(t *testing.T) {
	for _, tc := range []struct {
		name      string
		err       error
		withdrawn bool
	}{
		{"measurement denied", fmt.Errorf("attestation failed: %w", &attestclient.StatusError{Status: http.StatusForbidden, Body: `{"error":"measurement_denied","message":"node identity not allowed"}`}), true},
		{"csr denied", fmt.Errorf("attestation failed: %w", &attestclient.StatusError{Status: http.StatusForbidden, Body: `{"error":"csr_denied","message":"sandbox token rejected"}`}), false},
		{"rate limit", &attestclient.StatusError{Status: http.StatusTooManyRequests}, false},
		{"outage", errors.New("issuer unavailable"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			creds := publishedCredentials(t, newTestCA(t), time.Hour)
			old := obtainCertFn
			t.Cleanup(func() { obtainCertFn = old })
			obtainCertFn = func(context.Context, config, attestclient.Client, *credentials) error { return tc.err }
			r := newRenewer(config{RenewInterval: time.Hour}, attestclient.Client{}, allowlistclient.Client{}, creds)
			defer r.stop()
			if err := r.renew(t.Context()); err != nil {
				t.Fatal(err)
			}
			_, err := storedGeneration(creds.volume)
			if withdrawn := errors.Is(err, errNoGeneration); withdrawn != tc.withdrawn || (creds.current == nil) != tc.withdrawn {
				t.Fatalf("after %v: withdrawn = %v (stored: %v), want %v", tc.err, withdrawn, err, tc.withdrawn)
			}
		})
	}
}
