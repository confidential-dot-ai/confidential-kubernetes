package armtls

import (
	"context"
	"crypto/tls"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type rotationProviderFunc func(context.Context) (*tls.Certificate, time.Duration, error)

func (f rotationProviderFunc) Provision(ctx context.Context) (*tls.Certificate, time.Duration, error) {
	return f(ctx)
}

func certOf(s *certState) *tls.Certificate {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cert
}

func TestRotationReplacesCertificateWithoutParsedLeaf(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		fresh := generateSimpleCert(t)
		unparsed := *fresh
		unparsed.Leaf = nil
		m := &CertManager{state: &certState{
			cert:     &unparsed,
			rotateAt: time.Now().Add(time.Minute),
			provider: &mockProvider{cert: fresh, ttl: time.Hour},
		}}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go m.RunRotation(ctx)
		synctest.Wait()
		if m.CertUsable() {
			t.Fatal("certificate without a parsed leaf became usable before renewal")
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if !m.CertUsable() || !m.CertExpiry().Equal(fresh.Leaf.NotAfter) {
			t.Fatal("worker did not replace the certificate without a parsed leaf")
		}
	})
}

func TestRotationRecoversAfterExpiryWithoutHandshakes(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var fail atomic.Bool
		var calls atomic.Int32
		provider := rotationProviderFunc(func(context.Context) (*tls.Certificate, time.Duration, error) {
			calls.Add(1)
			if fail.Load() {
				return nil, 0, errors.New("provider unavailable")
			}
			return simpleCertWithWindow(t, time.Now().Add(-time.Second), time.Now().Add(4*time.Minute)), 4 * time.Minute, nil
		})
		m := &CertManager{state: &certState{provider: &provider}}
		if err := m.WarmUp(context.Background()); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go m.RunRotation(ctx)
		synctest.Wait()
		fail.Store(true)
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		m.state.mu.RLock()
		firstRetry := time.Until(m.state.retryAt)
		m.state.mu.RUnlock()
		if firstRetry < 2500*time.Millisecond || firstRetry > 7500*time.Millisecond {
			t.Fatalf("first retry = %v, want 5s with 50%% jitter", firstRetry)
		}
		time.Sleep(2*time.Minute + time.Second)
		synctest.Wait()
		if m.CertUsable() {
			t.Fatal("expired certificate remains usable")
		}
		if calls.Load() < 2 {
			t.Fatal("idle manager did not attempt renewal")
		}
		failedCalls := calls.Load()
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		if calls.Load() <= failedCalls || calls.Load() > 20 {
			t.Fatalf("renewal attempts = %d, want bounded retries past expiry", calls.Load())
		}
		fail.Store(false)
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		if !m.CertUsable() {
			t.Fatal("idle manager did not recover after provider recovery")
		}
	})
}

func TestRotationObservesShorterLifetimeAfterProviderSwap(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		old := &mockProvider{cert: simpleCertWithWindow(t, time.Now().Add(-time.Second), time.Now().Add(time.Hour)), ttl: time.Hour}
		m := &CertManager{state: &certState{provider: old}}
		if err := m.WarmUp(context.Background()); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go m.RunRotation(ctx)
		synctest.Wait()
		var calls atomic.Int32
		replacement := rotationProviderFunc(func(context.Context) (*tls.Certificate, time.Duration, error) {
			calls.Add(1)
			return simpleCertWithWindow(t, time.Now().Add(-time.Second), time.Now().Add(4*time.Minute)), 4 * time.Minute, nil
		})
		if err := m.SwapProvider(ctx, &replacement); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		if calls.Load() < 3 || !m.CertUsable() {
			t.Fatalf("shorter-lived provider: calls=%d, usable=%v", calls.Load(), m.CertUsable())
		}
	})
}

func TestRotationCancelsProvisioning(t *testing.T) {
	t.Parallel()
	for _, source := range []string{"worker", "handshake before worker"} {
		t.Run(source, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				provider := newGatedProvider(nil, 0, nil)
				m := &CertManager{state: &certState{provider: provider}}
				if source == "handshake before worker" {
					m.state.cert = generateSimpleCert(t)
					if _, err := m.state.getOrProvision(context.Background()); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
				}
				ctx, cancel := context.WithCancel(context.Background())
				done := make(chan struct{})
				go func() {
					defer close(done)
					m.RunRotation(ctx)
				}()
				synctest.Wait()
				if provider.calls.Load() != 1 {
					t.Fatal("expected exactly one in-flight provision")
				}
				cancel()
				synctest.Wait()
				select {
				case <-done:
				default:
					t.Fatal("worker failed to cancel in-flight provisioning")
				}
				if m.state.rotationCancel != nil {
					t.Fatal("provisioning outlived worker shutdown")
				}
			})
		})
	}
}

func TestSynchronousProvisionCannotOverwriteProviderSwap(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		old := newGatedProvider(generateSimpleCert(t), time.Hour, nil)
		s := expiredState(t, old)
		result := make(chan *tls.Certificate, 1)
		go func() {
			cert, _ := s.getOrProvision(context.Background())
			result <- cert
		}()
		synctest.Wait()
		fresh := generateSimpleCert(t)
		if err := s.SwapProvider(context.Background(), &mockProvider{cert: fresh, ttl: time.Hour}); err != nil {
			t.Fatal(err)
		}
		close(old.release)
		synctest.Wait()
		if got := <-result; got != fresh {
			t.Fatal("handshake returned the stale provider certificate")
		}
		if s.cert != fresh {
			t.Fatal("stale provision overwrote provider upgrade")
		}
	})
}

func TestRotationUsesShortLeafDeadlineAfterProviderSwap(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		old := &mockProvider{cert: generateSimpleCert(t), ttl: time.Hour}
		m := &CertManager{state: &certState{provider: old}}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go m.RunRotation(ctx)
		synctest.Wait()

		short := simpleCertWithWindow(t, time.Now().Add(-16*time.Second), time.Now().Add(4*time.Second))
		fresh := generateSimpleCert(t)
		var calls atomic.Int32
		provider := rotationProviderFunc(func(context.Context) (*tls.Certificate, time.Duration, error) {
			if calls.Add(1) == 1 {
				return short, time.Hour, nil
			}
			return fresh, time.Hour, nil
		})
		if err := m.SwapProvider(ctx, provider); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2*time.Second - time.Nanosecond)
		synctest.Wait()
		if calls.Load() != 1 {
			t.Fatal("worker refreshed before the new leaf's half-life")
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if calls.Load() != 2 || !m.CertExpiry().Equal(fresh.Leaf.NotAfter) {
			t.Fatal("idle manager did not replace the leaf halfway to its signed expiry")
		}
	})
}

func TestProviderSwapStartsFreshRenewalSchedule(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		short := simpleCertWithWindow(t, time.Now().Add(-time.Second), time.Now().Add(4*time.Second))
		m := &CertManager{state: &certState{provider: &mockProvider{cert: short, ttl: time.Hour}}}
		if err := m.WarmUp(t.Context()); err != nil {
			t.Fatal(err)
		}
		replacement := &issuingProvider{cert: short, ttl: time.Hour}
		if err := m.SwapProvider(t.Context(), replacement); err != nil {
			t.Fatal(err)
		}
		if delay := time.Until(rotateAtOf(m.state)); delay != 2*time.Second {
			t.Fatalf("first refresh from replacement provider in %v, want 2s", delay)
		}
		m.state.backgroundProvision(t.Context(), replacement, m.state.revision)
		if delay := time.Until(rotateAtOf(m.state)); delay != 5*time.Second {
			t.Fatalf("same expiry from replacement provider: delay %v, want 5s", delay)
		}
	})
}

func TestSwapReleasesWorkerFromPreviousProvider(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		entered, release := make(chan struct{}), make(chan struct{})
		blocked := rotationProviderFunc(func(ctx context.Context) (*tls.Certificate, time.Duration, error) {
			close(entered)
			<-ctx.Done()
			<-release
			return nil, 0, ctx.Err()
		})
		logger := &countingLogger{}
		m := &CertManager{state: &certState{provider: blocked, logger: logger}}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		defer close(release)
		go m.RunRotation(ctx)
		<-entered

		short := simpleCertWithWindow(t, time.Now().Add(-time.Second), time.Now().Add(4*time.Second))
		replacement := &issuingProvider{cert: short, ttl: time.Hour}
		if err := m.SwapProvider(ctx, replacement); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if warns := logger.countWarns("background certificate rotation failed"); replacement.calls.Load() != 2 || warns != 0 {
			t.Fatalf("replacement attempts = %d, rotation failure warnings = %d", replacement.calls.Load(), warns)
		}
	})
}

func TestNegativeProviderTTLBacksOff(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		provider := &issuingProvider{cert: generateSimpleCert(t), ttl: -time.Second}
		m := &CertManager{state: &certState{provider: provider}}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go m.RunRotation(ctx)
		synctest.Wait()
		time.Sleep(time.Second)
		synctest.Wait()
		if provider.calls.Load() != 1 || m.CertReady() {
			t.Fatal("a negative TTL must fail provisioning and back off")
		}
	})
}

func TestRotationWaitsForRetryDeadline(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		fresh := generateSimpleCert(t)
		provider := rotationProviderFunc(func(context.Context) (*tls.Certificate, time.Duration, error) {
			calls.Add(1)
			return fresh, time.Hour, nil
		})
		m := &CertManager{state: &certState{
			provider: &provider,
			retryAt:  time.Now().Add(90 * time.Second),
		}}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go m.RunRotation(ctx)
		synctest.Wait()
		time.Sleep(time.Minute)
		synctest.Wait()
		if calls.Load() != 0 {
			t.Fatal("worker retried before backoff elapsed")
		}
		time.Sleep(30 * time.Second)
		synctest.Wait()
		if calls.Load() != 1 || !m.CertUsable() {
			t.Fatal("worker did not provision at the retry deadline")
		}
	})
}

// Without a worker, the first handshake at the refresh deadline is served the
// cached certificate and starts one rotation; a handshake before it starts none.
func TestHandshakeStartsRotationAtRefreshDeadline(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		cached := generateSimpleCert(t)
		provider := &issuingProvider{
			cert: generateSimpleCert(t),
			ttl:  time.Hour,
		}
		s := &certState{
			cert:     cached,
			rotateAt: time.Now().Add(time.Minute),
			provider: provider,
		}

		time.Sleep(time.Minute - time.Nanosecond)
		if got, err := s.getOrProvision(t.Context()); err != nil || got != cached {
			t.Fatalf("before the deadline: cert changed = %v, err = %v", got != cached, err)
		}
		synctest.Wait()
		if provider.calls.Load() != 0 {
			t.Fatal("a handshake started a rotation before the refresh deadline")
		}

		time.Sleep(time.Nanosecond)
		if got, err := s.getOrProvision(t.Context()); err != nil || got != cached {
			t.Fatalf("at the deadline: cert changed = %v, err = %v", got != cached, err)
		}
		synctest.Wait()
		if provider.calls.Load() != 1 || certOf(s) != provider.cert {
			t.Fatalf("provision calls = %d, want one rotation installed at the deadline", provider.calls.Load())
		}
	})
}

// A failed rotation's retry time holds handshakes off as the refresh deadline does.
func TestHandshakeDuringBackoffStartsNoRotation(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		provider := &issuingProvider{
			cert: generateSimpleCert(t),
			ttl:  time.Hour,
		}
		s := &certState{
			cert:     generateSimpleCert(t),
			rotateAt: time.Now(),
			retryAt:  time.Now().Add(5 * time.Second),
			provider: provider,
		}

		time.Sleep(5*time.Second - time.Nanosecond)
		if _, err := s.getOrProvision(t.Context()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if provider.calls.Load() != 0 {
			t.Fatal("a handshake started a rotation before the retry time")
		}

		time.Sleep(time.Nanosecond)
		if _, err := s.getOrProvision(t.Context()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if provider.calls.Load() != 1 {
			t.Fatalf("provision calls = %d, want one rotation at the retry time", provider.calls.Load())
		}
	})
}

// A handshake that judged a certificate the manager has since replaced starts
// no rotation for it.
func TestRotationRequestForReplacedCertificateStartsNone(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		provider := &issuingProvider{
			cert: generateSimpleCert(t),
			ttl:  time.Hour,
		}
		s := &certState{
			cert:     generateSimpleCert(t),
			rotateAt: time.Now(),
			revision: 1,
			provider: provider,
		}

		replaced := s.revision - 1
		s.requestRotation(replaced)
		synctest.Wait()
		if provider.calls.Load() != 0 {
			t.Fatal("a request carrying a replaced revision started a rotation")
		}

		s.requestRotation(s.revision)
		synctest.Wait()
		if provider.calls.Load() != 1 {
			t.Fatalf("provision calls = %d, want the current revision to rotate", provider.calls.Load())
		}
	})
}

// A handshake that judged the certificate due before a failed rotation set its
// retry time starts none until that time.
func TestRotationRequestBeforeRetryTimeStartsNone(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		provider := &issuingProvider{
			cert: generateSimpleCert(t),
			ttl:  time.Hour,
		}
		s := &certState{
			cert:     generateSimpleCert(t),
			rotateAt: time.Now(),
			retryAt:  time.Now().Add(5 * time.Second),
			provider: provider,
		}

		s.requestRotation(s.revision)
		synctest.Wait()
		if provider.calls.Load() != 0 {
			t.Fatal("a request before the retry time started a rotation")
		}
	})
}

// A request for the current certificate starts no rotation before its refresh
// deadline, whatever the handshake judged a moment earlier.
func TestRotationRequestBeforeRefreshDeadlineStartsNone(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		provider := &issuingProvider{
			cert: generateSimpleCert(t),
			ttl:  time.Hour,
		}
		s := &certState{
			cert:     generateSimpleCert(t),
			rotateAt: time.Now().Add(time.Minute),
			provider: provider,
		}

		s.requestRotation(s.revision)
		synctest.Wait()
		if provider.calls.Load() != 0 {
			t.Fatal("a request before the refresh deadline started a rotation")
		}

		time.Sleep(time.Minute)
		s.requestRotation(s.revision)
		synctest.Wait()
		if provider.calls.Load() != 1 {
			t.Fatalf("provision calls = %d, want one rotation at the refresh deadline", provider.calls.Load())
		}
	})
}

// Handshakes during a rotation are served the cached certificate and start no
// second one.
func TestHandshakeDuringRotationStartsNoSecond(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		cached := generateSimpleCert(t)
		provider := newGatedProvider(generateSimpleCert(t), time.Hour, nil)
		s := &certState{
			cert:     cached,
			rotateAt: time.Now(),
			provider: provider,
		}

		for range 3 {
			if got, err := s.getOrProvision(t.Context()); err != nil || got != cached {
				t.Fatalf("during rotation: cert changed = %v, err = %v", got != cached, err)
			}
			synctest.Wait()
		}
		if provider.calls.Load() != 1 {
			t.Fatalf("provision calls = %d, want one rotation in flight", provider.calls.Load())
		}

		close(provider.release)
		synctest.Wait()
		if provider.calls.Load() != 1 || certOf(s) != provider.cert {
			t.Fatal("the one rotation in flight did not install its certificate")
		}
	})
}

// Once RunRotation runs, a handshake past the deadline leaves the rotation to
// the worker, which looks at the deadline again within a minute.
func TestRunningWorkerOwnsRotation(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		cached := generateSimpleCert(t)
		provider := &issuingProvider{
			cert: generateSimpleCert(t),
			ttl:  time.Hour,
		}
		m := &CertManager{state: &certState{
			cert:     cached,
			rotateAt: time.Now().Add(time.Hour),
			provider: provider,
		}}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go m.RunRotation(ctx)
		synctest.Wait()

		// The worker sleeps on its one-minute timer and is not woken by this.
		m.state.mu.Lock()
		m.state.rotateAt = time.Now()
		m.state.mu.Unlock()
		if got, err := m.state.getOrProvision(t.Context()); err != nil || got != cached {
			t.Fatalf("cert changed = %v, err = %v", got != cached, err)
		}
		synctest.Wait()
		if provider.calls.Load() != 0 {
			t.Fatal("a handshake started a rotation the worker owns")
		}

		time.Sleep(time.Minute)
		synctest.Wait()
		if provider.calls.Load() != 1 || certOf(m.state) != provider.cert {
			t.Fatalf("provision calls = %d, want the worker to rotate within a minute", provider.calls.Load())
		}
	})
}

// A rotation started after the worker returned would outlive the server that
// stopped it: a handshake past the deadline is served the cached certificate
// and starts none.
func TestNoRotationStartsAfterWorkerShutdown(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		cached := generateSimpleCert(t)
		provider := &issuingProvider{
			cert: generateSimpleCert(t),
			ttl:  time.Hour,
		}
		m := &CertManager{state: &certState{
			cert:     cached,
			rotateAt: time.Now().Add(time.Minute),
			provider: provider,
		}}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			m.RunRotation(ctx)
		}()
		synctest.Wait()
		cancel()
		<-done

		time.Sleep(time.Minute)
		if got, err := m.state.getOrProvision(t.Context()); err != nil || got != cached {
			t.Fatalf("cert changed = %v, err = %v", got != cached, err)
		}
		synctest.Wait()
		if provider.calls.Load() != 0 {
			t.Fatal("a rotation started after the worker shut down")
		}
	})
}
