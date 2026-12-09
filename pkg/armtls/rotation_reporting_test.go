package armtls

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// issuingProvider hands out a fresh certificate and records every call, so a
// test can assert a rotation was (or was not) started.
type issuingProvider struct {
	calls atomic.Int32
	cert  *tls.Certificate
	ttl   time.Duration
}

func (p *issuingProvider) Provision(context.Context) (*tls.Certificate, time.Duration, error) {
	p.calls.Add(1)
	return p.cert, p.ttl, nil
}

func infoContains(l *countingLogger, substr string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, msg := range l.infos {
		if strings.Contains(msg, substr) {
			return true
		}
	}
	return false
}

// A rotation that fails is the start of an outage: it has to reach the log and
// the failure callback, and it must arm a retry instead of hot-looping.
func TestBackgroundProvisionReportsFailure(t *testing.T) {
	logger := &countingLogger{}
	failures := 0
	state := &certState{
		provider:       errProvider{},
		logger:         logger,
		onRotationFail: func() { failures++ },
	}

	state.backgroundProvision(context.Background(), errProvider{}, state.revision)

	if got := logger.countWarns("background certificate rotation failed"); got != 1 {
		t.Fatalf("warnings = %d, want the failure reported once", got)
	}
	if failures != 1 {
		t.Fatalf("onRotationFail calls = %d, want 1", failures)
	}
	if state.retryAt.IsZero() {
		t.Fatal("a failed rotation armed no retry")
	}
	if state.CertReady() {
		t.Fatal("a failed rotation reported the certificate as ready")
	}
}

// The successful counterpart: the new certificate is installed, readiness is
// set, and the rotation is reported with the window it bought.
func TestBackgroundProvisionReportsRotation(t *testing.T) {
	logger := &countingLogger{}
	fresh := generateSimpleCert(t)
	state := &certState{
		provider: &mockProvider{cert: fresh, ttl: time.Hour},
		logger:   logger,
	}

	state.backgroundProvision(context.Background(), state.provider, state.revision)

	if state.cert != fresh {
		t.Fatal("a successful rotation did not install the new certificate")
	}
	if !state.CertReady() {
		t.Fatal("a successful rotation left the certificate unready")
	}
	if !infoContains(logger, "certificate rotated (background)") {
		t.Fatal("a successful rotation was not reported")
	}
}

// With the rotation loop running, a handshake-time rotation request is the
// loop's job. Starting a second one would mean two concurrent provisioning
// round-trips against the same certificate source.
func TestRequestRotationDefersToTheRotationLoop(t *testing.T) {
	provider := &issuingProvider{
		cert: generateSimpleCert(t),
		ttl:  time.Hour,
	}
	state := &certState{
		provider:        provider,
		rotationChanged: make(chan struct{}, 1),
	}

	state.requestRotation(state.revision)
	state.rotations.Wait()

	if provider.calls.Load() != 0 {
		t.Fatalf("provision calls = %d, want the loop left to rotate", provider.calls.Load())
	}
}

// A swap that fails must keep the working certificate and provider: the pod
// stays ready on the credential it already has, and the failure is reported.
func TestSwapProviderReportsFailureAndKeepsCertificate(t *testing.T) {
	logger := &countingLogger{}
	serving := generateSimpleCert(t)
	old := &mockProvider{cert: serving, ttl: time.Hour}
	state := &certState{
		provider:   old,
		logger:     logger,
		defaultTTL: time.Hour,
	}
	state.cert = serving

	err := state.SwapProvider(context.Background(), errProvider{})
	if err == nil {
		t.Fatal("SwapProvider installed a provider that cannot provision")
	}
	if state.cert != serving {
		t.Fatal("a failed swap dropped the certificate still serving traffic")
	}
	if state.provider != old {
		t.Fatal("a failed swap installed the new provider anyway")
	}
	if got := logger.countWarns("certificate provisioning failed"); got != 1 {
		t.Fatalf("warnings = %d, want the failure reported once", got)
	}
}

// The successful counterpart: the new provider and its certificate take over
// and the swap is reported.
func TestSwapProviderReportsSuccess(t *testing.T) {
	logger := &countingLogger{}
	state := &certState{
		provider:   &mockProvider{cert: generateSimpleCert(t), ttl: time.Hour},
		logger:     logger,
		defaultTTL: time.Hour,
	}
	replacement := generateSimpleCert(t)

	err := state.SwapProvider(context.Background(), &mockProvider{cert: replacement, ttl: time.Hour})
	if err != nil {
		t.Fatalf("SwapProvider: %v", err)
	}
	if state.cert != replacement {
		t.Fatal("the swapped-in certificate is not the one being served")
	}
	if !infoContains(logger, "certificate provisioned") {
		t.Fatal("a successful swap was not reported")
	}
}

// A rotation that runs out of time is a failure of the certificate source: it
// is reported and arms a retry.
func TestRotationTimeoutIsReportedAsFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logger := &countingLogger{}
		failures := 0
		provider := newGatedProvider(nil, 0, nil)
		s := &certState{
			provider:        provider,
			logger:          logger,
			rotationTimeout: time.Second,
			onRotationFail: func() {
				failures++
			},
		}

		s.backgroundProvision(t.Context(), provider, s.revision)

		if failures != 1 {
			t.Fatalf("failure callbacks = %d, want a timed-out rotation counted once", failures)
		}
		if warns := logger.countWarns("background certificate rotation failed"); warns != 1 {
			t.Fatalf("warnings = %d, want a timed-out rotation logged once", warns)
		}
		if s.retryAt.IsZero() {
			t.Fatal("a timed-out rotation armed no retry")
		}
	})
}

// A rotation that fails after the certificate it was renewing was replaced
// reports nothing and arms no retry: the replacement is the newer evidence.
func TestStaleRotationFailureIsNotReported(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logger := &countingLogger{}
		var failures atomic.Int32
		failing := newGatedProvider(nil, 0, errors.New("provider unavailable"))
		s := &certState{
			provider: failing,
			logger:   logger,
			onRotationFail: func() {
				failures.Add(1)
			},
		}
		startedFrom := s.revision
		done := make(chan struct{})
		go func() {
			defer close(done)
			s.backgroundProvision(t.Context(), failing, startedFrom)
		}()
		<-failing.entered

		replacement := &mockProvider{
			cert: generateSimpleCert(t),
			ttl:  time.Hour,
		}
		if err := s.SwapProvider(t.Context(), replacement); err != nil {
			t.Fatalf("replace the certificate: %v", err)
		}
		close(failing.release)
		<-done

		if failures.Load() != 0 {
			t.Fatalf("failure callbacks = %d, want a replaced certificate's rotation failure uncounted", failures.Load())
		}
		if warns := logger.countWarns("background certificate rotation failed"); warns != 0 {
			t.Fatalf("warnings = %d, want a replaced certificate's rotation failure unlogged", warns)
		}
		if !s.retryAt.IsZero() {
			t.Fatal("a replaced certificate's rotation failure armed a retry")
		}
	})
}

// A rotation the worker's owner ends, by cancelling the worker or by a deadline
// on it, did not fail at the certificate source: it is neither logged nor
// counted, and it arms no retry.
func TestWorkerShutdownIsNotARotationFailure(t *testing.T) {
	tests := []struct {
		name string
		end  func(t *testing.T) (worker context.Context, endWorker func())
	}{
		{
			name: "the worker is cancelled",
			end: func(t *testing.T) (context.Context, func()) {
				return context.WithCancel(t.Context())
			},
		},
		{
			name: "the worker's deadline passes",
			end: func(t *testing.T) (context.Context, func()) {
				worker, cancel := context.WithTimeout(t.Context(), time.Second)
				t.Cleanup(cancel)
				return worker, func() {
					time.Sleep(time.Second)
				}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				logger := &countingLogger{}
				var failures atomic.Int32
				provider := newGatedProvider(generateSimpleCert(t), time.Hour, nil)
				m := &CertManager{state: &certState{
					cert:     generateSimpleCert(t),
					rotateAt: time.Now(),
					provider: provider,
					logger:   logger,
					onRotationFail: func() {
						failures.Add(1)
					},
				}}
				worker, endWorker := tc.end(t)
				done := make(chan struct{})
				go func() {
					defer close(done)
					m.RunRotation(worker)
				}()
				<-provider.entered

				endWorker()
				<-done

				if warns := logger.countWarns("background certificate rotation failed"); warns != 0 {
					t.Fatalf("warnings = %d, want an ended rotation not logged as a failure", warns)
				}
				if failures.Load() != 0 {
					t.Fatalf("failure callbacks = %d, want 0 for an ended rotation", failures.Load())
				}
				if !m.state.retryAt.IsZero() {
					t.Fatal("an ended rotation armed a retry")
				}
			})
		})
	}
}

// A rotation that ran out of time is reported even when its owner stops it
// before the report is made: the certificate source had already failed.
func TestRotationTimeoutBeforeAStopIsReported(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logger := &countingLogger{}
		failures := 0
		rotation, stop := context.WithCancel(t.Context())
		defer stop()
		stoppedAfterItTimedOut := rotationProviderFunc(func(ctx context.Context) (*tls.Certificate, time.Duration, error) {
			<-ctx.Done()
			stop()
			return nil, 0, ctx.Err()
		})
		s := &certState{
			provider:        stoppedAfterItTimedOut,
			logger:          logger,
			rotationTimeout: time.Second,
			onRotationFail: func() {
				failures++
			},
		}

		s.backgroundProvision(rotation, stoppedAfterItTimedOut, s.revision)

		if failures != 1 {
			t.Fatalf("failure callbacks = %d, want the timeout counted once", failures)
		}
		if warns := logger.countWarns("background certificate rotation failed"); warns != 1 {
			t.Fatalf("warnings = %d, want the timeout logged once", warns)
		}
	})
}
