package armtls

import (
	"context"
	"time"
)

// RunRotation renews at the installed certificate's refresh deadline until ctx ends.
// Run one worker per manager, including when initial WarmUp fails.
func (m *CertManager) RunRotation(ctx context.Context) {
	s := m.state
	s.mu.Lock()
	if s.rotationChanged == nil {
		s.rotationChanged = make(chan struct{}, 1)
	}
	changed := s.rotationChanged
	s.mu.Unlock()
	defer s.stopRotation()
	for ctx.Err() == nil {
		timer := s.rotateWhenDue(ctx)
		select {
		case <-ctx.Done():
			return
		case <-changed:
		case <-timer:
		}
	}
}

func (s *certState) rotateWhenDue(ctx context.Context) <-chan time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil || s.rotationInFlight() {
		return nil
	}
	if wait := s.rotationDueIn(time.Now()); wait > 0 {
		// A running timer measures elapsed time across a wall-clock correction.
		return time.After(min(time.Minute, wait))
	}
	s.startRotationLocked(ctx)
	return nil
}

// rotationDueIn is how long until both the certificate's refresh deadline and
// the retry time a failed attempt set have passed. Zero or less means a
// background rotation is due. Caller holds mu.
func (s *certState) rotationDueIn(now time.Time) time.Duration {
	return max(s.rotateAt.Sub(now), s.retryAt.Sub(now))
}

// Caller holds mu.
func (s *certState) rotationInFlight() bool {
	return s.rotationCancel != nil
}

// workerStarted reports whether RunRotation has ever run. From then on only
// the worker starts background rotations, and none starts once it has
// returned. Caller holds mu.
func (s *certState) workerStarted() bool {
	return s.rotationChanged != nil
}

func (s *certState) notifyRotationChangedLocked() {
	select {
	case s.rotationChanged <- struct{}{}:
	default:
	}
}

func (s *certState) startRotationLocked(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	s.rotationCancel = cancel
	provider, revision := s.provider, s.revision
	s.rotations.Go(func() {
		defer cancel()
		s.backgroundProvision(ctx, provider, revision)
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.revision == revision {
			s.rotationCancel = nil
		}
		s.notifyRotationChangedLocked()
	})
}

func (s *certState) stopRotation() {
	s.mu.Lock()
	if s.rotationInFlight() {
		s.rotationCancel()
	}
	s.mu.Unlock()
	s.rotations.Wait()
}

func (s *certState) requestRotation(revision uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.workerStarted() || s.rotationInFlight() {
		return
	}
	if s.revision == revision && s.rotationDueIn(time.Now()) <= 0 {
		s.startRotationLocked(context.Background())
	}
}
