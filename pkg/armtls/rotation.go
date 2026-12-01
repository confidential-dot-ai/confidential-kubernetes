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
	if ctx.Err() != nil || s.rotationCancel != nil {
		return nil
	}
	now := time.Now()
	delay := max(s.rotateAt.Sub(now), s.retryAt.Sub(now))
	if delay > 0 {
		// A running timer measures elapsed time across a wall-clock correction.
		return time.After(min(time.Minute, delay))
	}
	s.startRotationLocked(ctx)
	return nil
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
	if s.rotationCancel != nil {
		s.rotationCancel()
	}
	s.mu.Unlock()
	s.rotations.Wait()
}

func (s *certState) requestRotation(revision uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rotationChanged != nil || s.rotationCancel != nil {
		return
	}
	if s.revision == revision && !time.Now().Before(s.retryAt) {
		s.startRotationLocked(context.Background())
	}
}
