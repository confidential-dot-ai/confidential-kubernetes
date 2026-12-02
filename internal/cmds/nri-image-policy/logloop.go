package nriimagepolicy

import (
	"context"
	"log/slog"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlistclient"
)

// logLoop keeps a node of a chain with policy keys at the chain's head: each
// tick follows the chain, whose adoption extends and schedules, and installs
// what is due. It reads GET /allowlist only for the Trust Authority's time and
// certificate lifetime, and never installs or measures the served document.
type logLoop struct {
	chain    *chainPins
	log      *logPolicy
	client   allowlistclient.Client
	pull     *allowlistPull
	interval time.Duration
	timeout  time.Duration
	// report logs the node falling past its freshness limit; its target
	// is the policy the chain's allowlists go to.
	report *pullLoop

	etag     string
	lifetime time.Duration
	// failure is the follow error last logged at Error, so a lasting one,
	// such as the journal cap, is logged once.
	failure string
}

func newLogLoop(chain *chainPins, client allowlistclient.Client, target policyTarget, pull *allowlistPull, interval, timeout time.Duration, logger *slog.Logger) *logLoop {
	return &logLoop{
		chain:    chain,
		log:      chain.log,
		client:   client,
		pull:     pull,
		interval: interval,
		timeout:  timeout,
		report:   &pullLoop{target: target, logger: logger},
	}
}

// start puts the followed position's allowlist into force and counts the
// follow that verified it as fresh. The node is ready after it.
func (l *logLoop) start(ctx context.Context) {
	l.log.installDue(ctx)
	l.observeTA(ctx)
	l.pull.reached()
	l.freshness().replied(l.lifetime, true)
}

func (l *logLoop) run(ctx context.Context) {
	ticker := time.NewTicker(l.interval)
	defer ticker.Stop()
	due := time.NewTimer(time.Hour)
	defer due.Stop()
	for {
		// INVARIANT: an install waits on the node's own clock, not on the
		// next follow or pull succeeding. One already due failed, and the
		// next tick retries it.
		if at, ok := l.log.nextDue(); ok && time.Until(at) > 0 {
			due.Reset(time.Until(at))
		} else {
			due.Stop()
		}
		select {
		case <-ctx.Done():
			return
		case <-due.C:
			l.log.installDue(ctx)
		case <-ticker.C:
			l.tick(ctx)
		}
	}
}

// tick follows the chain and reads the Trust Authority's time, each read
// cut off when a pending install falls due and followed by the install, so
// a stalled reply never holds an allowlist past its node delay.
func (l *logLoop) tick(ctx context.Context) {
	l.log.installDue(ctx)
	reads, cancel := l.untilDue(ctx)
	_, err := l.chain.refresh(reads)
	cancel()
	l.log.installDue(ctx)
	reads, cancel = l.untilDue(ctx)
	l.observeTA(reads)
	cancel()
	l.log.installDue(ctx)
	if err != nil {
		l.pull.failed(err)
		l.freshness().unanswered()
		level := slog.LevelError
		if err.Error() == l.failure {
			level = slog.LevelDebug
		}
		l.failure = err.Error()
		l.report.logger.Log(ctx, level, "Trust Authority chain follow failed: this node keeps its position", "error", err)
	} else {
		l.failure = ""
		l.pull.reached()
		l.freshness().replied(l.lifetime, true)
	}
	l.report.reportFreshness()
	l.report.target.endSets(ctx)
}

// untilDue is ctx cut off when the next pending install falls due, if it
// is still ahead.
func (l *logLoop) untilDue(ctx context.Context) (context.Context, context.CancelFunc) {
	if at, ok := l.log.nextDue(); ok && time.Until(at) > 0 {
		return context.WithDeadline(ctx, at)
	}
	return ctx, func() {}
}

// observeTA reads the Trust Authority's time and certificate lifetime off
// GET /allowlist.
func (l *logLoop) observeTA(ctx context.Context) {
	served, notModified, err := fetchServed(ctx, l.client, l.timeout, l.etag)
	l.report.target.policy().clock.observe(served.Date)
	if err != nil {
		l.report.logger.Debug("Trust Authority time not read", "error", err)
		return
	}
	if served.CertificateLifetime > 0 {
		l.lifetime = served.CertificateLifetime
	}
	if !notModified {
		l.etag = served.ETag
	}
}

func (l *logLoop) freshness() *freshness {
	return l.report.target.policy().freshness
}
