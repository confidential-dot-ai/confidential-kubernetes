package taha

import (
	"context"
	"log/slog"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/published"
)

// attestCA takes new mesh CA evidence once the replica holds a chain: when it
// holds none, the held evidence is published.RenewInterval old, or it names
// another CA certificate or chain head.
func (r *Replica) attestCA(ctx context.Context) {
	if r.cfg.Attest == nil {
		return
	}
	current := r.cfg.Mesh.Current()
	r.mu.Lock()
	held, state := r.caEvidence, r.state
	r.mu.Unlock()
	if state == nil {
		return
	}
	head := published.HeadRef{Seq: state.Head.Seq, Hash: state.Head.Hash}
	now := time.Now()
	if held != nil && held.CACert == string(current.CertPEM) && held.Genesis == state.Genesis && held.Head == head &&
		now.Sub(time.Unix(held.IssuedAt, 0)) < published.RenewInterval {
		return
	}
	data, err := published.ReportData(r.cfg.Cluster, current.CA.Key.Public(), state.Genesis, head, now.Unix())
	if err != nil {
		slog.Warn("Trust Authority replica cannot attest its mesh CA key", "error", err)
		return
	}
	evidence, err := r.cfg.Attest(ctx, data)
	if err != nil {
		slog.Warn("Trust Authority replica cannot attest its mesh CA key yet", "error", err)
		return
	}
	r.mu.Lock()
	r.caEvidence = &published.CAEvidence{Cluster: r.cfg.Cluster, CACert: string(current.CertPEM), Genesis: state.Genesis, Head: head,
		IssuedAt: now.Unix(), Evidence: evidence}
	r.mu.Unlock()
}

// CAEvidence returns the replica's newest mesh CA evidence, nil before the
// first.
func (r *Replica) CAEvidence() *published.CAEvidence {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.caEvidence
}
