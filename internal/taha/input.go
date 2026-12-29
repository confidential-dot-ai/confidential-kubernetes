package taha

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

func validateInput(cfg Config, store Store) error {
	if cfg.InputConfigMap == "" {
		return nil
	}
	if len(validation.IsDNS1123Subdomain(cfg.InputConfigMap)) != 0 || strings.HasPrefix(cfg.InputConfigMap, "cds-"+cfg.Cluster+"-") {
		return errors.New("policy input must name a ConfigMap outside the chain store's reserved names")
	}
	if _, ok := store.(*Kube); store != nil && !ok {
		return errors.New("policy input requires the Kubernetes chain store")
	}
	if cfg.StoreTimeout <= 0 {
		return errors.New("policy input requires a positive store timeout")
	}
	return nil
}

type inputResult struct {
	digest   [sha256.Size]byte
	encoding string
	head     cdschain.Head
	entry    cdschain.Hash
	seq      uint64
	outcome  string
	reason   string
}

type inputPoller struct {
	name          string
	last          inputResult
	lastKey       string
	lastRawDigest [sha256.Size]byte
	terminal      bool
}

func (p *inputPoller) fetchInput(ctx context.Context, r *Replica) (*corev1.ConfigMap, cdschain.Head, *inputResult) {
	r.mu.Lock()
	store, ok := r.store.(*Kube)
	serving := r.slot() >= 0 && r.refusalLocked() == nil
	var head cdschain.Head
	if r.state != nil {
		head = r.state.Head
	}
	r.mu.Unlock()
	if !serving || !ok {
		return nil, head, &inputResult{head: head, outcome: "waiting", reason: "replica_not_serving"}
	}
	readCtx, cancel := context.WithTimeout(ctx, r.cfg.StoreTimeout)
	cm, err := store.ConfigMaps.Get(readCtx, p.name, metav1.GetOptions{})
	cancel()
	if err != nil {
		return nil, head, &inputResult{head: head, outcome: "waiting", reason: "input_unavailable"}
	}
	return cm, head, nil
}

func inputShapeDigest(cm *corev1.ConfigMap) [sha256.Size]byte {
	if _, raw, ok := singleSupportedBinaryValue(cm); ok {
		return sha256.Sum256(raw)
	}
	return sha256.Sum256(nil)
}

func decodeInputEntry(key string, raw []byte, rawDigest [sha256.Size]byte, head cdschain.Head) (cdschain.Entry, inputResult, *inputResult) {
	base := inputResult{encoding: key, head: head}
	plain, err := decodeEntryBytes(key, raw)
	if err != nil {
		base.digest, base.outcome, base.reason = rawDigest, "invalid", "invalid_encoding"
		return cdschain.Entry{}, inputResult{}, &base
	}
	base.digest = sha256.Sum256(plain)
	e, err := cdschain.ParseEntry(plain)
	if err != nil {
		base.outcome, base.reason = "invalid", "invalid_encoding"
		return cdschain.Entry{}, inputResult{}, &base
	}
	b, err := e.Decode()
	if err != nil || b.Seq == 0 || (b.Type != cdschain.TypePolicy && b.Type != cdschain.TypeRoutes) {
		base.outcome, base.reason = "invalid", "invalid_body_or_type"
		return cdschain.Entry{}, inputResult{}, &base
	}
	base.entry, base.seq = e.Hash(), b.Seq
	return e, base, nil
}

func submitInputEntry(ctx context.Context, r *Replica, e cdschain.Entry, base inputResult) (inputResult, bool) {
	_, confirmed, err := r.Submit(ctx, e)
	switch {
	case errors.Is(err, ErrInvalid):
		base.outcome, base.reason = "invalid", "entry_rejected"
	case errors.Is(err, ErrConflict):
		base.outcome, base.reason = "conflicting", "predecessor_changed"
	case err != nil || !confirmed:
		base.outcome, base.reason = "unconfirmed", "retry_same_artifact"
		return base, true
	default:
		base.outcome, base.reason = "confirmed", "accepted_history"
	}
	return base, false
}

func (p *inputPoller) matchesTerminal(key string, rawDigest [sha256.Size]byte, head cdschain.Head) bool {
	return p.terminal && key == p.lastKey && rawDigest == p.lastRawDigest && head == p.last.head
}

func (p *inputPoller) remember(key string, rawDigest [sha256.Size]byte, result inputResult, terminal bool) {
	// Key the result to the head BEFORE Submit: authority may change in flight.
	p.last, p.lastKey, p.lastRawDigest, p.terminal = result, key, rawDigest, terminal
}

// poll never writes the input. Submit alone owns validation, catch-up and commit.
func (p *inputPoller) poll(ctx context.Context, r *Replica) (inputResult, bool) {
	cm, head, waiting := p.fetchInput(ctx, r)
	if waiting != nil {
		return *waiting, true
	}
	key, raw, err := extractEntryConfigMap(cm)
	if err != nil {
		return inputResult{
			digest:  inputShapeDigest(cm),
			head:    head,
			outcome: "invalid",
			reason:  "input_shape_or_size",
		}, false
	}
	rawDigest := sha256.Sum256(raw)
	if p.matchesTerminal(key, rawDigest, head) {
		return p.last, false
	}
	e, base, invalid := decodeInputEntry(key, raw, rawDigest, head)
	if invalid != nil {
		p.remember(key, rawDigest, *invalid, true)
		return *invalid, false
	}
	result, retry := submitInputEntry(ctx, r, e, base)
	p.remember(key, rawDigest, result, !retry)
	return result, retry
}

func (r *Replica) consumeInput(ctx context.Context, name string) {
	poller := inputPoller{name: name}
	var logged inputResult
	delay := 5 * time.Second
	for ctx.Err() == nil {
		result, retry := poller.poll(ctx, r)
		if result != logged {
			slog.Info("Trust Authority policy input", "configmap", poller.name,
				"cluster", r.cfg.Cluster, "encoding", result.encoding,
				"artifact_sha256", fmt.Sprintf("%x", result.digest),
				"input_entry_hash", result.entry, "input_seq", result.seq,
				"observed_head", result.head, "outcome", result.outcome, "reason", result.reason)
			logged = result
		}
		wait := 5 * time.Second
		if retry {
			delay = min(2*delay, time.Minute)
			wait = delay/2 + time.Duration(rand.Float64()*float64(delay/2))
		} else {
			delay = wait
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
