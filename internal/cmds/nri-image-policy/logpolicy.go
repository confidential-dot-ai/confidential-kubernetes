package nriimagepolicy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/confidential-dot-ai/attestation-go/runtimemeasure"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/nodeservices"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/fileutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// chainMode is where a node that pins a chain takes its allowlist from. The
// chain's genesis fixes it for the boot.
type chainMode int

const (
	// modeUnknown: no genesis verified yet; only the base allowlist admits.
	modeUnknown chainMode = iota
	// modeServed: the genesis names no policy keys; the node pulls, measures
	// and installs the served allowlist as without policy keys.
	modeServed
	// modeLog: the genesis names policy keys; the node takes its allowlist
	// from the verified chain at its position.
	modeLog
)

// logPolicy puts the allowlist of a chain with policy keys into force. Its
// position is the newest policy entry whose event it extended. Before it
// applies anything up to a newer policy entry it extends that entry's event,
// and it then enforces the entry's allowlist itself, keeping the one it
// replaced for at most delay on its own monotonic clock.
type logPolicy struct {
	// measure extends the runtime register; nil where there is none.
	measure func(digest string) error
	// journal is measure's journal, which recovers the position after a
	// restart; "" with no measure.
	journal string
	// keysFile receives the policy keys in force, the router's route keys;
	// "" writes none.
	keysFile string
	delay    time.Duration
	now      func() time.Time
	logger   *slog.Logger

	mu sync.Mutex
	// target is set before the first installDue.
	target     policyTarget
	mode       chainMode
	recovered  bool
	positioned bool
	position   uint64
	// line is the event of the position, which every chain the node adopts
	// must hold at position.
	line      string
	installed bool
	// pending are the allowlists of positions extended and not yet
	// installed, oldest first.
	pending []pendingPolicy
}

// pendingPolicy is the allowlist of one position and when it takes effect.
type pendingPolicy struct {
	due       time.Time
	seq       uint64
	allowlist *allowlist.Allowlist
	version   uint64
}

func newLogPolicy(cfg *config, measure func(string) error, logger *slog.Logger) *logPolicy {
	l := &logPolicy{
		measure: measure,
		delay:   allowlist.DefaultNodeDelay,
		now:     time.Now,
		logger:  logger,
	}
	if measure != nil {
		l.journal = filepath.Join(cfg.WorkloadClaims.SocketDir, armtls.MeasuredPoliciesJournal)
	}
	if cfg.Worker {
		l.keysFile = filepath.Join(nodeservices.PublicDir, nodeservices.PolicyKeysOutput)
	}
	return l
}

func (l *logPolicy) chainMode() chainMode {
	if l == nil {
		return modeUnknown
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.mode
}

func (l *logPolicy) setTarget(target policyTarget) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.target = target
}

// adopt takes a verified chain state before the node applies anything of it.
// events maps the event line of every policy entry verified so far to its
// seq. An error leaves the state unadopted, to be retried.
func (l *logPolicy) adopt(state *cdschain.State, events map[string]uint64) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.mode == modeUnknown {
		mode := modeServed
		if state.PolicyKeys != nil {
			mode = modeLog
		}
		l.mode = mode
		l.logger.Info("the Trust Authority chain fixes this boot's allowlist source", "policy_keys", mode == modeLog)
	}
	if l.mode == modeServed {
		return l.stageKeys(nil)
	}
	if !l.recovered {
		if err := l.recover(events); err != nil {
			return err
		}
	}
	if err := l.advance(state, events); err != nil {
		return err
	}
	return l.stageKeys(state.PolicyKeys)
}

// recover takes the position from the journal a previous process of this
// boot extended, so no event is extended twice or below it.
func (l *logPolicy) recover(events map[string]uint64) error {
	if l.journal == "" {
		l.recovered = true
		return nil
	}
	lines, err := runtimemeasure.ReadJournal(l.journal)
	if err != nil {
		return fmt.Errorf("read the measured-policy journal: %w", err)
	}
	var position uint64
	var last string
	for i, line := range lines {
		seq, ok := events[line]
		if !ok {
			return fmt.Errorf("measured-policy journal line %q is the event of no policy entry of the verified chain", line)
		}
		if i > 0 && seq <= position {
			return fmt.Errorf("measured-policy journal names policy entry %d after %d", seq, position)
		}
		position, last = seq, line
	}
	l.recovered = true
	l.positioned = len(lines) > 0
	l.position, l.line = position, last
	return nil
}

// advance extends the event of state's newest policy entry when it is newer
// than the position, and schedules its allowlist. events are those of the
// chain state ends.
func (l *logPolicy) advance(state *cdschain.State, events map[string]uint64) error {
	newest := state.Manifest
	if seq, ok := events[l.line]; l.positioned && (!ok || seq != l.position) {
		return fmt.Errorf("the verified chain does not hold this node's position %d", l.position)
	}
	switch {
	case newest == nil:
		return nil
	case l.positioned && newest.Seq < l.position:
		return fmt.Errorf("the verified head's newest policy entry %d is below this node's position %d", newest.Seq, l.position)
	case l.positioned && newest.Seq == l.position:
		if l.installed || len(l.pending) > 0 {
			return nil
		}
		// A restart within the boot: the position stands, its allowlist is
		// not in force yet.
		p, err := policyAt(state)
		if err != nil {
			return err
		}
		l.schedule(p)
		return nil
	}
	p, err := policyAt(state)
	if err != nil {
		return err
	}
	if err := measureWith(l.measure, cdschain.EventLine(newest.Hash)); err != nil {
		return fmt.Errorf("extend the event of policy entry %d: %w", newest.Seq, err)
	}
	l.positioned, l.position, l.line = true, newest.Seq, cdschain.EventLine(newest.Hash)
	l.schedule(p)
	l.logger.Info("this node's position moved", "seq", newest.Seq, "type", newest.Type, "allowlist", newest.Manifest.Allowlist)
	return nil
}

// schedule makes p take effect delay from now, or at once while this process
// has no allowlist from the chain in force or on its way.
func (l *logPolicy) schedule(p pendingPolicy) {
	p.due = l.now()
	if l.installed || len(l.pending) > 0 {
		p.due = p.due.Add(l.delay)
	}
	l.pending = append(l.pending, p)
}

// policyAt is the allowlist in force at state's newest policy entry: the
// chain's own bytes, held to the entry's manifest.
func policyAt(state *cdschain.State) (pendingPolicy, error) {
	newest := state.Manifest
	p := pendingPolicy{seq: newest.Seq, allowlist: &allowlist.Allowlist{}}
	want := newest.Manifest.Allowlist
	if state.Policy == nil {
		if want != "" {
			return pendingPolicy{}, fmt.Errorf("policy entry %d names allowlist %s, the chain holds none", newest.Seq, want)
		}
		return p, nil
	}
	sum := sha256.Sum256(state.Policy)
	if got := "sha256:" + hex.EncodeToString(sum[:]); got != want {
		return pendingPolicy{}, fmt.Errorf("policy entry %d names allowlist %s, the chain holds %s", newest.Seq, want, got)
	}
	a, err := allowlist.ParseServedJSON(state.Policy)
	if err != nil {
		return pendingPolicy{}, fmt.Errorf("the allowlist of policy entry %d: %w", newest.Seq, err)
	}
	p.allowlist, p.version = a, state.PolicySeq+1
	return p, nil
}

// stageKeys writes keys, as the router's route keys, when the file holds
// anything else; no keys write an empty file.
func (l *logPolicy) stageKeys(keys []*ecdsa.PublicKey) error {
	if l.keysFile == "" {
		return nil
	}
	var bundle strings.Builder
	for _, k := range keys {
		pem, err := cdschain.PublicKeyPEM(k)
		if err != nil {
			return err
		}
		bundle.WriteString(pem)
	}
	want := []byte(bundle.String())
	if got, err := os.ReadFile(l.keysFile); err == nil && bytes.Equal(got, want) {
		return nil
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("read the staged route keys: %w", err)
	}
	if err := fileutil.WriteAtomic(l.keysFile, want, 0o644); err != nil {
		return fmt.Errorf("stage the route keys: %w", err)
	}
	return nil
}

// nextDue is when the oldest pending allowlist takes effect.
func (l *logPolicy) nextDue() (time.Time, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.pending) == 0 {
		return time.Time{}, false
	}
	return l.pending[0].due, true
}

// installDue puts the newest pending allowlist whose time has come into
// force, and drops the ones it supersedes. A failed install stays pending.
func (l *logPolicy) installDue(ctx context.Context) {
	l.mu.Lock()
	now := l.now()
	due := -1
	for i, p := range l.pending {
		if !now.Before(p.due) {
			due = i
		}
	}
	if due < 0 {
		l.mu.Unlock()
		return
	}
	p, first, target := l.pending[due], !l.installed, l.target
	l.mu.Unlock()

	install := target.replace
	if first {
		install = target.install
	}
	if err := install(ctx, p.allowlist, p.version); err != nil {
		l.logger.Error("the allowlist of this node's position is not in force", "seq", p.seq, "error", err)
		return
	}
	l.mu.Lock()
	l.pending = l.pending[due+1:]
	l.installed = true
	l.mu.Unlock()
	l.logger.Info("allowlist from the Trust Authority chain in force", "seq", p.seq, "version", p.version, "workloads", len(p.allowlist.Workloads))
}
