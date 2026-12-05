package nriimagepolicy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlistclient"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// logChain builds a verified chain entry by entry, keeping the state after
// each and the event line of every policy entry.
type logChain struct {
	t          *testing.T
	op, policy *ecdsa.PrivateKey
	states     []*cdschain.State
	events     map[string]uint64
	lines      []string // by seq; "" for an entry that is no policy entry
}

func generateKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pem, err := cdschain.PublicKeyPEM(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return k, pem
}

func mustMarshal(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// newLogChain starts a chain whose genesis names a policy key, or none.
func newLogChain(t *testing.T, policyKeys bool) *logChain {
	t.Helper()
	c := &logChain{t: t, events: map[string]uint64{}}
	var opPEM, policyPEM string
	c.op, opPEM = generateKey(t)
	c.policy, policyPEM = generateKey(t)
	_, member := generateKey(t)
	_, ca := generateKey(t)
	g := cdschain.Genesis{
		Endpoints:    []string{"a:1"},
		Members:      []string{member},
		OperatorKeys: opPEM,
		CAKey:        ca,
		Accepted:     []cdschain.Build{{Measurements: testutil.TAPinDocument(testutil.TestMeasurement, "schemaVersion: c8s-ta/v1"), Version: "v1.0.0"}},
	}
	if policyKeys {
		g.PolicyKeys = policyPEM
		g.Evidence = []cdschain.Evidence{{Slot: 0, Evidence: []byte{0xee}}}
	}
	e, err := cdschain.Sign(c.op, cdschain.Body{Cluster: "lane", Type: cdschain.TypeGenesis, Payload: mustMarshal(t, g)})
	if err != nil {
		t.Fatal(err)
	}
	s, err := cdschain.VerifyGenesis(e)
	if err != nil {
		t.Fatal(err)
	}
	c.states, c.lines = []*cdschain.State{s}, []string{""}
	return c
}

func (c *logChain) head() *cdschain.State { return c.states[len(c.states)-1] }

func (c *logChain) at(seq uint64) *cdschain.State { return c.states[seq] }

func (c *logChain) apply(e cdschain.Entry) {
	c.t.Helper()
	s, err := c.head().Apply(e)
	if err != nil {
		c.t.Fatal(err)
	}
	line := ""
	if s.NewestPolicy != nil && s.NewestPolicy.Seq == s.Head.Seq {
		line = cdschain.EventLine(s.NewestPolicy.Hash)
		c.events[line] = s.Head.Seq
	}
	c.states, c.lines = append(c.states, s), append(c.lines, line)
}

func (c *logChain) signPolicy(typ cdschain.Type, payload any) {
	c.t.Helper()
	e, err := c.head().SignPolicy(c.policy, typ, mustMarshal(c.t, payload))
	if err != nil {
		c.t.Fatal(err)
	}
	c.apply(e)
}

// allow appends a policy entry whose allowlist's one workload has label.
func (c *logChain) allow(label string) {
	c.t.Helper()
	c.signPolicy(cdschain.TypePolicy, cdschain.Policy{Allowlist: labelled(c.t, label)})
}

// rotate appends a policy-keys entry to a fresh key and returns its PEM.
func (c *logChain) rotate() string {
	c.t.Helper()
	next, pem := generateKey(c.t)
	c.signPolicy(cdschain.TypePolicyKeys, cdschain.PolicyKeys{Keys: pem})
	c.policy = next
	return pem
}

// operatorEntry appends an operator-keys entry naming the same keys.
func (c *logChain) operatorEntry() {
	c.t.Helper()
	pem, err := cdschain.PublicKeyPEM(c.head().OperatorKeys[0])
	if err != nil {
		c.t.Fatal(err)
	}
	head := c.head().Head
	e, err := cdschain.Sign(c.op, cdschain.Body{Cluster: "lane", Seq: head.Seq + 1, Prev: head.Hash, Type: cdschain.TypeOperatorKeys, Payload: mustMarshal(c.t, cdschain.OperatorKeys{Keys: pem})})
	if err != nil {
		c.t.Fatal(err)
	}
	c.apply(e)
}

func labelled(t *testing.T, label string) json.RawMessage {
	t.Helper()
	doc, err := allowlist.ParseJSON([]byte(`{"schema":"c8s.allowlist/v1","workloads":{"w":{"label":"` + label + `","containers":[{"digest":"sha256:` + strings.Repeat("1", 64) + `","command":{"policy":"any"},"args":{"policy":"any"}}]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := doc.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return canonical
}

// recordingTarget records what is put into force, by the label of its one
// workload ("" for an allowlist with none).
type recordingTarget struct {
	store    *policyStore
	mu       sync.Mutex
	installs []string
	replaces []string
}

func newRecordingTarget() *recordingTarget {
	return &recordingTarget{store: newPolicyStore(nil, newTAClock(time.Now))}
}

func (r *recordingTarget) policy() *policyStore { return r.store }

func (r *recordingTarget) install(_ context.Context, a *allowlist.Allowlist, version uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.installs = append(r.installs, a.Workloads["w"].Label)
	r.store.apply(a, version)
	return nil
}

func (r *recordingTarget) replace(_ context.Context, a *allowlist.Allowlist, version uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.replaces = append(r.replaces, a.Workloads["w"].Label)
	r.store.apply(a, version)
	return nil
}

func (r *recordingTarget) endSets(context.Context) {}

// inForce is the label of the allowlist in force.
func (r *recordingTarget) inForce() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n := len(r.replaces); n > 0 {
		return r.replaces[n-1]
	}
	if n := len(r.installs); n > 0 {
		return r.installs[n-1]
	}
	return "base only"
}

// testClock is a monotonic clock a test moves.
type testClock struct{ now time.Time }

func (c *testClock) read() time.Time { return c.now }

// testLog is a logPolicy over target whose measure records each line, after
// checking it with before, and fails from the cap-th line on.
type testLog struct {
	*logPolicy
	measured []string
	before   func(line string)
	cap      int
}

func newTestLog(t *testing.T, target policyTarget, clock *testClock) *testLog {
	t.Helper()
	l := &testLog{cap: -1}
	l.logPolicy = &logPolicy{
		measure: func(line string) error {
			if l.before != nil {
				l.before(line)
			}
			if l.cap >= 0 && len(l.measured) >= l.cap {
				return fmt.Errorf("%w: at the cap", errPolicyRefused)
			}
			l.measured = append(l.measured, line)
			return nil
		},
		keysFile: filepath.Join(t.TempDir(), "policy-keys"),
		delay:    allowlist.DefaultNodeDelay,
		now:      clock.read,
		logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		target:   target,
	}
	return l
}

func (l *testLog) stagedKeys(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(l.keysFile)
	if errors.Is(err, os.ErrNotExist) {
		return "none"
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func pemOf(t *testing.T, keys []*ecdsa.PublicKey) string {
	t.Helper()
	var b strings.Builder
	for _, k := range keys {
		pem, err := cdschain.PublicKeyPEM(k)
		if err != nil {
			t.Fatal(err)
		}
		b.WriteString(pem)
	}
	return b.String()
}

// The genesis fixes the boot's allowlist source. A chain without policy keys
// leaves the node on the served pull: it extends nothing and stages an empty
// key file, which sends the router to its launch keys. A chain with policy
// keys takes the allowlist from the chain and stages the policy keys.
func TestTheGenesisFixesTheAllowlistSource(t *testing.T) {
	for _, tc := range []struct {
		name       string
		policyKeys bool
		wantMode   chainMode
	}{
		{name: "without_policy_keys", wantMode: modeServed},
		{name: "with_policy_keys", policyKeys: true, wantMode: modeLog},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain := newLogChain(t, tc.policyKeys)
			l := newTestLog(t, newRecordingTarget(), &testClock{now: time.Now()})
			if got := l.chainMode(); got != modeUnknown {
				t.Fatalf("mode before a genesis = %v, want %v", got, modeUnknown)
			}
			if err := l.adopt(chain.head(), chain.events); err != nil {
				t.Fatalf("adopt(genesis) = %v", err)
			}
			if got := l.chainMode(); got != tc.wantMode {
				t.Errorf("mode = %v, want %v", got, tc.wantMode)
			}
			if got, want := l.stagedKeys(t), pemOf(t, chain.head().PolicyKeys); got != want {
				t.Errorf("staged keys = %q, want %q", got, want)
			}
			if len(l.measured) != 0 {
				t.Errorf("measured %v at the genesis, want nothing", l.measured)
			}
		})
	}
}

// The node extends the event of the newest policy entry before it applies
// anything up to it, and only for policy entries: an operator entry moves
// no position, and a head past several policy entries extends only the
// newest. A key rotation reaches the router only after its event.
func TestTheEventPrecedesWhatItCovers(t *testing.T) {
	chain := newLogChain(t, true)
	chain.allow("a")          // 1
	chain.operatorEntry()     // 2
	rotated := chain.rotate() // 3
	chain.allow("b")          // 4
	target := newRecordingTarget()
	l := newTestLog(t, target, &testClock{now: time.Now()})
	genesisKeys := pemOf(t, chain.at(0).PolicyKeys)
	var wantKeys, wantInForce string
	l.before = func(line string) {
		if got := l.stagedKeys(t); got != wantKeys {
			t.Errorf("staged keys at the extend of %s = %q, want %q", line, got, wantKeys)
		}
		if got := target.inForce(); got != wantInForce {
			t.Errorf("allowlist in force at the extend of %s = %q, want %q", line, got, wantInForce)
		}
	}

	wantKeys, wantInForce = "none", "base only"
	for _, seq := range []uint64{1, 2} {
		if err := l.adopt(chain.at(seq), chain.events); err != nil {
			t.Fatalf("adopt(head %d) = %v", seq, err)
		}
		l.installDue(context.Background())
	}
	wantKeys, wantInForce = genesisKeys, "a"
	if err := l.adopt(chain.at(4), chain.events); err != nil {
		t.Fatalf("adopt(head 4) = %v", err)
	}
	if want := []string{chain.lines[1], chain.lines[4]}; !slices.Equal(l.measured, want) {
		t.Errorf("measured %v, want the events of entries 1 and 4, %v", l.measured, want)
	}
	if got := l.stagedKeys(t); got != rotated {
		t.Errorf("staged keys after the rotation = %q, want %q", got, rotated)
	}
}

// At the register's cap the node keeps its position, its allowlist and its
// staged keys, and adopts nothing newer.
func TestAtTheCapTheNodeAdoptsNothing(t *testing.T) {
	chain := newLogChain(t, true)
	chain.allow("a")
	chain.rotate()
	chain.allow("b")
	clock := &testClock{now: time.Now()}
	target := newRecordingTarget()
	l := newTestLog(t, target, clock)
	l.cap = 1
	if err := l.adopt(chain.at(1), chain.events); err != nil {
		t.Fatal(err)
	}
	keys := l.stagedKeys(t)
	err := l.adopt(chain.at(3), chain.events)
	if !errors.Is(err, errPolicyRefused) {
		t.Fatalf("adopt(head 3) at the cap = %v, want %v", err, errPolicyRefused)
	}
	clock.now = clock.now.Add(time.Hour)
	l.installDue(context.Background())
	if got := target.inForce(); got != "a" {
		t.Errorf("allowlist in force = %q, want %q", got, "a")
	}
	if l.position != 1 {
		t.Errorf("position = %d, want 1", l.position)
	}
	if got := l.stagedKeys(t); got != keys {
		t.Errorf("staged keys changed at the cap: %q, want %q", got, keys)
	}
}

// The node installs its position's allowlist itself, from the chain: at once
// when it holds none from the chain, else the node delay after the extend,
// each position on its own deadline. No allowlist in force leaves only
// the base.
func TestTheReplacedAllowlistLastsTheNodeDelay(t *testing.T) {
	chain := newLogChain(t, true)
	chain.rotate()   // 1: no allowlist yet
	chain.allow("a") // 2
	chain.allow("b") // 3
	chain.allow("c") // 4
	clock := &testClock{now: time.Now()}
	target := newRecordingTarget()
	l := newTestLog(t, target, clock)
	ctx := context.Background()
	step := func(name string, head uint64, advance time.Duration, want string) {
		t.Helper()
		clock.now = clock.now.Add(advance)
		if head > 0 {
			if err := l.adopt(chain.at(head), chain.events); err != nil {
				t.Fatalf("%s: adopt(head %d) = %v", name, head, err)
			}
		}
		l.installDue(ctx)
		if got := target.inForce(); got != want {
			t.Errorf("%s: allowlist in force = %q, want %q", name, got, want)
		}
	}
	step("no allowlist in force", 1, 0, "")
	step("a extended", 2, 0, "")
	step("just before the delay", 0, allowlist.DefaultNodeDelay-time.Nanosecond, "")
	step("at the delay", 0, time.Nanosecond, "a")
	step("b extended", 3, 0, "a")
	step("c extended 10s later", 4, 10*time.Second, "a")
	step("b's delay", 0, allowlist.DefaultNodeDelay-10*time.Second, "b")
	step("c's delay", 0, 10*time.Second, "c")
}

// staticServed answers GET /allowlist with a fixed document, or with an
// error status when doc is nil.
func staticServed(t *testing.T, doc []byte) allowlistclient.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if doc == nil {
			http.Error(w, "store unreachable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", `"stale"`)
		w.Header().Set(allowlist.VersionHeader, "99")
		_, _ = w.Write(doc)
	}))
	t.Cleanup(srv.Close)
	return allowlistclient.NewClientWithHTTP(srv.URL, srv.Client()).ForNodes()
}

// A pull that is blocked, or serves an old allowlist, does not hold the node
// on an old allowlist while its position advances: the node installs its
// position's allowlist from the chain after the node delay, and never the
// served one.
func TestAStalePullLeavesNoOldAllowlist(t *testing.T) {
	for _, tc := range []struct {
		name   string
		served func(t *testing.T) []byte
	}{
		{name: "blocked", served: func(*testing.T) []byte { return nil }},
		{name: "stale", served: func(t *testing.T) []byte { return labelled(t, "stale") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain := newLogChain(t, true)
			chain.allow("a")
			chain.allow("b")
			heads := []*cdschain.State{chain.at(1), chain.at(2)}
			var policy [][]cdschain.PolicyEntry
			for _, s := range heads {
				policy = append(policy, []cdschain.PolicyEntry{*s.NewestPolicy})
			}
			clock := &testClock{now: time.Now()}
			target := newRecordingTarget()
			l := newTestLog(t, target, clock)
			pins := &chainPins{
				path: filepath.Join(t.TempDir(), "cds.json"),
				log:  l.logPolicy,
				followPolicy: func(context.Context, *cdschain.State) (*cdschain.State, []cdschain.PolicyEntry, error) {
					s, p := heads[0], policy[0]
					if len(heads) > 1 {
						heads, policy = heads[1:], policy[1:]
					}
					return s, p, nil
				},
			}
			if _, err := pins.refresh(context.Background()); err != nil {
				t.Fatal(err)
			}
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			loop := newLogLoop(pins, staticServed(t, tc.served(t)), target, newAllowlistPull("ta", time.Now, logger), time.Second, time.Second, logger)
			loop.start(context.Background())
			loop.tick(context.Background())
			if got := target.inForce(); got != "a" {
				t.Errorf("allowlist in force within the delay = %q, want %q", got, "a")
			}
			clock.now = clock.now.Add(allowlist.DefaultNodeDelay)
			loop.tick(context.Background())
			if got := target.inForce(); got != "b" {
				t.Errorf("allowlist in force after the delay = %q, want %q", got, "b")
			}
			if len(l.measured) != 2 || !slices.Equal(l.measured, []string{chain.lines[1], chain.lines[2]}) {
				t.Errorf("measured %v, want only the events of entries 1 and 2", l.measured)
			}
		})
	}
}

// After a plugin restart within the boot the node takes its position from
// the journal: it extends no event twice and none below its position, and
// refuses a journal it cannot map onto the verified chain.
func TestARestartRecoversThePositionFromTheJournal(t *testing.T) {
	chain := newLogChain(t, true)
	chain.allow("a") // 1
	chain.allow("b") // 2
	chain.allow("c") // 3
	chain.allow("d") // 4
	for _, tc := range []struct {
		name         string
		journal      []string
		head         uint64
		wantErr      bool
		wantMeasured []string
		wantInForce  string
	}{
		{name: "at_the_position", journal: []string{chain.lines[1], chain.lines[3]}, head: 3, wantInForce: "c"},
		{name: "ahead_of_the_position", journal: []string{chain.lines[1], chain.lines[3]}, head: 4, wantMeasured: []string{chain.lines[4]}, wantInForce: "d"},
		{name: "older_prefix", journal: []string{chain.lines[1], chain.lines[3]}, head: 2, wantErr: true, wantInForce: "base only"},
		{name: "unmapped_line", journal: []string{chain.lines[1], "sha256:" + strings.Repeat("0", 64)}, head: 4, wantErr: true, wantInForce: "base only"},
		{name: "decreasing_lines", journal: []string{chain.lines[3], chain.lines[1]}, head: 4, wantErr: true, wantInForce: "base only"},
		{name: "empty_journal", head: 2, wantMeasured: []string{chain.lines[2]}, wantInForce: "b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := newRecordingTarget()
			l := newTestLog(t, target, &testClock{now: time.Now()})
			l.journal = filepath.Join(t.TempDir(), "measured-policies")
			if len(tc.journal) > 0 {
				if err := os.WriteFile(l.journal, []byte(strings.Join(tc.journal, "\n")+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			err := l.adopt(chain.at(tc.head), chain.events)
			if (err != nil) != tc.wantErr {
				t.Fatalf("adopt(head %d) = %v, want error %v", tc.head, err, tc.wantErr)
			}
			l.installDue(context.Background())
			if !slices.Equal(l.measured, tc.wantMeasured) {
				t.Errorf("measured %v, want %v", l.measured, tc.wantMeasured)
			}
			if got := target.inForce(); got != tc.wantInForce {
				t.Errorf("allowlist in force = %q, want %q", got, tc.wantInForce)
			}
		})
	}
}

// A node that pins a chain admits only its base allowlist until it has
// followed the chain once: a failed follow keeps it waiting, and only a
// plugin death or shutdown ends the wait early.
func TestAwaitChainHoldsUntilTheChainIsFollowed(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	state := testState(t)
	t.Run("follows_after_a_failure", func(t *testing.T) {
		answers := []error{errors.New("503 store unreachable"), nil}
		c := &chainPins{path: filepath.Join(t.TempDir(), "cds.json"), follow: func(context.Context, *cdschain.State) (*cdschain.State, error) {
			err := answers[0]
			answers = answers[1:]
			return state, err
		}}
		if err := awaitChain(context.Background(), c, nil, logger); err != nil || !c.followed() {
			t.Fatalf("awaitChain() = %v, followed %v; want nil, true", err, c.followed())
		}
	})
	t.Run("plugin_dies", func(t *testing.T) {
		c := &chainPins{follow: func(context.Context, *cdschain.State) (*cdschain.State, error) {
			return nil, errors.New("503 store unreachable")
		}}
		died := make(chan error, 1)
		died <- errors.New("nri connection lost")
		if err := awaitChain(context.Background(), c, died, logger); !errors.Is(err, errPluginDied) {
			t.Fatalf("awaitChain() = %v, want %v", err, errPluginDied)
		}
	})
}

// A follow the host stalls does not hold the replaced allowlist past the
// node delay: the loop cuts its reads off when an install falls due.
func TestAStalledFollowDoesNotDelayTheInstall(t *testing.T) {
	chain := newLogChain(t, true)
	chain.allow("a")
	chain.allow("b")
	target := newRecordingTarget()
	l := newTestLog(t, target, &testClock{})
	l.now = time.Now
	l.delay = 300 * time.Millisecond
	var follows atomic.Int32
	pins := &chainPins{
		path: filepath.Join(t.TempDir(), "cds.json"),
		log:  l.logPolicy,
		followPolicy: func(ctx context.Context, _ *cdschain.State) (*cdschain.State, []cdschain.PolicyEntry, error) {
			switch follows.Add(1) {
			case 1:
				return chain.at(1), []cdschain.PolicyEntry{*chain.at(1).NewestPolicy}, nil
			case 2:
				return chain.at(2), []cdschain.PolicyEntry{*chain.at(2).NewestPolicy}, nil
			}
			<-ctx.Done()
			return nil, nil, ctx.Err()
		},
	}
	if _, err := pins.refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	loop := newLogLoop(pins, staticServed(t, nil), target, newAllowlistPull("ta", time.Now, logger), 20*time.Millisecond, time.Hour, logger)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	t.Cleanup(func() { cancel(); <-done })
	loop.start(ctx)
	go func() { defer close(done); loop.run(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for target.inForce() != "b" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := target.inForce(); got != "b" {
		t.Fatalf("allowlist in force while the follow stalls = %q, want %q", got, "b")
	}
}

// startPolicy admits nothing from the Trust Authority until the chain is
// followed: no served allowlist is fetched, measured or installed. Once the
// genesis names policy keys, the served document is never measured or
// installed; without them the served pull runs as without a chain.
func TestStartPolicyWaitsForTheGenesis(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	served := labelled(t, "served")
	for _, tc := range []struct {
		name         string
		policyKeys   bool
		followFails  bool
		wantErr      error
		wantInForce  string
		wantFetched  bool
		wantMeasured bool
	}{
		{name: "follow_fails", followFails: true, wantErr: context.DeadlineExceeded, wantInForce: "base only"},
		{name: "with_policy_keys", policyKeys: true, wantInForce: "a", wantFetched: true},
		{name: "without_policy_keys", wantInForce: "served", wantFetched: true, wantMeasured: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain := newLogChain(t, tc.policyKeys)
			if tc.policyKeys {
				chain.allow("a")
			}
			var fetched atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fetched.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("ETag", `"served"`)
				_, _ = w.Write(served)
			}))
			t.Cleanup(srv.Close)
			target := newRecordingTarget()
			l := newTestLog(t, target, &testClock{now: time.Now()})
			pins := &chainPins{
				path: filepath.Join(t.TempDir(), "cds.json"),
				log:  l.logPolicy,
				followPolicy: func(context.Context, *cdschain.State) (*cdschain.State, []cdschain.PolicyEntry, error) {
					head := chain.head()
					switch {
					case tc.followFails:
						return nil, nil, errors.New("503 store unreachable")
					case head.NewestPolicy == nil:
						return head, nil, nil
					}
					return head, []cdschain.PolicyEntry{*head.NewestPolicy}, nil
				},
			}
			ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			defer cancel()
			_, _, err := startPolicy(ctx, pins, pullArgs{
				client:  allowlistclient.NewClientWithHTTP(srv.URL, srv.Client()).ForNodes(),
				target:  target,
				measure: l.measure,
				pull:    newAllowlistPull("ta", time.Now, logger),
				timeout: time.Second,
				logger:  logger,
			}, time.Second)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("startPolicy() = %v, want %v", err, tc.wantErr)
			}
			if got := target.inForce(); got != tc.wantInForce {
				t.Errorf("allowlist in force = %q, want %q", got, tc.wantInForce)
			}
			if got := fetched.Load() > 0; got != tc.wantFetched {
				t.Errorf("fetched the served allowlist: %v, want %v", got, tc.wantFetched)
			}
			servedLine := "sha256:" + sha256Hex(served)
			if got := slices.Contains(l.measured, servedLine); got != tc.wantMeasured {
				t.Errorf("measured the served digest: %v, want %v (measured %v)", got, tc.wantMeasured, l.measured)
			}
		})
	}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// A chain read again from genesis that does not hold the node's position,
// another branch, is not adopted, however far its head is.
func TestAnotherBranchIsNotAdopted(t *testing.T) {
	chain := newLogChain(t, true)
	chain.allow("a")
	other := newLogChain(t, true)
	other.allow("x")
	other.allow("y")
	l := newTestLog(t, newRecordingTarget(), &testClock{now: time.Now()})
	if err := l.adopt(chain.at(1), chain.events); err != nil {
		t.Fatal(err)
	}
	if err := l.adopt(other.at(2), other.events); err == nil {
		t.Fatal("adopt(another branch) = nil, want an error")
	}
	if want := []string{chain.lines[1]}; !slices.Equal(l.measured, want) {
		t.Errorf("measured %v, want %v", l.measured, want)
	}
}

// A GET /allowlist the host stalls does not hold the replaced allowlist past
// the node delay: the loop cuts it off when an install falls due and
// installs at once, not at the next tick.
func TestAStalledTimeReadDoesNotDelayTheInstall(t *testing.T) {
	chain := newLogChain(t, true)
	chain.allow("a")
	chain.allow("b")
	target := newRecordingTarget()
	l := newTestLog(t, target, &testClock{})
	l.now = time.Now
	l.delay = 300 * time.Millisecond
	var follows atomic.Int32
	var extended atomic.Int64
	pins := &chainPins{
		path: filepath.Join(t.TempDir(), "cds.json"),
		log:  l.logPolicy,
		followPolicy: func(context.Context, *cdschain.State) (*cdschain.State, []cdschain.PolicyEntry, error) {
			if follows.Add(1) == 1 {
				return chain.at(1), []cdschain.PolicyEntry{*chain.at(1).NewestPolicy}, nil
			}
			extended.CompareAndSwap(0, time.Now().UnixNano())
			return chain.at(2), []cdschain.PolicyEntry{*chain.at(2).NewestPolicy}, nil
		},
	}
	if _, err := pins.refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	var reads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reads.Add(1) > 1 {
			<-r.Context().Done()
			return
		}
		http.Error(w, "store unreachable", http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	client := allowlistclient.NewClientWithHTTP(srv.URL, srv.Client()).ForNodes()
	loop := newLogLoop(pins, client, target, newAllowlistPull("ta", time.Now, logger), 100*time.Millisecond, 3*time.Second, logger)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	t.Cleanup(func() { cancel(); <-done })
	loop.start(ctx)
	go func() { defer close(done); loop.run(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for target.inForce() != "b" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if target.inForce() != "b" {
		t.Fatalf("allowlist in force while GET /allowlist stalls = %q, want %q", target.inForce(), "b")
	}
	if late := time.Since(time.Unix(0, extended.Load())); late > l.delay+time.Second {
		t.Errorf("allowlist b in force %v after its extend, want about the node delay %v", late, l.delay)
	}
}

// A refresh that extends an entry and then fails keeps that entry's event
// out of the node's events: a later chain from the same known head with
// another entry at that seq does not hold the node's position.
func TestAFailedRefreshLeavesNoEventForAnotherBranch(t *testing.T) {
	chain := newLogChain(t, true)
	chain.allow("a") // 1
	other := &logChain{
		t:      t,
		op:     chain.op,
		policy: chain.policy,
		states: slices.Clone(chain.states),
		events: maps.Clone(chain.events),
		lines:  slices.Clone(chain.lines),
	}
	chain.allow("b") // 2
	other.allow("x") // 2, another branch
	l := newTestLog(t, newRecordingTarget(), &testClock{now: time.Now()})
	keys := l.keysFile
	heads := []*logChain{chain, chain, other}
	var seq uint64 = 1
	pins := &chainPins{
		path: filepath.Join(t.TempDir(), "cds.json"),
		log:  l.logPolicy,
		followPolicy: func(context.Context, *cdschain.State) (*cdschain.State, []cdschain.PolicyEntry, error) {
			c := heads[0]
			heads = heads[1:]
			s := c.at(seq)
			seq = 2
			return s, []cdschain.PolicyEntry{*s.NewestPolicy}, nil
		},
	}
	if _, err := pins.refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The route keys cannot be staged: adopt extends entry 2, then fails.
	l.keysFile = t.TempDir()
	if _, err := pins.refresh(context.Background()); err == nil {
		t.Fatal("refresh() with unwritable route keys = nil, want an error")
	}
	l.keysFile = keys
	if _, err := pins.refresh(context.Background()); err == nil {
		t.Fatal("refresh(another branch at the position) = nil, want an error")
	}
	if pins.known != chain.at(1) {
		t.Errorf("known head = %d, want 1", pins.known.Head.Seq)
	}
}
