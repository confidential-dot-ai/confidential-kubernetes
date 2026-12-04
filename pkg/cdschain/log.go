package cdschain

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"fmt"
	"sort"
)

// Page is one page of the log a router serves at /.well-known/c8s/log: the
// entries from one seq on. Head is the relay's newest entry, a hint only: a
// client's verified head is the last entry it applied.
type Page struct {
	V       int     `json:"v"`
	Cluster string  `json:"cluster"`
	Head    PageRef `json:"head"`
	Entries []Entry `json:"entries"`
}

// PageRef names one entry in a log page.
type PageRef struct {
	Seq  uint64 `json:"seq"`
	Hash Hash   `json:"hash"`
}

// ParsePage reads a log page, refusing unknown members and other versions.
func ParsePage(data []byte) (Page, error) {
	var p Page
	if err := DecodeStrict(data, &p); err != nil {
		return Page{}, fmt.Errorf("log page: %w", err)
	}
	// The decoder matches member names regardless of case.
	if err := exactNames(data, p); err != nil {
		return Page{}, fmt.Errorf("log page: %w", err)
	}
	if p.V != 1 {
		return Page{}, fmt.Errorf("log page version %d, want 1", p.V)
	}
	return p, nil
}

// Verifier verifies a log page by page from its genesis, holding the genesis
// to a pin when it has one. An error is final: every later call returns it.
type Verifier struct {
	pin *Pin
	log *Log
	err error
}

// NewVerifier returns a verifier of the log pin names.
func NewVerifier(pin Pin) *Verifier { return &Verifier{pin: &pin} }

// NewLogVerifier returns a verifier of a log no pin names: the first page
// names the cluster. A caller learns who controls the log from elsewhere,
// such as the Trust Authority's evidence over the genesis CA key.
func NewLogVerifier() *Verifier { return &Verifier{} }

// Next is the seq the next page starts at.
func (v *Verifier) Next() uint64 {
	if v.log == nil {
		return 0
	}
	return v.log.Next()
}

// AddPage verifies one log page, whose entries continue the entries verified
// so far.
func (v *Verifier) AddPage(data []byte) error {
	if v.err == nil {
		v.err = v.addPage(data)
	}
	return v.err
}

func (v *Verifier) addPage(data []byte) error {
	p, err := ParsePage(data)
	if err != nil {
		return fail(CodeLogInvalid, "%v", err)
	}
	if want := v.cluster(); want != "" && p.Cluster != want {
		return fail(CodeLogInvalid, "log page of cluster %q, not %q", p.Cluster, want)
	}
	for _, e := range p.Entries {
		if v.log != nil {
			if err := v.log.Add(e); err != nil {
				return err
			}
			continue
		}
		if v.log, err = NewLog(e); err != nil {
			return err
		}
		if v.pin != nil {
			if err := v.log.CheckPin(*v.pin); err != nil {
				return err
			}
		}
	}
	return nil
}

// cluster is the cluster the log must be of: the pin's, else the genesis's
// once read.
func (v *Verifier) cluster() string {
	switch {
	case v.pin != nil:
		return v.pin.Cluster
	case v.log != nil:
		return v.log.Cluster
	}
	return ""
}

// Log returns the verified log. It refuses a log with no entry
// (log_unavailable) or no policy entry (log_invalid).
func (v *Verifier) Log() (*Log, error) {
	switch {
	case v.err != nil:
		return nil, v.err
	case v.log == nil:
		return nil, fail(CodeLogUnavailable, "the log holds no entry")
	}
	if err := v.log.CheckPolicy(); err != nil {
		return nil, err
	}
	return v.log, nil
}

// VerifyLog verifies a whole log, given as its pages in order.
func VerifyLog(pin Pin, pages ...[]byte) (*Log, error) {
	v := NewVerifier(pin)
	for _, p := range pages {
		if err := v.AddPage(p); err != nil {
			return nil, err
		}
	}
	return v.Log()
}

// Log is a verified chain and the history a client checks a leaf and a node
// against: the hash of every entry and the documents in force after every
// policy entry. Entries are verified by State.Apply, the rules replicas hold
// the chain to.
type Log struct {
	Cluster string
	Head    Ref
	// CAKey is the mesh CA public key the genesis names.
	CAKey *ecdsa.PublicKey
	// Policy is every policy entry, by increasing seq.
	Policy []PolicyEntry

	state     *State
	hashes    [][sha256.Size]byte
	types     []Type
	genesis   Documents
	documents []Documents
	events    map[string]int
}

// NewLog starts a log at its genesis.
func NewLog(genesis Entry) (*Log, error) {
	s, err := VerifyGenesis(genesis)
	if err != nil {
		return nil, fail(CodeLogInvalid, "genesis: %v", err)
	}
	l := &Log{Cluster: s.Cluster, CAKey: s.CAKey, state: s, genesis: s.Documents(), events: map[string]int{}}
	l.record(genesis, TypeGenesis)
	return l, nil
}

// CheckPin requires the genesis to name the policy key set and cluster pin
// names.
func (l *Log) CheckPin(pin Pin) error {
	if l.Cluster != pin.Cluster {
		return fail(CodeLogInvalid, "a log of cluster %q, the pin names %q", l.Cluster, pin.Cluster)
	}
	// The role is fixed at genesis: a chain created without policy keys never
	// gains them.
	if l.state.PolicyKeys == nil {
		return fail(CodeNoPolicyRole, "the genesis names no policy keys")
	}
	if l.genesis.PolicyKeys != pin.Digest {
		return fail(CodeWrongPin, "the genesis policy keys digest to %x, the pin names %x", l.genesis.PolicyKeys, pin.Digest)
	}
	return nil
}

// Add verifies e as the entry after the log's head.
func (l *Log) Add(e Entry) error {
	b, err := e.Decode()
	if err != nil {
		return fail(CodeLogInvalid, "entry %d: %v", l.Next(), err)
	}
	next, err := l.state.Apply(e)
	if err != nil {
		return fail(CodeLogInvalid, "%v", err)
	}
	l.state = next
	if next.Manifest != nil && next.Manifest.Seq == next.Head.Seq {
		l.events[EventLine(next.Manifest.Hash)] = len(l.Policy)
		l.Policy = append(l.Policy, *next.Manifest)
		l.documents = append(l.documents, next.Documents())
	}
	l.record(e, b.Type)
	return nil
}

func (l *Log) record(e Entry, t Type) {
	h := e.Hash()
	l.hashes = append(l.hashes, h)
	l.types = append(l.types, t)
	l.Head = Ref{Seq: uint64(len(l.hashes) - 1), Hash: h}
}

// State is the chain's state at the log's head.
func (l *Log) State() *State { return l.state }

// Next is the seq of the entry the log takes next: the from parameter of the
// next page.
func (l *Log) Next() uint64 { return uint64(len(l.hashes)) }

// CheckPolicy refuses a log with no policy entry: a client relies on the
// genesis only through a policy entry that follows it.
func (l *Log) CheckPolicy() error {
	if len(l.Policy) == 0 {
		return fail(CodeLogInvalid, "the log holds no policy entry")
	}
	return nil
}

// Documents returns the documents in force at seq, false when seq is past
// the head.
func (l *Log) Documents(seq uint64) (Documents, bool) {
	if seq > l.Head.Seq {
		return Documents{}, false
	}
	i, ok := l.newestAt(seq)
	if !ok {
		return l.genesis, true
	}
	return l.documents[i], true
}

// LogEntry is one entry of a verified log.
type LogEntry struct {
	Seq  uint64
	Hash [sha256.Size]byte
	Type Type
}

// Entries returns every entry of the log, by seq.
func (l *Log) Entries() []LogEntry {
	entries := make([]LogEntry, len(l.hashes))
	for i, h := range l.hashes {
		entries[i] = LogEntry{Seq: uint64(i), Hash: h, Type: l.types[i]}
	}
	return entries
}

// Holds reports whether the log holds r.
func (l *Log) Holds(r Ref) bool {
	return r.Seq < uint64(len(l.hashes)) && l.hashes[r.Seq] == r.Hash
}

// newestAt returns the index in Policy of the newest policy entry at or
// before seq.
func (l *Log) newestAt(seq uint64) (int, bool) {
	i := sort.Search(len(l.Policy), func(i int) bool { return l.Policy[i].Seq > seq })
	return i - 1, i > 0
}
