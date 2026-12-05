package cdschain

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"time"
)

const eventDomain = "c8s-log-event/v1\x00"

const (
	// MaxRouterLeafSpan bounds the validity of a router leaf.
	MaxRouterLeafSpan = time.Minute
	// ClockAllowance bounds how far a time a client checks, a router leaf's
	// notBefore or the issue time of mesh CA evidence, may be ahead of its
	// clock.
	ClockAllowance = 5 * time.Minute
)

// EventDigest is the digest a node extends its runtime register by when it
// adopts the policy entry whose hash is entryHash.
func EventDigest(entryHash [sha256.Size]byte) [sha256.Size]byte {
	return sha256.Sum256(append([]byte(eventDomain), entryHash[:]...))
}

// EventLine is the journal line of EventDigest: "sha256:<hex>".
func EventLine(entryHash [sha256.Size]byte) string {
	return sha256Name(EventDigest(entryHash))
}

// CheckLeaf bounds a router leaf's validity: at most MaxRouterLeafSpan long,
// starting at most ClockAllowance after now, the client's clock.
func CheckLeaf(notBefore, notAfter, now time.Time) error {
	if span := notAfter.Sub(notBefore); span < 0 || span > MaxRouterLeafSpan {
		return fail(CodeLeafInvalid, "the leaf is valid for %s, more than %s", span, MaxRouterLeafSpan)
	}
	if notBefore.After(now.Add(ClockAllowance)) {
		return fail(CodeLeafInvalid, "the leaf is valid from %s, more than %s after %s", notBefore, ClockAllowance, now)
	}
	return nil
}

// Position maps the journal lines a node's register proves to the policy
// entries they name, and returns the last: the node's position. Every line
// must be the event of a policy entry, in strictly increasing seq.
func (l *Log) Position(lines []string) (Ref, error) {
	if len(lines) == 0 {
		return Ref{}, fail(CodeJournalEmpty, "the journal proves no line")
	}
	last := -1
	for _, line := range lines {
		i, ok := l.events[line]
		if !ok {
			return Ref{}, fail(CodeJournalUnmapped, "journal line %q is no policy entry of the log", line)
		}
		if i <= last {
			return Ref{}, fail(CodeJournalUnmapped, "journal line %q names entry %d after entry %d", line, l.Policy[i].Seq, l.Policy[last].Seq)
		}
		last = i
	}
	return l.Policy[last].Ref(), nil
}

// UnprovenPosition is the position of a node on a platform without a runtime
// register: the newest policy entry at or before stamp, which the Trust
// Authority vouches for and no register proves. It refuses unless optedIn.
func (l *Log) UnprovenPosition(stamp Ref, optedIn bool) (Ref, error) {
	if !optedIn {
		return Ref{}, fail(CodePositionUnproven, "the node has no runtime register to prove its position")
	}
	i, err := l.stamped(stamp)
	if err != nil {
		return Ref{}, err
	}
	return l.Policy[i].Ref(), nil
}

// CheckStamp requires stamp, the head a Trust Authority stamped into a leaf,
// to be an entry of the log at or after its first policy entry.
func (l *Log) CheckStamp(stamp Ref) error {
	_, err := l.stamped(stamp)
	return err
}

// stamped returns the index in Policy of the newest policy entry at or
// before stamp.
func (l *Log) stamped(stamp Ref) (int, error) {
	if !l.Holds(stamp) {
		return 0, fail(CodeStampUnknown, "head stamp %s is no entry of the log", stamp)
	}
	i, ok := l.newestAt(stamp.Seq)
	if !ok {
		return 0, fail(CodeStampUnknown, "head stamp %s is before the first policy entry", stamp)
	}
	return i, nil
}

// CheckFresh requires position to be at or after the newest policy entry at
// or before stamp.
func (l *Log) CheckFresh(position uint64, stamp Ref) error {
	i, err := l.stamped(stamp)
	if err != nil {
		return err
	}
	if at := l.Policy[i]; position < at.Seq {
		return fail(CodeNodeStale, "position %d is before policy entry %d at head stamp %s", position, at.Seq, stamp)
	}
	return nil
}

// CheckState requires the leaf's allowlist stamp digest to equal the digest
// of the allowlist in force at the newest policy entry at or before stamp,
// under which the Trust Authority issued the leaf, and the route digest to
// be that of the route manifest in force at a policy entry from position to
// the head.
func (l *Log) CheckState(position uint64, stamp Ref, allowlist, routes [sha256.Size]byte) error {
	i, err := l.stamped(stamp)
	if err != nil {
		return err
	}
	if got, want := digest(l.documents[i].Allowlist), sha256Name(allowlist); got != want {
		return fail(CodeStateMismatch, "allowlist %s is not the allowlist %q of entry %d at head stamp %s", want, got, l.Policy[i].Seq, stamp)
	}
	wantRoutes := sha256Name(routes)
	for i, e := range l.Policy {
		if e.Seq >= position && digest(l.documents[i].Routes) == wantRoutes {
			return nil
		}
	}
	return fail(CodeStateMismatch, "routes %s are in force at no policy entry from entry %d on", wantRoutes, position)
}

// CheckFloor requires position to be at or after floor, an entry the log
// must hold.
func (l *Log) CheckFloor(position uint64, floor Ref) error {
	if !l.Holds(floor) {
		return fail(CodeBelowFloor, "the log does not hold floor %s", floor)
	}
	if position < floor.Seq {
		return fail(CodeBelowFloor, "position %d is below floor %s", position, floor)
	}
	return nil
}

// CheckCA requires key to be the mesh CA key the genesis names.
func (l *Log) CheckCA(key *ecdsa.PublicKey) error {
	if key == nil || !key.Equal(l.CAKey) {
		return fail(CodeWrongCA, "the mesh CA key is not the genesis CA key")
	}
	return nil
}
