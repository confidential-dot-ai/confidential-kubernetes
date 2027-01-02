// Package taproof checks Trust Authority founding and handoff proofs and keeps
// each proof challenge single-use, as attestation spec §3 "Founding and
// handoff proofs" requires.
package taproof

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/transcript"
)

var (
	errChallengeSpent   = errors.New("taproof: the challenge is already spent")
	errOtherConnection  = errors.New("taproof: the call is not on the challenge's connection")
	errChallengeExpired = errors.New("taproof: the challenge expired")
	errMemberSignature  = errors.New("taproof: the member signature does not verify")
	errReportData       = errors.New("taproof: the report data does not bind the proof")
	errMemberKey        = errors.New("taproof: the member key is not a valid P-256 key")
)

// Scope is what a challenge is issued for. Exporter is the connection's TLS
// exporter for the operation's label. ReplicaSlots bounds Slot and comes from
// trusted config.
type Scope struct {
	Exporter     [32]byte
	ClusterID    string
	Slot         uint32
	ReplicaSlots uint32
	NotAfter     time.Time
}

// MemberKey is an ES256 member public key and the SHA-256 of its SPKI DER.
type MemberKey struct {
	key        *ecdsa.PublicKey
	spkiSHA256 [sha256.Size]byte
}

// Response is a prover's reply. AuthenticateQuote verifies the prover's TEE
// quote and returns its report data. Respond calls it at most once, after
// spending the challenge and checking the member signature.
type Response struct {
	MemberSignature   []byte
	AuthenticateQuote func() ([64]byte, error)
}

// FoundingChallenge is an operator's challenge to one pending founder.
type FoundingChallenge struct {
	challenge
}

// FoundingProof is a pending founder's verified member key and slot 0 mesh CA key.
type FoundingProof struct {
	clusterID        string
	slot             uint32
	member           MemberKey
	meshCASPKISHA256 *[sha256.Size]byte
}

// HandoffChallenge is a sending TA's challenge to the receiving TA that
// holds member.
type HandoffChallenge struct {
	challenge
	member MemberKey
}

type challenge struct {
	scope Scope
	value [sha256.Size]byte
	spent atomic.Bool
}

// NewMemberKey refuses a key that is not a point on P-256.
func NewMemberKey(key *ecdsa.PublicKey) (MemberKey, error) {
	if key.Curve != elliptic.P256() {
		return MemberKey{}, errMemberKey
	}
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return MemberKey{}, errMemberKey
	}
	return MemberKey{
		key:        key,
		spkiSHA256: sha256.Sum256(der),
	}, nil
}

// IssueFounding draws a fresh nonce, which is the founding challenge.
func IssueFounding(s Scope) *FoundingChallenge {
	return issueFounding(s, freshNonce())
}

// IssueHandoff draws a fresh nonce and binds the challenge to snapshot.
func IssueHandoff(s Scope, member MemberKey, snapshot transcript.TAHandoffSnapshot) *HandoffChallenge {
	return issueHandoff(s, member, snapshot, freshNonce())
}

// Value is the challenge the verifier sends.
func (c *challenge) Value() [sha256.Size]byte {
	return c.value
}

// Respond spends the challenge, then checks a pending founder's proof in r
// for the keys it proves. meshCASPKISHA256 is set for slot 0 and nil for every
// other slot.
func (c *FoundingChallenge) Respond(exporter [32]byte, now time.Time, member MemberKey, meshCASPKISHA256 *[sha256.Size]byte, r Response) (*FoundingProof, error) {
	if err := c.spend(exporter, now); err != nil {
		return nil, err
	}
	t, err := transcript.TAFounding(c.proof(member), meshCASPKISHA256)
	if err != nil {
		return nil, err
	}
	if err := verifyBinding(t, member, r); err != nil {
		return nil, err
	}
	return &FoundingProof{
		clusterID:        c.scope.ClusterID,
		slot:             c.scope.Slot,
		member:           member,
		meshCASPKISHA256: meshCASPKISHA256,
	}, nil
}

// Respond spends the challenge, then checks the handoff proof in r.
func (c *HandoffChallenge) Respond(exporter [32]byte, now time.Time, r Response) error {
	if err := c.spend(exporter, now); err != nil {
		return err
	}
	t, err := transcript.TAHandoff(c.proof(c.member))
	if err != nil {
		return err
	}
	return verifyBinding(t, c.member, r)
}

func issueFounding(s Scope, nonce [32]byte) *FoundingChallenge {
	return &FoundingChallenge{
		challenge: challenge{
			scope: s,
			value: nonce,
		},
	}
}

func issueHandoff(s Scope, member MemberKey, snapshot transcript.TAHandoffSnapshot, nonce [32]byte) *HandoffChallenge {
	return &HandoffChallenge{
		challenge: challenge{
			scope: s,
			value: transcript.TAHandoffChallenge(nonce, snapshot),
		},
		member: member,
	}
}

// rand.Read crashes the program instead of returning an error.
func freshNonce() [32]byte {
	var nonce [32]byte
	rand.Read(nonce[:])
	return nonce
}

// INVARIANT: the first response spends the challenge, even one it refuses.
func (c *challenge) spend(exporter [32]byte, now time.Time) error {
	if c.spent.Swap(true) {
		return errChallengeSpent
	}
	if exporter != c.scope.Exporter {
		return errOtherConnection
	}
	if now.After(c.scope.NotAfter) {
		return errChallengeExpired
	}
	return nil
}

func (c *challenge) proof(member MemberKey) transcript.TAProof {
	return transcript.TAProof{
		Exporter:         c.scope.Exporter,
		Challenge:        c.value,
		ClusterID:        c.scope.ClusterID,
		Slot:             c.scope.Slot,
		ReplicaSlots:     c.scope.ReplicaSlots,
		MemberSPKISHA256: member.spkiSHA256,
	}
}

// verifyBinding requires the member signature and the authenticated report
// data both to bind transcript t.
func verifyBinding(t [sha512.Size384]byte, member MemberKey, r Response) error {
	digest := sha256.Sum256(transcript.TAMemberMessage(t))
	if !ecdsa.VerifyASN1(member.key, digest[:], r.MemberSignature) {
		return errMemberSignature
	}
	reportData, err := r.AuthenticateQuote()
	if err != nil {
		return fmt.Errorf("taproof: the quote does not authenticate: %w", err)
	}
	if reportData != transcript.CallerData(t) {
		return errReportData
	}
	return nil
}
