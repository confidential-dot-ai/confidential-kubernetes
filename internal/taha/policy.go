package taha

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/confidential-dot-ai/attestation-go/refvalues"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/operatorauth"
)

// The rules of this file hold in a chain whose genesis names policy keys
// (docs/ta-ha.md, "Policy keys"): they make the operator unable to hold the
// mesh CA key or to cut the chain on its own.

// Domains of what a replica signs or attests in a chain with policy keys.
const (
	genesisEvidenceDomain = "c8s-genesis-member/v1"
	handoffSigDomain      = "c8s-cds-handoff-sig-v1"
	resolveSigDomain      = "c8s-cds-resolve-v1"
)

// evidenceTimeout bounds the attestation calls of one genesis or handoff.
const evidenceTimeout = time.Minute

// GenesisReportData is the report data of the genesis evidence of slot:
// SHA-384(domain || 0x00 || u8(len(cluster)) || cluster || u32be(slot) ||
// SHA-256(member SPKI DER) || C), C the SHA-256 of the mesh CA key's SPKI DER,
// or 32 zero bytes when ca is nil. The attestation API zero-pads the 48 bytes
// to the platform's report data.
func GenesisReportData(cluster string, slot int, member, ca crypto.PublicKey) ([]byte, error) {
	memberDER, err := x509.MarshalPKIXPublicKey(member)
	if err != nil {
		return nil, err
	}
	var c [sha256.Size]byte
	if ca != nil {
		caDER, err := x509.MarshalPKIXPublicKey(ca)
		if err != nil {
			return nil, err
		}
		c = sha256.Sum256(caDER)
	}
	m := sha256.Sum256(memberDER)
	h := sha512.New384()
	h.Write([]byte(genesisEvidenceDomain))
	h.Write([]byte{0, byte(len(cluster))})
	h.Write([]byte(cluster))
	h.Write(binary.BigEndian.AppendUint32(nil, uint32(slot)))
	h.Write(m[:])
	h.Write(c[:])
	return h.Sum(nil), nil
}

// attestGenesis has a pending replica that knows its slot hold its genesis
// evidence for GET /ha/genesis. Slot 0 binds its own CA key, every other slot
// none: a genesis names the CA key of the replica at slot 0.
func (r *Replica) attestGenesis(ctx context.Context) {
	slot := r.slot()
	if r.cfg.Attest == nil || slot < 0 {
		return
	}
	r.mu.Lock()
	done := r.state != nil || r.evidence != nil
	r.mu.Unlock()
	if done {
		return
	}
	var ca crypto.PublicKey
	if slot == 0 {
		ca = r.cfg.Mesh.Current().CA.Key.Public()
	}
	data, err := GenesisReportData(r.cfg.Cluster, slot, &r.member.PublicKey, ca)
	if err == nil {
		var evidence []byte
		if evidence, err = r.cfg.Attest(ctx, data); err == nil {
			r.mu.Lock()
			r.evidence = evidence
			r.mu.Unlock()
			return
		}
	}
	slog.Warn("Trust Authority replica has no genesis evidence yet", "error", err)
}

// verifyGenesisEvidence holds the genesis evidence of every slot to the
// genesis accepted builds and member keys, through this replica's
// attestation API. A genesis without policy keys passes.
func (r *Replica) verifyGenesisEvidence(ctx context.Context, genesis cdschain.Entry) error {
	g, err := cdschain.VerifyGenesis(genesis)
	if err != nil || g.PolicyKeys == nil {
		return err
	}
	if r.cfg.VerifyEvidence == nil {
		return errors.New("this replica cannot verify genesis evidence")
	}
	ctx, cancel := context.WithTimeout(ctx, evidenceTimeout)
	defer cancel()
	pins := armtls.Pins(g.Pins().Policy())
	return VerifyGenesisEvidence(ctx, g, func(ctx context.Context, evidence, reportData []byte) error {
		return r.cfg.VerifyEvidence(ctx, pins, evidence, reportData)
	})
}

// VerifyGenesisEvidence holds the genesis evidence of every slot of g, a
// verified genesis, to its member keys: exactly one item binds the CA key the
// genesis names, the others none. verify checks one evidence envelope, as
// the pending replica served it, against the genesis accepted builds and the
// report data it must carry.
func VerifyGenesisEvidence(ctx context.Context, g *cdschain.State, verify func(ctx context.Context, evidence, reportData []byte) error) error {
	bound := 0
	for _, item := range g.Evidence {
		member, err := cdschain.ParseKey(g.Members[item.Slot])
		if err != nil {
			return err
		}
		none, err := GenesisReportData(g.Cluster, item.Slot, member, nil)
		if err != nil {
			return err
		}
		errNone := verify(ctx, item.Evidence, none)
		if errNone == nil {
			continue
		}
		withCA, err := GenesisReportData(g.Cluster, item.Slot, member, g.CAKey)
		if err != nil {
			return err
		}
		if err := verify(ctx, item.Evidence, withCA); err != nil {
			return fmt.Errorf("the genesis evidence of slot %d does not verify: %w", item.Slot, errNone)
		}
		bound++
	}
	if bound != 1 {
		return fmt.Errorf("%d genesis evidence items bind the genesis CA key, not 1", bound)
	}
	return nil
}

// handoffSigned is what a giver signs with its member key for a sealed CA
// key: domain || 0x00 || u8(len(cluster)) || cluster || u64be(head seq) ||
// head hash || SHA-256(sealed).
func handoffSigned(cluster string, head cdschain.Head, sealed []byte) []byte {
	sum := sha256.Sum256(sealed)
	b := append([]byte(handoffSigDomain), 0, byte(len(cluster)))
	b = append(b, cluster...)
	b = binary.BigEndian.AppendUint64(b, head.Seq)
	b = append(b, head.Hash[:]...)
	return append(b, sum[:]...)
}

// verifyHandoff requires h, which leaves at state's head, to be signed by
// the member of another slot at that head. Every such key is a genesis
// member, whose evidence the replica verified, or one a member entry of the
// verified chain names.
func (r *Replica) verifyHandoff(state *cdschain.State, h Handoff) error {
	if h.Giver < 0 || h.Giver >= len(state.Members) || h.Giver == r.slot() {
		return fmt.Errorf("the handoff names giver slot %d", h.Giver)
	}
	key, err := cdschain.ParseKey(state.Members[h.Giver])
	if err != nil {
		return err
	}
	if err := operatorauth.VerifyDetached([]*ecdsa.PublicKey{key}, handoffSigned(r.cfg.Cluster, state.Head, h.CAKey), h.Sig); err != nil {
		return fmt.Errorf("the handoff is not signed by the member of slot %d: %w", h.Giver, err)
	}
	return nil
}

// SignedResolution is a fork resolution a policy key signed (SignResolution).
type SignedResolution struct {
	Seq       uint64        `json:"seq"`
	Keep      cdschain.Hash `json:"keep"`
	Drop      cdschain.Hash `json:"drop"`
	PolicySig string        `json:"policy_sig"`
}

// resolutionSigned is what a policy key signs to settle a fork: domain ||
// 0x00 || u8(len(cluster)) || cluster || u64be(seq) || keep || drop.
func resolutionSigned(cluster string, seq uint64, keep, drop cdschain.Hash) []byte {
	b := append([]byte(resolveSigDomain), 0, byte(len(cluster)))
	b = append(b, cluster...)
	b = binary.BigEndian.AppendUint64(b, seq)
	b = append(b, keep[:]...)
	return append(b, drop[:]...)
}

// SignResolution signs the resolution of the fork at seq of cluster's chain
// with a policy key in force at seq-1.
func SignResolution(key *ecdsa.PrivateKey, cluster string, seq uint64, keep, drop cdschain.Hash) (string, error) {
	return operatorauth.SignDetached(key, resolutionSigned(cluster, seq, keep, drop))
}

// verifyResolution checks that a policy key in force at seq-1 of chain, which
// must hold that entry, signed res.
func verifyResolution(cluster string, chain []cdschain.Entry, res SignedResolution) error {
	if res.Seq == 0 || uint64(len(chain)) < res.Seq {
		return fmt.Errorf("%w: the resolution of seq %d needs the chain up to seq %d", ErrUnavailable, res.Seq, res.Seq-1)
	}
	before, err := cdschain.Verify(chain[:res.Seq])
	if err != nil {
		return err
	}
	if err := operatorauth.VerifyDetached(before.PolicyKeys, resolutionSigned(cluster, res.Seq, res.Keep, res.Drop), res.PolicySig); err != nil {
		return fmt.Errorf("%w: the resolution of seq %d is not signed by a policy key in force at seq %d: %w", ErrInvalid, res.Seq, res.Seq-1, err)
	}
	return nil
}

// forkIsLocked: the replica is halted on a fork at seq between keep and drop.
func (r *Replica) forkIsLocked(seq uint64, keep, drop cdschain.Hash) bool {
	f := r.fork
	return f != nil && f.Seq == seq && (f.Mine == keep && f.Theirs == drop || f.Mine == drop && f.Theirs == keep)
}

// mayHandLocked reports whether the CA key may leave for key at slot: the
// genesis names it there and no member entry renamed the slot, or a write
// this replica answered done holds the newest member entry, which names it.
func (r *Replica) mayHandLocked(slot int, key string) bool {
	seq, named, ok := memberEntry(r.chain, slot)
	if !ok {
		g, err := genesisOf(r.chain)
		return err == nil && g.Members[slot] == key
	}
	if named != key {
		return false
	}
	for _, d := range r.done {
		if d.Seq >= seq && r.holdsLocked(d) {
			return true
		}
	}
	return false
}

// memberEntry is the seq of the newest member entry of chain for slot and
// the key it names; false when none renamed the slot since the genesis.
func memberEntry(chain []cdschain.Entry, slot int) (uint64, string, bool) {
	for seq := len(chain) - 1; seq > 0; seq-- {
		b, err := chain[seq].Decode()
		if err != nil || b.Type != cdschain.TypeMember {
			continue
		}
		var m cdschain.Member
		if cdschain.DecodeStrict(b.Payload, &m) == nil && m.Slot == slot {
			return uint64(seq), m.Key, true
		}
	}
	return 0, "", false
}

func genesisOf(chain []cdschain.Entry) (cdschain.Genesis, error) {
	var g cdschain.Genesis
	b, err := chain[0].Decode()
	if err == nil {
		err = cdschain.DecodeStrict(b.Payload, &g)
	}
	return g, err
}

// checkNodePins holds every image of nodes entry b to a launch file that pins
// ta.chain to an entry this replica holds before b.
func (r *Replica) checkNodePins(b cdschain.Body) error {
	if r.cfg.LaunchChain == nil {
		return errors.New("this replica cannot read the chain pin of a node launch file")
	}
	var p cdschain.Nodes
	if err := cdschain.DecodeStrict(b.Payload, &p); err != nil {
		return err
	}
	values, err := refvalues.Parse([]byte(p.Nodes))
	if err != nil {
		return err
	}
	for _, image := range values.Images {
		pin, err := r.cfg.LaunchChain(image.LaunchFile)
		if err != nil {
			return fmt.Errorf("nodes: entry %q: %w", image.Name, err)
		}
		h, err := cdschain.ParsePin(pin)
		if err != nil {
			return fmt.Errorf("nodes: entry %q: ta.chain: %w", image.Name, err)
		}
		r.mu.Lock()
		held := h.Seq < b.Seq && r.holdsLocked(h)
		r.mu.Unlock()
		if !held {
			return fmt.Errorf("nodes: entry %q pins ta.chain %s, no entry of this chain", image.Name, pin)
		}
	}
	return nil
}
