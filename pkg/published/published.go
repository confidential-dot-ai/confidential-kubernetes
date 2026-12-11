// Package published reads and checks what a router publishes for clients that
// verify its cluster with no file from the operator: its Trust Authority's
// chain and that Trust Authority's evidence over the mesh CA key
// (docs/ta-ha.md, "Public chain and mesh CA evidence"). A client verifies the
// evidence with its own attestation verifier against AcceptedImages and
// ReportData, then holds the router to the chain's documents.
package published

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/refvalues"
	"github.com/confidential-dot-ai/attestation-go/remote"
	"github.com/confidential-dot-ai/attestation-go/runtimemeasure"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/certutil"
)

// The router's paths.
const (
	LogPath        = "/.well-known/c8s/log"
	CAEvidencePath = "/.well-known/c8s/ca-evidence"
)

const (
	// RenewInterval is how often a replica attests its mesh CA key again.
	RenewInterval = 10 * time.Minute
	// MaxAge is the oldest evidence a client accepts, and ClockAllowance how
	// far ahead of its clock.
	MaxAge         = 30 * time.Minute
	ClockAllowance = 5 * time.Minute
	// maxPages bounds the pages a client reads; a page holds at most 32 entries.
	maxPages = 4096
)

// evidenceDomain separates mesh CA evidence from a replica's other attested
// statements.
const evidenceDomain = "c8s-mesh-ca/v1"

// CAEvidence is a replica's TEE evidence that it holds the mesh CA key in
// force. It is an identity statement, so it needs no nonce; IssuedAt bounds
// how old the platform's TCB reading is.
type CAEvidence struct {
	Cluster string `json:"cluster"`
	// CACert is the mesh CA certificate in force, whose key the evidence
	// binds; a client pins it as the CA the router's leaf chains to.
	CACert string `json:"ca_cert"`
	// Genesis and Head name the chain the replica held when it attested:
	// a client holds the chain it reads to them, so a router cannot serve
	// another chain naming the same CA key.
	Genesis cdschain.Hash `json:"genesis"`
	Head    HeadRef       `json:"head"`
	// IssuedAt is the Unix time, in seconds, the report data names.
	IssuedAt int64 `json:"issued_at"`
	// Evidence is the platform-tagged evidence envelope the attestation API
	// returned.
	Evidence []byte `json:"evidence"`
}

// HeadRef names one entry of a chain.
type HeadRef struct {
	Seq  uint64        `json:"seq"`
	Hash cdschain.Hash `json:"hash"`
}

// String formats h as "<seq>:<hash-hex>".
func (h HeadRef) String() string {
	return strconv.FormatUint(h.Seq, 10) + ":" + h.Hash.String()
}

// ParseHeadRef parses "<seq>:<hash-hex>" into a HeadRef.
func ParseHeadRef(s string) (HeadRef, error) {
	head, err := cdschain.ParsePin(s)
	if err != nil {
		return HeadRef{}, err
	}
	return HeadRef{Seq: head.Seq, Hash: head.Hash}, nil
}

// ClusterPin identifies one cluster by its name and the SHA-256 hash of its
// chain's genesis entry, formatted as "<cluster>:<genesis-hash-hex>".
type ClusterPin struct {
	Cluster string
	Genesis cdschain.Hash
}

// String formats p as "<cluster>:<genesis-hash-hex>".
func (p ClusterPin) String() string {
	return p.Cluster + ":" + p.Genesis.String()
}

// ParseClusterPin parses "<cluster>:<genesis-hash-hex>".
func ParseClusterPin(s string) (ClusterPin, error) {
	cluster, hash, ok := strings.Cut(s, ":")
	if !ok || cluster == "" {
		return ClusterPin{}, fmt.Errorf("%q is not <cluster>:<genesis-hash>", s)
	}
	h, err := cdschain.ParseHash(hash)
	if err != nil {
		return ClusterPin{}, fmt.Errorf("genesis hash in %q: %w", s, err)
	}
	return ClusterPin{Cluster: cluster, Genesis: h}, nil
}

// ReportData is the report data of mesh CA evidence:
// SHA-384(domain || 0x00 || u8(len(cluster)) || cluster || SHA-256(CA SPKI
// DER) || genesis || u64be(head seq) || head hash || u64be(issuedAt)).
func ReportData(cluster string, ca crypto.PublicKey, genesis cdschain.Hash, head HeadRef, issuedAt int64) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(ca)
	if err != nil {
		return nil, err
	}
	c := sha256.Sum256(der)
	h := sha512.New384()
	h.Write([]byte(evidenceDomain))
	h.Write([]byte{0, byte(len(cluster))})
	h.Write([]byte(cluster))
	h.Write(c[:])
	h.Write(genesis[:])
	h.Write(binary.BigEndian.AppendUint64(nil, head.Seq))
	h.Write(head.Hash[:])
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(issuedAt)))
	return h.Sum(nil), nil
}

// Getter reads a URL's body from any peer; callers check what it returns.
type Getter func(ctx context.Context, url string) ([]byte, error)

// Chain is a chain read and verified from its genesis.
type Chain struct {
	State *cdschain.State
	// Hashes is the hash of every entry, by seq.
	Hashes []cdschain.Hash
	// Policies is the digest of every allowlist a node of the cluster may
	// have applied, as sha256:<hex>: the Trust Authority's seed and every
	// allowlist of the chain.
	Policies []string
	// Allowlist is the allowlist the cluster serves now: the newest policy
	// entry's, or the seed before the first.
	Allowlist []byte
	genesis   cdschain.Entry
}

// SignedBy requires the chain's genesis to be signed by one of keys. A genesis
// may name any keys, but only their holder can sign one, so this is what ties
// the chain to an operator.
func (c *Chain) SignedBy(keys []*ecdsa.PublicKey) error {
	if err := c.genesis.VerifySignature(keys); err != nil {
		return fmt.Errorf("the chain's genesis is signed by none of the operator keys you trust: %w", err)
	}
	return nil
}

// Pin returns the chain's cluster identity pin (<cluster>:<genesis-hash>).
func (c *Chain) Pin() ClusterPin {
	return ClusterPin{Cluster: c.State.Cluster, Genesis: c.State.Genesis}
}

// MatchesPin requires the chain's cluster name and genesis entry hash to equal
// pin. Because the genesis hash commits to the genesis body (cluster, CA key,
// operator keys and initial accepted builds), matching it binds the chain to
// one cluster without needing the operator's public keys out of band.
func (c *Chain) MatchesPin(pin ClusterPin) error {
	if c.State == nil {
		return errors.New("the chain has no genesis state")
	}
	if c.State.Cluster != pin.Cluster {
		return fmt.Errorf("the chain is for cluster %q, want %q", c.State.Cluster, pin.Cluster)
	}
	if c.State.Genesis != pin.Genesis {
		return fmt.Errorf("the chain's genesis is %s, want %s", c.State.Genesis, pin.Genesis)
	}
	return nil
}

// CheckFloor requires the attested evidence head to be at or past floor.Seq
// and the verified chain to hold floor.Hash at floor.Seq. This prevents
// rollback to an older head or a fork that drops the floor entry.
func (c *Chain) CheckFloor(head HeadRef, floor HeadRef) error {
	if head.Seq < floor.Seq {
		return fmt.Errorf("the Trust Authority's attested head %s is older than floor %s", head, floor)
	}
	if floor.Seq >= uint64(len(c.Hashes)) {
		return fmt.Errorf("the chain length %d does not reach floor %s", len(c.Hashes), floor)
	}
	if c.Hashes[floor.Seq] != floor.Hash {
		return fmt.Errorf("the chain holds %s at seq %d, want floor %s", c.Hashes[floor.Seq], floor.Seq, floor.Hash)
	}
	return nil
}

// ReadChain reads the chain at base page by page from its genesis and
// verifies it under the rules replicas hold it to.
func ReadChain(ctx context.Context, get Getter, base string) (*Chain, error) {
	c := &Chain{}
	if err := c.Extend(ctx, get, base); err != nil {
		return nil, err
	}
	return c, nil
}

// Extend reads the entries after c's head at base and applies them under the
// same rules. An entry that does not extend c's head, as on a fork, fails, and
// a failure leaves c as it was.
func (c *Chain) Extend(ctx context.Context, get Getter, base string) error {
	state, hashes, genesis := c.State, slices.Clone(c.Hashes), c.genesis
	var policies []string
	if len(c.Policies) > 0 {
		policies = slices.Clone(c.Policies[1:])
	}
	for range maxPages {
		next := uint64(0)
		if state != nil {
			next = state.Head.Seq + 1
		}
		data, err := get(ctx, base+LogPath+"?from="+strconv.FormatUint(next, 10))
		if err != nil {
			return err
		}
		var page struct {
			Entries []cdschain.Entry `json:"entries"`
			Head    cdschain.Head    `json:"head"`
		}
		if err := cdschain.DecodeStrict(data, &page); err != nil {
			return fmt.Errorf("a log page: %w", err)
		}
		if len(page.Entries) == 0 {
			if state == nil {
				return errors.New("the router publishes an empty chain")
			}
			seed, err := seedAllowlist(state)
			if err != nil {
				return err
			}
			current := state.Policy
			if current == nil {
				current = seed
			}
			*c = Chain{State: state, Hashes: hashes, Allowlist: current, Policies: append([]string{PolicyDigest(seed)}, policies...), genesis: genesis}
			return nil
		}
		for _, entry := range page.Entries {
			if state == nil {
				state, err = cdschain.VerifyGenesis(entry)
				genesis = entry
			} else {
				state, err = state.Apply(entry)
			}
			if err != nil {
				return fmt.Errorf("the published chain: %w", err)
			}
			hashes = append(hashes, entry.Hash())
			if state.Policy != nil && state.PolicySeq == state.Head.Seq {
				policies = append(policies, PolicyDigest(state.Policy))
			}
		}
	}
	return fmt.Errorf("the chain runs past %d pages", maxPages)
}

// ReadCAEvidence reads the Trust Authority's mesh CA evidence at base.
func ReadCAEvidence(ctx context.Context, get Getter, base string) (CAEvidence, error) {
	var e CAEvidence
	data, err := get(ctx, base+CAEvidencePath)
	if err == nil {
		err = cdschain.DecodeStrict(data, &e)
	}
	return e, err
}

// Check holds e to chain: its cluster and genesis, a head the chain holds,
// exactly one CA certificate, of the genesis CA key, and an issue time at
// most MaxAge before now. It returns the CA certificate and the report data
// the evidence must bind.
func (e CAEvidence) Check(chain *Chain, now time.Time) (*x509.Certificate, []byte, error) {
	state := chain.State
	switch {
	case e.Cluster != state.Cluster:
		return nil, nil, fmt.Errorf("the Trust Authority's evidence is of cluster %q, the chain of %q", e.Cluster, state.Cluster)
	case e.Genesis != state.Genesis:
		return nil, nil, fmt.Errorf("the Trust Authority's evidence names genesis %s, the chain's is %s", e.Genesis, state.Genesis)
	case e.Head.Seq >= uint64(len(chain.Hashes)) || chain.Hashes[e.Head.Seq] != e.Head.Hash:
		return nil, nil, fmt.Errorf("the chain does not hold the head %d (%s) the Trust Authority attested", e.Head.Seq, e.Head.Hash)
	}
	certs, err := certutil.ParsePEMCertificates([]byte(e.CACert))
	if err != nil {
		return nil, nil, fmt.Errorf("the Trust Authority's CA certificate: %w", err)
	}
	if len(certs) != 1 {
		return nil, nil, fmt.Errorf("the Trust Authority's evidence must carry exactly one CA certificate, it carries %d", len(certs))
	}
	key, ok := certs[0].PublicKey.(*ecdsa.PublicKey)
	if !ok || !certs[0].IsCA || !key.Equal(state.CAKey) {
		return nil, nil, errors.New("the Trust Authority's evidence carries a CA certificate of another key than the genesis names")
	}
	switch age := now.Sub(time.Unix(e.IssuedAt, 0)); {
	case age > MaxAge:
		return nil, nil, fmt.Errorf("the Trust Authority's evidence was taken %s ago, more than %s", age.Round(time.Second), MaxAge)
	case age < -ClockAllowance:
		return nil, nil, fmt.Errorf("the Trust Authority's evidence is dated %s ahead of this clock", (-age).Round(time.Second))
	}
	reportData, err := ReportData(e.Cluster, key, e.Genesis, e.Head, e.IssuedAt)
	return certs[0], reportData, err
}

// AcceptedImages returns the pins of the chain's accepted Trust Authority
// builds that run an image of images: the launch digest, and on TDX RTMR[1]
// and RTMR[2], are equal, and so is the launch file where images pins one. The
// evidence must verify against one of them.
func AcceptedImages(state *cdschain.State, images refvalues.ReferenceValues) []remote.ImagePin {
	builds := state.Pins()
	if builds.Family != images.Family {
		return nil
	}
	var accepted []remote.ImagePin
	for _, b := range builds.Images {
		for _, image := range images.Images {
			if sameImage(b, image) && sameLaunch(builds.Family, b, image) {
				accepted = append(accepted, b)
				break
			}
		}
	}
	return accepted
}

func sameImage(a, b remote.ImagePin) bool {
	if string(a.Digest) != string(b.Digest) {
		return false
	}
	for _, i := range []int{1, 2} {
		if string(a.Registers[i]) != string(b.Registers[i]) {
			return false
		}
	}
	return true
}

// sameLaunch reports whether build binds the launch file image pins, if any.
func sameLaunch(family teetypes.Family, build, image remote.ImagePin) bool {
	switch {
	case image.LaunchFile != nil:
		return bytes.Equal(build.LaunchFile, image.LaunchFile)
	case image.LaunchFileDigest != nil:
		digest, err := runtimemeasure.LaunchFileDigest(family, build.LaunchFile)
		return err == nil && bytes.Equal(digest, image.LaunchFileDigest)
	}
	return true
}

// seedAllowlist is the allowlist a replica serves before the chain's first
// policy entry: the workloads of the accepted build's launch file.
func seedAllowlist(state *cdschain.State) ([]byte, error) {
	for _, image := range state.Pins().Images {
		var launch struct {
			Workloads string `yaml:"workloads"`
		}
		if image.LaunchFile == nil || yaml.Unmarshal(image.LaunchFile, &launch) != nil {
			continue
		}
		workloads, err := allowlist.ParseJSON([]byte(launch.Workloads))
		if err != nil {
			return nil, fmt.Errorf("the Trust Authority's seed allowlist: %w", err)
		}
		canonical, err := workloads.Canonical()
		if err != nil {
			return nil, fmt.Errorf("the Trust Authority's seed allowlist: %w", err)
		}
		return canonical, nil
	}
	return nil, errors.New("no accepted Trust Authority build names its launch file")
}

// PolicyDigest is an allowlist document's digest, as sha256:<hex>.
func PolicyDigest(doc []byte) string {
	sum := sha256.Sum256(doc)
	return "sha256:" + hex.EncodeToString(sum[:])
}
