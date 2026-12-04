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
	// MaxAge is the oldest evidence a client accepts; cdschain.ClockAllowance
	// bounds how far ahead of its clock.
	MaxAge = 30 * time.Minute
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

// ErrPolicyKeys is the error of ReadChain for a chain whose genesis names
// policy keys: a client verifies such a chain from its policy pin, with
// cdschain.Verifier.
var ErrPolicyKeys = errors.New("the chain's genesis names policy keys")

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
	pages := &chainPages{state: c.State, hashes: slices.Clone(c.Hashes), genesis: c.genesis}
	if len(c.Policies) > 0 {
		pages.policies = slices.Clone(c.Policies[1:])
	}
	if err := ReadLog(ctx, get, base, pages, maxPages); err != nil {
		return err
	}
	state := pages.state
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
	*c = Chain{State: state, Hashes: pages.hashes, Allowlist: current, Policies: append([]string{PolicyDigest(seed)}, pages.policies...), genesis: pages.genesis}
	return nil
}

// chainPages folds log pages into a chain's state under the rules replicas
// hold it to, recording what Chain keeps of each entry.
type chainPages struct {
	state    *cdschain.State
	hashes   []cdschain.Hash
	policies []string
	genesis  cdschain.Entry
}

func (p *chainPages) Next() uint64 { return uint64(len(p.hashes)) }

func (p *chainPages) AddPage(data []byte) error {
	page, err := cdschain.ParsePage(data)
	if err != nil {
		return err
	}
	for _, entry := range page.Entries {
		if p.state == nil {
			p.state, err = cdschain.VerifyGenesis(entry)
			p.genesis = entry
			if err == nil && p.state.PolicyKeys != nil {
				return ErrPolicyKeys
			}
		} else {
			p.state, err = p.state.Apply(entry)
		}
		if err != nil {
			return fmt.Errorf("the published chain: %w", err)
		}
		p.hashes = append(p.hashes, entry.Hash())
		if p.state.Policy != nil && p.state.PolicySeq == p.state.Head.Seq {
			p.policies = append(p.policies, PolicyDigest(p.state.Policy))
		}
	}
	if p.state != nil && page.Cluster != p.state.Cluster {
		return fmt.Errorf("a log page of cluster %q, the chain's is %q", page.Cluster, p.state.Cluster)
	}
	return nil
}

// Pages takes a log one page at a time. *cdschain.Verifier is one.
type Pages interface {
	// Next is the seq the next page starts at.
	Next() uint64
	// AddPage takes the page from Next on.
	AddPage(data []byte) error
}

// PageLimitError is the error of ReadLog for a log longer than its page limit.
type PageLimitError struct{ Pages int }

func (e *PageLimitError) Error() string {
	return fmt.Sprintf("the log runs past %d pages", e.Pages)
}

// ReadLog reads the log at base into pages, from pages.Next() up to a page
// that adds no entry, and at most maxPages pages.
func ReadLog(ctx context.Context, get Getter, base string, pages Pages, maxPages int) error {
	for range maxPages {
		from := pages.Next()
		data, err := get(ctx, base+LogPath+"?from="+strconv.FormatUint(from, 10))
		if err != nil {
			return err
		}
		if err := pages.AddPage(data); err != nil {
			return err
		}
		if pages.Next() == from {
			return nil
		}
	}
	return &PageLimitError{Pages: maxPages}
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
	case age < -cdschain.ClockAllowance:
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
