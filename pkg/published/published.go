// Package published reads what a router publishes for clients that verify its
// cluster by its policy pin: its Trust Authority's policy log and that Trust
// Authority's evidence over the mesh CA key (docs/ta-ha.md, "Public chain and
// mesh CA evidence"). A client verifies the log with cdschain.Verifier, and
// the evidence with its own attestation verifier against AcceptedImages and
// ReportData.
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
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/refvalues"
	"github.com/confidential-dot-ai/attestation-go/remote"
	"github.com/confidential-dot-ai/attestation-go/runtimemeasure"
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

// Check holds e to the verified log l: its cluster and genesis, a head the
// log holds, exactly one CA certificate, of the genesis CA key, and an issue
// time at most MaxAge before now. It returns the CA certificate and the
// report data the evidence must bind.
func (e CAEvidence) Check(l *cdschain.Log, now time.Time) (*x509.Certificate, []byte, error) {
	switch {
	case e.Cluster != l.Cluster:
		return nil, nil, fmt.Errorf("the Trust Authority's evidence is of cluster %q, the log of %q", e.Cluster, l.Cluster)
	case !l.Holds(cdschain.Ref{Seq: 0, Hash: e.Genesis}):
		return nil, nil, fmt.Errorf("the Trust Authority's evidence names genesis %s, not the log's", e.Genesis)
	case !l.Holds(cdschain.Ref{Seq: e.Head.Seq, Hash: e.Head.Hash}):
		return nil, nil, fmt.Errorf("the log does not hold the head %d (%s) the Trust Authority attested", e.Head.Seq, e.Head.Hash)
	}
	certs, err := certutil.ParsePEMCertificates([]byte(e.CACert))
	if err != nil {
		return nil, nil, fmt.Errorf("the Trust Authority's CA certificate: %w", err)
	}
	if len(certs) != 1 {
		return nil, nil, fmt.Errorf("the Trust Authority's evidence must carry exactly one CA certificate, it carries %d", len(certs))
	}
	key, ok := certs[0].PublicKey.(*ecdsa.PublicKey)
	if !ok || !certs[0].IsCA || !key.Equal(l.CAKey) {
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

// AcceptedImages returns the pins of the accepted Trust Authority builds that
// run an image of images: the launch digest, and on TDX RTMR[1] and RTMR[2],
// are equal, and so is the launch file where images pins one. The evidence
// must verify against one of them.
func AcceptedImages(accepted []cdschain.Build, images refvalues.ReferenceValues) []remote.ImagePin {
	builds := cdschain.BuildPins(accepted)
	if builds.Family != images.Family {
		return nil
	}
	var pins []remote.ImagePin
	for _, b := range builds.Images {
		for _, image := range images.Images {
			if sameImage(b, image) && sameLaunch(builds.Family, b, image) {
				pins = append(pins, b)
				break
			}
		}
	}
	return pins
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
