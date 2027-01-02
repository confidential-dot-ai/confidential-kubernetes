// Package transcript computes the attest v2 session transcripts, the TA evidence
// transcript and the TA founding and handoff proof transcripts that TEE report data
// binds, as the "Session and TA bindings" and "Founding and handoff proofs" sections
// of github.com/confidential-dot-ai/attestation-spec define them.
package transcript

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"math"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

const (
	lbDomain               = "c8s/attest/v2/lb"
	pqDomain               = "c8s/attest/v2/pq"
	pqRouterKeyCommitLabel = "c8s/router-key-commit/v1"
	routerKeyProofLabel    = "c8s/router-key-proof/v1"
	taEvidenceDomain       = "c8s-ta-evidence/v2"

	taEvidenceMaxAgeSeconds   = 1800
	taEvidenceMaxAheadSeconds = 300

	nonceBytes      = 32
	xwingEKBytes    = 1216
	xwingCTBytes    = 1120
	sessionIDBytes  = 16
	callerDataBytes = 64
)

// Head is a chain head.
type Head struct {
	Seq  uint64
	Hash [sha256.Size]byte
}

// MeshCerts holds the SHA-256 of the router's mesh leaf certificate DER and of
// the mesh CA certificate DER that issued it.
type MeshCerts struct {
	LeafCertSHA256 [sha256.Size]byte
	CACertSHA256   [sha256.Size]byte
}

// LBSession is what an lb-mode attestation binds.
type LBSession struct {
	FrontDoorMode     types.FrontDoorMode
	Nonce             [nonceBytes]byte
	ServingLeafSHA256 [sha256.Size]byte
	MeshCerts         MeshCerts
	HeadHash          [sha256.Size]byte
}

// PQSession is what a pq-mode attestation binds. RequestedRouterKey is nil
// when the client did not ask for the router key.
type PQSession struct {
	FrontDoorMode      types.FrontDoorMode
	Nonce              [nonceBytes]byte
	XWingEK            [xwingEKBytes]byte
	XWingCT            [xwingCTBytes]byte
	SessionID          [sessionIDBytes]byte
	MeshCerts          MeshCerts
	HeadHash           [sha256.Size]byte
	RequestedRouterKey *RouterKey
}

// RouterKey is a router X-Wing encapsulation key and its key ID.
type RouterKey struct {
	KeyID   string
	XWingEK [xwingEKBytes]byte
}

// TAClaims is what TA evidence binds. IssuedAt is in Unix seconds.
type TAClaims struct {
	ClusterID        string
	MeshCASPKISHA256 [sha256.Size]byte
	Genesis          [sha256.Size]byte
	Head             Head
	IssuedAt         uint64
}

// LB is the lb-mode session transcript.
func LB(s LBSession) [sha512.Size384]byte {
	return sha512.Sum384(lbPreimage(s))
}

// PQ is the pq-mode session transcript.
func PQ(s PQSession) [sha512.Size384]byte {
	return sha512.Sum384(pqPreimage(s))
}

// RouterKeyProofMessage is the message the router mesh leaf signs to bind
// the router key to that leaf.
func RouterKeyProofMessage(k RouterKey, meshLeafCertSHA256 [sha256.Size]byte) []byte {
	m := appendLengthPrefixed(nil, []byte(routerKeyProofLabel))
	m = appendLengthPrefixed(m, []byte(k.KeyID))
	m = appendLengthPrefixed(m, k.XWingEK[:])
	return appendLengthPrefixed(m, meshLeafCertSHA256[:])
}

// TAEvidence is the TA evidence transcript.
func TAEvidence(c TAClaims) [sha512.Size384]byte {
	return sha512.Sum384(taEvidencePreimage(c))
}

// CallerData is the TDX REPORT_DATA or SNP caller data that binds transcript
// t: t followed by zero bytes.
func CallerData(t [sha512.Size384]byte) [callerDataBytes]byte {
	var data [callerDataBytes]byte
	copy(data[:], t[:])
	return data
}

// TAFresh reports whether TA evidence with claims c is fresh at evalTime, in
// Unix seconds.
func TAFresh(evalTime int64, c TAClaims) bool {
	if evalTime < 0 || c.IssuedAt > math.MaxInt64 {
		return false
	}
	// INVARIANT: both times are in [0, MaxInt64], so the subtraction cannot overflow.
	issuedAgo := evalTime - int64(c.IssuedAt)
	return issuedAgo <= taEvidenceMaxAgeSeconds && issuedAgo >= -taEvidenceMaxAheadSeconds
}

func lbPreimage(s LBSession) []byte {
	p := appendLengthPrefixed(nil, []byte(lbDomain))
	p = appendLengthPrefixed(p, []byte(s.FrontDoorMode))
	p = appendLengthPrefixed(p, s.Nonce[:])
	p = appendLengthPrefixed(p, s.ServingLeafSHA256[:])
	return appendMeshCertsAndHeadHash(p, s.MeshCerts, s.HeadHash)
}

func pqPreimage(s PQSession) []byte {
	p := appendLengthPrefixed(nil, []byte(pqDomain))
	p = appendLengthPrefixed(p, []byte(s.FrontDoorMode))
	p = appendLengthPrefixed(p, s.Nonce[:])
	p = appendLengthPrefixed(p, s.XWingEK[:])
	p = appendLengthPrefixed(p, s.XWingCT[:])
	p = appendLengthPrefixed(p, s.SessionID[:])
	p = appendMeshCertsAndHeadHash(p, s.MeshCerts, s.HeadHash)
	if s.RequestedRouterKey != nil {
		p = appendRouterKeyCommit(p, *s.RequestedRouterKey)
	}
	return p
}

func appendMeshCertsAndHeadHash(p []byte, m MeshCerts, headHash [sha256.Size]byte) []byte {
	p = appendLengthPrefixed(p, m.LeafCertSHA256[:])
	p = appendLengthPrefixed(p, m.CACertSHA256[:])
	return appendLengthPrefixed(p, headHash[:])
}

func appendRouterKeyCommit(p []byte, k RouterKey) []byte {
	p = appendLengthPrefixed(p, []byte(pqRouterKeyCommitLabel))
	p = appendLengthPrefixed(p, []byte(k.KeyID))
	return appendLengthPrefixed(p, k.XWingEK[:])
}

func taEvidencePreimage(c TAClaims) []byte {
	p := append([]byte(taEvidenceDomain), 0x00)
	p = appendLengthPrefixed(p, []byte(c.ClusterID))
	p = appendLengthPrefixed(p, c.MeshCASPKISHA256[:])
	p = appendLengthPrefixed(p, c.Genesis[:])
	p = appendHead(p, c.Head)
	return binary.BigEndian.AppendUint64(p, c.IssuedAt)
}

// appendLengthPrefixed appends field to dst, preceded by its length as a 4-byte
// big-endian integer. dst must not share memory with field.
func appendLengthPrefixed(dst, field []byte) []byte {
	if uint64(len(field)) > math.MaxUint32 {
		panic("transcript: field exceeds the 4-byte length prefix")
	}
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(field)))
	return append(dst, field...)
}
