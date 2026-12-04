package taha

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"log/slog"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// meshCAEvidenceDomain separates mesh CA evidence from the replica's other
// attested statements.
const meshCAEvidenceDomain = "c8s-mesh-ca/v1"

// CAEvidenceInterval is how often a replica attests its mesh CA key again, so
// a client sees evidence of the platform's current TCB.
const CAEvidenceInterval = 10 * time.Minute

// CAEvidence is a replica's TEE evidence that it holds the mesh CA key in
// force: the key a client finds in the genesis and that every leaf chains to.
// It is an identity statement, so a client needs no nonce; IssuedAt bounds
// how old the platform's TCB reading is.
type CAEvidence struct {
	Cluster string `json:"cluster"`
	// CAKey is the PEM public key the evidence binds.
	CAKey string `json:"ca_key"`
	// IssuedAt is the Unix time, in seconds, the report data names.
	IssuedAt int64 `json:"issued_at"`
	// Evidence is the platform-tagged evidence envelope Attest returned.
	Evidence []byte `json:"evidence"`
}

// MeshCAReportData is the report data of mesh CA evidence:
// SHA-384(domain || 0x00 || u8(len(cluster)) || cluster || SHA-256(CA SPKI
// DER) || u64be(issuedAt)).
func MeshCAReportData(cluster string, ca crypto.PublicKey, issuedAt int64) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(ca)
	if err != nil {
		return nil, err
	}
	c := sha256.Sum256(der)
	h := sha512.New384()
	h.Write([]byte(meshCAEvidenceDomain))
	h.Write([]byte{0, byte(len(cluster))})
	h.Write([]byte(cluster))
	h.Write(c[:])
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(issuedAt)))
	return h.Sum(nil), nil
}

// attestCA takes new mesh CA evidence when the replica holds none, the held
// evidence is CAEvidenceInterval old, or it binds another key.
func (r *Replica) attestCA(ctx context.Context) {
	if r.cfg.Attest == nil {
		return
	}
	ca := r.cfg.Mesh.Current().CA.Key.Public()
	pem, err := cdschain.PublicKeyPEM(ca)
	if err != nil {
		slog.Warn("Trust Authority replica cannot encode its mesh CA key", "error", err)
		return
	}
	now := time.Now()
	r.mu.Lock()
	held := r.caEvidence
	r.mu.Unlock()
	if held != nil && held.CAKey == pem && now.Sub(time.Unix(held.IssuedAt, 0)) < CAEvidenceInterval {
		return
	}
	data, err := MeshCAReportData(r.cfg.Cluster, ca, now.Unix())
	if err != nil {
		slog.Warn("Trust Authority replica cannot attest its mesh CA key", "error", err)
		return
	}
	evidence, err := r.cfg.Attest(ctx, data)
	if err != nil {
		slog.Warn("Trust Authority replica cannot attest its mesh CA key yet", "error", err)
		return
	}
	r.mu.Lock()
	r.caEvidence = &CAEvidence{Cluster: r.cfg.Cluster, CAKey: pem, IssuedAt: now.Unix(), Evidence: evidence}
	r.mu.Unlock()
}

// CAEvidence returns the replica's newest mesh CA evidence, nil before the
// first.
func (r *Replica) CAEvidence() *CAEvidence {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.caEvidence
}
