package types

import "encoding/json"

// Browser-facing attestation + over-encryption wire types for the c8s-verify
// protocol served by the router. These mirror c8s-verify-js/PROTOCOL.md
// and are consumed by the JavaScript client (c8s-verify-js) and any other
// out-of-cluster verifier. All key-exchange byte fields are base64url
// (unpadded); the evidence sub-fields follow the platform's attestation-rs
// evidence shape (SnpEvidence uses standard base64; see PROTOCOL.md for the
// per-platform encodings).

// AttestPQRequest is the body of POST /.well-known/c8s/attest-pq: the client's
// fresh challenge and its X-Wing encapsulation key. The server encapsulates to
// the key, so the hardware report can commit both sides of the key exchange.
type AttestPQRequest struct {
	Nonce   string `json:"nonce"`    // base64url, 32 bytes
	XWingEK string `json:"xwing_ek"` // base64url, 1216 bytes
	// FollowDigests asks for a following session, whose requests may name
	// the route and router digests they hold to. The server refuses any
	// value but true or false, null included.
	FollowDigests bool `json:"follow_digests,omitempty"`
	// RouterKey asks for the replica's router key in the bundle, under the
	// same rules as FollowDigests. The transcript then commits the key
	// (overenc.RouterKeyTranscriptHash).
	RouterKey bool `json:"router_key,omitempty"`
}

// RouterKey is the replica's router key as an attest-pq bundle carries it,
// each member unpadded base64url. Proof is the mesh leaf's signature over
// overenc.RouterKeyStatement of the handshake's transcript, made and encoded
// as MeshIdentityProof.Signature.
type RouterKey struct {
	KeyID   string `json:"key_id"`   // 16 bytes
	XWingEK string `json:"xwing_ek"` // 1216 bytes
	Proof   string `json:"proof"`
}

const (
	// ProtocolVersion is the attest-pq identity-transcript domain: the exact
	// string overenc.IdentityTranscriptHash frames into report_data. Clients
	// check the per-endpoint binding identifier below, not this domain.
	ProtocolVersion = "c8s-verify/v1"

	// BindingAttestPQ / BindingAttestLB are the response binding identifiers
	// carried in AttestationBundle.Version by the two explicit attestation
	// endpoints. A client requires the identifier selected by its endpoint
	// mode and rejects any other — there is no negotiation, alias, or
	// fallback. BindingAttestLB is also the attest-lb transcript domain.
	BindingAttestPQ = "c8s/attest-pq/v1"
	BindingAttestLB = "c8s/attest-lb/v1"

	// MeshIdentityProofECDSASHA384 is the proof-of-possession algorithm.
	MeshIdentityProofECDSASHA384 = "ecdsa-sha384"
)

// MeshIdentityProof authenticates the PQ session transcript with the private
// key corresponding to the mesh leaf in AttestationBundle.TACertPEM. Hashes
// are unpadded base64url SHA-256; Signature is unpadded base64url ASN.1 DER
// ECDSA (minimal DER, as emitted by ecdsa.SignASN1 — the JS verifier rejects
// redundant integer padding).
type MeshIdentityProof struct {
	Algorithm    string `json:"algorithm"`      // MeshIdentityProofECDSASHA384
	LeafSHA256   string `json:"leaf_sha256"`    // base64url; exact leaf DER committed by report_data
	MeshCASHA256 string `json:"mesh_ca_sha256"` // base64url; issuing CA DER committed by report_data
	Signature    string `json:"signature"`      // base64url ASN.1 DER ECDSA signature
}

// FrontDoorMode names the credential model terminating public TLS in front of
// an attestation endpoint: ta (TEE-held mesh-issued serving key), acme
// (TEE-held in-guest ACME serving key), or webpki (host-visible Secret).
// attest-lb's transport binding rests on the serving key being TEE-held, so
// it is served only in the ta and acme shapes.
type FrontDoorMode string

const (
	FrontDoorModeTA     FrontDoorMode = "ta"
	FrontDoorModeWebPKI FrontDoorMode = "webpki"
	FrontDoorModeACME   FrontDoorMode = "acme"
)

// AttestationBundle is the response body of the two explicit attestation
// endpoints, POST /.well-known/c8s/attest-pq and
// GET /.well-known/c8s/attest-lb?nonce=<b64url>. attest-pq binds report_data
// to the complete X-Wing key exchange, the session id, and the mesh identity
// (overenc.IdentityTranscriptHash), and the router key when asked
// (overenc.RouterKeyTranscriptHash); attest-lb binds it to the exact outer
// serving leaf plus the mesh identity (overenc.LBTranscriptHash) for native
// clients that ride ordinary nginx TLS. Version carries the endpoint's
// binding identifier (BindingAttestPQ / BindingAttestLB); a client requires
// the one its endpoint mode selects.
type AttestationBundle struct {
	Version    string          `json:"version"`     // BindingAttestPQ | BindingAttestLB
	Platform   string          `json:"platform"`    // "snp" | "az-snp" | "az-tdx" | "tdx"
	Generation string          `json:"generation"`  // AMD gen for "snp": milan|genoa|turin; empty otherwise
	Nonce      string          `json:"nonce"`       // echoed client nonce (b64url)
	Evidence   json.RawMessage `json:"evidence"`    // platform-shaped attestation-rs evidence
	TACertPEM  string          `json:"ta_cert_pem"` // exact mesh leaf + issuing CA committed by report_data
	// FrontDoorMode is the credential model terminating public TLS in front
	// of the responder, committed by the endpoint's report_data transcript.
	FrontDoorMode FrontDoorMode `json:"front_door_mode"`
	// XWingEK (attest-pq only) echoes the client's encapsulation key, so a
	// saved bundle stays verifiable offline. A live client MUST compare it to
	// the key it sent, exactly like the nonce echo.
	XWingEK string `json:"xwing_ek,omitempty"`
	// XWingCT (attest-pq only) is the server's X-Wing ciphertext, committed by
	// report_data alongside the encapsulation key.
	XWingCT string `json:"xwing_ct,omitempty"`
	// SessionID (attest-pq only) is the 16-byte session identifier, committed
	// by report_data and framed into every tunnel record's AAD; attest-lb
	// creates no session.
	SessionID string `json:"session_id,omitempty"`
	// IdentityProof proves possession of the mesh leaf committed by
	// report_data, over the endpoint's transcript.
	IdentityProof *MeshIdentityProof `json:"identity_proof,omitempty"`
	// ServingLeafSHA256 (attest-lb only) is the unpadded base64url SHA-256 of
	// the serving-leaf DER the sidecar committed into report_data.
	// Informational: the client MUST recompute this hash from the leaf it
	// observed on its own TLS connection and verify the transcript with that
	// value — trusting the served field would let a relay substitute the leaf.
	ServingLeafSHA256 string `json:"serving_leaf_sha256,omitempty"`
	// MeasuredPolicies (TDX node) lists the allowlist policies the router's
	// node extended into RTMR[3] after the operator-key seed, in extend order,
	// read after the evidence was produced: a verifier replays a prefix of it
	// against the quote's RTMR[3]. Not part of any transcript; the replay
	// authenticates it.
	MeasuredPolicies []string `json:"measured_policies,omitempty"`
	// RouteDigest is the lowercase hex route digest both transcripts bind;
	// both attested handshakes set it. Recomputing the transcript with it
	// proves only which manifest the router applied: to require one, a client
	// pins the digest or verifies the operator-signed published manifest.
	RouteDigest string `json:"route_digest,omitempty"`
	// SessionIdleTTL and SessionMaxAge (attest-pq only) are the service's
	// session idle TTL and maximum age from the handshake, in whole seconds,
	// rounded down. Not part of any transcript: a holder that received the
	// session later discards it at most SessionMaxAge after it received it.
	SessionIdleTTL uint64 `json:"session_idle_ttl,omitempty"`
	SessionMaxAge  uint64 `json:"session_max_age,omitempty"`
	// FollowDigests (attest-pq only) is true for a following session and
	// absent for a strict one. Not part of any transcript: the request
	// secret's derivation binds the kind.
	FollowDigests bool `json:"follow_digests,omitempty"`
	// RouterKey (attest-pq only) is present exactly when the request asked
	// for it. Not part of any transcript: Proof binds it to this one.
	RouterKey *RouterKey `json:"router_key,omitempty"`
}

// HeaderField is one HTTP header field in a tunnel envelope, on the wire a
// two-element CBOR array [name, value]. A pair list preserves duplicate fields
// (Set-Cookie) and field order, which a header map cannot. CBOR only — the
// envelope never rides as JSON.
type HeaderField struct {
	_     struct{} `cbor:",toarray"`
	Name  string
	Value string
}

// TunnelRequest is the plaintext application request carried inside an
// over-encrypted record sent to POST /.well-known/c8s/tunnel. The whole request
// — method, path, headers, and body — is sealed, so a TLS-terminating proxy in
// front of the LB sees only ciphertext. The sidecar decrypts it and forwards the
// reconstructed request as plaintext to the backend (the cluster armTLS mesh wraps
// that hop).
type TunnelRequest struct {
	Method  string        `cbor:"method"`
	Path    string        `cbor:"path"`
	Headers []HeaderField `cbor:"headers,omitempty"`
	Body    []byte        `cbor:"body,omitempty"` // raw body, CBOR byte string
	// ExpectRoute lists the route digests (32 bytes each) a request of a
	// following session may be routed under, in place of the one the session
	// bound at the handshake. The server refuses a strict session's request
	// that names any.
	ExpectRoute [][]byte `cbor:"expect_route,omitempty"`
	// ExpectRouter lists the router digests a request of a following session
	// may be routed under, in place of the bound one; an empty entry names the
	// empty digest. The server refuses a strict session's request that names
	// any.
	ExpectRouter [][]byte `cbor:"expect_router,omitempty"`
}

// TunnelResponseHead is the head of a backend response: the first sealed
// frame of a tunnel response. The body streams in the frames after it.
type TunnelResponseHead struct {
	Status  int           `cbor:"status"`
	Headers []HeaderField `cbor:"headers,omitempty"`
}

// TunnelRefusal is the whole of a sealed tunnel response that refuses a
// request the service authenticated: frame 0, final, with no headers. Code is
// one of the ErrorCode constants; the members after it go with one code each.
type TunnelRefusal struct {
	Status int    `cbor:"status"`
	Code   string `cbor:"error"`
	// Time is the service clock in Unix seconds, with ErrorCodeClockSkew.
	Time uint64 `cbor:"time,omitempty"`
	// RouteDigest is the applied route digest, with
	// ErrorCodeRouteDigestChanged.
	RouteDigest []byte `cbor:"route_digest,omitempty"`
	// TACertPEM is the router's mesh leaf and mesh CA, in the attestation
	// bundle's form, with ErrorCodeRouterDigestChanged.
	TACertPEM string `cbor:"ta_cert_pem,omitempty"`
}

// TunnelResponse is the backend response, sealed back to the client.
type TunnelResponse struct {
	Status  int           `cbor:"status"`
	Headers []HeaderField `cbor:"headers,omitempty"`
	Body    []byte        `cbor:"body,omitempty"` // raw body, CBOR byte string
}
