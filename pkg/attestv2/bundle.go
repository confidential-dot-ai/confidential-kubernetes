package attestv2

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
)

const (
	// Schema is the bundle schema identifier.
	Schema = "c8s/attest/v2"
	// MaxBundleSize bounds a bundle after HTTP content decoding. Read at most MaxBundleSize+1 bytes.
	MaxBundleSize = 1 << 20
	// maxSafeInteger is the largest JSON uint the spec allows.
	maxSafeInteger = 1<<53 - 1
	rtlogSchema    = "confos-rtlog/v1"
)

var certificatePattern = regexp.MustCompile(`^` + pemCertificate + `(?:\r?\n)?$`)

// Bundle is the attest response.
type Bundle struct {
	Schema  string  `json:"schema"`
	Nonce   Token32 `json:"nonce"`
	Binding Binding `json:"binding"`
	Router  Router  `json:"router"`
	Cluster Cluster `json:"cluster"`
}

// Binding holds the session claims and encodes and decodes them by mode.
type Binding struct{ Claims BindingClaims }

// BindingClaims is LBBinding or PQBinding.
type BindingClaims interface {
	validated
	bindingClaims()
}

// LBBinding binds an lb session to the serving TLS leaf. FrontDoorMode is ta
// (TLS pinned by the quote) or acme (also WebPKI).
type LBBinding struct {
	Mode              string  `json:"mode"`
	FrontDoorMode     string  `json:"front_door_mode"`
	ServingLeafSHA256 Token32 `json:"serving_leaf_sha256"`
}

// PQBinding binds a pq session to its X-Wing exchange. FrontDoorMode is ta,
// acme or webpki. RouterKey is present exactly when the request set want_router_key.
type PQBinding struct {
	Mode              string     `json:"mode"`
	FrontDoorMode     string     `json:"front_door_mode"`
	XWingEK           XWingEK    `json:"xwing_ek"`
	XWingCT           XWingCT    `json:"xwing_ct"`
	SessionID         SessionID  `json:"session_id"`
	SessionIdleTTLSec uint64     `json:"session_idle_ttl_sec"`
	SessionMaxAgeSec  uint64     `json:"session_max_age_sec"`
	RouterKey         *RouterKey `json:"router_key,omitempty"`
}

// RouterKey is the router's X-Wing key. Proof is the mesh leaf's signature over
// the key ID, the key and the mesh leaf hash.
type RouterKey struct {
	KeyID   string    `json:"key_id"`
	XWingEK XWingEK   `json:"xwing_ek"`
	Proof   Signature `json:"proof"`
}

// Router is the router's evidence.
type Router struct {
	Attestation    Attestation     `json:"attestation"`
	RTLog          json.RawMessage `json:"rtlog"`
	TrustAnchorB64 B64             `json:"trust_anchor_b64"`
	MeshLeafPEM    string          `json:"mesh_leaf_pem"`
	IdentityProof  IdentityProof   `json:"identity_proof"`
}

// IdentityProof is the mesh leaf's signature over the session transcript. Alg is always ecdsa-sha384.
type IdentityProof struct {
	Alg       string    `json:"alg"`
	Signature Signature `json:"signature"`
}

// Cluster is the TA's evidence and the public TA chain it vouches for.
type Cluster struct {
	TAEvidence TAEvidence `json:"ta_evidence"`
	PublicLog  PublicLog  `json:"public_log"`
}

// PublicLog holds the public TA chain entries as unparsed signed envelopes.
type PublicLog struct {
	Entries []json.RawMessage `json:"entries"`
}

// TAEvidence is the TA's evidence. Genesis is the hash of public chain entry 0
// and IssuedAt is in Unix seconds.
type TAEvidence struct {
	Attestation    Attestation     `json:"attestation"`
	RTLog          json.RawMessage `json:"rtlog"`
	TrustAnchorB64 B64             `json:"trust_anchor_b64"`
	MeshCAPEM      string          `json:"mesh_ca_pem"`
	ClusterID      string          `json:"cluster_id"`
	Genesis        Digest          `json:"genesis"`
	Head           Head            `json:"head"`
	IssuedAt       uint64          `json:"issued_at"`
}

// Head is the TA chain tip the evidence covers.
type Head struct {
	Seq  uint64 `json:"seq"`
	Hash Digest `json:"hash"`
}

// DecodeBundle decodes and structurally checks an attest response. It
// returns ErrTooLarge over MaxBundleSize before parsing. It checks the base
// shape of both runtime logs and of each public log entry and keeps them raw:
// the caller checks the router log with the worker profile, the TA log with
// the TA profile, and the entries as signed chain envelopes.
func DecodeBundle(raw []byte) (Bundle, error) {
	b, err := decodeExact[Bundle](raw, MaxBundleSize)
	if err != nil {
		return Bundle{}, fmt.Errorf("attest bundle: %w", err)
	}
	return b, nil
}

// validate leaves Binding and Attestation out: they check themselves as they decode.
func (b Bundle) validate() error {
	return errors.Join(
		require(b.Schema == Schema, "schema must be "+Schema),
		b.Router.validate(),
		b.Cluster.TAEvidence.validate(),
		require(len(b.Cluster.PublicLog.Entries) > 0, "public_log needs an entry"),
		requireShape[envelope]("public_log entry", b.Cluster.PublicLog.Entries...),
	)
}

func (r Router) validate() error {
	return errors.Join(
		requireShape[runtimeLog]("router rtlog", r.RTLog),
		require(certificatePattern.MatchString(r.MeshLeafPEM), "mesh_leaf_pem must be one PEM certificate"),
		require(r.IdentityProof.Alg == "ecdsa-sha384", "identity_proof alg must be ecdsa-sha384"),
	)
}

func (e TAEvidence) validate() error {
	return errors.Join(
		requireShape[runtimeLog]("ta_evidence rtlog", e.RTLog),
		require(certificatePattern.MatchString(e.MeshCAPEM), "mesh_ca_pem must be one PEM certificate"),
		require(e.ClusterID != "", "cluster_id must not be empty"),
		require(e.Head.Seq <= maxSafeInteger, "head seq exceeds 2^53-1"),
		require(e.IssuedAt <= maxSafeInteger, "issued_at exceeds 2^53-1"),
	)
}

// MarshalJSON encodes the claims of the binding's mode.
func (b Binding) MarshalJSON() ([]byte, error) { return jsonv2.Marshal(b.Claims, encodeOptions) }

// UnmarshalJSON selects LBBinding or PQBinding by mode and decodes it as
// strictly as DecodeBundle does, without a size cap of its own.
func (b *Binding) UnmarshalJSON(data []byte) error {
	var err error
	switch memberString(data, "mode") {
	case "lb":
		b.Claims, err = decodeExact[LBBinding](data, math.MaxInt)
	case "pq":
		b.Claims, err = decodeExact[PQBinding](data, math.MaxInt)
	default:
		err = errors.New("binding must be an object with mode lb or pq")
	}
	return err
}

func (LBBinding) bindingClaims() {}
func (PQBinding) bindingClaims() {}

func (b LBBinding) validate() error {
	return require(b.Mode == "lb" && (b.FrontDoorMode == "ta" || b.FrontDoorMode == "acme"),
		"lb binding needs front_door_mode ta or acme")
}

func (b PQBinding) validate() error {
	return errors.Join(
		require(b.Mode == "pq" && (b.FrontDoorMode == "ta" || b.FrontDoorMode == "acme" || b.FrontDoorMode == "webpki"),
			"pq binding needs front_door_mode ta, acme or webpki"),
		require(b.SessionIdleTTLSec >= 1 && b.SessionIdleTTLSec <= maxSafeInteger, "session_idle_ttl_sec must be 1 to 2^53-1"),
		require(b.SessionMaxAgeSec >= 1 && b.SessionMaxAgeSec <= maxSafeInteger, "session_max_age_sec must be 1 to 2^53-1"),
		require(b.RouterKey == nil || b.RouterKey.KeyID != "", "router_key needs a key_id"),
	)
}

// runtimeLog is the base shape of a runtime log, without a role profile.
type runtimeLog struct {
	Schema string         `json:"schema"`
	Events []runtimeEvent `json:"events"`
}

type runtimeEvent struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// envelope is the shape of a signed chain entry.
type envelope struct {
	BodyB64 B64 `json:"body_b64"`
	SigB64  B64 `json:"sig_b64"`
}

func (l runtimeLog) validate() error {
	return errors.Join(
		require(l.Schema == rtlogSchema, "rtlog schema must be "+rtlogSchema),
		require(l.Events != nil, "rtlog events must be an array"),
		require(!slices.ContainsFunc(l.Events, runtimeEvent.hasNUL), "rtlog event text must not contain NUL"),
	)
}

// NUL separates the fields of an event's digest.
func (e runtimeEvent) hasNUL() bool {
	return strings.ContainsRune(e.Kind, 0) || strings.ContainsRune(e.Value, 0)
}

func (envelope) validate() error { return nil }

// requireShape decodes each value exactly as T and discards the result.
func requireShape[T validated](field string, values ...json.RawMessage) error {
	for _, v := range values {
		if _, err := decodeExact[T](v, len(v)); err != nil {
			return fmt.Errorf("%s: %w", field, err)
		}
	}
	return nil
}
