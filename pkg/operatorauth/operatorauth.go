// Package operatorauth implements the operator-credential scheme that
// authorizes C8s operator requests: Trust Authority allowlist writes (PUT/DELETE under
// /allowlist), route writes (PUT /routes), secret writes (PUT /secrets/*) and
// secret explain (GET /secrets-explain/*).
//
// STOP-GAP DESIGN — pinned public keys. Trust Authority is configured with a set of trusted
// operator EC public keys. For each write the client mints a short-lived
// ES256/384/512 JWT signed with an operator EC private key, carrying a `pbh`
// claim equal to the SHA-256 of the exact request body plus `htm`/`htu` claims
// naming the method and path. Trust Authority verifies the signature against its pinned
// keys, re-hashes the body against pbh, matches htm/htu against the request,
// and rejects any token whose exp−iat exceeds MaxTokenValidity — so a captured
// token cannot be replayed against a different payload, verb, or path, and
// cannot be minted long-lived regardless of client tooling. The algorithm must
// match the key's curve: ES256 for P-256, ES384 for P-384, ES512 for P-521.
//
// FUTURE IMPROVEMENT — a CA + operator certificates (chain carried in the JWT
// x5c header), giving delegated issuance and CA-based revocation instead of
// editing a pinned-key list, plus single-file (cert+key) operator credentials.
//
// Either way this is the sole authorization path for those requests.
//
// ErrTokenReused, ErrTokenBeforeStart and ErrTokenNotRecorded are shared
// sentinels for Trust Authority's single-use token layer; Verifier never returns them.
package operatorauth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/certutil"
)

// claimPayloadBodyHash binds a token to a specific request body using
// base64url(SHA-256(body)).
const claimPayloadBodyHash = "pbh"

// claimHTTPMethod and claimHTTPPath bind a token to the request's method and
// path (names per RFC 9449 DPoP).
// DEVIATION: htu carries only the URL path, not the full URI RFC 9449 specifies
// — the client-visible host may differ from the Trust Authority's behind a proxy or LB.
const (
	claimHTTPMethod = "htm"
	claimHTTPPath   = "htu"
)

// claimAudience names the one verifier a token is for (RFC 7519 "aud").
const claimAudience = "aud"

// DefaultTokenTTL is the lifetime the Signer stamps on minted tokens. A write is
// a single request, so the token only needs to outlive the round trip plus
// clock skew; keeping it short bounds the replay window.
const DefaultTokenTTL = 60 * time.Second

// MaxTokenValidity is the widest exp−iat window the Verifier accepts. The
// Signer's TTL is client-side only, so without this bound a token minted by
// other tooling could be replayable (against the same body) indefinitely.
const MaxTokenValidity = 5 * time.Minute

// validMethods is the ECDSA signing-method allowlist for both minting and
// verification. RSA/HMAC/none are rejected so a token cannot downgrade the
// algorithm (e.g. HMAC-with-the-public-key confusion).
var validMethods = []string{
	jwt.SigningMethodES256.Alg(),
	jwt.SigningMethodES384.Alg(),
	jwt.SigningMethodES512.Alg(),
}

// KeySetHash returns the lowercase-hex form of KeySetDigest for a non-empty
// operator public-key set. Empty sets are rejected here (KeySetDigest is used
// directly where the empty set is a defined value).
func KeySetHash(keys []*ecdsa.PublicKey) (string, error) {
	if len(keys) == 0 {
		return "", fmt.Errorf("operator key set is empty")
	}
	digest, err := KeySetDigest(keys)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(digest), nil
}

// Signer mints operator authorization tokens from an EC private key. Construct
// with NewSignerFromKeyPEM; the zero value is unusable.
type Signer struct {
	key    *ecdsa.PrivateKey
	method jwt.SigningMethod
	ttl    time.Duration
}

// NewSignerFromKeyPEM builds a Signer from a PEM EC private key (PKCS#8 or SEC1).
func NewSignerFromKeyPEM(keyPEM []byte) (*Signer, error) {
	key, err := certutil.ParseECPrivateKey(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse operator key: %w", err)
	}
	return NewSigner(key)
}

// NewSigner builds a Signer from an EC private key.
func NewSigner(key *ecdsa.PrivateKey) (*Signer, error) {
	method, err := esMethodFor(key.Curve)
	if err != nil {
		return nil, err
	}
	return &Signer{key: key, method: method, ttl: DefaultTokenTTL}, nil
}

// WithTTL returns a copy of the Signer whose tokens expire ttl after they are
// issued, in place of DefaultTokenTTL. The Verifier rejects a token whose
// exp−iat exceeds MaxTokenValidity, whatever the signer stamped.
func (s *Signer) WithTTL(ttl time.Duration) *Signer {
	c := *s
	c.ttl = ttl
	return &c
}

// Authorization returns the HTTP Authorization header value ("Bearer <jwt>")
// for a token freshly bound to the request. It satisfies
// allowlistclient.Authorizer; the caller must pass the exact method, URL path,
// and body bytes it will send so the htm/htu/pbh claims match server-side.
func (s *Signer) Authorization(method, path string, body []byte) (string, error) {
	return s.authorization("", method, path, body)
}

// AuthorizationFor is Authorization for a token that names the verifier it is
// for. Only a Verifier with that Audience accepts it, so a token one verifier
// has seen is of no use at another that pins the same key.
func (s *Signer) AuthorizationFor(audience, method, path string, body []byte) (string, error) {
	if audience == "" {
		return "", fmt.Errorf("operator token audience is empty")
	}
	return s.authorization(audience, method, path, body)
}

func (s *Signer) authorization(audience, method, path string, body []byte) (string, error) {
	// Trust Authority spends each token once, keyed on its signed claims; the jti keeps two
	// identical writes in the same second from colliding.
	var jti [16]byte
	if _, err := rand.Read(jti[:]); err != nil {
		return "", fmt.Errorf("generate operator token id: %w", err)
	}
	now := time.Now()
	sum := sha256.Sum256(body)
	claims := jwt.MapClaims{
		"jti":                base64.RawURLEncoding.EncodeToString(jti[:]),
		"iat":                now.Unix(),
		"exp":                now.Add(s.ttl).Unix(),
		claimHTTPMethod:      method,
		claimHTTPPath:        path,
		claimPayloadBodyHash: base64.RawURLEncoding.EncodeToString(sum[:]),
	}
	if audience != "" {
		claims[claimAudience] = audience
	}
	signed, err := jwt.NewWithClaims(s.method, claims).SignedString(s.key)
	if err != nil {
		return "", fmt.Errorf("sign operator token: %w", err)
	}
	return "Bearer " + signed, nil
}

// Verifier authorizes an allowlist mutation by validating the operator token on
// the request against a set of pinned operator public keys: signature, exp−iat
// within MaxTokenValidity, the audience, htm/htu against the request's method
// and path, and pbh against the body. It satisfies allowlist.WriteAuthorizer
// via Authorize.
type Verifier struct {
	// Keys are the pinned operator public keys; a token is authorized if it
	// verifies under any one of them. An empty set rejects every request.
	Keys []*ecdsa.PublicKey
	// ClockSkew is the leeway applied to exp/nbf/iat validation.
	ClockSkew time.Duration
	// Audience, when set, is this verifier's own name: a token must name it,
	// and it alone, as its audience. Unset, a token that names any audience is
	// refused, because it was minted for someone else (RFC 7519, 4.1.3).
	Audience string
}

// Authorize returns nil when the request carries a valid, body-bound operator
// token signed by one of the pinned keys. Any failure returns a non-nil error
// and the caller must reject the mutation.
func (v Verifier) Authorize(r *http.Request, body []byte) error {
	_, err := v.AuthorizeIssuedAt(r, body)
	return err
}

// AuthorizeIssuedAt is Authorize, also returning the verified token's iat.
func (v Verifier) AuthorizeIssuedAt(r *http.Request, body []byte) (time.Time, error) {
	_, iat, err := v.verify(r, body)
	return iat, err
}

// AuthorizedBy is Authorize for a caller that treats its keys apart: it
// returns the index in Keys of the key that signed the request's token.
func (v Verifier) AuthorizedBy(r *http.Request, body []byte) (int, error) {
	i, _, err := v.verify(r, body)
	return i, err
}

func (v Verifier) verify(r *http.Request, body []byte) (int, time.Time, error) {
	tokenStr, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || tokenStr == "" {
		return 0, time.Time{}, fmt.Errorf("missing operator bearer token")
	}
	return verifyToken(v.Keys, v.Audience, tokenStr, r.Method, r.URL.Path, body,
		jwt.WithLeeway(v.ClockSkew), jwt.WithIssuedAt(), jwt.WithExpirationRequired())
}

// VerifyStored checks a token that authorized a past request: its signature
// under one of keys, and its method, path and body binding. It skips the
// time checks, since a stored token is always expired by the time it is
// read; the server that accepted the request enforced them. It still
// requires exp−iat within MaxTokenValidity, and refuses a token that names
// an audience, as a Verifier without one does.
func VerifyStored(keys []*ecdsa.PublicKey, token, method, path string, body []byte) error {
	_, _, err := verifyToken(keys, "", token, method, path, body, jwt.WithoutClaimsValidation())
	return err
}

// verifyToken returns the index in keys of the key that signed a token it
// verified, and the token's iat claim.
func verifyToken(keys []*ecdsa.PublicKey, audience, tokenStr, method, path string, body []byte, opts ...jwt.ParserOption) (int, time.Time, error) {
	if len(keys) == 0 {
		return 0, time.Time{}, fmt.Errorf("no operator keys configured")
	}

	// Try each pinned key. A signature made by key N fails verification under
	// the others, so at most one key yields a valid token; once one does, its
	// result (including the body-binding check) is authoritative.
	var lastErr error
	for i, pub := range keys {
		claims := jwt.MapClaims{}
		token, err := jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (any, error) {
			// jwt verifies an ES384 signature under a P-256 key; other
			// verifiers refuse it, so the algorithm must name the key's curve.
			want, err := esMethodFor(pub.Curve)
			if err != nil {
				return nil, err
			}
			if t.Method.Alg() != want.Alg() {
				return nil, fmt.Errorf("signing method %s does not match the %s key", t.Method.Alg(), pub.Curve.Params().Name)
			}
			return pub, nil
		}, append([]jwt.ParserOption{jwt.WithValidMethods(validMethods)}, opts...)...)
		if err != nil {
			lastErr = err
			continue
		}
		if !token.Valid {
			lastErr = fmt.Errorf("token not valid")
			continue
		}

		// Signature verified under this key; claim failures are authoritative.
		// The Signer's TTL is client-side only, so the replay bound is enforced
		// here: iat is required and exp−iat must fit MaxTokenValidity, whatever
		// tooling minted the token.
		iat, err := claims.GetIssuedAt()
		if err != nil || iat == nil {
			return 0, time.Time{}, fmt.Errorf("operator token missing iat claim")
		}
		exp, err := claims.GetExpirationTime()
		if err != nil || exp == nil {
			return 0, time.Time{}, fmt.Errorf("operator token missing exp claim")
		}
		if validity := exp.Sub(iat.Time); validity <= 0 || validity > MaxTokenValidity {
			return 0, time.Time{}, fmt.Errorf("operator token validity %s outside (0, %s]", validity, MaxTokenValidity)
		}
		if err := checkAudience(audience, claims); err != nil {
			return 0, time.Time{}, err
		}
		if htm, _ := claims[claimHTTPMethod].(string); htm != method {
			return 0, time.Time{}, fmt.Errorf("operator token %s %q does not match request method %q", claimHTTPMethod, htm, method)
		}
		if htu, _ := claims[claimHTTPPath].(string); htu != path {
			return 0, time.Time{}, fmt.Errorf("operator token %s %q does not match request path %q", claimHTTPPath, htu, path)
		}

		// Body binding: the token's pbh must equal SHA-256 of the body the
		// server received. Constant-time to avoid leaking the comparison via
		// timing.
		pbh, _ := claims[claimPayloadBodyHash].(string)
		if pbh == "" {
			return 0, time.Time{}, fmt.Errorf("operator token missing %s claim", claimPayloadBodyHash)
		}
		sum := sha256.Sum256(body)
		want := base64.RawURLEncoding.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(pbh), []byte(want)) != 1 {
			return 0, time.Time{}, fmt.Errorf("operator token %s does not match request body", claimPayloadBodyHash)
		}
		return i, iat.Time, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("token not signed by any pinned operator key")
	}
	return 0, time.Time{}, fmt.Errorf("operator token invalid: %w", lastErr)
}

// checkAudience holds a token to the verifier it was minted for. A token for
// several audiences is refused even when this verifier is among them: each of
// the others could replay it here.
func checkAudience(audience string, claims jwt.MapClaims) error {
	if audience == "" {
		if _, present := claims[claimAudience]; present {
			return fmt.Errorf("operator token names an audience, and this verifier has none")
		}
		return nil
	}
	// One name, as a string or as a list of one.
	aud, err := claims.GetAudience()
	if err != nil || len(aud) != 1 || subtle.ConstantTimeCompare([]byte(aud[0]), []byte(audience)) != 1 {
		return fmt.Errorf("operator token is not for audience %q alone", audience)
	}
	return nil
}

// ParsePublicKeysPEM parses one or more PEM "PUBLIC KEY" (PKIX/SubjectPublicKeyInfo)
// blocks into EC public keys. It is the single parser shared by the Trust Authority's
// --operator-keys load path and the install-time validation, and it fails when
// no EC public key is present so a wrong file cannot silently disable writes.
func ParsePublicKeysPEM(pemBytes []byte) ([]*ecdsa.PublicKey, error) {
	var keys []*ecdsa.PublicKey
	rest := pemBytes
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "PUBLIC KEY" {
			continue
		}
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse operator public key: %w", err)
		}
		ec, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("operator public key is not ECDSA")
		}
		keys = append(keys, ec)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("no PEM PUBLIC KEY block found")
	}
	return keys, nil
}

func esMethodFor(curve elliptic.Curve) (jwt.SigningMethod, error) {
	switch curve {
	case elliptic.P256():
		return jwt.SigningMethodES256, nil
	case elliptic.P384():
		return jwt.SigningMethodES384, nil
	case elliptic.P521():
		return jwt.SigningMethodES512, nil
	default:
		return nil, fmt.Errorf("unsupported operator key curve %s (use P-256, P-384, or P-521)", curve.Params().Name)
	}
}
