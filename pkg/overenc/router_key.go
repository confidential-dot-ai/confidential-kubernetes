package overenc

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"io"
	"sync"
	"time"

	"filippo.io/mlkem768/xwing"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

const (
	hkdfInfoKeyRequestSecret = "c8s-verify/v2/request-key"
	routerKeyStatementDomain = "c8s/router-key/v1"
	// KeyIDBytes is the length of a router key's ID, the shape of a session ID.
	KeyIDBytes = SessionIDBytes
)

// RouterKey is the router's X-Wing key pair for key requests: requests sealed
// to the key rather than under a session, by senders that hold only its public
// values. A RouterKey is safe for concurrent use.
type RouterKey struct {
	id []byte
	ek []byte
	mu sync.RWMutex
	dk *xwing.DecapsulationKey // nil once erased
}

// GenerateRouterKey creates a router key named keyID from crypto/rand.
func GenerateRouterKey(keyID []byte) (*RouterKey, error) {
	dk, err := xwing.GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("overenc: generate router key: %w", err)
	}
	return newRouterKey(keyID, dk)
}

func newRouterKey(keyID []byte, dk *xwing.DecapsulationKey) (*RouterKey, error) {
	if len(keyID) != KeyIDBytes {
		return nil, fmt.Errorf("overenc: key id must be %d bytes, got %d", KeyIDBytes, len(keyID))
	}
	return &RouterKey{id: bytes.Clone(keyID), ek: dk.EncapsulationKey(), dk: dk}, nil
}

// ID returns the key ID senders put in X-C8s-Session.
func (k *RouterKey) ID() []byte { return bytes.Clone(k.id) }

// EncapsulationKey returns the public key senders encapsulate to.
func (k *RouterKey) EncapsulationKey() []byte { return bytes.Clone(k.ek) }

// Erase drops the decapsulation key: requests sealed to the key no longer
// open. The X-Wing library keeps its expanded key in memory it does not let a
// caller overwrite, so Erase removes the last reference to it.
func (k *RouterKey) Erase() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.dk = nil
}

// KeyRequest is an authenticated key request. Its plaintext is not yet decoded
// ([DecodeKeyRequest]) nor checked against replay.
type KeyRequest struct {
	OpenedRequest
	// ReplayID is what the key's replay window keeps for the request. It
	// depends on the X-Wing ciphertext as well as the request ID, so a party
	// that copies another sender's request ID cannot have that sender's
	// request refused as a replay.
	ReplayID RequestID
	// Session seals the response and gives the exporter. The caller erases
	// it once the response has ended.
	Session *ServerSession
}

// OpenRequest decapsulates and authenticates a key request body:
// xwing_ct || request_id || be64(timestamp) || frame.
func (k *RouterKey) OpenRequest(body []byte) (KeyRequest, error) {
	if len(body) < XWingCTBytes+RequestIDBytes+timestampBytes+gcmTagBytes {
		return KeyRequest{}, fmt.Errorf("%w: key request is %d bytes", ErrMalformed, len(body))
	}
	ct := body[:XWingCTBytes]
	sharedSecret, err := k.decapsulate(ct)
	if err != nil {
		return KeyRequest{}, err
	}
	requestSecret, exporter, err := deriveKeyRequestSecrets(sharedSecret, k.id, ct)
	clear(sharedSecret)
	if err != nil {
		return KeyRequest{}, err
	}
	session := &ServerSession{sessionID: k.id, requestSecret: requestSecret, exporter: exporter}
	opened, err := session.OpenRequest(body[XWingCTBytes:])
	if err != nil {
		session.Erase()
		return KeyRequest{}, err
	}
	return KeyRequest{OpenedRequest: opened, ReplayID: keyReplayID(ct, opened.ID), Session: session}, nil
}

func (k *RouterKey) decapsulate(ct []byte) ([]byte, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.dk == nil {
		return nil, fmt.Errorf("%w: router key erased", ErrAuthenticationFailed)
	}
	sharedSecret, err := xwing.Decapsulate(k.dk, ct)
	if err != nil {
		return nil, fmt.Errorf("%w: X-Wing ciphertext", ErrAuthenticationFailed)
	}
	return sharedSecret, nil
}

// keyReplayID is the first 16 bytes of SHA-256(xwing_ct || request_id).
func keyReplayID(ct []byte, id RequestID) RequestID {
	sum := sha256.Sum256(append(bytes.Clone(ct), id[:]...))
	return RequestID(sum[:RequestIDBytes])
}

// deriveKeyRequestSecrets derives a key request's request secret and exporter
// under salt key_id || xwing_ct.
func deriveKeyRequestSecrets(sharedSecret, keyID, ct []byte) (requestSecret, exporter []byte, err error) {
	if len(sharedSecret) != xwing.SharedKeySize {
		return nil, nil, fmt.Errorf("overenc: shared secret must be %d bytes, got %d", xwing.SharedKeySize, len(sharedSecret))
	}
	salt := append(bytes.Clone(keyID), ct...)
	if requestSecret, err = hkdfKey(sharedSecret, salt, hkdfInfoKeyRequestSecret, RequestSecretBytes); err != nil {
		return nil, nil, err
	}
	if exporter, err = hkdfKey(sharedSecret, salt, hkdfInfoExporter, ExporterBytes); err != nil {
		return nil, nil, err
	}
	return requestSecret, exporter, nil
}

// RouterKeyStatement is what the mesh leaf signs to vouch for a router key in
// the handshake whose transcript hash it is:
//
//	SHA-384( LP("c8s/router-key/v1") || LP(key_id) || LP(xwing_ek) || LP(transcript_hash) )
func RouterKeyStatement(keyID, encapsulationKey, transcriptHash []byte) ([]byte, error) {
	if len(keyID) != KeyIDBytes {
		return nil, fmt.Errorf("overenc: key id must be %d bytes, got %d", KeyIDBytes, len(keyID))
	}
	if len(encapsulationKey) != XWingEKBytes {
		return nil, fmt.Errorf("overenc: router key must be %d bytes, got %d", XWingEKBytes, len(encapsulationKey))
	}
	if len(transcriptHash) != sha512.Size384 {
		return nil, fmt.Errorf("overenc: identity transcript hash must be %d bytes, got %d", sha512.Size384, len(transcriptHash))
	}
	var encoded []byte
	for _, field := range [][]byte{[]byte(routerKeyStatementDomain), keyID, encapsulationKey, transcriptHash} {
		var err error
		if encoded, err = appendLengthPrefixed(encoded, field); err != nil {
			return nil, err
		}
	}
	sum := sha512.Sum384(encoded)
	return sum[:], nil
}

// DecodeKeyRequest is [DecodeRequest] for a key request, which has no bound
// digests: it must name both route and router digests.
func DecodeKeyRequest(plaintext []byte) (types.TunnelRequest, error) {
	req, err := DecodeRequest(plaintext)
	if err != nil {
		return types.TunnelRequest{}, err
	}
	if len(req.ExpectRoute) == 0 || len(req.ExpectRouter) == 0 {
		return types.TunnelRequest{}, fmt.Errorf("%w: a key request names expect_route and expect_router", ErrMalformedEnvelope)
	}
	return req, nil
}

// KeySender seals key requests to a router key from its public values. It
// holds no secret: every request encapsulates anew. A KeySender is safe for
// concurrent use.
type KeySender struct {
	keyID []byte
	ek    []byte
	// random and now are a Holder's, for golden vectors.
	random io.Reader
	now    func() time.Time
}

// NewKeySender returns a sender for the router key keyID with encapsulation
// key encapsulationKey, both as a verified key record holds them.
func NewKeySender(keyID, encapsulationKey []byte) (*KeySender, error) {
	if len(keyID) != KeyIDBytes {
		return nil, fmt.Errorf("overenc: key id must be %d bytes, got %d", KeyIDBytes, len(keyID))
	}
	if len(encapsulationKey) != XWingEKBytes {
		return nil, fmt.Errorf("overenc: router key must be %d bytes, got %d", XWingEKBytes, len(encapsulationKey))
	}
	return &KeySender{keyID: bytes.Clone(keyID), ek: bytes.Clone(encapsulationKey)}, nil
}

// SealRequest encapsulates to the key and seals plaintext under a fresh
// request ID and the sender's clock. The returned request holds its own
// request secret: discard it once its response has ended, or once the caller
// stops repeating it.
func (s *KeySender) SealRequest(plaintext []byte) (*SealedRequest, error) {
	ct, sharedSecret, err := Encapsulate(s.ek)
	if err != nil {
		return nil, err
	}
	return s.seal(ct, sharedSecret, plaintext)
}

// seal seals plaintext under an encapsulation already made, and erases
// sharedSecret.
func (s *KeySender) seal(ct, sharedSecret, plaintext []byte) (*SealedRequest, error) {
	requestSecret, _, err := deriveKeyRequestSecrets(sharedSecret, s.keyID, ct)
	clear(sharedSecret)
	if err != nil {
		return nil, err
	}
	holder := &Holder{sessionID: s.keyID, requestSecret: requestSecret, random: s.random, now: s.now}
	sealed, err := holder.SealRequest(plaintext)
	if err != nil {
		return nil, err
	}
	sealed.Body = append(bytes.Clone(ct), sealed.Body...)
	return sealed, nil
}
