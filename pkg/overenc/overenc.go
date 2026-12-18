// Package overenc implements the c8s-verify post-quantum over-encryption channel
// that terminates inside the router's TEE. This package's key schedule and
// record layer are the canonical contract (pinned by the golden vectors under
// testdata/); the c8s-verify-js client and its PROTOCOL.md follow it.
//
// Key agreement is X-Wing (draft-connolly-cfrg-xwing-kem-10): X25519 + ML-KEM-768
// under the draft's SHA3-256 combiner, so the channel stays secure as long as
// EITHER primitive holds. The flow is client-first — the client sends its
// encapsulation key with its nonce, the server encapsulates once and binds both
// key-exchange messages, the session id, and the mesh identity into the hardware
// report — so the evidence covers the complete exchange.
//
// The record layer ([Holder], [ServerSession], [ReplayWindow]) derives a
// request secret that any number of holders may share. Each request has a
// random ID, the holder's timestamp and its own AES-256-GCM key; each response
// has a server-chosen ID and its own key, and streams as numbered frames whose
// last is marked final. The server refuses replays with a timestamp window, so
// holders need no shared counter. Plaintexts are strict CBOR envelopes
// ([EncodeRequest], [DecodeRequest]); a request the server authenticated and
// refuses gets a sealed refusal ([RefusalError]).
//
// A session is strict or following, fixed by its handshake request. The two
// kinds derive their request secrets under different labels, so a host that
// changes the kind in transit leaves the ends unable to authenticate each other.
//
// A router key ([RouterKey], [KeySender]) carries the same requests and
// responses without a session: each request encapsulates anew to a key the
// router keeps, and derives its request secret from that encapsulation, so a
// sender holds only public values.
package overenc

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"fmt"

	"filippo.io/mlkem768/xwing"
)

const (
	hkdfInfoExporter = "c8s-verify/v1/exporter"

	keyBytes = 32

	// XWingEKBytes is the X-Wing encapsulation-key length (ML-KEM-768 key ||
	// X25519 key).
	XWingEKBytes = xwing.EncapsulationKeySize
	// XWingCTBytes is the X-Wing ciphertext length (ML-KEM-768 ciphertext ||
	// X25519 ephemeral key).
	XWingCTBytes = xwing.CiphertextSize
	// SessionIDBytes is the session identifier length; the transcript and every
	// record AAD frame exactly this many bytes.
	SessionIDBytes = 16
	// ExporterBytes is the channel-binding exporter length.
	ExporterBytes = 32
)

// ErrAuthenticationFailed: a request or response frame failed AEAD
// authentication (wrong key, tampered bytes, or wrong AAD).
var ErrAuthenticationFailed = errors.New("overenc: authentication failed")

// ClientKey is the client-side X-Wing decapsulation key for one session.
type ClientKey struct {
	dk *xwing.DecapsulationKey
	ek []byte
}

// GenerateClientKey creates a fresh X-Wing keypair for one session.
func GenerateClientKey() (*ClientKey, error) {
	dk, err := xwing.GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("overenc: generate X-Wing key: %w", err)
	}
	return &ClientKey{dk: dk, ek: dk.EncapsulationKey()}, nil
}

// NewClientKeyFromSeed rebuilds a client key from its 32-byte seed, for tests
// and golden vectors.
func NewClientKeyFromSeed(seed []byte) (*ClientKey, error) {
	dk, err := xwing.NewKeyFromSeed(seed)
	if err != nil {
		return nil, fmt.Errorf("overenc: X-Wing key from seed: %w", err)
	}
	return &ClientKey{dk: dk, ek: dk.EncapsulationKey()}, nil
}

// EncapsulationKey returns the public encapsulation key the client sends in
// its attestation request.
func (c *ClientKey) EncapsulationKey() []byte { return c.ek }

// Decapsulate recovers the shared secret from the server's ciphertext. An
// invalid ciphertext yields the draft's implicit-rejection secret rather than
// an error, so a tampered handshake surfaces as an authentication failure on
// the first record, never as a decapsulation oracle.
func (c *ClientKey) Decapsulate(ct []byte) ([]byte, error) {
	if len(ct) != XWingCTBytes {
		return nil, fmt.Errorf("overenc: X-Wing ciphertext must be %d bytes, got %d", XWingCTBytes, len(ct))
	}
	ss, err := xwing.Decapsulate(c.dk, ct)
	if err != nil {
		return nil, fmt.Errorf("overenc: X-Wing decapsulate: %w", err)
	}
	return ss, nil
}

// Encapsulate is the server side of the key exchange: encapsulate a fresh
// shared secret to the client's encapsulation key.
func Encapsulate(ek []byte) (ct, sharedSecret []byte, err error) {
	if len(ek) != XWingEKBytes {
		return nil, nil, fmt.Errorf("overenc: X-Wing encapsulation key must be %d bytes, got %d", XWingEKBytes, len(ek))
	}
	ct, ss, err := xwing.Encapsulate(ek)
	if err != nil {
		return nil, nil, fmt.Errorf("overenc: X-Wing encapsulate: %w", err)
	}
	return ct, ss, nil
}

func checkKeyScheduleInputs(sharedSecret, transcriptHash []byte) error {
	if len(sharedSecret) != xwing.SharedKeySize {
		return fmt.Errorf("overenc: shared secret must be %d bytes, got %d", xwing.SharedKeySize, len(sharedSecret))
	}
	if len(transcriptHash) != sha512.Size384 {
		return fmt.Errorf("overenc: identity transcript hash must be %d bytes, got %d", sha512.Size384, len(transcriptHash))
	}
	return nil
}

// newAEADErasingKey returns AES-GCM under key and overwrites key: the cipher
// keeps its own key schedule.
func newAEADErasingKey(key []byte) (cipher.AEAD, error) {
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("overenc: AES cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("overenc: GCM: %w", err)
	}
	return aead, nil
}

// GenerateSessionID mints a fresh random session identifier.
func GenerateSessionID() ([]byte, error) {
	id := make([]byte, SessionIDBytes)
	if _, err := rand.Read(id); err != nil {
		return nil, fmt.Errorf("overenc: generate session id: %w", err)
	}
	return id, nil
}
