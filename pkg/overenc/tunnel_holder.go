package overenc

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

// Holder seals tunnel requests and opens their responses. A holder is anyone
// with the session ID and request secret: it can read and forge all of the
// session's traffic. A Holder is safe for concurrent use.
//
// The library sets no timer: the caller discards a Holder, and every copy of
// its request secret, once it stops sending or the session ends, and no later
// than the session's maximum age after it received the session.
type Holder struct {
	sessionID     []byte
	requestSecret []byte
	exporter      []byte
	random        io.Reader        // nil means crypto/rand; golden vectors pin it
	now           func() time.Time // nil means time.Now; golden vectors pin it
}

// NewHolder derives the holder end of a strict session from the X-Wing shared
// secret and the verified identity transcript hash. It keeps neither.
func NewHolder(sharedSecret, transcriptHash, sessionID []byte) (*Holder, error) {
	return newHolder(sharedSecret, transcriptHash, sessionID, hkdfInfoRequestSecret)
}

// NewFollowingHolder is [NewHolder] for a following session: one whose
// handshake request carried follow_digests.
func NewFollowingHolder(sharedSecret, transcriptHash, sessionID []byte) (*Holder, error) {
	return newHolder(sharedSecret, transcriptHash, sessionID, hkdfInfoFollowingRequestSecret)
}

func newHolder(sharedSecret, transcriptHash, sessionID []byte, requestInfo string) (*Holder, error) {
	requestSecret, exporter, err := deriveSessionSecrets(sharedSecret, transcriptHash, requestInfo)
	if err != nil {
		return nil, err
	}
	h, err := NewHolderFromSecret(sessionID, requestSecret)
	if err != nil {
		return nil, err
	}
	h.exporter = exporter
	return h, nil
}

// NewHolderFromSecret builds a holder from a session ID and a request secret
// exported by [Holder.RequestSecret]. The discard duty of [Holder] applies.
func NewHolderFromSecret(sessionID, requestSecret []byte) (*Holder, error) {
	if err := checkSessionID(sessionID); err != nil {
		return nil, err
	}
	if len(requestSecret) != RequestSecretBytes {
		return nil, fmt.Errorf("overenc: request secret must be %d bytes, got %d", RequestSecretBytes, len(requestSecret))
	}
	return &Holder{sessionID: bytes.Clone(sessionID), requestSecret: bytes.Clone(requestSecret)}, nil
}

// RequestSecret returns the secret that, with the session ID, lets another
// sender use this session. The receiver discards it as [Holder] requires.
func (h *Holder) RequestSecret() []byte { return bytes.Clone(h.requestSecret) }

// Exporter returns the session's channel-binding exporter, or nil for a holder
// built by [NewHolderFromSecret]: the exporter does not follow from the
// request secret.
func (h *Holder) Exporter() []byte { return bytes.Clone(h.exporter) }

// SealedRequest is one sealed tunnel request awaiting its response.
type SealedRequest struct {
	// Body is the POST body: request_id || be64(timestamp) || ciphertext.
	Body []byte

	id            RequestID
	timestamp     uint64
	sessionID     []byte
	requestSecret []byte
}

// SealRequest seals plaintext under a fresh request ID and the holder's clock.
func (h *Holder) SealRequest(plaintext []byte) (*SealedRequest, error) {
	random, now := h.random, h.now
	if random == nil {
		random = rand.Reader
	}
	if now == nil {
		now = time.Now
	}
	var id RequestID
	if _, err := io.ReadFull(random, id[:]); err != nil {
		return nil, fmt.Errorf("overenc: generate request id: %w", err)
	}
	timestamp := uint64(max(now().Unix(), 0))
	aead, err := requestAEAD(h.requestSecret, id, timestamp)
	if err != nil {
		return nil, err
	}
	body := make([]byte, 0, RequestIDBytes+timestampBytes+len(plaintext)+gcmTagBytes)
	body = append(body, id[:]...)
	body = binary.BigEndian.AppendUint64(body, timestamp)
	body = aead.Seal(body, frameNonce(0), plaintext, requestAAD(h.sessionID, id, timestamp))
	return &SealedRequest{Body: body, id: id, timestamp: timestamp, sessionID: h.sessionID, requestSecret: h.requestSecret}, nil
}

// OpenResponse reads the response ID and frame 0 from r and returns the
// response head and a reader for the body that follows. A sealed refusal is a
// [*RefusalError]; a frame 0 that is not a well-formed head or refusal is
// [ErrMalformedEnvelope].
func (s *SealedRequest) OpenResponse(r io.Reader) (types.TunnelResponseHead, *ResponseBody, error) {
	var responseID [responseIDBytes]byte
	if _, err := io.ReadFull(r, responseID[:]); err != nil {
		return types.TunnelResponseHead{}, nil, readError(err)
	}
	aead, err := responseAEAD(s.requestSecret, s.id, s.timestamp, responseID)
	if err != nil {
		return types.TunnelResponseHead{}, nil, err
	}
	body := &ResponseBody{r: r, aead: aead, aadPrefix: responseAADPrefix(s.sessionID, s.id, responseID)}
	body.err = body.readFrame()
	if body.err != nil && body.err != io.EOF {
		return types.TunnelResponseHead{}, nil, body.err
	}
	head, err := decodeResponseHead(body.buf, body.err == io.EOF)
	if err != nil {
		return types.TunnelResponseHead{}, nil, err
	}
	body.buf = nil
	return head, body, nil
}
