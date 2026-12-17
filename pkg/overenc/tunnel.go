package overenc

import (
	"bytes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

const (
	hkdfInfoRequestSecret = "c8s-verify/v2/request"
	hkdfInfoRequestKey    = "c8s-verify/v2/c2s"
	hkdfInfoResponseKey   = "c8s-verify/v2/s2c"
	requestAADTagV2       = "c8s-verify/v2/tunnel-request"
	responseAADTagV2      = "c8s-verify/v2/tunnel-response"

	// RequestSecretBytes is the length of a session's request secret.
	RequestSecretBytes = 32
	// RequestIDBytes is the length of a request ID.
	RequestIDBytes = 16

	responseIDBytes    = 16
	timestampBytes     = 8
	gcmTagBytes        = 16
	frameHeaderBytes   = 5
	maxFrameCiphertext = 64 << 10
	maxFramePlaintext  = maxFrameCiphertext - gcmTagBytes

	frameMore  byte = 0x00
	frameFinal byte = 0x01
)

var (
	// ErrMalformed: a tunnel request or response does not follow the wire
	// format (too short, bad final byte, frame size out of range, bytes after
	// the final frame).
	ErrMalformed = errors.New("overenc: malformed tunnel message")
	// ErrTruncated: a response ended before its final frame.
	ErrTruncated = errors.New("overenc: tunnel response truncated")
	// ErrHeadTooLarge: a response head does not fit one frame.
	ErrHeadTooLarge = errors.New("overenc: response head exceeds one frame")
)

// RequestID identifies one tunnel request within its session.
type RequestID [RequestIDBytes]byte

func deriveSessionSecrets(sharedSecret, transcriptHash []byte) (requestSecret, exporter []byte, err error) {
	if err := checkKeyScheduleInputs(sharedSecret, transcriptHash); err != nil {
		return nil, nil, err
	}
	if requestSecret, err = hkdfKey(sharedSecret, transcriptHash, hkdfInfoRequestSecret, RequestSecretBytes); err != nil {
		return nil, nil, err
	}
	if exporter, err = hkdfKey(sharedSecret, transcriptHash, hkdfInfoExporter, ExporterBytes); err != nil {
		return nil, nil, err
	}
	return requestSecret, exporter, nil
}

func hkdfKey(secret, salt []byte, info string, size int) ([]byte, error) {
	key, err := hkdf.Key(sha256.New, secret, salt, info, size)
	if err != nil {
		return nil, fmt.Errorf("overenc: HKDF: %w", err)
	}
	return key, nil
}

// requestSalt is request_id || be64(timestamp).
func requestSalt(id RequestID, timestamp uint64) []byte {
	return binary.BigEndian.AppendUint64(append([]byte(nil), id[:]...), timestamp)
}

func requestAEAD(requestSecret []byte, id RequestID, timestamp uint64) (cipher.AEAD, error) {
	key, err := hkdfKey(requestSecret, requestSalt(id, timestamp), hkdfInfoRequestKey, keyBytes)
	if err != nil {
		return nil, err
	}
	return newAEAD(key)
}

func responseAEAD(requestSecret []byte, id RequestID, timestamp uint64, responseID [responseIDBytes]byte) (cipher.AEAD, error) {
	key, err := hkdfKey(requestSecret, append(requestSalt(id, timestamp), responseID[:]...), hkdfInfoResponseKey, keyBytes)
	if err != nil {
		return nil, err
	}
	return newAEAD(key)
}

// frameNonce is unique per frame because every request and response has its
// own key.
func frameNonce(frame uint64) []byte {
	return binary.BigEndian.AppendUint64(make([]byte, 4, 12), frame)
}

func requestAAD(sessionID []byte, id RequestID, timestamp uint64) []byte {
	aad := append([]byte(requestAADTagV2), sessionID...)
	aad = append(aad, id[:]...)
	aad = binary.BigEndian.AppendUint64(aad, timestamp)
	return append(aad, frameFinal)
}

// responseAADPrefix is the response AAD without its trailing final byte.
func responseAADPrefix(sessionID []byte, id RequestID, responseID [responseIDBytes]byte) []byte {
	aad := append([]byte(responseAADTagV2), sessionID...)
	aad = append(aad, id[:]...)
	return append(aad, responseID[:]...)
}

func checkSessionID(sessionID []byte) error {
	if len(sessionID) != SessionIDBytes {
		return fmt.Errorf("overenc: session id must be %d bytes, got %d", SessionIDBytes, len(sessionID))
	}
	return nil
}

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

// NewHolder derives the holder end of a session from the X-Wing shared secret
// and the verified identity transcript hash. It keeps neither.
func NewHolder(sharedSecret, transcriptHash, sessionID []byte) (*Holder, error) {
	requestSecret, exporter, err := deriveSessionSecrets(sharedSecret, transcriptHash)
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

// ResponseBody reads a response body frame by frame. A body that ends before
// its final frame fails with [ErrTruncated], even after earlier bytes were
// delivered.
type ResponseBody struct {
	r         io.Reader
	aead      cipher.AEAD // nil once the final frame is opened
	aadPrefix []byte
	next      uint64
	buf       []byte // opened plaintext not yet delivered
	err       error  // sticky; io.EOF after the final frame
}

// Read returns body bytes in order and io.EOF only after the final frame.
func (b *ResponseBody) Read(p []byte) (int, error) {
	for len(b.buf) == 0 && b.err == nil {
		b.err = b.readFrame()
	}
	if len(b.buf) == 0 {
		return 0, b.err
	}
	n := copy(p, b.buf)
	b.buf = b.buf[n:]
	return n, nil
}

// readFrame opens the next frame into b.buf and returns io.EOF after the final
// one.
func (b *ResponseBody) readFrame() error {
	var header [frameHeaderBytes]byte
	if _, err := io.ReadFull(b.r, header[:]); err != nil {
		return readError(err)
	}
	final := header[0]
	if final != frameMore && final != frameFinal {
		return fmt.Errorf("%w: frame %d final byte %#x", ErrMalformed, b.next, final)
	}
	size := binary.BigEndian.Uint32(header[1:])
	if size < gcmTagBytes || size > maxFrameCiphertext {
		return fmt.Errorf("%w: frame %d is %d bytes", ErrMalformed, b.next, size)
	}
	ciphertext := make([]byte, size)
	if _, err := io.ReadFull(b.r, ciphertext); err != nil {
		return readError(err)
	}
	aad := append(bytes.Clone(b.aadPrefix), final)
	plaintext, err := b.aead.Open(ciphertext[:0], frameNonce(b.next), ciphertext, aad)
	if err != nil {
		return fmt.Errorf("%w: response frame %d", ErrAuthenticationFailed, b.next)
	}
	b.next++
	if final == frameMore {
		b.buf = plaintext
		return nil
	}
	b.aead = nil
	if err := expectEOF(b.r); err != nil {
		return err
	}
	b.buf = plaintext
	return io.EOF
}

func readError(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return ErrTruncated
	}
	return fmt.Errorf("overenc: read response: %w", err)
}

func expectEOF(r io.Reader) error {
	var b [1]byte
	_, err := io.ReadFull(r, b[:])
	switch {
	case errors.Is(err, io.EOF):
		return nil
	case err == nil:
		return fmt.Errorf("%w: bytes after the final frame", ErrMalformed)
	default:
		return fmt.Errorf("overenc: read response: %w", err)
	}
}

// ServerSession is the router's end of a session: it opens requests and seals
// their responses. A ServerSession is safe for concurrent use; replay
// protection is the caller's, through [ReplayWindow].
type ServerSession struct {
	sessionID     []byte
	requestSecret []byte
	exporter      []byte
	random        io.Reader // nil means crypto/rand; golden vectors pin it
}

// NewServerSession derives the server end of a session from the X-Wing shared
// secret and the identity transcript hash. It keeps neither.
func NewServerSession(sharedSecret, transcriptHash, sessionID []byte) (*ServerSession, error) {
	if err := checkSessionID(sessionID); err != nil {
		return nil, err
	}
	requestSecret, exporter, err := deriveSessionSecrets(sharedSecret, transcriptHash)
	if err != nil {
		return nil, err
	}
	return &ServerSession{sessionID: bytes.Clone(sessionID), requestSecret: requestSecret, exporter: exporter}, nil
}

// Exporter returns the session's channel-binding exporter, never sent on the
// wire. The router forwards it to the backend as X-C8s-Exporter so a bearer
// credential bound to it is useless on any other session.
func (s *ServerSession) Exporter() []byte { return bytes.Clone(s.exporter) }

// OpenedRequest is an authenticated tunnel request. Its plaintext is not yet
// decoded ([DecodeRequest]) nor checked against replay ([ReplayWindow]).
type OpenedRequest struct {
	ID        RequestID
	Timestamp uint64
	Plaintext []byte
}

// OpenRequest authenticates and decrypts a request body.
func (s *ServerSession) OpenRequest(body []byte) (OpenedRequest, error) {
	const prefix = RequestIDBytes + timestampBytes
	if len(body) < prefix+gcmTagBytes {
		return OpenedRequest{}, fmt.Errorf("%w: request is %d bytes", ErrMalformed, len(body))
	}
	var req OpenedRequest
	copy(req.ID[:], body)
	req.Timestamp = binary.BigEndian.Uint64(body[RequestIDBytes:])
	aead, err := requestAEAD(s.requestSecret, req.ID, req.Timestamp)
	if err != nil {
		return OpenedRequest{}, err
	}
	req.Plaintext, err = aead.Open(nil, frameNonce(0), body[prefix:], requestAAD(s.sessionID, req.ID, req.Timestamp))
	if err != nil {
		return OpenedRequest{}, fmt.Errorf("%w: request", ErrAuthenticationFailed)
	}
	return req, nil
}

// NewResponseWriter starts the response to req under a fresh response ID.
// Nothing reaches w before frame 0.
func (s *ServerSession) NewResponseWriter(w io.Writer, req OpenedRequest) (*ResponseWriter, error) {
	random := s.random
	if random == nil {
		random = rand.Reader
	}
	var responseID [responseIDBytes]byte
	if _, err := io.ReadFull(random, responseID[:]); err != nil {
		return nil, fmt.Errorf("overenc: generate response id: %w", err)
	}
	aead, err := responseAEAD(s.requestSecret, req.ID, req.Timestamp, responseID)
	if err != nil {
		return nil, err
	}
	return &ResponseWriter{
		w:          w,
		aead:       aead,
		aadPrefix:  responseAADPrefix(s.sessionID, req.ID, responseID),
		responseID: responseID,
	}, nil
}

// ResponseWriter seals a response as frames: the head, then body frames, then
// a final frame. An empty body ends either with a final head
// ([ResponseWriter.WriteHeadOnly]) or, when the caller learns it is empty only
// after the head, with an empty final frame 1; holders accept both. A refusal
// ([ResponseWriter.WriteRefusal]) is a final frame 0. Each frame reaches the
// underlying writer in one Write call, so a writer that flushes per Write
// flushes per frame. A response abandoned
// without [ResponseWriter.Finish] has no final frame, which the holder reports
// as truncation. A ResponseWriter is not safe for concurrent use.
type ResponseWriter struct {
	w          io.Writer
	aead       cipher.AEAD // nil once the final frame is written
	aadPrefix  []byte
	responseID [responseIDBytes]byte
	next       uint64
	err        error // sticky write failure
}

var (
	errResponseOrder = errors.New("overenc: response frames written out of order")
	errFrameTooLarge = errors.New("overenc: frame plaintext exceeds one frame")
)

// WriteHead writes frame 0, the response head, ahead of a body. Nothing is
// written when it returns an error from encoding, such as [ErrHeadTooLarge].
func (rw *ResponseWriter) WriteHead(head types.TunnelResponseHead) error {
	return rw.writeHead(head, frameMore)
}

// WriteHeadOnly writes frame 0 as the final frame: a response with an empty
// body.
func (rw *ResponseWriter) WriteHeadOnly(head types.TunnelResponseHead) error {
	return rw.writeHead(head, frameFinal)
}

// WriteRefusal writes refusal as the whole response: a final frame 0 that the
// holder opens as a [*RefusalError].
func (rw *ResponseWriter) WriteRefusal(refusal types.TunnelRefusal) error {
	if refusal.Code == "" {
		return errors.New("overenc: refusal without an error code")
	}
	return rw.writeHead(refusal, frameFinal)
}

func (rw *ResponseWriter) writeHead(head any, final byte) error {
	if rw.next != 0 {
		return errResponseOrder
	}
	plaintext, err := encodeResponseHead(head, final == frameFinal)
	if err != nil {
		return err
	}
	if len(plaintext) > maxFramePlaintext {
		return fmt.Errorf("%w: %d bytes", ErrHeadTooLarge, len(plaintext))
	}
	return rw.writeFrame(rw.responseID[:], plaintext, final)
}

// Write seals p as body frames.
func (rw *ResponseWriter) Write(p []byte) (int, error) {
	if rw.next == 0 {
		return 0, errResponseOrder
	}
	written := 0
	for len(p) > 0 {
		chunk := p[:min(len(p), maxFramePlaintext)]
		if err := rw.writeFrame(nil, chunk, frameMore); err != nil {
			return written, err
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}

// Finish writes the final frame unless [ResponseWriter.WriteHeadOnly] already
// did.
func (rw *ResponseWriter) Finish() error {
	if rw.next == 0 {
		return errResponseOrder
	}
	if rw.aead == nil && rw.err == nil {
		return nil // WriteHeadOnly ended the response
	}
	return rw.writeFrame(nil, nil, frameFinal)
}

func (rw *ResponseWriter) writeFrame(prefix, plaintext []byte, final byte) error {
	if rw.err != nil {
		return rw.err
	}
	if rw.aead == nil {
		return errResponseOrder
	}
	if len(plaintext) > maxFramePlaintext {
		return errFrameTooLarge
	}
	frame := make([]byte, 0, len(prefix)+frameHeaderBytes+len(plaintext)+gcmTagBytes)
	frame = append(frame, prefix...)
	frame = append(frame, final, 0, 0, 0, 0)
	aad := append(bytes.Clone(rw.aadPrefix), final)
	frame = rw.aead.Seal(frame, frameNonce(rw.next), plaintext, aad)
	binary.BigEndian.PutUint32(frame[len(prefix)+1:], uint32(len(plaintext)+gcmTagBytes))
	rw.next++
	if final == frameFinal {
		rw.aead = nil
	}
	if _, err := rw.w.Write(frame); err != nil {
		rw.err = fmt.Errorf("overenc: write response frame: %w", err)
		return rw.err
	}
	return nil
}
