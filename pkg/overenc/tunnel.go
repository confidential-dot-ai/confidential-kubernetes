package overenc

import (
	"bytes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

const (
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

func checkSessionID(sessionID []byte) error {
	if len(sessionID) != SessionIDBytes {
		return fmt.Errorf("overenc: session id must be %d bytes, got %d", SessionIDBytes, len(sessionID))
	}
	return nil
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
