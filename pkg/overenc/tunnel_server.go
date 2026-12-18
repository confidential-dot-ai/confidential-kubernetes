package overenc

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
)

// ServerSession is the router's end of a session: it opens requests and seals
// their responses. A ServerSession is safe for concurrent use; replay
// protection is the caller's, through [ReplayWindow].
type ServerSession struct {
	sessionID     []byte
	requestSecret []byte
	exporter      []byte
	following     bool
	random        io.Reader // nil means crypto/rand; golden vectors pin it
}

// NewServerSession derives the server end of a strict session from the X-Wing
// shared secret and the identity transcript hash. It keeps neither.
func NewServerSession(sharedSecret, transcriptHash, sessionID []byte) (*ServerSession, error) {
	return newServerSession(sharedSecret, transcriptHash, sessionID, hkdfInfoRequestSecret)
}

// NewFollowingServerSession is [NewServerSession] for a following session.
// Its request secret differs from a strict session's of the same handshake, so
// a holder of the other kind authenticates no request.
func NewFollowingServerSession(sharedSecret, transcriptHash, sessionID []byte) (*ServerSession, error) {
	return newServerSession(sharedSecret, transcriptHash, sessionID, hkdfInfoFollowingRequestSecret)
}

func newServerSession(sharedSecret, transcriptHash, sessionID []byte, requestInfo string) (*ServerSession, error) {
	if err := checkSessionID(sessionID); err != nil {
		return nil, err
	}
	requestSecret, exporter, err := deriveSessionSecrets(sharedSecret, transcriptHash, requestInfo)
	if err != nil {
		return nil, err
	}
	return &ServerSession{
		sessionID:     bytes.Clone(sessionID),
		requestSecret: requestSecret,
		exporter:      exporter,
		following:     requestInfo == hkdfInfoFollowingRequestSecret,
	}, nil
}

// Following reports whether the session is a following one: its requests may
// name the digests they hold to. A strict session holds to its handshake's.
func (s *ServerSession) Following() bool { return s.following }

// Exporter returns the session's channel-binding exporter, derived from the
// handshake secrets rather than carried on the client-to-router tunnel. The
// router forwards it in X-C8s-Exporter to every backend of the session so a
// bearer credential bound to it is useless on any other session.
func (s *ServerSession) Exporter() []byte { return bytes.Clone(s.exporter) }

// Erase overwrites the session's request secret and exporter. Callers must
// not use the session after it.
func (s *ServerSession) Erase() {
	clear(s.requestSecret)
	clear(s.exporter)
}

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
