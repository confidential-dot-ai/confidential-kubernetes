package overenc

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

func sessionPair(t *testing.T) (*ServerSession, *Holder) {
	t.Helper()
	ss := bytes.Repeat([]byte{0x3C}, 32)
	th, id := testTranscriptHash(0xA5), testSessionID(0x0F)
	server, err := NewServerSession(ss, th, id)
	if err != nil {
		t.Fatal(err)
	}
	holder, err := NewHolder(ss, th, id)
	if err != nil {
		t.Fatal(err)
	}
	return server, holder
}

func statusHead(status int) types.TunnelResponseHead {
	return types.TunnelResponseHead{Status: status}
}

// openedRequest is what the server opens from sealed.
func openedRequest(sealed *SealedRequest) OpenedRequest {
	return OpenedRequest{ID: sealed.id, Timestamp: sealed.timestamp}
}

// respond opens body at server and seals head plus bodyParts as its response.
func respond(t *testing.T, server *ServerSession, body []byte, head types.TunnelResponseHead, bodyParts ...[]byte) []byte {
	t.Helper()
	req, err := server.OpenRequest(body)
	if err != nil {
		t.Fatal(err)
	}
	var wire bytes.Buffer
	rw, err := server.NewResponseWriter(&wire, req)
	if err != nil {
		t.Fatal(err)
	}
	if err := rw.WriteHead(head); err != nil {
		t.Fatal(err)
	}
	for _, part := range bodyParts {
		if _, err := rw.Write(part); err != nil {
			t.Fatal(err)
		}
	}
	if err := rw.Finish(); err != nil {
		t.Fatal(err)
	}
	return wire.Bytes()
}

func readResponse(sealed *SealedRequest, wire []byte) (head types.TunnelResponseHead, body []byte, err error) {
	head, reader, err := sealed.OpenResponse(bytes.NewReader(wire))
	if err != nil {
		return head, nil, err
	}
	body, err = io.ReadAll(reader)
	return head, body, err
}

// splitFrames splits a response wire body into its response ID and frames,
// each frame with its header.
func splitFrames(t *testing.T, wire []byte) (responseID []byte, frames [][]byte) {
	t.Helper()
	responseID, rest := wire[:responseIDBytes], wire[responseIDBytes:]
	for len(rest) > 0 {
		size := frameHeaderBytes + int(binary.BigEndian.Uint32(rest[1:frameHeaderBytes]))
		frames, rest = append(frames, rest[:size]), rest[size:]
	}
	return responseID, frames
}

// headOfSize returns a head whose encoding is size bytes.
func headOfSize(t *testing.T, size int) types.TunnelResponseHead {
	t.Helper()
	for n := size; n > 0; n-- {
		head := types.TunnelResponseHead{Status: 200, Headers: []types.HeaderField{{Name: "X", Value: strings.Repeat("a", n)}}}
		encoded, err := envelopeEncoder.Marshal(head)
		if err != nil {
			t.Fatal(err)
		}
		if len(encoded) == size {
			return head
		}
	}
	t.Fatalf("no head encodes to %d bytes", size)
	return types.TunnelResponseHead{}
}

func TestTunnelRoundTrip(t *testing.T) {
	server, holder := sessionPair(t)
	sealed, err := holder.SealRequest([]byte("GET /"))
	if err != nil {
		t.Fatal(err)
	}
	req, err := server.OpenRequest(sealed.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(req.Plaintext) != "GET /" || req.ID != sealed.id {
		t.Fatalf("OpenRequest = %q id %x, want %q id %x", req.Plaintext, req.ID, "GET /", sealed.id)
	}

	large := bytes.Repeat([]byte{'e'}, maxFramePlaintext+1)
	wire := respond(t, server, sealed.Body, statusHead(200), []byte("first"), large)
	_, frames := splitFrames(t, wire)
	if len(frames) != 5 {
		t.Fatalf("response frames = %d, want 5 (head, first, large split in two, final)", len(frames))
	}
	for i, frame := range frames {
		if len(frame)-frameHeaderBytes > maxFrameCiphertext {
			t.Fatalf("frame %d ciphertext = %d bytes, want at most %d", i, len(frame)-frameHeaderBytes, maxFrameCiphertext)
		}
	}
	head, body, err := readResponse(sealed, wire)
	if err != nil {
		t.Fatal(err)
	}
	if want := append([]byte("first"), large...); head.Status != 200 || !bytes.Equal(body, want) {
		t.Fatalf("response = status %d body %d bytes, want status 200 body %d bytes", head.Status, len(body), len(want))
	}
	if !bytes.Equal(holder.Exporter(), server.Exporter()) || len(server.Exporter()) != ExporterBytes {
		t.Fatalf("exporters = %x and %x, want equal %d bytes", holder.Exporter(), server.Exporter(), ExporterBytes)
	}
}

func TestTunnelHeadOnlyResponse(t *testing.T) {
	server, holder := sessionPair(t)
	sealed, err := holder.SealRequest(nil)
	if err != nil {
		t.Fatal(err)
	}
	var wire bytes.Buffer
	rw, err := server.NewResponseWriter(&wire, openedRequest(sealed))
	if err != nil {
		t.Fatal(err)
	}
	if err := rw.WriteHeadOnly(statusHead(204)); err != nil {
		t.Fatal(err)
	}
	if _, err := rw.Write([]byte("late")); err == nil {
		t.Fatal("Write after WriteHeadOnly = nil, want an error")
	}
	if err := rw.Finish(); err != nil {
		t.Fatalf("Finish after WriteHeadOnly = %v, want nil", err)
	}
	head, body, err := readResponse(sealed, wire.Bytes())
	if err != nil || head.Status != 204 || len(body) != 0 {
		t.Fatalf("readResponse = status %d, %q, %v, want 204, empty, nil", head.Status, body, err)
	}
}

func TestTunnelEmptyBodyAfterHead(t *testing.T) {
	server, holder := sessionPair(t)
	sealed, err := holder.SealRequest(nil)
	if err != nil {
		t.Fatal(err)
	}
	wire := respond(t, server, sealed.Body, statusHead(200))
	if _, frames := splitFrames(t, wire); len(frames) != 2 || frames[1][0] != frameFinal {
		t.Fatalf("WriteHead then Finish = %d frames, want a head and an empty final frame", len(frames))
	}
	head, body, err := readResponse(sealed, wire)
	if err != nil || head.Status != 200 || len(body) != 0 {
		t.Fatalf("readResponse = status %d, %q, %v, want 200, empty, nil", head.Status, body, err)
	}
}

// failingWriter accepts ok writes, then fails every later one.
type failingWriter struct {
	ok     int
	writes int
	err    error
}

func (w *failingWriter) Write(p []byte) (int, error) {
	w.writes++
	if w.writes > w.ok {
		return 0, w.err
	}
	return len(p), nil
}

func TestResponseWriterFailureIsSticky(t *testing.T) {
	server, _ := sessionPair(t)
	writeErr := errors.New("connection reset")
	w := &failingWriter{ok: 1, err: writeErr}
	rw, err := server.NewResponseWriter(w, OpenedRequest{ID: RequestID{1}})
	if err != nil {
		t.Fatal(err)
	}
	if err := rw.WriteHead(statusHead(200)); err != nil {
		t.Fatal(err)
	}
	if _, err := rw.Write([]byte("lost")); !errors.Is(err, writeErr) {
		t.Fatalf("Write = %v, want %v", err, writeErr)
	}
	// A retry must not seal again: it would reuse the failed frame's nonce.
	if _, err := rw.Write([]byte("retry")); !errors.Is(err, writeErr) {
		t.Fatalf("Write after a failure = %v, want %v", err, writeErr)
	}
	if err := rw.Finish(); !errors.Is(err, writeErr) {
		t.Fatalf("Finish after a failure = %v, want %v", err, writeErr)
	}
	if w.writes != 2 || rw.next != 2 {
		t.Fatalf("after a failure: %d writes, next frame %d, want 2 and 2", w.writes, rw.next)
	}
}

// errorAfter serves data, then fails with err instead of io.EOF.
type errorAfter struct {
	data []byte
	err  error
}

func (r *errorAfter) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, r.err
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

func TestResponseBodyReportsReadErrors(t *testing.T) {
	server, holder := sessionPair(t)
	sealed, err := holder.SealRequest(nil)
	if err != nil {
		t.Fatal(err)
	}
	wire := respond(t, server, sealed.Body, statusHead(200), []byte("body"))
	_, frames := splitFrames(t, wire)
	readErr := errors.New("connection reset")
	tests := []struct {
		name string
		data []byte
	}{
		{name: "inside a frame", data: wire[:len(wire)-1]},
		{name: "after the final frame", data: wire},
		{name: "before the final frame", data: wire[:len(wire)-len(frames[len(frames)-1])]},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			head, body, err := sealed.OpenResponse(&errorAfter{data: bytes.Clone(tt.data), err: readErr})
			if err == nil {
				_, err = io.ReadAll(body)
			}
			if head.Status != 200 || !errors.Is(err, readErr) || errors.Is(err, ErrTruncated) {
				t.Fatalf("read with a failing reader = status %d, %v, want 200, %v", head.Status, err, readErr)
			}
		})
	}
}

func TestResponseWriterOrder(t *testing.T) {
	server, _ := sessionPair(t)
	var wire bytes.Buffer
	rw, err := server.NewResponseWriter(&wire, OpenedRequest{ID: RequestID{1}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rw.Write([]byte("body")); err == nil {
		t.Fatal("Write before the head = nil, want an error")
	}
	if err := rw.Finish(); err == nil {
		t.Fatal("Finish before the head = nil, want an error")
	}
	if err := rw.WriteHead(headOfSize(t, maxFramePlaintext+1)); !errors.Is(err, ErrHeadTooLarge) {
		t.Fatalf("WriteHead(oversized) = %v, want %v", err, ErrHeadTooLarge)
	}
	if wire.Len() != 0 {
		t.Fatalf("oversized head wrote %d bytes, want 0", wire.Len())
	}
	if err := rw.writeFrame(nil, make([]byte, maxFramePlaintext+1), frameMore); !errors.Is(err, errFrameTooLarge) {
		t.Fatalf("writeFrame(oversized) = %v, want %v", err, errFrameTooLarge)
	}
	if wire.Len() != 0 {
		t.Fatalf("oversized frame wrote %d bytes, want 0", wire.Len())
	}
	if err := rw.WriteHead(headOfSize(t, maxFramePlaintext)); err != nil {
		t.Fatalf("WriteHead(one full frame) = %v, want nil", err)
	}
}

func TestOpenRequestRejectsTampering(t *testing.T) {
	server, holder := sessionPair(t)
	sealed, err := holder.SealRequest([]byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	flip := func(i int) []byte {
		body := bytes.Clone(sealed.Body)
		body[i] ^= 0x01
		return body
	}
	tests := []struct {
		name string
		body []byte
		want error
	}{
		{name: "request id", body: flip(0), want: ErrAuthenticationFailed},
		{name: "timestamp", body: flip(RequestIDBytes + timestampBytes - 1), want: ErrAuthenticationFailed},
		{name: "ciphertext", body: flip(len(sealed.Body) - 1), want: ErrAuthenticationFailed},
		{name: "ciphertext truncated", body: sealed.Body[:len(sealed.Body)-1], want: ErrAuthenticationFailed},
		{name: "shorter than a tag", body: sealed.Body[:RequestIDBytes+timestampBytes+gcmTagBytes-1], want: ErrMalformed},
		{name: "empty", body: nil, want: ErrMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := server.OpenRequest(tt.body); !errors.Is(err, tt.want) {
				t.Fatalf("OpenRequest = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestOpenResponseRejectsTampering(t *testing.T) {
	server, holder := sessionPair(t)
	sealed, err := holder.SealRequest([]byte("GET /"))
	if err != nil {
		t.Fatal(err)
	}
	wire := respond(t, server, sealed.Body, statusHead(200), []byte("one"), []byte("two"))
	responseID, frames := splitFrames(t, wire)
	join := func(frames ...[]byte) []byte {
		return bytes.Join(append([][]byte{responseID}, frames...), nil)
	}
	edit := func(frame int, change func([]byte)) []byte {
		edited := slices.Clone(frames)
		edited[frame] = bytes.Clone(frames[frame])
		change(edited[frame])
		return join(edited...)
	}
	setSize := func(size uint32) func([]byte) {
		return func(f []byte) { binary.BigEndian.PutUint32(f[1:], size) }
	}
	otherID := bytes.Clone(responseID)
	otherID[0] ^= 0x01

	tests := []struct {
		name string
		wire []byte
		want error
	}{
		{name: "response id", wire: append(otherID, wire[responseIDBytes:]...), want: ErrAuthenticationFailed},
		{name: "head final byte set", wire: edit(0, func(f []byte) { f[0] = frameFinal }), want: ErrAuthenticationFailed},
		{name: "final byte cleared", wire: edit(3, func(f []byte) { f[0] = frameMore }), want: ErrAuthenticationFailed},
		{name: "final byte invalid", wire: edit(1, func(f []byte) { f[0] = 0x02 }), want: ErrMalformed},
		{name: "frame length grown", wire: edit(1, setSize(uint32(len(frames[1])-frameHeaderBytes+1))), want: ErrAuthenticationFailed},
		{name: "frame length shrunk", wire: edit(1, setSize(uint32(len(frames[1])-frameHeaderBytes-1))), want: ErrAuthenticationFailed},
		{name: "frame length below a tag", wire: edit(1, setSize(gcmTagBytes-1)), want: ErrMalformed},
		{name: "frame length oversized", wire: edit(1, setSize(maxFrameCiphertext+1)), want: ErrMalformed},
		{name: "ciphertext", wire: edit(2, func(f []byte) { f[frameHeaderBytes] ^= 0x01 }), want: ErrAuthenticationFailed},
		{name: "frames swapped", wire: join(frames[0], frames[2], frames[1], frames[3]), want: ErrAuthenticationFailed},
		{name: "frame dropped", wire: join(frames[0], frames[2], frames[3]), want: ErrAuthenticationFailed},
		{name: "final frame missing", wire: join(frames[:3]...), want: ErrTruncated},
		{name: "cut inside a frame", wire: wire[:len(wire)-1], want: ErrTruncated},
		{name: "cut inside the response id", wire: wire[:responseIDBytes-1], want: ErrTruncated},
		{name: "trailing byte", wire: append(bytes.Clone(wire), 0x00), want: ErrMalformed},
		{name: "trailing frame", wire: join(append(frames, frames[3])...), want: ErrMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, _, err := readResponse(sealed, tt.wire); !errors.Is(err, tt.want) {
				t.Fatalf("readResponse = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestResponseBodyDeliversBytesBeforeTruncation(t *testing.T) {
	server, holder := sessionPair(t)
	sealed, err := holder.SealRequest(nil)
	if err != nil {
		t.Fatal(err)
	}
	wire := respond(t, server, sealed.Body, statusHead(200), []byte("delivered"))
	_, frames := splitFrames(t, wire)
	truncated := wire[:len(wire)-len(frames[len(frames)-1])]
	_, body, err := readResponse(sealed, truncated)
	if string(body) != "delivered" || !errors.Is(err, ErrTruncated) {
		t.Fatalf("readResponse = %q, %v, want %q, %v", body, err, "delivered", ErrTruncated)
	}
}

func TestResponseBoundToItsRequest(t *testing.T) {
	server, holder := sessionPair(t)
	a, err := holder.SealRequest([]byte("a"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := holder.SealRequest([]byte("b"))
	if err != nil {
		t.Fatal(err)
	}
	wireA := respond(t, server, a.Body, statusHead(200))
	if _, _, err := readResponse(b, wireA); !errors.Is(err, ErrAuthenticationFailed) {
		t.Fatalf("response to a opened for b = %v, want %v", err, ErrAuthenticationFailed)
	}
}

// TestResponseBoundToItsTimestamp: the response key's salt carries the
// request's timestamp, which the response AAD does not.
func TestResponseBoundToItsTimestamp(t *testing.T) {
	server, holder := sessionPair(t)
	sealed, err := holder.SealRequest(nil)
	if err != nil {
		t.Fatal(err)
	}
	wire := respond(t, server, sealed.Body, statusHead(200))
	other := *sealed
	other.timestamp++
	if _, _, err := readResponse(&other, wire); !errors.Is(err, ErrAuthenticationFailed) {
		t.Fatalf("response opened for another timestamp = %v, want %v", err, ErrAuthenticationFailed)
	}
}

func TestRequestDoesNotOpenAsResponse(t *testing.T) {
	_, holder := sessionPair(t)
	sealed, err := holder.SealRequest([]byte("reflected"))
	if err != nil {
		t.Fatal(err)
	}
	ciphertext := sealed.Body[RequestIDBytes+timestampBytes:]
	wire := make([]byte, responseIDBytes, responseIDBytes+frameHeaderBytes+len(ciphertext))
	wire = append(wire, frameFinal)
	wire = binary.BigEndian.AppendUint32(wire, uint32(len(ciphertext)))
	wire = append(wire, ciphertext...)
	if _, _, err := readResponse(sealed, wire); !errors.Is(err, ErrAuthenticationFailed) {
		t.Fatalf("request reflected as response = %v, want %v", err, ErrAuthenticationFailed)
	}
}

func TestSharedSessionHolders(t *testing.T) {
	server, origin := sessionPair(t)
	var mu sync.Mutex
	window := NewReplayWindow(1024)
	var wg sync.WaitGroup
	for h := range 2 {
		holder, err := NewHolderFromSecret(testSessionID(0x0F), origin.RequestSecret())
		if err != nil {
			t.Fatal(err)
		}
		if holder.Exporter() != nil {
			t.Fatalf("Exporter() of an exported holder = %x, want nil", holder.Exporter())
		}
		wg.Go(func() {
			for i := range 50 {
				msg := fmt.Sprintf("holder %d request %d", h, i)
				sealed, err := holder.SealRequest([]byte(msg))
				if err != nil {
					t.Error(err)
					return
				}
				req, err := server.OpenRequest(sealed.Body)
				if err != nil {
					t.Error(err)
					return
				}
				mu.Lock()
				err = window.Accept(req.ID, req.Timestamp, req.Timestamp)
				mu.Unlock()
				if err != nil {
					t.Errorf("Accept(%q) = %v, want nil", msg, err)
					return
				}
				var wire bytes.Buffer
				rw, err := server.NewResponseWriter(&wire, req)
				if err != nil {
					t.Error(err)
					return
				}
				head := types.TunnelResponseHead{Status: 200, Headers: []types.HeaderField{{Name: "X-Echo", Value: string(req.Plaintext)}}}
				if err := rw.WriteHeadOnly(head); err != nil {
					t.Error(err)
					return
				}
				got, _, err := readResponse(sealed, wire.Bytes())
				if err != nil || len(got.Headers) != 1 || got.Headers[0].Value != msg {
					t.Errorf("readResponse = %v, %v, want X-Echo %q, nil", got, err, msg)
					return
				}
			}
		})
	}
	wg.Wait()
}

func TestServerSessionEraseOverwritesItsSecrets(t *testing.T) {
	server, _ := sessionPair(t)
	server.Erase()
	if !bytes.Equal(server.requestSecret, make([]byte, RequestSecretBytes)) {
		t.Fatalf("request secret after Erase = %x, want zeros", server.requestSecret)
	}
	if !bytes.Equal(server.exporter, make([]byte, ExporterBytes)) {
		t.Fatalf("exporter after Erase = %x, want zeros", server.exporter)
	}
}

// TestNewAEADErasingKey: the key is overwritten, and the AEAD still seals as
// one built from a copy of it.
func TestNewAEADErasingKey(t *testing.T) {
	key := bytes.Repeat([]byte{0x5A}, keyBytes)
	block, err := aes.NewCipher(bytes.Clone(key))
	if err != nil {
		t.Fatal(err)
	}
	reference, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := newAEADErasingKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(key, make([]byte, keyBytes)) {
		t.Fatalf("key after newAEADErasingKey = %x, want zeros", key)
	}
	got := aead.Seal(nil, frameNonce(0), []byte("frame"), nil)
	if want := reference.Seal(nil, frameNonce(0), []byte("frame"), nil); !bytes.Equal(got, want) {
		t.Fatalf("sealed under the erased key's cipher = %x, want %x", got, want)
	}
}

func TestSessionConstructorsRejectWrongSizes(t *testing.T) {
	ss, th, id := bytes.Repeat([]byte{1}, 32), testTranscriptHash(0xA5), testSessionID(0x0F)
	tests := []struct {
		name    string
		run     func() error
		wantErr string
	}{
		{
			name: "holder session id short",
			run: func() error {
				_, err := NewHolder(ss, th, id[:8])
				return err
			},
			wantErr: "session id must be 16 bytes, got 8",
		},
		{
			name: "holder shared secret short",
			run: func() error {
				_, err := NewHolder(ss[:16], th, id)
				return err
			},
			wantErr: "shared secret must be 32 bytes, got 16",
		},
		{
			name: "request secret short",
			run: func() error {
				_, err := NewHolderFromSecret(id, ss[:31])
				return err
			},
			wantErr: "request secret must be 32 bytes, got 31",
		},
		{
			name: "server session id short",
			run: func() error {
				_, err := NewServerSession(ss, th, id[:8])
				return err
			},
			wantErr: "session id must be 16 bytes, got 8",
		},
		{
			name: "server transcript hash short",
			run: func() error {
				_, err := NewServerSession(ss, th[:32], id)
				return err
			},
			wantErr: "identity transcript hash must be 48 bytes, got 32",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.run(); err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

// TestSessionKinds: each kind's holder opens its own server's requests and
// responses, and authenticates nothing at a server of the other kind.
func TestSessionKinds(t *testing.T) {
	ss, th, id := bytes.Repeat([]byte{0x3C}, 32), testTranscriptHash(0xA5), testSessionID(0x0F)
	servers := map[string]func([]byte, []byte, []byte) (*ServerSession, error){
		"strict":    NewServerSession,
		"following": NewFollowingServerSession,
	}
	holders := map[string]func([]byte, []byte, []byte) (*Holder, error){
		"strict":    NewHolder,
		"following": NewFollowingHolder,
	}
	for serverKind, newServer := range servers {
		for holderKind, newHolder := range holders {
			t.Run(holderKind+" holder at a "+serverKind+" server", func(t *testing.T) {
				server, err := newServer(ss, th, id)
				if err != nil {
					t.Fatal(err)
				}
				if got, want := server.Following(), serverKind == "following"; got != want {
					t.Fatalf("Following() = %v, want %v", got, want)
				}
				holder, err := newHolder(ss, th, id)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(holder.Exporter(), server.Exporter()) {
					t.Fatal("the exporter depends on the session kind")
				}
				sealed, err := holder.SealRequest([]byte("request"))
				if err != nil {
					t.Fatal(err)
				}
				_, err = server.OpenRequest(sealed.Body)
				if serverKind != holderKind {
					if !errors.Is(err, ErrAuthenticationFailed) {
						t.Fatalf("OpenRequest(other kind) = %v, want %v", err, ErrAuthenticationFailed)
					}
					return
				}
				if err != nil {
					t.Fatalf("OpenRequest(same kind) = %v, want nil", err)
				}
				head, body, err := readResponse(sealed, respond(t, server, sealed.Body, statusHead(200), []byte("body")))
				if err != nil || head.Status != 200 || string(body) != "body" {
					t.Fatalf("OpenResponse(same kind) = %d %q, %v, want 200 \"body\"", head.Status, body, err)
				}
			})
		}
	}
}
