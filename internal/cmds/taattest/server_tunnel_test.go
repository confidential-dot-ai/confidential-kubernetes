package taattest

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/time/rate"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/routing"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/overenc"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

const (
	tunnelEndpoint = wellKnownPrefix + "/tunnel"
	// liveSession is the id of the session newTunnelServer holds.
	liveSession = "live"
	// tunnelClientIP is the client the front door names on a tunnel post.
	tunnelClientIP = "203.0.113.7"
)

// budgetRouter is testRouter with the tunnel budget under the test's control:
// it records every charge, counts the releases, and admits nothing while full.
type budgetRouter struct {
	testRouter
	full     bool
	charges  []budgetCharge
	releases int
}

// budgetCharge is one Acquire: the bucket charged and the bytes reserved.
type budgetCharge struct {
	client string
	bytes  int64
}

func (b *budgetRouter) Acquire(client string, recordBytes int64) (func(), bool) {
	b.charges = append(b.charges, budgetCharge{client: client, bytes: recordBytes})
	if b.full {
		return nil, false
	}
	release := func() {
		b.releases++
	}
	return release, true
}

// deadlineRecorder records a response and accepts the I/O deadlines the tunnel
// sets, which a bare recorder refuses.
type deadlineRecorder struct {
	*httptest.ResponseRecorder
}

func (deadlineRecorder) SetReadDeadline(time.Time) error { return nil }

func (deadlineRecorder) SetWriteDeadline(time.Time) error { return nil }

// undeclaredBody is a request body whose length the request does not declare.
type undeclaredBody struct {
	io.Reader
}

// trickleReader hands out its payload in small reads, pausing before each, as
// a client uploading a record over a slow link does.
type trickleReader struct {
	payload []byte
	chunk   int
	pause   time.Duration
}

func (t *trickleReader) Read(p []byte) (int, error) {
	if len(t.payload) == 0 {
		return 0, io.EOF
	}
	time.Sleep(t.pause)
	n := copy(p[:min(len(p), t.chunk)], t.payload)
	t.payload = t.payload[n:]
	return n, nil
}

// newTunnelServer serves the tunnel over router and holds one live session, for
// the refusals that answer before anything is decrypted.
func newTunnelServer(t *testing.T, router Router) *Server {
	t.Helper()
	srv := NewServer(Config{Routes: router})
	srv.sessions[liveSession] = &establishedSession{server: &overenc.ServerSession{}, createdAt: time.Now(), lastUsed: time.Now(), replay: overenc.NewReplayWindow(1)}
	return srv
}

// tunnelRequest is a POST of body to the tunnel naming session.
func tunnelRequest(session string, body io.Reader) *http.Request {
	req := httptest.NewRequest(http.MethodPost, tunnelEndpoint, body)
	req.Header.Set(sessionHeader, session)
	return req
}

// refusalCode is the error code of a recorded refusal.
func refusalCode(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var refusal types.ErrorResponse
	if err := json.Unmarshal(w.Body.Bytes(), &refusal); err != nil {
		t.Fatalf("refusal body %q: %v", w.Body.String(), err)
	}
	return refusal.Error
}

// postTunnelRecord posts body as a tunnel record from the client the front
// door names, and returns the HTTP status.
func postTunnelRecord(t *testing.T, base, session string, body io.Reader) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, base+tunnelEndpoint, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(sessionHeader, session)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Real-IP", tunnelClientIP)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

// sealedRecord seals req and returns the body a client posts.
func sealedRecord(t *testing.T, h *overenc.Holder, req types.TunnelRequest) []byte {
	t.Helper()
	return sealTunnelRequest(t, h, req).Body
}

// TestTunnelRefusalsBeforeTheBodyCloseTheConnection pins the refusals that
// answer before the record is read: each closes the connection, so net/http
// never waits on a body nobody reads, and only a request the budget was asked
// about is charged.
func TestTunnelRefusalsBeforeTheBodyCloseTheConnection(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		session     string
		length      int64
		full        bool
		wantStatus  int
		wantCode    string
		wantCharges int
	}{
		{
			name:        "no session",
			session:     "",
			length:      1024,
			wantStatus:  http.StatusUnauthorized,
			wantCode:    types.ErrorCodeChannelError,
			wantCharges: 0,
		},
		{
			name:        "record over the cap",
			session:     liveSession,
			length:      tunnelBodyLimit + 1,
			wantStatus:  http.StatusRequestEntityTooLarge,
			wantCode:    types.ErrorCodeChannelError,
			wantCharges: 0,
		},
		{
			name:        "budget full",
			session:     liveSession,
			length:      1024,
			full:        true,
			wantStatus:  http.StatusServiceUnavailable,
			wantCode:    types.ErrorCodeTunnelBusy,
			wantCharges: 1,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			budget := &budgetRouter{full: tc.full}
			srv := newTunnelServer(t, budget)
			req := tunnelRequest(tc.session, strings.NewReader("record"))
			req.ContentLength = tc.length
			w := httptest.NewRecorder()

			srv.handleTunnel(w, req)

			if w.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", w.Code, tc.wantStatus)
			}
			if code := refusalCode(t, w); code != tc.wantCode {
				t.Fatalf("error code = %q, want %q", code, tc.wantCode)
			}
			if got := w.Header().Get("Connection"); got != "close" {
				t.Fatalf("Connection = %q, want close", got)
			}
			if len(budget.charges) != tc.wantCharges {
				t.Fatalf("budget charges = %v, want %d", budget.charges, tc.wantCharges)
			}
			if budget.releases != 0 {
				t.Fatalf("a refusal released the budget %d times, want 0", budget.releases)
			}
		})
	}
}

// TestTunnelRefusesWithoutIODeadlines pins the exit for a connection whose
// deadlines cannot be set: a request that cannot be timed out is refused and
// holds no budget.
func TestTunnelRefusesWithoutIODeadlines(t *testing.T) {
	t.Parallel()
	budget := &budgetRouter{}
	srv := newTunnelServer(t, budget)
	w := httptest.NewRecorder()

	srv.handleTunnel(w, tunnelRequest(liveSession, strings.NewReader("record")))

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", w.Code)
	}
	if code := refusalCode(t, w); code != types.ErrorCodeInternal {
		t.Fatalf("error code = %q, want %q", code, types.ErrorCodeInternal)
	}
	if budget.releases != 1 {
		t.Fatalf("budget releases = %d, want 1", budget.releases)
	}
}

// TestTunnelCapsAnUndeclaredRecord pins the cap on a record that declares no
// length: the body is read no further than the cap, and that refusal comes
// from the read, so it keeps the connection the declared-length refusal closes.
func TestTunnelCapsAnUndeclaredRecord(t *testing.T) {
	t.Parallel()
	budget := &budgetRouter{}
	srv := newTunnelServer(t, budget)
	oversized := make([]byte, tunnelBodyLimit+1)
	req := tunnelRequest(liveSession, undeclaredBody{bytes.NewReader(oversized)})
	w := deadlineRecorder{httptest.NewRecorder()}

	srv.handleTunnel(w, req)

	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", w.Code)
	}
	if code := refusalCode(t, w.ResponseRecorder); code != types.ErrorCodeChannelError {
		t.Fatalf("error code = %q, want %q", code, types.ErrorCodeChannelError)
	}
	if got := w.Header().Get("Connection"); got != "" {
		t.Fatalf("Connection = %q, want unset: the record was read, not refused before it", got)
	}
	if len(budget.charges) != 1 || budget.charges[0].bytes != tunnelBodyLimit {
		t.Fatalf("budget charges = %v, want one of %d bytes", budget.charges, tunnelBodyLimit)
	}
	if budget.releases != 1 {
		t.Fatalf("budget releases = %d, want 1", budget.releases)
	}
}

// TestTunnelChargesTheRecordItMayRead pins what one tunnelled request reserves:
// a declared record is charged its own length, one declaring none is charged
// the cap it may grow to, and both go to the client's bucket.
func TestTunnelChargesTheRecordItMayRead(t *testing.T) {
	budget := &budgetRouter{testRouter: testRoutes(t)}
	_, ts, _ := newTestServerWith(t, func(srv *Server) {
		srv.routes = budget
	})
	channel, sessionID := establishSession(t, ts.URL, make([]byte, 32))
	declared := sealedRecord(t, channel, types.TunnelRequest{Method: "GET", Path: "/declared"})
	undeclared := sealedRecord(t, channel, types.TunnelRequest{Method: "GET", Path: "/undeclared"})

	if code := postTunnelRecord(t, ts.URL, sessionID, bytes.NewReader(declared)); code != http.StatusOK {
		t.Fatalf("tunnel with a declared length = %d, want 200", code)
	}
	if code := postTunnelRecord(t, ts.URL, sessionID, undeclaredBody{bytes.NewReader(undeclared)}); code != http.StatusOK {
		t.Fatalf("tunnel without a declared length = %d, want 200", code)
	}

	want := []budgetCharge{
		{client: "client:" + tunnelClientIP, bytes: int64(len(declared))},
		{client: "client:" + tunnelClientIP, bytes: tunnelBodyLimit},
	}
	if !reflect.DeepEqual(budget.charges, want) {
		t.Fatalf("budget charges = %v, want %v", budget.charges, want)
	}
}

// TestTunnelIODeadlineFollowsProgress pins the I/O timeout as a progress
// deadline and not a request budget: an upload that keeps sending is served
// however long it takes, and a backend slower than the timeout keeps an
// uncancelled request and gets its response sealed.
func TestTunnelIODeadlineFollowsProgress(t *testing.T) {
	const ioTimeout = 300 * time.Millisecond

	t.Run("upload slower than the timeout", func(t *testing.T) {
		_, ts, _ := newTestServerWith(t, func(srv *Server) {
			srv.cfg.TunnelIOTimeout = ioTimeout
		})
		channel, sessionID := establishSession(t, ts.URL, make([]byte, 32))
		record := sealedRecord(t, channel, types.TunnelRequest{Method: "GET", Path: "/trickled"})
		body := &trickleReader{
			payload: record,
			chunk:   len(record)/6 + 1,
			pause:   ioTimeout / 3,
		}

		if code := postTunnelRecord(t, ts.URL, sessionID, body); code != http.StatusOK {
			t.Fatalf("trickled tunnel record = %d, want 200", code)
		}
	})

	t.Run("upload slower than the timeout, then refused unsealed", func(t *testing.T) {
		_, ts, _ := newTestServerWith(t, func(srv *Server) {
			srv.cfg.TunnelIOTimeout = ioTimeout
		})
		channel, sessionID := establishSession(t, ts.URL, make([]byte, 32))
		record := sealedRecord(t, channel, types.TunnelRequest{Method: "GET", Path: "/trickled"})
		record[len(record)-1] ^= 1
		body := &trickleReader{
			payload: record,
			chunk:   len(record)/6 + 1,
			pause:   ioTimeout / 3,
		}

		if code := postTunnelRecord(t, ts.URL, sessionID, body); code != http.StatusBadRequest {
			t.Fatalf("trickled tampered record = %d, want 400", code)
		}
	})

	t.Run("backend slower than the timeout", func(t *testing.T) {
		forwarded := make(chan error, 1)
		backend := backendFunc(func(outer *http.Request, _ types.TunnelRequest) (routing.TunnelResponse, error) {
			time.Sleep(2 * ioTimeout)
			forwarded <- outer.Context().Err()
			return respond(http.StatusOK, ""), nil
		})
		_, ts, _ := newTestServerWith(t, func(srv *Server) {
			srv.cfg.TunnelIOTimeout = ioTimeout
			srv.routes = testRouter{State: testRoutes(t).State, backendFunc: backend}
		})
		channel, sessionID := establishSession(t, ts.URL, make([]byte, 32))

		resp := tunnel(t, ts.URL, channel, sessionID, types.TunnelRequest{Method: "GET", Path: "/slow"})

		if resp.Status != http.StatusOK {
			t.Fatalf("sealed response from a slow backend = %d, want 200", resp.Status)
		}
		if err := <-forwarded; err != nil {
			t.Fatalf("request context while the backend answered = %v, want it uncancelled", err)
		}
	})

	t.Run("undeclared record, backend slower than the timeout", func(t *testing.T) {
		forwarded := make(chan error, 1)
		backend := backendFunc(func(outer *http.Request, _ types.TunnelRequest) (routing.TunnelResponse, error) {
			time.Sleep(2 * ioTimeout)
			forwarded <- outer.Context().Err()
			return respond(http.StatusOK, ""), nil
		})
		_, ts, _ := newTestServerWith(t, func(srv *Server) {
			srv.cfg.TunnelIOTimeout = ioTimeout
			srv.routes = testRouter{State: testRoutes(t).State, backendFunc: backend}
		})
		channel, sessionID := establishSession(t, ts.URL, make([]byte, 32))
		record := sealedRecord(t, channel, types.TunnelRequest{Method: "GET", Path: "/slow-chunked"})

		code := postTunnelRecord(t, ts.URL, sessionID, undeclaredBody{bytes.NewReader(record)})

		if code != http.StatusOK {
			t.Fatalf("chunked record to a slow backend = %d, want 200", code)
		}
		if err := <-forwarded; err != nil {
			t.Fatalf("request context while the backend answered = %v, want it uncancelled", err)
		}
	})
}

// TestTunnelStreamsTheResponse: the client opens the first body frame while
// the backend has yet to send the last.
func TestTunnelStreamsTheResponse(t *testing.T) {
	body, backendWrites := io.Pipe()
	ts := newBackendTestServer(t, backendFunc(func(*http.Request, types.TunnelRequest) (routing.TunnelResponse, error) {
		return routing.TunnelResponse{Head: types.TunnelResponseHead{Status: http.StatusOK}, Body: body}, nil
	}))
	holder, sessionID := establishSession(t, ts.URL, testNonce(t))
	sealed := sealTunnelRequest(t, holder, types.TunnelRequest{Method: "GET", Path: "/events"})
	go func() {
		_, _ = backendWrites.Write([]byte("data: one\n\n"))
	}()

	httpResp := postTunnelBody(t, ts.URL, sessionID, sealed.Body)
	defer httpResp.Body.Close()
	h, rest, err := sealed.OpenResponse(httpResp.Body)
	if err != nil {
		t.Fatalf("OpenResponse() = %v", err)
	}
	if h.Status != http.StatusOK {
		t.Fatalf("response head = %+v, want status 200", h)
	}
	first := make([]byte, len("data: one\n\n"))
	if _, err := io.ReadFull(rest, first); err != nil || string(first) != "data: one\n\n" {
		t.Fatalf("first event = %q, %v, want it before the backend ends", first, err)
	}
	go func() {
		_, _ = backendWrites.Write([]byte("data: two\n\n"))
		backendWrites.Close()
	}()
	if tail, err := io.ReadAll(rest); err != nil || string(tail) != "data: two\n\n" {
		t.Fatalf("rest of the stream = %q, %v, want the second event", tail, err)
	}
}

// TestTunnelResponseEnds pins how a sealed response ends: a backend failure
// after the head leaves no final frame and the holder reports truncation; a
// head larger than one frame, or with a status below 100, is sealed as a 502;
// a body the backend declared empty ends with the head.
func TestTunnelResponseEnds(t *testing.T) {
	tests := []struct {
		name       string
		response   func() routing.TunnelResponse
		wantStatus int
		wantBody   string
		wantErr    error
	}{
		{
			name: "backend fails mid-body",
			response: func() routing.TunnelResponse {
				body, w := io.Pipe()
				go func() {
					_, _ = w.Write([]byte("partial"))
					w.CloseWithError(errors.New("backend reset"))
				}()
				return routing.TunnelResponse{Head: types.TunnelResponseHead{Status: http.StatusOK}, Body: body}
			},
			wantStatus: http.StatusOK,
			wantBody:   "partial",
			wantErr:    overenc.ErrTruncated,
		},
		{
			name: "head over one frame",
			response: func() routing.TunnelResponse {
				return respond(http.StatusOK, "unsent", types.HeaderField{Name: "X-Large", Value: strings.Repeat("a", 70<<10)})
			},
			wantStatus: http.StatusBadGateway,
			wantBody:   "backend error",
		},
		{
			name: "status below 100",
			response: func() routing.TunnelResponse {
				return respond(99, "unsent")
			},
			wantStatus: http.StatusBadGateway,
			wantBody:   "backend error",
		},
		{
			name: "declared empty body",
			response: func() routing.TunnelResponse {
				return routing.TunnelResponse{Head: types.TunnelResponseHead{Status: http.StatusNoContent}, Body: http.NoBody}
			},
			wantStatus: http.StatusNoContent,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ts := newBackendTestServer(t, backendFunc(func(*http.Request, types.TunnelRequest) (routing.TunnelResponse, error) {
				return tc.response(), nil
			}))
			holder, sessionID := establishSession(t, ts.URL, testNonce(t))
			sealed := sealTunnelRequest(t, holder, types.TunnelRequest{Method: "GET", Path: "/"})
			httpResp := postTunnelBody(t, ts.URL, sessionID, sealed.Body)
			defer httpResp.Body.Close()
			if httpResp.StatusCode != http.StatusOK {
				t.Fatalf("tunnel HTTP status = %d, want 200", httpResp.StatusCode)
			}
			h, rest, err := sealed.OpenResponse(httpResp.Body)
			if err != nil {
				t.Fatalf("OpenResponse() = %v", err)
			}
			if h.Status != tc.wantStatus {
				t.Fatalf("response head = %+v, want status %d", h, tc.wantStatus)
			}
			body, err := io.ReadAll(rest)
			if string(body) != tc.wantBody || !errors.Is(err, tc.wantErr) {
				t.Fatalf("response body = %q, %v, want %q, %v", body, err, tc.wantBody, tc.wantErr)
			}
		})
	}
}

// TestTunnelEmptyBodyEndsWithTheHead: frame 0 is final when the backend
// declared an empty body.
func TestTunnelEmptyBodyEndsWithTheHead(t *testing.T) {
	ts := newBackendTestServer(t, backendFunc(func(*http.Request, types.TunnelRequest) (routing.TunnelResponse, error) {
		return routing.TunnelResponse{Head: types.TunnelResponseHead{Status: http.StatusNoContent}, Body: http.NoBody}, nil
	}))
	holder, sessionID := establishSession(t, ts.URL, testNonce(t))
	resp := postTunnelBody(t, ts.URL, sessionID, sealedRecord(t, holder, types.TunnelRequest{Method: "GET", Path: "/"}))
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	// response_id(16), then frame 0's final byte.
	if len(raw) < 17 || raw[16] != 0x01 {
		t.Fatalf("frame 0 final byte = %x, want 01", raw[16:min(len(raw), 17)])
	}
}

// TestTunnelHoldersShareASession: holders built from one exported request
// secret send on the same session concurrently.
func TestTunnelHoldersShareASession(t *testing.T) {
	ts := newBackendTestServer(t, echoBackend)
	first, sessionID := establishSession(t, ts.URL, testNonce(t))
	rawID, err := base64.RawURLEncoding.DecodeString(sessionID)
	if err != nil {
		t.Fatal(err)
	}
	second, err := overenc.NewHolderFromSecret(rawID, first.RequestSecret())
	if err != nil {
		t.Fatal(err)
	}
	const perHolder = 8
	var wg sync.WaitGroup
	errs := make(chan error, 2*perHolder)
	for h, holder := range []*overenc.Holder{first, second} {
		for i := range perHolder {
			path := fmt.Sprintf("/holder-%d/%d", h, i)
			sealed := sealTunnelRequest(t, holder, types.TunnelRequest{Method: "GET", Path: path})
			wg.Go(func() {
				if err := echoes(ts.URL, sessionID, sealed, "GET "+path+": "); err != nil {
					errs <- fmt.Errorf("%s: %w", path, err)
				}
			})
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

// echoes posts sealed on session and checks that it answers 200 with want.
func echoes(base, sessionID string, sealed *overenc.SealedRequest, want string) error {
	req, err := http.NewRequest(http.MethodPost, base+tunnelEndpoint, bytes.NewReader(sealed.Body))
	if err != nil {
		return err
	}
	req.Header.Set(sessionHeader, sessionID)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	h, rest, err := sealed.OpenResponse(resp.Body)
	if err != nil {
		return err
	}
	body, err := io.ReadAll(rest)
	if err != nil {
		return err
	}
	if h.Status != http.StatusOK || string(body) != want {
		return fmt.Errorf("answered %d %q, want 200 %q", h.Status, body, want)
	}
	return nil
}

// TestTunnelRejectedRequestChangesNothing: a request that fails to
// authenticate on a live session neither restarts its idle clock nor enters
// its replay window, so the authentic request with the same ID still passes.
func TestTunnelRejectedRequestChangesNothing(t *testing.T) {
	srv, ts, _ := newTestServerWith(t, func(*Server) {})
	holder, sessionID := establishSession(t, ts.URL, testNonce(t))
	rawID, err := base64.RawURLEncoding.DecodeString(sessionID)
	if err != nil {
		t.Fatal(err)
	}
	idleSince := time.Now().Add(-time.Minute)
	srv.mu.Lock()
	srv.sessions[sessionID].lastUsed = idleSince
	srv.mu.Unlock()
	lastUsed := func() time.Time {
		srv.mu.Lock()
		defer srv.mu.Unlock()
		return srv.sessions[sessionID].lastUsed
	}

	var id [16]byte
	copy(id[:], "same request id!")
	plain := mustCBOR(t, types.TunnelRequest{Method: "GET", Path: "/"})
	forged := sealAt(t, rawID, make([]byte, overenc.RequestSecretBytes), id, 1_000_000, plain)
	if resp := postTunnelBody(t, ts.URL, sessionID, forged); resp.StatusCode != http.StatusBadRequest {
		resp.Body.Close()
		t.Fatalf("forged request = %d, want 400", resp.StatusCode)
	} else if e := decodeErr(t, resp); e.Error != types.ErrorCodeChannelError {
		t.Fatalf("forged request error code = %q, want %q", e.Error, types.ErrorCodeChannelError)
	}
	if got := lastUsed(); !got.Equal(idleSince) {
		t.Fatalf("idle clock after a forged request = %v, want %v", got, idleSince)
	}

	authentic := sealAt(t, rawID, holder.RequestSecret(), id, 1_000_000, plain)
	resp := postTunnelBody(t, ts.URL, sessionID, authentic)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authentic request with the forged one's ID = %d, want 200", resp.StatusCode)
	}
	if got := lastUsed(); !got.After(idleSince) {
		t.Fatalf("idle clock after an accepted request = %v, want after %v", got, idleSince)
	}
}

// TestAcceptRequestNeedsALiveSession: a request authenticated against a
// session that ended or retired since it was looked up is not accepted.
func TestAcceptRequestNeedsALiveSession(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		end  func(srv *Server, entry *establishedSession)
	}{
		{"ended", func(srv *Server, _ *establishedSession) { srv.endSession("s") }},
		{"idle", func(srv *Server, entry *establishedSession) { entry.lastUsed = time.Now().Add(-2 * srv.cfg.SessionTTL) }},
		{"over age", func(srv *Server, entry *establishedSession) {
			entry.createdAt = time.Now().Add(-2 * srv.cfg.SessionMaxAge)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := NewServer(Config{})
			if err := srv.addSession("client:x", "s", establishedSession{server: &overenc.ServerSession{}, createdAt: time.Now(), lastUsed: time.Now()}); err != nil {
				t.Fatal(err)
			}
			entry, ok := srv.lookupSession("s")
			if !ok {
				t.Fatal("lookupSession(s) = false, want the session just added")
			}
			tc.end(srv, entry)
			if err := srv.acceptRequest("s", entry, overenc.OpenedRequest{Timestamp: 1}, testServiceClock); !errors.Is(err, errSessionGone) {
				t.Fatalf("acceptRequest() = %v, want %v", err, errSessionGone)
			}
			if _, live := srv.sessions["s"]; live {
				t.Fatal("a retired session stayed in the store")
			}
		})
	}
}

// TestEndedSessionKeepsItsSecretWhileARequestHoldsIt: a session that ends
// while a request holds it is erased when that request releases it.
func TestEndedSessionKeepsItsSecretWhileARequestHoldsIt(t *testing.T) {
	t.Parallel()
	srv, ts, _ := newTestServerWith(t, func(*Server) {})
	holder, id := establishSession(t, ts.URL, testNonce(t))
	entry, ok := srv.lookupSession(id)
	if !ok {
		t.Fatalf("lookupSession(%s) = false, want the session just established", id)
	}
	srv.endSession(id)
	if !sessionOpens(t, srv, entry, holder) {
		t.Fatal("an ended session was erased while a request held it")
	}
	srv.releaseSession(entry)
	if sessionOpens(t, srv, entry, holder) {
		t.Fatal("an ended session kept its secret after its last request")
	}
}

// TestTunnelErasesAnEndedSession: a session that ends after its response is
// erased, so the tunnel released the session when the response ended.
func TestTunnelErasesAnEndedSession(t *testing.T) {
	srv, ts, _ := newTestServerWith(t, func(*Server) {})
	holder, id := establishSession(t, ts.URL, testNonce(t))
	srv.mu.Lock()
	entry := srv.sessions[id]
	srv.mu.Unlock()
	resp := postTunnelBody(t, ts.URL, id, sealedRecord(t, holder, types.TunnelRequest{Method: "GET", Path: "/"}))
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("tunnel request = %d, want 200", resp.StatusCode)
	}
	srv.endSession(id)
	waitFor(t, "the ended session to be erased", func() bool {
		return !sessionOpens(t, srv, entry, holder)
	})
}

// sessionOpens reports whether entry still opens a request holder seals.
func sessionOpens(t *testing.T, srv *Server, entry *establishedSession, holder *overenc.Holder) bool {
	t.Helper()
	sealed := sealedRecord(t, holder, types.TunnelRequest{Method: "GET", Path: "/"})
	srv.mu.Lock()
	defer srv.mu.Unlock()
	_, err := entry.server.OpenRequest(sealed)
	return err == nil
}

// TestAcceptRequestBoundsReplayIDs: a request that would grow the replay
// windows past the replica's bound is refused and changes nothing unless
// another client is over its fair share; one that forgets as many IDs as it
// adds passes; and an ended session returns its IDs. A client's own sessions
// are bounded only by the replica, since holders on other addresses may drive
// them.
func TestAcceptRequestBoundsReplayIDs(t *testing.T) {
	t.Parallel()
	const client, other = "client:x", "client:y"
	shipped := NewServer(Config{})
	maxReplayIDs, minReplayShare := shipped.maxReplayIDs, shipped.minReplayShare
	tests := []struct {
		name string
		// held and others are IDs counted against client and against other,
		// on top of the session's own; floor more clients each hold
		// minReplayShare.
		held, others, floor int
		id                  byte
		timestamp           uint64
		want                error
	}{
		{name: "room", id: 0xff, timestamp: 100},
		{name: "client holding more than its own rate limit admits", held: 8 * maxReplayIDs, id: 0xff, timestamp: 100},
		{name: "replay at the bound", others: maxReplayIDsTotal - 2, id: 0, timestamp: 100, want: overenc.ErrRequestReplayed},
		{name: "replica at its bound, client over its share", held: maxReplayIDsTotal - 2, id: 0xff, timestamp: 100, want: overenc.ErrReplayWindowFull},
		{name: "replica at its bound, no client over the floor", floor: maxReplayIDsTotal / minReplayShare, held: minReplayShare - 3, others: 1, id: 0xff, timestamp: 100, want: overenc.ErrReplayWindowFull},
		{name: "replica at its bound, the other client's one session at its own bound", others: maxReplayIDs, floor: maxReplayIDsTotal / minReplayShare, id: 0xff, timestamp: 100, want: overenc.ErrReplayWindowFull},
		{name: "at the bound, forgetting more than it adds", held: maxReplayIDsTotal - 2, id: 0xff, timestamp: 100 + overenc.ReplayWindowSeconds},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := NewServer(Config{})
			for _, add := range []struct{ client, id string }{{client, "s"}, {other, "o"}} {
				if err := srv.addSession(add.client, add.id, establishedSession{server: &overenc.ServerSession{}, createdAt: time.Now(), lastUsed: time.Now()}); err != nil {
					t.Fatal(err)
				}
			}
			entry, _ := srv.lookupSession("s")
			for i := range 2 {
				if err := srv.acceptRequest("s", entry, overenc.OpenedRequest{ID: overenc.RequestID{byte(i)}, Timestamp: 100}, testServiceClock); err != nil {
					t.Fatal(err)
				}
			}
			srv.countReplayIDs(client, tc.held)
			srv.countReplayIDs(other, tc.others)
			for i := range tc.floor {
				srv.countReplayIDs(fmt.Sprintf("client:%d", i), minReplayShare)
			}
			before := srv.replayIDs

			err := srv.acceptRequest("s", entry, overenc.OpenedRequest{ID: overenc.RequestID{tc.id}, Timestamp: tc.timestamp}, testServiceClock)
			if !errors.Is(err, tc.want) {
				t.Fatalf("acceptRequest() = %v, want %v", err, tc.want)
			}
			if _, live := srv.sessions["o"]; !live {
				t.Fatal("the other client's session ended")
			}
			if got, want := srv.replayIDs-before, entry.replay.Len()-2; got != want {
				t.Fatalf("replica count moved by %d, want the window's change %d", got, want)
			}
			srv.endSession("s")
			if entry.replay != nil {
				t.Fatal("an ended session kept its replay window")
			}
			if total := tc.held + tc.others + tc.floor*minReplayShare; srv.replayIDs != total || srv.replayIDsBy[client] != tc.held {
				t.Fatalf("counts after the session ended = %d in all, %d for the client, want %d and %d", srv.replayIDs, srv.replayIDsBy[client], total, tc.held)
			}
		})
	}
}

// TestSessionLimitsSizeTheReplayWindow: a session's window holds what its
// configured limits admit within the window, and the floor under a client's
// share of the pool never falls below one full window, however the limits are
// set, so a client's one session at its own bound is never taken from.
func TestSessionLimitsSizeTheReplayWindow(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		rate  rate.Limit
		burst int
	}{{10, 5}, {defaultSessionRate, defaultSessionBurst}, {4000, 1}} {
		srv := NewServer(Config{SessionRate: tc.rate, SessionBurst: tc.burst})
		if want := int(tc.rate)*overenc.ReplayWindowSeconds + tc.burst; srv.maxReplayIDs != want {
			t.Errorf("limits %v/%d: window bound %d, want %d", tc.rate, tc.burst, srv.maxReplayIDs, want)
		}
		if srv.minReplayShare < srv.maxReplayIDs {
			t.Errorf("limits %v/%d: share floor %d under one window of %d", tc.rate, tc.burst, srv.minReplayShare, srv.maxReplayIDs)
		}
	}
}

// fillReplayWindow accepts n fresh requests stamped at timestamp on session id.
func fillReplayWindow(t *testing.T, srv *Server, id string, n int, timestamp uint64) *establishedSession {
	t.Helper()
	entry, ok := srv.lookupSession(id)
	if !ok {
		t.Fatalf("lookupSession(%s) = false", id)
	}
	for i := range n {
		var rid overenc.RequestID
		binary.BigEndian.PutUint32(rid[:], uint32(i))
		copy(rid[4:], id)
		if err := srv.acceptRequest(id, entry, overenc.OpenedRequest{ID: rid, Timestamp: timestamp}, testServiceClock); err != nil {
			t.Fatalf("acceptRequest(%s, request %d) = %v", id, i, err)
		}
	}
	return entry
}

// replayServer returns a server whose client holds session "s" and whose other
// client holds sessions "small" and "large", remembering 3 and 5 request IDs.
func replayServer(t *testing.T) *Server {
	t.Helper()
	srv := NewServer(Config{})
	for _, add := range []struct{ client, id string }{{"client:x", "s"}, {"client:y", "small"}, {"client:y", "large"}} {
		if err := srv.addSession(add.client, add.id, establishedSession{server: &overenc.ServerSession{}, createdAt: time.Now(), lastUsed: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	fillReplayWindow(t, srv, "small", 3, 100)
	fillReplayWindow(t, srv, "large", 5, 100)
	return srv
}

func TestAcceptRequestTakesRoomFromTheLargestWindow(t *testing.T) {
	t.Parallel()
	srv := replayServer(t)
	// Sessions of client:y that ended elsewhere would have returned these;
	// charging them puts the replica at its bound with client:y over its share.
	srv.countReplayIDs("client:y", maxReplayIDsTotal-srv.replayIDs)
	heldByOther := srv.replayIDsBy["client:y"]

	fillReplayWindow(t, srv, "s", 1, 100)

	if _, live := srv.sessions["large"]; live {
		t.Fatal("the session with the largest window stayed live")
	}
	if _, live := srv.sessions["small"]; !live {
		t.Fatal("the session with the smaller window ended")
	}
	if got, want := srv.replayIDsBy["client:y"], heldByOther-5; got != want {
		t.Fatalf("IDs held by the other client = %d, want %d", got, want)
	}
	if srv.replayIDs > maxReplayIDsTotal {
		t.Fatalf("replica remembers %d IDs, want at most %d", srv.replayIDs, maxReplayIDsTotal)
	}
}

func TestAcceptRequestRefusedByItsWindowEndsNoSession(t *testing.T) {
	t.Parallel()
	srv := replayServer(t)
	entry := fillReplayWindow(t, srv, "s", srv.maxReplayIDs, 100)
	srv.countReplayIDs("client:y", maxReplayIDsTotal-srv.replayIDs)
	before := srv.replayIDs

	err := srv.acceptRequest("s", entry, overenc.OpenedRequest{ID: overenc.RequestID{0xff, 0xff, 0xff, 0xff}, Timestamp: 100}, testServiceClock)
	if !errors.Is(err, overenc.ErrReplayWindowFull) {
		t.Fatalf("acceptRequest() = %v, want %v", err, overenc.ErrReplayWindowFull)
	}
	for _, id := range []string{"small", "large"} {
		if _, live := srv.sessions[id]; !live {
			t.Fatalf("session %q ended for a request its own window refused", id)
		}
	}
	if srv.replayIDs != before {
		t.Fatalf("replica count moved by %d, want 0", srv.replayIDs-before)
	}
}

// testServiceClock is a service clock no test timestamp leads.
const testServiceClock = 1 << 40

func mustCBOR(t *testing.T, v any) []byte {
	t.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
