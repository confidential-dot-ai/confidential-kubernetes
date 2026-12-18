package taattest

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/overenc"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

// requireUnsealed fails unless resp is the unsealed JSON error status and code.
func requireUnsealed(t *testing.T, what string, resp *http.Response, status int, code string) {
	t.Helper()
	defer resp.Body.Close()
	var answer types.ErrorResponse
	if err := json.NewDecoder(resp.Body).Decode(&answer); err != nil || resp.StatusCode != status || answer.Error != code {
		t.Fatalf("%s = HTTP %d %q, %v, want %d %q", what, resp.StatusCode, answer.Error, err, status, code)
	}
}

// storedSession is the store's entry for id, nil once it ended.
func (s *Server) storedSession(id string) *establishedSession {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessions[id]
}

// TestStrictSessionRefusesNamedDigests: a strict session's request that names
// digests is refused, never routed with them dropped, whether or not they
// include the bound one. The refusal records nothing and leaves the session.
func TestStrictSessionRefusesNamedDigests(t *testing.T) {
	t.Parallel()
	rs := newRoutedServer(t)
	rs.apply(t, 1, time.Hour)
	holder, id := establishSession(t, rs.ts.URL, testNonce(t))
	bound := rs.state.Current().Signed.Digest()
	other := bytes.Repeat([]byte{0x99}, overenc.RouteDigestBytes)
	tests := []struct {
		name   string
		expect func(*types.TunnelRequest)
	}{
		{"another route digest", func(r *types.TunnelRequest) { r.ExpectRoute = [][]byte{other} }},
		{"the bound route digest", func(r *types.TunnelRequest) { r.ExpectRoute = [][]byte{bound[:]} }},
		{"the bound and another route digest", func(r *types.TunnelRequest) { r.ExpectRoute = [][]byte{bound[:], other} }},
		{"a router digest", func(r *types.TunnelRequest) { r.ExpectRouter = [][]byte{{}} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entry := rs.srv.storedSession(id)
			lastUsed, kept := entry.lastUsed, entry.replay.Len()
			refusal := rs.requireRefused(t, id, "naming "+tt.name, sealTunnelRequest(t, holder, appGet(tt.expect)), types.ErrorCodeChannelError)
			if refusal.Status != http.StatusBadRequest {
				t.Errorf("refusal status = %d, want %d", refusal.Status, http.StatusBadRequest)
			}
			if rs.srv.storedSession(id) != entry || !entry.lastUsed.Equal(lastUsed) || entry.replay.Len() != kept {
				t.Errorf("after the refusal: session kept %t, last used %v, %d IDs kept, want true, %v, %d", rs.srv.storedSession(id) == entry, entry.lastUsed, entry.replay.Len(), lastUsed, kept)
			}
			rs.requireRouted(t, holder, id, "a request naming nothing, after the refusal", appGet(nil))
		})
	}
}

// TestStrictSessionEndsOnADigestChange: after a change, a strict session's
// request is refused sealed, the session ends and its secrets are erased once
// a response still streaming on it finishes, which it does.
func TestStrictSessionEndsOnADigestChange(t *testing.T) {
	tests := []struct {
		name   string
		change func(t *testing.T, rs *routedServer)
		code   string
		check  func(t *testing.T, refusal *overenc.RefusalError)
	}{
		{
			name:   "route",
			change: func(t *testing.T, rs *routedServer) { rs.apply(t, 2, time.Hour) },
			code:   types.ErrorCodeRouteDigestChanged,
			check: func(t *testing.T, refusal *overenc.RefusalError) {
				if len(refusal.RouteDigest) != overenc.RouteDigestBytes {
					t.Fatalf("refusal route_digest = %x, want the applied digest", refusal.RouteDigest)
				}
			},
		},
		{
			name: "router",
			change: func(t *testing.T, rs *routedServer) {
				publishLeaf(t, rs.meshDir, namedLeafUnder(t, rs.ca, "", nil), rs.ca)
			},
			code: types.ErrorCodeRouterDigestChanged,
			check: func(t *testing.T, refusal *overenc.RefusalError) {
				if refusal.TACertPEM == "" {
					t.Fatal("refusal carries no ta_cert_pem")
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rs := newRoutedServer(t)
			rs.apply(t, 1, time.Hour)
			holder, id := establishSession(t, rs.ts.URL, testNonce(t))
			rs.requireRouted(t, holder, id, "a request before the change", appGet(nil))
			entry := rs.srv.storedSession(id)

			streaming := sealTunnelRequest(t, holder, types.TunnelRequest{Method: "GET", Path: "/forever", Headers: []types.HeaderField{{Name: "Host", Value: "app.example"}}})
			resp := postTunnelBody(t, rs.ts.URL, id, streaming.Body)
			defer resp.Body.Close()
			_, stream, err := streaming.OpenResponse(resp.Body)
			if err != nil {
				t.Fatalf("OpenResponse(stream) = %v, want nil", err)
			}
			event := make([]byte, len("data: tick\n\n"))
			if _, err := io.ReadFull(stream, event); err != nil {
				t.Fatalf("read the stream before the change: %v", err)
			}

			tt.change(t, rs)
			tt.check(t, rs.requireRefused(t, id, "the first request after the change", sealTunnelRequest(t, holder, appGet(nil)), tt.code))
			if rs.srv.storedSession(id) != nil {
				t.Fatal("the strict session outlived its digest refusal")
			}
			requireUnsealed(t, "the next request", postTunnelBody(t, rs.ts.URL, id, sealedRecord(t, holder, appGet(nil))), http.StatusUnauthorized, types.ErrorCodeChannelError)

			if _, err := io.ReadFull(stream, event); err != nil {
				t.Fatalf("read the stream after the session ended: %v", err)
			}
			if !sessionOpens(t, rs.srv, entry, holder) {
				t.Fatal("the session was erased while a response streamed on it")
			}
			resp.Body.Close()
			<-rs.foreverEnded
			waitFor(t, "the ended session to be erased", func() bool {
				return !sessionOpens(t, rs.srv, entry, holder)
			})
		})
	}
}

// TestSessionKindMismatch: a holder that derived the other kind's request
// secret, as after a host added or removed follow_digests in transit,
// authenticates nothing and changes neither the replay state nor the idle
// clock; the holder of the session's own kind is served.
func TestSessionKindMismatch(t *testing.T) {
	tests := []struct {
		name      string
		follow    bool
		wrongKind func(sharedSecret, transcriptHash, sessionID []byte) (*overenc.Holder, error)
		ownKind   func(sharedSecret, transcriptHash, sessionID []byte) (*overenc.Holder, error)
	}{
		{
			name:      "strict holder on a following session",
			follow:    true,
			wrongKind: overenc.NewHolder,
			ownKind:   overenc.NewFollowingHolder,
		},
		{
			name:      "following holder on a strict session",
			follow:    false,
			wrongKind: overenc.NewFollowingHolder,
			ownKind:   overenc.NewHolder,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, ts, _ := newTestServerWith(t, func(*Server) {})
			nonce := testNonce(t)
			ck, err := overenc.GenerateClientKey()
			if err != nil {
				t.Fatal(err)
			}
			bundle := fetchBundleFor(t, ts.URL, types.AttestPQRequest{
				Nonce:         b64url(nonce),
				XWingEK:       b64url(ck.EncapsulationKey()),
				FollowDigests: tt.follow,
			})
			wrong, id := holderOfKind(t, bundle, ck, nonce, tt.wrongKind)
			entry := srv.storedSession(id)
			srv.mu.Lock()
			lastUsed, kept, total := entry.lastUsed, entry.replay.Len(), srv.replayIDs
			srv.mu.Unlock()

			requireUnsealed(t, "a request of the other kind", postTunnelBody(t, ts.URL, id, sealedRecord(t, wrong, types.TunnelRequest{Method: "GET", Path: "/"})), http.StatusBadRequest, types.ErrorCodeChannelError)
			srv.mu.Lock()
			if !entry.lastUsed.Equal(lastUsed) || entry.replay.Len() != kept || srv.replayIDs != total {
				t.Errorf("after a request of the other kind: last used %v, %d IDs kept, %d in all, want %v, %d, %d", entry.lastUsed, entry.replay.Len(), srv.replayIDs, lastUsed, kept, total)
			}
			srv.mu.Unlock()

			right, _ := holderOfKind(t, bundle, ck, nonce, tt.ownKind)
			if reply := tunnel(t, ts.URL, right, id, types.TunnelRequest{Method: "GET", Path: "/"}); reply.Status != http.StatusOK {
				t.Fatalf("request of the session's kind = %d, want 200", reply.Status)
			}
		})
	}
}

// TestAttestPQFollowDigests: follow_digests accepts true and false, absent
// meaning false, and the bundle states it exactly for a following session.
// Any other value is refused before any key work.
func TestAttestPQFollowDigests(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		// value is the member's JSON value; empty leaves the member out.
		value      string
		wantStatus int
		wantMember string
	}{
		{name: "absent", wantStatus: http.StatusOK},
		{name: "false", value: "false", wantStatus: http.StatusOK},
		{name: "true", value: "true", wantStatus: http.StatusOK, wantMember: "true"},
		{name: "null", value: "null", wantStatus: http.StatusBadRequest},
		{name: "string", value: `"true"`, wantStatus: http.StatusBadRequest},
		{name: "one", value: "1", wantStatus: http.StatusBadRequest},
		{name: "zero", value: "0", wantStatus: http.StatusBadRequest},
		{name: "array", value: "[]", wantStatus: http.StatusBadRequest},
		{name: "object", value: "{}", wantStatus: http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, ts, evidence := newMeteredTestServer(t)
			ck, err := overenc.GenerateClientKey()
			if err != nil {
				t.Fatal(err)
			}
			body := `{"nonce":"` + b64url(testNonce(t)) + `","xwing_ek":"` + b64url(ck.EncapsulationKey()) + `"`
			if tt.value != "" {
				body += `,"follow_digests":` + tt.value
			}
			resp := postAttestPQ(t, ts.URL, []byte(body+"}"))
			if tt.wantStatus != http.StatusOK {
				requireUnsealed(t, "attest-pq with follow_digests "+tt.value, resp, tt.wantStatus, types.ErrorCodeInvalidRequest)
				srv.mu.Lock()
				defer srv.mu.Unlock()
				if calls := evidence.calls.Load(); calls != 0 || len(srv.sessions) != 0 {
					t.Fatalf("a refused handshake took %d evidence calls and left %d sessions, want none", calls, len(srv.sessions))
				}
				return
			}
			defer resp.Body.Close()
			var bundle map[string]json.RawMessage
			if err := json.NewDecoder(resp.Body).Decode(&bundle); err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("attest-pq = HTTP %d, %v, want 200 and a bundle", resp.StatusCode, err)
			}
			if got := string(bundle["follow_digests"]); got != tt.wantMember {
				t.Fatalf("bundle follow_digests = %q, want %q", got, tt.wantMember)
			}
			id := strings.Trim(string(bundle["session_id"]), `"`)
			if entry := srv.storedSession(id); entry == nil || entry.server.Following() != (tt.wantMember == "true") {
				t.Fatalf("stored session %q = %v, want one following %v", id, entry, tt.wantMember == "true")
			}
		})
	}
}
