package routing

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// streamed hides the reader's type, so net/http treats it as a body still
// arriving, as it does a client's request body.
type streamed struct{ io.Reader }

func TestHoldSmallBody(t *testing.T) {
	t.Parallel()
	small := strings.Repeat("s", 2048)
	out := httptest.NewRequest(http.MethodPost, "/", streamed{strings.NewReader(small)})
	out.ContentLength = int64(len(small))
	holdSmallBody(out)
	if out.GetBody == nil {
		t.Fatal("a small body is not rewindable")
	}
	for range 2 {
		body, err := out.GetBody()
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := io.ReadAll(body); string(got) != small {
			t.Fatalf("GetBody returned %d bytes, want the %d of the body", len(got), len(small))
		}
	}
	if got, _ := io.ReadAll(out.Body); string(got) != small {
		t.Fatalf("Body carries %d bytes, want the %d of the body", len(got), len(small))
	}

	large := httptest.NewRequest(http.MethodPost, "/", streamed{strings.NewReader(strings.Repeat("l", rewindBodyBytes+1))})
	large.ContentLength = rewindBodyBytes + 1
	holdSmallBody(large)
	if large.GetBody != nil {
		t.Fatal("a body over rewindBodyBytes was read into memory")
	}

	failed := errors.New("client went away")
	broken := httptest.NewRequest(http.MethodPost, "/", streamed{io.MultiReader(strings.NewReader("part"), errorReader{failed})})
	broken.ContentLength = 10
	holdSmallBody(broken)
	if broken.GetBody != nil {
		t.Fatal("a body that failed to read is rewindable")
	}
	if _, err := io.ReadAll(broken.Body); !errors.Is(err, failed) {
		t.Fatalf("reading the held body = %v, want the client's read error", err)
	}
}

// An HTTP/1 backend that refuses a request before reading its body closes the
// connection when the body has not arrived with the headers, without saying
// so, and the router's next request on that pooled connection fails. A small
// body therefore leaves in the same write as the headers.
func TestSmallBodySentWithHeaders(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	external := newCA(t, "external")
	leaf := issueLeaf(t, external, "", "admin.ops.svc")
	cfg := &tls.Config{Certificates: []tls.Certificate{leaf}}
	webPKI(cfg)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	first := make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 64<<10)
		n, _ := conn.Read(buf) // one TLS record
		first <- buf[:n]
		io.WriteString(conn, "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	}()
	f.apply(t, manifestSpec{revision: 1, hosts: map[string][]route{
		testHost: {addressRoute("/", "prefix", ln.Addr().(*net.TCPAddr).String(), "admin.ops.svc", caPEM(external))},
	}})

	// Small enough for the first TLS record, which crypto/tls keeps near one
	// TCP segment on a new connection.
	body := strings.Repeat("b", 512)
	r := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", streamed{strings.NewReader(body)})
	r.ContentLength = int64(len(body))
	r.Host = testHost
	w := httptest.NewRecorder()
	f.proxy.ServeHTTP(w, r)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("POST = %d, want the backend's %d", w.Code, http.StatusTooManyRequests)
	}
	if got := <-first; !bytes.HasSuffix(got, []byte(body)) {
		t.Fatalf("the backend's first read holds %d bytes without the whole body: the headers left alone", len(got))
	}
}
