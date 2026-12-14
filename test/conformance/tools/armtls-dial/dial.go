package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
)

// maxBody bounds the body copied into the report.
const maxBody = 4096

// report is the JSON object the tool prints, mirrored by dialReport in
// test/conformance/steps/peerverify.go. In TLS 1.3 a server rejects the client
// certificate after Handshake returns, so only Bytes > 0 confirms delivery.
type report struct {
	TLS    bool   `json:"tls"`
	Error  string `json:"error"`
	Bytes  int    `json:"bytes"`
	Status int    `json:"status"`
	Body   string `json:"body"`
}

// dial connects to addr as a mesh peer, presents cert and sends GET /.
// timeout bounds the whole exchange; every failure is recorded in the report.
func dial(ctx context.Context, addr string, cert tls.Certificate, timeout time.Duration) report {
	var r report
	deadline := time.Now().Add(timeout)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	defer raw.Close()
	if err := raw.SetDeadline(deadline); err != nil {
		r.Error = err.Error()
		return r
	}

	conn := tls.Client(raw, &tls.Config{
		MinVersion: tls.VersionTLS13,
		// The endpoint's verification of us is under test, not ours of it;
		// TLS 1.3 is required so a rejected client cert alerts on the first read.
		InsecureSkipVerify: true,
		NextProtos:         []string{armtls.MeshALPN},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.NegotiatedProtocol != armtls.MeshALPN {
				return fmt.Errorf("server negotiated protocol %q, want %q", cs.NegotiatedProtocol, armtls.MeshALPN)
			}
			return nil
		},
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &cert, nil
		},
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		r.Error = err.Error()
		return r
	}
	r.TLS = true

	// A rejecting server may already have sent its alert and closed the write
	// side (EPIPE), so read regardless; a clean EOF before any byte is still named.
	req := "GET / HTTP/1.0\r\nHost: " + addr + "\r\nConnection: close\r\n\r\n"
	_, werr := io.WriteString(conn, req)
	data, rerr := io.ReadAll(conn)
	if len(data) == 0 && rerr == nil {
		rerr = io.EOF
	}
	r.Bytes = len(data)
	r.Error = joinErrors(werr, rerr)
	if r.Bytes > 0 {
		r.Status, r.Body = parseResponse(data)
	}
	return r
}

// parseResponse reads data as an HTTP response, falling back to status 0 and
// raw bytes when the reply does not parse as HTTP.
func parseResponse(data []byte) (int, string) {
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(data)), nil)
	if err != nil {
		return 0, string(data[:min(len(data), maxBody)])
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	return resp.StatusCode, string(body)
}

func joinErrors(errs ...error) string {
	var parts []string
	for _, err := range errs {
		if err != nil {
			parts = append(parts, err.Error())
		}
	}
	return strings.Join(parts, "; ")
}
