package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"syscall"
)

// ErrorClass maps err to a fixed canonical identifier suitable for logs that
// must never echo request lines, paths, headers, or other client-supplied text.
func ErrorClass(err error) string {
	if err == nil {
		return "unknown"
	}
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection_refused"
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
		return "connection_reset"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "dns"
	}
	var tlsAlert tls.AlertError
	var tlsRecErr tls.RecordHeaderError
	var tlsVerifyErr *tls.CertificateVerificationError
	var unknownAuth x509.UnknownAuthorityError
	var certInvalid x509.CertificateInvalidError
	var hostErr x509.HostnameError
	var sysRootsErr x509.SystemRootsError
	if errors.As(err, &tlsAlert) ||
		errors.As(err, &tlsRecErr) ||
		errors.As(err, &tlsVerifyErr) ||
		errors.As(err, &unknownAuth) ||
		errors.As(err, &certInvalid) ||
		errors.As(err, &hostErr) ||
		errors.As(err, &sysRootsErr) {
		return "tls"
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "eof"
	}
	var maxBytesErr *http.MaxBytesError
	if errors.As(err, &maxBytesErr) {
		return "response_too_large"
	}
	if errors.Is(err, http.ErrNotSupported) ||
		errors.Is(err, http.ErrSchemeMismatch) {
		return "protocol"
	}
	return "unknown"
}

// NewErrorLog returns a *log.Logger for net/http servers and reverse proxies
// that emits only fixed event classes and never echoes raw net/http messages,
// which can quote request lines, headers, or panic values.
func NewErrorLog(logger *slog.Logger) *log.Logger {
	if logger == nil {
		return log.New(io.Discard, "", 0)
	}
	return log.New(classifiedErrorWriter{log: logger}, "", 0)
}

type classifiedErrorWriter struct {
	log *slog.Logger
}

func (w classifiedErrorWriter) Write(p []byte) (int, error) {
	switch {
	case bytes.Contains(p, []byte("http: panic serving")):
		if stack := panicStack(p); stack != "" {
			w.log.Error("http server panic", "error_class", "unknown", "stack", stack)
		} else {
			w.log.Error("http server panic", "error_class", "unknown")
		}
	case bytes.Contains(p, []byte("http: Accept error")):
		w.log.Warn("http server accept error", "error_class", "unknown")
	case bytes.Contains(p, []byte("ReverseProxy read error")):
		w.log.Warn("reverse proxy copy error", "error_class", "unknown")
	case bytes.Contains(p, []byte("http: proxy error")):
		cls := "unknown"
		if bytes.Contains(p, []byte("switched protocols")) || bytes.Contains(p, []byte("invalid method")) {
			cls = "protocol"
		}
		w.log.Warn("reverse proxy error", "error_class", cls)
	case bytes.Contains(p, []byte("TLS handshake error")):
		w.log.Debug("http tls handshake error", "error_class", "tls")
	default:
		w.log.Warn("http server error", "error_class", "unknown")
	}
	return len(p), nil
}

// panicStack extracts stack trace lines after net/http's first line
// ("http: panic serving <peer>: <panic value>"), dropping the peer address and
// panic value while retaining function and file:line frames for debugging.
func panicStack(p []byte) string {
	idx := bytes.IndexByte(p, '\n')
	if idx < 0 || idx+1 >= len(p) {
		return ""
	}
	rest := strings.TrimSpace(string(p[idx+1:]))
	if len(rest) > 2048 {
		rest = rest[:2048]
	}
	return rest
}
