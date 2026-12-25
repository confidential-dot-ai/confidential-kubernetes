package taattest

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	// challengePath is where a CA validates an HTTP-01 challenge. nginx sends
	// here only the tokens this pod's acme sidecar does not hold.
	challengePath = "/.well-known/acme-challenge/"
	// relayChallengePath asks a replica for a token its own sidecar holds.
	relayChallengePath = "/relay/acme-challenge/"
	// maxChallengeToken exceeds the 43 characters CAs use.
	maxChallengeToken = 128
	// keyThumbprintBytes is the SHA-256 that ends a key authorization.
	keyThumbprintBytes = 32
	// challengeTimeout bounds one answer, the lookup and every peer included.
	challengeTimeout = 5 * time.Second
	// maxChallenges bounds the questions one replica asks for callers at once:
	// anyone can send a token nobody holds, and each costs every peer a mesh
	// handshake.
	maxChallenges = 16
)

// handleChallenge answers an HTTP-01 challenge another replica is waiting on.
// A CA validates a public name, so its request reaches any replica. The first
// well-formed answer wins, and needs no trust in the peer that gave it: the CA
// checks the key authorization against the account that ordered.
func (s *Server) handleChallenge(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	if !validChallengeToken(token) {
		http.NotFound(w, r)
		return
	}
	select {
	case s.challenges <- struct{}{}:
		defer func() { <-s.challenges }()
	default:
		http.Error(w, "too many challenges at once; retry", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), challengeTimeout)
	defer cancel()
	peers, err := s.peers.resolve(ctx)
	if err != nil {
		s.log.Warn("relay peer lookup failed; an ACME challenge goes unanswered", "error", err)
		http.NotFound(w, r)
		return
	}
	keyAuth, ok := s.askChallenge(ctx, peers, token)
	if !ok {
		http.NotFound(w, r)
		return
	}
	writeKeyAuth(w, keyAuth)
}

// askChallenge asks every peer for token at once.
func (s *Server) askChallenge(ctx context.Context, peers []netip.Addr, token string) (string, bool) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	answers := make(chan string, len(peers))
	for _, peer := range peers {
		go func() {
			url := "http://" + net.JoinHostPort(peer.String(), s.peers.port) + relayChallengePath + token
			keyAuth, err := fetchKeyAuth(ctx, s.challengeRelay, url, token)
			if err != nil {
				s.log.Debug("relay peer did not answer an ACME challenge", "addr", peer, "error", err)
			}
			answers <- keyAuth
		}()
	}
	for range peers {
		if keyAuth := <-answers; keyAuth != "" {
			return keyAuth, true
		}
	}
	return "", false
}

// handleRelayedChallenge answers another replica from this pod's own acme
// sidecar, never from a further replica.
func (s *Server) handleRelayedChallenge(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	if !validChallengeToken(token) {
		http.NotFound(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), challengeTimeout)
	defer cancel()
	url := "http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(s.cfg.Relay.ChallengePort)) + challengePath + token
	keyAuth, err := fetchKeyAuth(ctx, http.DefaultClient, url, token)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	writeKeyAuth(w, keyAuth)
}

func writeKeyAuth(w http.ResponseWriter, keyAuth string) {
	w.Header().Set("Content-Type", "text/plain")
	_, _ = io.WriteString(w, keyAuth)
}

// fetchKeyAuth reads the key authorization of token from url.
// INVARIANT: it returns nothing but token, a dot and 43 base64url characters,
// so a mesh member that answers cannot choose what the router's public port
// serves beyond them.
func fetchKeyAuth(ctx context.Context, client *http.Client, url, token string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2*maxChallengeToken))
	if err != nil {
		return "", err
	}
	thumbprint, ok := strings.CutPrefix(string(body), token+".")
	if !ok || len(thumbprint) != base64.RawURLEncoding.EncodedLen(keyThumbprintBytes) || !isBase64URL(thumbprint) {
		return "", errors.New("the answer is not a key authorization of the token")
	}
	return string(body), nil
}

// validChallengeToken reports whether token is one a CA may issue: base64url
// characters alone (RFC 8555, section 8.3).
func validChallengeToken(token string) bool {
	return token != "" && len(token) <= maxChallengeToken && isBase64URL(token)
}

// isBase64URL reports whether s holds base64url characters alone. Go's decoder
// would also pass line breaks.
func isBase64URL(s string) bool {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	return strings.Trim(s, alphabet) == ""
}
