package taattest

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/taha"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// LogSource reads the Trust Authority's replica set API, which the log
// relay serves from. *routing.TAClient implements it.
type LogSource interface {
	Get(ctx context.Context, path string) (*http.Response, error)
}

const (
	logPath      = wellKnownPrefix + "/log"
	manifestPath = wellKnownPrefix + "/manifest"
	// A log page holds at most maxLogEntries entries and maxLogPageBytes of
	// them, and at least one entry when any is served.
	maxLogEntries   = 32
	maxLogPageBytes = 4 << 20
	// maxLogRelays bounds the relays in flight, each holding at most one
	// page.
	maxLogRelays = 4
	// maxUpstreamPage bounds what one Trust Authority answer may stream:
	// 32 entries, base64-encoded.
	maxUpstreamPage = 32 * cdschain.MaxEntryBytes * 2
)

// logPage is the public log page.
type logPage struct {
	V       int              `json:"v"`
	Cluster string           `json:"cluster"`
	Head    logHead          `json:"head"`
	Entries []cdschain.Entry `json:"entries"`
}

type logHead struct {
	Seq  uint64        `json:"seq"`
	Hash cdschain.Hash `json:"hash"`
}

// upstreamError is a Trust Authority answer other than 200.
type upstreamError struct{ status int }

func (e *upstreamError) Error() string {
	return fmt.Sprintf("the Trust Authority answered %d", e.status)
}

// policyLogGate remembers whether the genesis of the chain of one cluster
// names policy keys: only such a chain is published.
type policyLogGate struct {
	mu         sync.Mutex
	cluster    string
	policyKeys bool
}

// handleLog relays one page of the Trust Authority's chain. It verifies
// nothing but the shape: a client verifies the log from its pin.
func (s *Server) handleLog(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	from := uint64(0)
	if q := r.URL.Query().Get("from"); q != "" {
		var err error
		if from, err = strconv.ParseUint(q, 10, 64); err != nil {
			http.Error(w, "from must be a seq", http.StatusBadRequest)
			return
		}
	}
	page, err := s.readChain(r.Context(), from, maxLogEntries)
	if err == nil {
		err = s.requirePolicyKeys(r.Context(), page, from)
	}
	if err != nil {
		s.relayError(w, err)
		return
	}
	entries := page.entries
	if entries == nil {
		entries = []cdschain.Entry{}
	}
	writeJSON(w, http.StatusOK, logPage{
		V:       1,
		Cluster: page.head.Cluster,
		Head:    logHead{Seq: page.head.Seq, Hash: page.head.Hash},
		Entries: entries,
	})
}

// handleManifest relays the newest policy entry.
func (s *Server) handleManifest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	m, err := s.readManifest(r.Context())
	if err != nil {
		s.relayError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, m)
}

func (s *Server) relayError(w http.ResponseWriter, err error) {
	var upstream *upstreamError
	switch {
	case errors.As(err, &upstream) && upstream.status == http.StatusNotFound:
		http.Error(w, "this cluster publishes no policy log", http.StatusNotFound)
	case errors.As(err, &upstream) && upstream.status == http.StatusServiceUnavailable:
		w.Header().Set("Retry-After", "5")
		http.Error(w, "the Trust Authority serves no chain yet", http.StatusServiceUnavailable)
	default:
		s.log.Warn("relay the policy log", "error", err)
		http.Error(w, "the Trust Authority did not serve its chain", http.StatusBadGateway)
	}
}

// relaying bounds the log relays in flight.
func (s *Server) relaying(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case s.relays <- struct{}{}:
			defer func() { <-s.relays }()
			next.ServeHTTP(w, r)
		default:
			w.Header().Set("Retry-After", "1")
			http.Error(w, "too many log reads in flight", http.StatusServiceUnavailable)
		}
	})
}

// requirePolicyKeys answers 404 for a chain whose genesis names no policy
// keys, reading the genesis once per cluster.
func (s *Server) requirePolicyKeys(ctx context.Context, page chainPage, from uint64) error {
	s.gate.mu.Lock()
	known := s.gate.cluster == page.head.Cluster
	policyKeys := s.gate.policyKeys
	s.gate.mu.Unlock()
	if !known {
		genesis := page
		if from != 0 || len(page.entries) == 0 {
			var err error
			if genesis, err = s.readChain(ctx, 0, 1); err != nil {
				return err
			}
		}
		if len(genesis.entries) == 0 || genesis.head.Cluster != page.head.Cluster {
			return errors.New("the Trust Authority served no genesis of its cluster")
		}
		policyKeys = namesPolicyKeys(genesis.entries[0])
		s.gate.mu.Lock()
		s.gate.cluster, s.gate.policyKeys = page.head.Cluster, policyKeys
		s.gate.mu.Unlock()
	}
	if !policyKeys {
		return &upstreamError{status: http.StatusNotFound}
	}
	return nil
}

// namesPolicyKeys reports whether a genesis payload has policy_keys.
func namesPolicyKeys(genesis cdschain.Entry) bool {
	b, err := genesis.Decode()
	if err != nil || b.Type != cdschain.TypeGenesis {
		return false
	}
	var payload map[string]json.RawMessage
	if json.Unmarshal(b.Payload, &payload) != nil {
		return false
	}
	_, ok := payload["policy_keys"]
	return ok
}

// chainPage is a trimmed page of the Trust Authority's chain.
type chainPage struct {
	head    cdschain.Head
	entries []cdschain.Entry
}

// readChain reads the chain from seq from on, keeping at most limit entries
// and maxLogPageBytes of them, and at least one when any is served. It
// streams the answer, so it holds no more than it keeps and one entry.
func (s *Server) readChain(ctx context.Context, from uint64, limit int) (chainPage, error) {
	resp, err := s.cfg.Log.Get(ctx, taha.ChainPath+"?from="+strconv.FormatUint(from, 10))
	if err != nil {
		return chainPage{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return chainPage{}, &upstreamError{status: resp.StatusCode}
	}
	return decodeChainPage(io.LimitReader(resp.Body, maxUpstreamPage), limit)
}

func decodeChainPage(r io.Reader, limit int) (chainPage, error) {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	var page chainPage
	if err := expectDelim(dec, '{'); err != nil {
		return page, err
	}
	var seen = map[string]bool{}
	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			return page, err
		}
		name, _ := token.(string)
		if seen[name] {
			return page, fmt.Errorf("member %q repeats", name)
		}
		seen[name] = true
		switch name {
		case "entries":
			err = page.decodeEntries(dec, limit)
		case "head":
			err = dec.Decode(&page.head)
		default:
			err = fmt.Errorf("unknown member %q", name)
		}
		if err != nil {
			return page, fmt.Errorf("chain page %s: %w", name, err)
		}
	}
	if err := expectDelim(dec, '}'); err != nil {
		return page, err
	}
	if !seen["head"] || !seen["entries"] {
		return page, errors.New("chain page: head or entries missing")
	}
	return page, nil
}

func (p *chainPage) decodeEntries(dec *json.Decoder, limit int) error {
	token, err := dec.Token()
	if err != nil || token == nil {
		return err
	}
	if token != json.Delim('[') {
		return errors.New("not an array")
	}
	size, full := 0, false
	for dec.More() {
		var e cdschain.Entry
		if err := dec.Decode(&e); err != nil {
			return err
		}
		if len(e.Body) == 0 || e.Sig == "" {
			return errors.New("an entry has no body or no signature")
		}
		n := base64.StdEncoding.EncodedLen(len(e.Body)) + len(e.Sig)
		full = full || len(p.entries) == limit || len(p.entries) > 0 && size+n > maxLogPageBytes
		if !full {
			p.entries, size = append(p.entries, e), size+n
		}
	}
	return expectDelim(dec, ']')
}

func expectDelim(dec *json.Decoder, want json.Delim) error {
	token, err := dec.Token()
	if err != nil {
		return err
	}
	if token != want {
		return fmt.Errorf("want %q, got %v", want, token)
	}
	return nil
}

// readManifest reads the Trust Authority's newest policy entry.
func (s *Server) readManifest(ctx context.Context) (taha.Manifest, error) {
	resp, err := s.cfg.Log.Get(ctx, taha.ManifestPath)
	if err != nil {
		return taha.Manifest{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return taha.Manifest{}, &upstreamError{status: resp.StatusCode}
	}
	var m taha.Manifest
	data, err := io.ReadAll(io.LimitReader(resp.Body, 2*cdschain.MaxEntryBytes+1))
	if err == nil && len(data) > 2*cdschain.MaxEntryBytes {
		err = errors.New("the manifest answer is too large")
	}
	if err == nil {
		err = cdschain.DecodeStrict(data, &m)
	}
	if err == nil && (m.V != 1 || len(m.Entry.Body) == 0 || m.Entry.Sig == "") {
		err = errors.New("the manifest answer is not a manifest")
	}
	return m, err
}
