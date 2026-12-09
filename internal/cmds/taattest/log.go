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
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/taha"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// LogSource reads the Trust Authority's replica set API. *routing.TAClient
// implements it.
type LogSource interface {
	Get(ctx context.Context, path string) (*http.Response, error)
}

const (
	logPath        = wellKnownPrefix + "/log"
	caEvidencePath = wellKnownPrefix + "/ca-evidence"
	manifestPath   = wellKnownPrefix + "/manifest"
	// maxPublishedBytes bounds one answer of the Trust Authority: a chain page
	// holds at most 32 entries of at most 2 MiB each, base64-encoded.
	maxPublishedBytes = 32 << 22
	// logPage is how many entries one page of the published chain holds, as
	// a replica's /ha/chain pages do. A page also holds at most
	// maxLogPageBytes of entries, and at least one entry when any is held.
	logPage         = 32
	maxLogPageBytes = 4 << 20
	// maxLogPages bounds the pages one refresh reads.
	maxLogPages = 4096
	// refreshAfter is how old the copy may grow before a request refreshes
	// it: the Trust Authority sees at most one refresh per interval, however
	// many clients read.
	refreshAfter = 5 * time.Second
)

// publication is the router's copy of its Trust Authority's chain and mesh CA
// evidence. A client verifies both, so the copy checks nothing; it only keeps
// the clients' reads off the Trust Authority.
type publication struct {
	src LogSource

	mu       sync.Mutex
	fetched  time.Time
	evidence []byte
	entries  []cdschain.Entry
	head     cdschain.Head
}

func newPublication(src LogSource) *publication {
	if src == nil {
		return nil
	}
	return &publication{src: src}
}

// upstreamError is a Trust Authority answer other than 200.
type upstreamError struct{ status int }

func (e *upstreamError) Error() string {
	return "the Trust Authority answered " + strconv.Itoa(e.status)
}

// current returns the copy, refreshed first when older than refreshAfter. A
// failed refresh keeps the copy held; without one it is the error. The
// entries returned are never written again.
func (p *publication) current(ctx context.Context) ([]byte, []cdschain.Entry, cdschain.Head, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if time.Since(p.fetched) >= refreshAfter {
		if err := p.refresh(ctx); err != nil && p.evidence == nil {
			return nil, nil, cdschain.Head{}, err
		}
	}
	return p.evidence, p.entries, p.head, nil
}

// refresh reads the evidence, then the entries after the copy's, so the copy
// holds the head the evidence names. A page that does not follow the copy is
// of another chain, which is read again from its genesis.
func (p *publication) refresh(ctx context.Context) error {
	evidence, err := p.get(ctx, taha.CAEvidencePath)
	if err != nil {
		return err
	}
	entries := p.entries
	for range maxLogPages {
		data, err := p.get(ctx, taha.ChainPath+"?from="+strconv.Itoa(len(entries)))
		if err != nil {
			return err
		}
		var page taha.Chain
		if err := json.Unmarshal(data, &page); err != nil {
			return fmt.Errorf("a chain page: %w", err)
		}
		if len(page.Entries) == 0 {
			p.evidence, p.entries, p.head, p.fetched = evidence, entries, page.Head, time.Now()
			return nil
		}
		if len(entries) > 0 {
			if b, err := page.Entries[0].Decode(); err != nil || b.Prev != entries[len(entries)-1].Hash() {
				entries = nil
				continue
			}
		}
		entries = append(entries[:len(entries):len(entries)], page.Entries...)
	}
	return fmt.Errorf("the chain runs past %d pages", maxLogPages)
}

func (p *publication) get(ctx context.Context, path string) ([]byte, error) {
	resp, err := p.src.Get(ctx, path)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &upstreamError{status: resp.StatusCode}
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxPublishedBytes))
}

// handleLog serves one page of the chain, from seq "from" (default 0), as a
// replica serves it at /ha/chain. The chain carries the route manifest, so it
// is public only with the routes, or when its genesis names policy keys: a
// client of such a cluster verifies from the chain alone.
func (s *Server) handleLog(w http.ResponseWriter, r *http.Request) {
	from := uint64(0)
	if q := r.URL.Query().Get("from"); q != "" {
		var err error
		if from, err = strconv.ParseUint(q, 10, 64); err != nil {
			http.Error(w, "from must be a seq", http.StatusBadRequest)
			return
		}
	}
	_, entries, head, err := s.published.current(r.Context())
	if err != nil {
		s.unpublished(w, err)
		return
	}
	if !s.cfg.PublishRoutes && !namesPolicyKeys(entries) {
		http.Error(w, "this router publishes no chain", http.StatusNotFound)
		return
	}
	s.servePublished(w, taha.Chain{Entries: logPageFrom(entries, from), Head: head})
}

// logPageFrom is the page of entries from seq from on.
func logPageFrom(entries []cdschain.Entry, from uint64) []cdschain.Entry {
	if from >= uint64(len(entries)) {
		return []cdschain.Entry{}
	}
	page := entries[from:min(from+logPage, uint64(len(entries)))]
	size := 0
	for i, e := range page {
		size += base64.StdEncoding.EncodedLen(len(e.Body)) + len(e.Sig)
		if i > 0 && size > maxLogPageBytes {
			return page[:i]
		}
	}
	return page
}

// manifest is the answer at manifestPath.
type manifest struct {
	V     int            `json:"v"`
	Seq   uint64         `json:"seq"`
	Entry cdschain.Entry `json:"entry"`
}

// handleManifest serves the chain's newest policy entry, for inspection: a
// client verifies the chain instead. A chain without policy keys has none.
func (s *Server) handleManifest(w http.ResponseWriter, r *http.Request) {
	_, entries, _, err := s.published.current(r.Context())
	if err != nil {
		s.unpublished(w, err)
		return
	}
	if !namesPolicyKeys(entries) {
		http.Error(w, "this cluster's chain names no policy keys", http.StatusNotFound)
		return
	}
	for seq := len(entries) - 1; seq > 0; seq-- {
		if b, err := entries[seq].Decode(); err == nil && b.Manifest != nil {
			s.servePublished(w, manifest{V: 1, Seq: uint64(seq), Entry: entries[seq]})
			return
		}
	}
	http.Error(w, "the chain holds no policy entry", http.StatusNotFound)
}

// namesPolicyKeys reports whether the genesis of entries names policy keys.
// The router checks nothing else of the chain it serves.
func namesPolicyKeys(entries []cdschain.Entry) bool {
	if len(entries) == 0 {
		return false
	}
	b, err := entries[0].Decode()
	if err != nil || b.Type != cdschain.TypeGenesis {
		return false
	}
	var genesis struct {
		PolicyKeys string `json:"policy_keys"`
	}
	return json.Unmarshal(b.Payload, &genesis) == nil && genesis.PolicyKeys != ""
}

// handleCAEvidence serves the Trust Authority's mesh CA evidence.
func (s *Server) handleCAEvidence(w http.ResponseWriter, r *http.Request) {
	evidence, _, _, err := s.published.current(r.Context())
	if err != nil {
		s.unpublished(w, err)
		return
	}
	s.servePublished(w, json.RawMessage(evidence))
}

func (s *Server) servePublished(w http.ResponseWriter, v any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// unpublished answers a request the router holds no copy for.
func (s *Server) unpublished(w http.ResponseWriter, err error) {
	var upstream *upstreamError
	switch {
	case errors.As(err, &upstream) && upstream.status == http.StatusNotFound:
		http.Error(w, "this cluster's Trust Authority is no replica set", http.StatusNotFound)
	case errors.As(err, &upstream) && upstream.status == http.StatusServiceUnavailable:
		w.Header().Set("Retry-After", "5")
		http.Error(w, "the Trust Authority serves nothing yet", http.StatusServiceUnavailable)
	default:
		s.log.Warn("copy the Trust Authority's chain and evidence", "error", err)
		http.Error(w, "the Trust Authority did not answer", http.StatusBadGateway)
	}
}
