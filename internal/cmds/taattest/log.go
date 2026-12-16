package taattest

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/readutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/taha"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/published"
)

// LogSource reads the Trust Authority's replica set API. *routing.TAClient
// implements it.
type LogSource interface {
	Get(ctx context.Context, path string) (*http.Response, error)
}

const (
	logPath        = wellKnownPrefix + "/log"
	caEvidencePath = wellKnownPrefix + "/ca-evidence"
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
// evidence. A client verifies both, so the copy checks only that the evidence
// names a genesis and head the chain copy holds; it keeps the clients' reads off the Trust
// Authority. Each copy is the newest read of its document kept, served however
// old, and its error the last read's, answered while there is no copy.
type publication struct {
	src      LogSource
	maxBytes int64

	mu          sync.Mutex
	fetched     time.Time
	evidence    []byte
	evidenceErr error
	chain       *taha.Chain
	chainErr    error
}

func newPublication(src LogSource) *publication {
	if src == nil {
		return nil
	}
	return &publication{src: src, maxBytes: maxPublishedBytes}
}

// upstreamError is a Trust Authority answer other than 200.
type upstreamError struct{ status int }

func (e *upstreamError) Error() string {
	return "the Trust Authority answered " + strconv.Itoa(e.status)
}

// errEvidenceAhead is evidence naming a genesis or head the chain copy lacks.
var errEvidenceAhead = errors.New("the Trust Authority's evidence names an entry its chain, as read, does not hold")

// currentChain returns the chain copy, refreshed first when older than
// refreshAfter. Its entries are never written again.
func (p *publication) currentChain(ctx context.Context) (taha.Chain, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.refreshIfOld(ctx)
	if p.chain == nil {
		return taha.Chain{}, p.chainErr
	}
	return *p.chain, nil
}

// currentEvidence returns the evidence copy, refreshed first when older than
// refreshAfter.
func (p *publication) currentEvidence(ctx context.Context) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.refreshIfOld(ctx)
	if p.evidence == nil {
		return nil, p.evidenceErr
	}
	return p.evidence, nil
}

// refreshIfOld refreshes the copies at most once per refreshAfter, failed or
// not, unless the request ended first: its errors are not the Trust
// Authority's.
func (p *publication) refreshIfOld(ctx context.Context) {
	if time.Since(p.fetched) < refreshAfter {
		return
	}
	p.refresh(ctx)
	if ctx.Err() == nil {
		p.fetched = time.Now()
	}
}

// refresh reads the evidence, then the chain, and keeps each read that
// succeeds. The evidence copy always names a genesis and head the chain copy
// holds, as a client requires: other evidence is held back, as from a replica
// ahead of the one that served the chain, and the copy held is dropped once
// the chain copy no longer holds its head.
func (p *publication) refresh(ctx context.Context) {
	evidence, evidenceErr := p.get(ctx, taha.CAEvidencePath)
	chain, chainErr := p.readChain(ctx)
	if chainErr == nil {
		p.chain = chain
	}
	p.chainErr = chainErr
	switch {
	case evidenceErr == nil && p.holds(evidence):
		p.evidence, p.evidenceErr = evidence, nil
		return
	case evidenceErr == nil:
		p.evidenceErr = cmp.Or(chainErr, errEvidenceAhead)
	default:
		p.evidenceErr = evidenceErr
	}
	if p.evidence != nil && !p.holds(p.evidence) {
		p.evidence = nil
	}
}

// readChain reads the entries after the copy's. A page that does not follow
// the copy, or an empty one whose head the copy does not hold, is of another
// chain, which is read again from its genesis, once per refresh. A replica
// that is only behind serves a head the copy holds, so the copy is kept; a
// chain cut by a resolution is followed once its replica moves past the cut.
func (p *publication) readChain(ctx context.Context) (*taha.Chain, error) {
	var entries []cdschain.Entry
	if p.chain != nil {
		entries = p.chain.Entries
	}
	restarted := false
	for range maxLogPages {
		data, err := p.get(ctx, taha.ChainPath+"?from="+strconv.Itoa(len(entries)))
		if err != nil {
			return nil, err
		}
		var page taha.Chain
		if err := json.Unmarshal(data, &page); err != nil {
			return nil, fmt.Errorf("a chain page: %w", err)
		}
		other := false
		switch {
		case len(entries) == 0:
		case len(page.Entries) == 0:
			other = page.Head.Seq >= uint64(len(entries)) || entries[page.Head.Seq].Hash() != page.Head.Hash
		default:
			b, err := page.Entries[0].Decode()
			other = err != nil || b.Prev != entries[len(entries)-1].Hash()
		}
		if other {
			if restarted {
				return nil, errors.New("the Trust Authority's chain changed while it was read")
			}
			entries, restarted = nil, true
			continue
		}
		if len(page.Entries) == 0 {
			return &taha.Chain{Entries: entries, Head: page.Head}, nil
		}
		entries = append(entries[:len(entries):len(entries)], page.Entries...)
	}
	return nil, fmt.Errorf("the chain runs past %d pages", maxLogPages)
}

// holds reports whether the chain copy holds the genesis and head evidence
// names.
func (p *publication) holds(evidence []byte) bool {
	var e published.CAEvidence
	if p.chain == nil || json.Unmarshal(evidence, &e) != nil {
		return false
	}
	entries := p.chain.Entries
	return len(entries) > 0 && entries[0].Hash() == e.Genesis &&
		e.Head.Seq < uint64(len(entries)) && entries[e.Head.Seq].Hash() == e.Head.Hash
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
	data, err := readutil.ReadAll(resp.Body, cmp.Or(p.maxBytes, maxPublishedBytes))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return data, nil
}

// handleLog serves one page of the chain, from seq "from" (default 0), as a
// replica serves it at /ha/chain.
func (s *Server) handleLog(w http.ResponseWriter, r *http.Request) {
	from := uint64(0)
	if q := r.URL.Query().Get("from"); q != "" {
		var err error
		if from, err = strconv.ParseUint(q, 10, 64); err != nil {
			http.Error(w, "from must be a seq", http.StatusBadRequest)
			return
		}
	}
	chain, err := s.published.currentChain(r.Context())
	if err != nil {
		s.unpublished(w, err)
		return
	}
	s.servePublished(w, taha.Chain{Entries: logPageFrom(chain.Entries, from), Head: chain.Head})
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

// handleCAEvidence serves the Trust Authority's mesh CA evidence.
func (s *Server) handleCAEvidence(w http.ResponseWriter, r *http.Request) {
	evidence, err := s.published.currentEvidence(r.Context())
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
