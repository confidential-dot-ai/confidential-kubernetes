package taha

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

type markedRequest struct{}

// faultStore is a Memory that refuses calls on a cancelled context and counts calls on a markedRequest context and
// calls in flight at once. Each set flag breaks the next call it names; after conflict or failSwap, head reads wait
// until held unlocks.
type faultStore struct {
	*Memory
	marked          atomic.Int64
	inFlight        atomic.Int64
	mostInFlight    atomic.Int64
	conflict        atomic.Bool
	failSwap        atomic.Bool
	failPrivateSwap atomic.Bool
	failPut         atomic.Bool
	tooLarge        atomic.Bool
	moveHead        atomic.Bool
	holdSwap        atomic.Bool
	swapping        chan struct{}
	release         chan struct{}
	held            sync.Mutex
}

func newFaultStore() *faultStore {
	return &faultStore{
		Memory:   NewMemory(),
		swapping: make(chan struct{}),
		release:  make(chan struct{}),
	}
}

// call counts a store call and returns the function that ends it.
func (s *faultStore) call(ctx context.Context) (func(), error) {
	if ctx.Value(markedRequest{}) != nil {
		s.marked.Add(1)
	}
	if err := ctx.Err(); err != nil {
		return func() {}, err
	}
	n := s.inFlight.Add(1)
	for most := s.mostInFlight.Load(); n > most && !s.mostInFlight.CompareAndSwap(most, n); most = s.mostInFlight.Load() {
	}
	return func() { s.inFlight.Add(-1) }, nil
}

func (s *faultStore) GetHead(ctx context.Context) ([]byte, error) {
	done, err := s.call(ctx)
	defer done()
	if err != nil {
		return nil, err
	}
	s.held.Lock()
	defer s.held.Unlock()
	return s.Memory.GetHead(ctx)
}

func (s *faultStore) GetPrivateHead(ctx context.Context) ([]byte, error) {
	done, err := s.call(ctx)
	defer done()
	if err != nil {
		return nil, err
	}
	return s.Memory.GetPrivateHead(ctx)
}

func (s *faultStore) PutEntry(ctx context.Context, hash cdschain.Hash, data []byte) error {
	done, err := s.call(ctx)
	defer done()
	switch {
	case err != nil:
		return err
	case s.tooLarge.Load():
		return fmt.Errorf("%w: compressed entry %s is 9 bytes", ErrEntryTooLarge, hash)
	case s.failPut.Swap(false):
		return errors.New("connection reset")
	case s.moveHead.Swap(false):
		head, _ := s.Memory.GetHead(ctx)
		if err := s.Memory.CASHead(ctx, head, anotherChainHead()); err != nil {
			return err
		}
	}
	return s.Memory.PutEntry(ctx, hash, data)
}

func (s *faultStore) CASHead(ctx context.Context, old, next []byte) error {
	done, err := s.call(ctx)
	defer done()
	switch {
	case err != nil:
		return err
	case s.conflict.Swap(false):
		s.held.Lock()
		return ErrConflict
	case s.failSwap.Swap(false):
		s.held.Lock()
		return errors.New("connection reset")
	case s.holdSwap.Swap(false):
		s.swapping <- struct{}{}
		<-s.release
	}
	return s.Memory.CASHead(ctx, old, next)
}

func (s *faultStore) CASPrivateHead(ctx context.Context, old, next []byte) error {
	done, err := s.call(ctx)
	defer done()
	switch {
	case err != nil:
		return err
	case s.failPrivateSwap.Swap(false):
		return errors.New("connection reset")
	}
	return s.Memory.CASPrivateHead(ctx, old, next)
}

func (f appendFixture) postOn(ctx context.Context, path string, entry any) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	f.r.Handler(nil).ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodPost, path, bytes.NewReader(mustJSON(entry))))
	return rec
}

func TestV2AppendsThroughStoreSwapFailures(t *testing.T) {
	store := newFaultStore()
	f := foundedV2(t, store)
	routes := f.publicAfter(f.genesis, "routes", routesOf(2))
	store.conflict.Store(true)
	if rec := f.post(EntriesPath, routes); rec.Body.String() != errForeignHead.Error()+"\n" || f.r.Status().ChainEntries != 1 {
		t.Fatalf("a refused swap answered %d or moved the public head", rec.Code)
	}
	if f.serving() {
		t.Fatal("the replica serves right after a swap that lost to another head")
	}
	store.held.Unlock()
	waitUntil(t, "a store read to find the held head", f.serving)
	store.failSwap.Store(true)
	if rec := f.post(EntriesPath, routes); rec.Body.String() != errWriteInDoubt.Error()+"\n" {
		t.Fatalf("a failed swap answered %d", rec.Code)
	}
	if f.serving() {
		t.Fatal("the replica serves before its store holds the entry whose swap failed")
	}
	store.held.Unlock()
	waitUntil(t, "the store to hold the entry whose swap failed", f.serving)
	head, _ := store.Memory.GetHead(context.Background())
	if !bytes.Equal(head, mustJSON(storeHead("lane", 1, routes.Hash(cdschain.Public)))) || f.r.Status().ChainEntries != 2 {
		t.Fatal("the store or the replica does not hold the entry whose swap failed")
	}
	if err := store.Memory.CASHead(context.Background(), head, anotherChainHead()); err != nil {
		t.Fatal(err)
	}
	member := f.privateAfter(f.r.member, f.roster, publicHeadOf(1, routes), "member", memberOf(0, f.r.memberPEM))
	if rec := f.post(PrivateEntriesPath, member); rec.Body.String() != errForeignHead.Error()+"\n" {
		t.Fatalf("a private entry after another public head answered %d", rec.Code)
	}
}

func TestV2AppendsOneAtATime(t *testing.T) {
	store := newFaultStore()
	f := foundedV2(t, store)
	a, b := f.publicAfter(f.genesis, "routes", routesOf(2)), f.publicAfter(f.genesis, "routes", routesOf(3))
	member := f.privateAfter(f.r.member, f.roster, publicHeadOf(1, a), "member", memberOf(0, f.r.memberPEM))
	first, second, third := make(chan int, 1), make(chan string, 1), make(chan int, 1)
	store.holdSwap.Store(true)
	go func() { first <- f.post(EntriesPath, a).Code }()
	select {
	case <-store.swapping:
	case <-time.After(5 * time.Second):
		t.Fatal("the first append did not reach its head swap")
	}
	go func() { second <- f.post(EntriesPath, b).Body.String() }()
	go func() { third <- f.post(PrivateEntriesPath, member).Code }()
	time.Sleep(T / 5)
	store.release <- struct{}{}
	if code := <-first; code != http.StatusOK {
		t.Fatalf("the first append answered %d", code)
	}
	if body := <-second; body != errNotNextPublic.Error()+"\n" || store.mostInFlight.Load() != 1 {
		t.Fatalf("the second append of one seq was not refused as stale after the first, or %d store calls ran at once", store.mostInFlight.Load())
	}
	if code := <-third; code != http.StatusNoContent {
		t.Fatalf("a member entry citing the first append's head answered %d", code)
	}
}

func TestV2SwapsFromTheExactHeldHead(t *testing.T) {
	store := newFaultStore()
	f := foundedV2(t, store)
	store.moveHead.Store(true)
	rec := f.post(EntriesPath, f.publicAfter(f.genesis, "routes", routesOf(2)))
	head, _ := store.Memory.GetHead(context.Background())
	if rec.Body.String() != errForeignHead.Error()+"\n" || !bytes.Equal(head, anotherChainHead()) {
		t.Fatalf("a head that moved before the swap answered %d, or the store no longer holds it", rec.Code)
	}
}

func TestV2WritesAPrivateEntryWhoseSwapFailedForward(t *testing.T) {
	store := newFaultStore()
	f := foundedV2(t, store)
	member := f.privateAfter(f.r.member, f.roster, f.genesis, "member", memberOf(0, f.r.memberPEM))
	store.failPrivateSwap.Store(true)
	if rec := f.post(PrivateEntriesPath, member); rec.Body.String() != errWriteInDoubt.Error()+"\n" {
		t.Fatalf("a failed private swap answered %d", rec.Code)
	}
	waitUntil(t, "the store to hold the private entry whose swap failed", func() bool {
		head, _ := store.Memory.GetPrivateHead(context.Background())
		return f.serving() && bytes.Equal(head, mustJSON(storeHead("lane", 1, member.Hash(cdschain.Private))))
	})
}

func TestV2RefusesAnOutsidersEntryBeforeAnyStoreCall(t *testing.T) {
	store := newFaultStore()
	f := foundedV2(t, store)
	outsider := f.outsider(t)
	ctx := context.WithValue(context.Background(), markedRequest{}, true)
	public := f.postOn(ctx, EntriesPath, outsider.publicAfter(f.genesis, "routes", routesOf(2)))
	private := f.postOn(ctx, PrivateEntriesPath, f.privateAfter(outsider.operator, f.roster, f.genesis, "member", memberOf(0, f.r.memberPEM)))
	if public.Code != http.StatusUnprocessableEntity || private.Code != http.StatusUnprocessableEntity || store.marked.Load() != 0 {
		t.Fatalf("entries under a key the chain does not hold answered %d and %d after %d store calls", public.Code, private.Code, store.marked.Load())
	}
	if f.postOn(ctx, EntriesPath, f.publicAfter(f.genesis, "routes", routesOf(2))).Code != http.StatusOK || store.marked.Load() == 0 {
		t.Fatal("an operator's entry was refused or made no store call")
	}
}

func TestV2AppendOfAClientThatGaveUpCommits(t *testing.T) {
	store := newFaultStore()
	f := foundedV2(t, store)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f.postOn(ctx, EntriesPath, f.outsider(t).publicAfter(f.genesis, "routes", routesOf(2)))
	if status := f.r.Status(); status.Serving != "" || status.StoreError != "" {
		t.Fatalf("an outsider's entry from a client that gave up left serving %q, store error %q", status.Serving, status.StoreError)
	}
	routes := f.publicAfter(f.genesis, "routes", routesOf(2))
	if rec := f.postOn(ctx, EntriesPath, routes); rec.Code != http.StatusOK || !f.serving() {
		t.Fatalf("an operator's entry from a client that gave up answered %d, or the replica refuses", rec.Code)
	}
	if head, _ := store.Memory.GetHead(context.Background()); !bytes.Equal(head, mustJSON(storeHead("lane", 1, routes.Hash(cdschain.Public)))) {
		t.Fatal("the store does not hold the entry of a client that gave up")
	}
}

func TestV2AnswersAFailedPutAsAStoreFailure(t *testing.T) {
	store := newFaultStore()
	f := foundedV2(t, store)
	routes := f.publicAfter(f.genesis, "routes", routesOf(2))
	store.failPut.Store(true)
	if rec := f.post(EntriesPath, routes); rec.Body.String() != errStoreDown.Error()+"\n" || !f.serving() || f.r.Status().ChainEntries != 1 {
		t.Fatalf("a failed entry put answered %d, or changed the replica", rec.Code)
	}
	if code := f.post(EntriesPath, routes).Code; code != http.StatusOK {
		t.Fatalf("the entry after a failed put answered %d", code)
	}
}

func TestV2RefusesAnEntryLargerThanTheStoreHolds(t *testing.T) {
	store := newFaultStore()
	f := foundedV2(t, store)
	store.tooLarge.Store(true)
	for path, entry := range map[string]cdschain.Envelope{
		EntriesPath:        f.publicAfter(f.genesis, "routes", routesOf(2)),
		PrivateEntriesPath: f.privateAfter(f.r.member, f.roster, f.genesis, "member", memberOf(0, f.r.memberPEM)),
	} {
		if rec := f.post(path, entry); rec.Code != http.StatusUnprocessableEntity || rec.Body.String() != errEntryTooLarge.Error()+"\n" || !f.serving() {
			t.Fatalf("%s: an entry too large for the store answered %d or another text, or the replica refuses", path, rec.Code)
		}
	}
}

func TestV2PublicAnswersIgnorePrivateAppends(t *testing.T) {
	f := foundedV2(t, NewMemory())
	routes := f.publicAfter(f.genesis, "routes", routesOf(2))
	f.post(EntriesPath, routes)
	member := f.privateAfter(f.r.member, f.roster, publicHeadOf(1, routes), "member", memberOf(0, f.r.memberPEM))
	stale := f.publicAfter(f.genesis, "routes", routesOf(9))
	publicAnswers := func() []string {
		var answers []string
		for _, rec := range []*httptest.ResponseRecorder{
			serve(f.r.Handler(nil), http.MethodGet, ChainPath+"?from=0", nil),
			serve(f.r.Handler(nil), http.MethodGet, StatusPath, nil),
			f.post(EntriesPath, member),
			f.post(EntriesPath, stale),
			f.post(EntriesPath, routes),
		} {
			answers = append(answers, fmt.Sprint(rec.Code, rec.Body.String()))
		}
		return answers
	}
	before := publicAnswers()
	if code := f.post(PrivateEntriesPath, member).Code; code != http.StatusNoContent {
		t.Fatalf("a member entry answered %d", code)
	}
	if !slices.Equal(publicAnswers(), before) {
		t.Fatal("a public answer changed with a private append")
	}
}
