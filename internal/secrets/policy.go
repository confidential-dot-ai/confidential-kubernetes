package secrets

import (
	"sync"

	pkgallowlist "github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
)

// allowlistStore is the persistent allowlist, as internal/allowlist.Store
// implements it.
type allowlistStore interface {
	Generation() uint64
	LoadAll() (*pkgallowlist.Allowlist, string, error)
}

// CachedPolicy serves the allowlist to the handler, reloading only when the
// store's generation moves.
//
// LoadAll is a full table scan plus a JSON unmarshal per workload entry, and
// every secret request needs the whole document to match a container set
// against it. Generation costs no database read and moves on every committed
// allowlist write, so the reload is paid on a write rather than on each
// request. The version does
// not identify a document: a Trust Authority replica that settles a fork serves another
// document at a version it served before.
type CachedPolicy struct {
	store allowlistStore

	mu     sync.Mutex
	gen    uint64
	cached *pkgallowlist.Allowlist
}

// NewCachedPolicy wraps a store.
func NewCachedPolicy(store allowlistStore) *CachedPolicy {
	return &CachedPolicy{store: store}
}

// Allowlist returns the current document: the same pointer until the store
// takes an allowlist write.
func (c *CachedPolicy) Allowlist() (*pkgallowlist.Allowlist, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Read before the load: a write landing between them is cached under the
	// older generation, and the next request reloads it.
	gen := c.store.Generation()
	if c.cached != nil && c.gen == gen {
		return c.cached, nil
	}
	al, _, err := c.store.LoadAll()
	if err != nil {
		return nil, err
	}
	c.cached, c.gen = al, gen
	return al, nil
}
