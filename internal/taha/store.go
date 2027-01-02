package taha

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// Store is the calls the chains need from an untrusted store with a
// linearizable read and a conditional write on each head key. A head is opaque
// bytes: a compare-and-swap compares exactly the bytes its read returned.
type Store interface {
	// GetHead returns the public chain's head, nil when there is none.
	GetHead(ctx context.Context) ([]byte, error)
	// CASHead sets the head to next if it is old (nil: absent), else ErrConflict.
	CASHead(ctx context.Context, old, next []byte) error
	// GetPrivateHead returns the private chain's head, nil when there is none.
	GetPrivateHead(ctx context.Context) ([]byte, error)
	// CASPrivateHead is CASHead on the private chain's head.
	CASPrivateHead(ctx context.Context, old, next []byte) error
	// PutEntry stores data under hash; it is idempotent, and keeps the
	// first data stored under a hash. Data a store cannot hold is
	// ErrEntryTooLarge.
	PutEntry(ctx context.Context, hash cdschain.Hash, data []byte) error
	// GetEntry returns the data under hash, nil when there is none.
	GetEntry(ctx context.Context, hash cdschain.Hash) ([]byte, error)
	// PutObject stores 1 to cdschain.MaxEntryBytes bytes under their SHA-256
	// digest, which it returns, apart from the entries; it is idempotent, keeps
	// the first data stored, and returns ErrEntryTooLarge above the limit.
	// INVARIANT: objects are public bytes: any client may read one by its digest.
	PutObject(ctx context.Context, data []byte) (cdschain.Hash, error)
	// GetObject returns the data under digest, nil when there is none, and
	// fails if the store's data is not the object of digest.
	GetObject(ctx context.Context, digest cdschain.Hash) ([]byte, error)
}

// ErrConflict is a CASHead or CASPrivateHead whose old head is not the store's.
var ErrConflict = errors.New("the store head is not the expected head")

// ErrEntryTooLarge is a PutEntry or PutObject of more than the store holds under one hash.
var ErrEntryTooLarge = errors.New("the entry is larger than the store holds")

// MaxStoreAnswer caps one store answer: one entry or object is the largest.
const MaxStoreAnswer = 4 << 20

var (
	errEmptyObject  = errors.New("an object is empty")
	errObjectDigest = errors.New("the stored bytes are not the object of their digest")
)

// objectDigest is the key an object is stored under. It refuses an empty
// object, which would read back as none, and one above MaxEntryBytes.
func objectDigest(data []byte) (cdschain.Hash, error) {
	switch {
	case len(data) == 0:
		return cdschain.Hash{}, errEmptyObject
	case len(data) > cdschain.MaxEntryBytes:
		return cdschain.Hash{}, fmt.Errorf("%w: an object is %d bytes; limit is %d", ErrEntryTooLarge, len(data), cdschain.MaxEntryBytes)
	}
	return sha256.Sum256(data), nil
}

// verifiedObject returns the data a store read under digest, nil when absent.
func verifiedObject(digest cdschain.Hash, data []byte) ([]byte, error) {
	if data == nil {
		return nil, nil
	}
	if got, err := objectDigest(data); err != nil || got != digest {
		return nil, errObjectDigest
	}
	return data, nil
}
