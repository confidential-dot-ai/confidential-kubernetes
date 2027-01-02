package taha

import (
	"bytes"
	"context"
	"sync"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// Memory is a Store in this process: tests, and a single replica.
type Memory struct {
	mu          sync.Mutex
	head        []byte
	privateHead []byte
	entries     map[cdschain.Hash][]byte
	objects     map[cdschain.Hash][]byte
}

func NewMemory() *Memory {
	return &Memory{
		entries: map[cdschain.Hash][]byte{},
		objects: map[cdschain.Hash][]byte{},
	}
}

func (m *Memory) GetHead(context.Context) ([]byte, error) { return m.read(&m.head), nil }

func (m *Memory) CASHead(_ context.Context, old, next []byte) error {
	return m.swap(&m.head, old, next)
}

func (m *Memory) GetPrivateHead(context.Context) ([]byte, error) { return m.read(&m.privateHead), nil }

func (m *Memory) CASPrivateHead(_ context.Context, old, next []byte) error {
	return m.swap(&m.privateHead, old, next)
}

func (m *Memory) read(head *[]byte) []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	return bytes.Clone(*head)
}

func (m *Memory) swap(head *[]byte, old, next []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !isHead(old, *head) {
		return ErrConflict
	}
	*head = append([]byte{}, next...)
	return nil
}

// isHead reports whether old is head; nil is absent, unlike an empty head.
func isHead(old, head []byte) bool {
	return (old == nil) == (head == nil) && bytes.Equal(old, head)
}

func (m *Memory) PutEntry(_ context.Context, hash cdschain.Hash, data []byte) error {
	m.putOnce(m.entries, hash, data)
	return nil
}

func (m *Memory) GetEntry(_ context.Context, hash cdschain.Hash) ([]byte, error) {
	return m.get(m.entries, hash), nil
}

func (m *Memory) PutObject(_ context.Context, data []byte) (cdschain.Hash, error) {
	digest, err := objectDigest(data)
	if err != nil {
		return cdschain.Hash{}, err
	}
	m.putOnce(m.objects, digest, data)
	return digest, nil
}

func (m *Memory) GetObject(_ context.Context, digest cdschain.Hash) ([]byte, error) {
	return verifiedObject(digest, m.get(m.objects, digest))
}

func (m *Memory) putOnce(values map[cdschain.Hash][]byte, key cdschain.Hash, data []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, stored := values[key]; !stored {
		values[key] = bytes.Clone(data)
	}
}

func (m *Memory) get(values map[cdschain.Hash][]byte, key cdschain.Hash) []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	return bytes.Clone(values[key])
}
