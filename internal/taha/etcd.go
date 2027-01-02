package taha

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"go.etcd.io/etcd/api/v3/v3rpc/rpctypes"
	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// Etcd keeps the chains at <prefix>head, <prefix>private-head,
// <prefix>entries/<hash> and <prefix>objects/<digest>.
type Etcd struct {
	Client *clientv3.Client
	Prefix string
}

// etcdMaxBackoff caps the client's reconnect backoff: with gRPC's default
// (up to 120 s) a store back after a long outage stays unreachable for
// minutes, and the set with it.
const etcdMaxBackoff = 2 * time.Second

// OpenEtcd connects with cfg, capping every request, answer and the
// reconnect backoff; the server's request limit decides what it holds.
func OpenEtcd(cfg clientv3.Config, cluster string) (*Etcd, error) {
	cfg.MaxCallRecvMsgSize = MaxStoreAnswer
	cfg.MaxCallSendMsgSize = MaxStoreAnswer
	b := backoff.DefaultConfig
	b.MaxDelay = etcdMaxBackoff
	cfg.DialOptions = append(cfg.DialOptions, grpc.WithConnectParams(grpc.ConnectParams{Backoff: b}))
	client, err := clientv3.New(cfg)
	if err != nil {
		return nil, fmt.Errorf("etcd client: %w", err)
	}
	return &Etcd{Client: client, Prefix: "/cds/" + cluster + "/"}, nil
}

func (s *Etcd) entryKey(h cdschain.Hash) string { return s.Prefix + "entries/" + h.String() }

func (s *Etcd) objectKey(d cdschain.Hash) string { return s.Prefix + "objects/" + d.String() }

func (s *Etcd) GetHead(ctx context.Context) ([]byte, error) { return s.get(ctx, s.Prefix+"head") }

func (s *Etcd) CASHead(ctx context.Context, old, next []byte) error {
	return s.swap(ctx, s.Prefix+"head", old, next)
}

func (s *Etcd) GetPrivateHead(ctx context.Context) ([]byte, error) {
	return s.get(ctx, s.Prefix+"private-head")
}

func (s *Etcd) CASPrivateHead(ctx context.Context, old, next []byte) error {
	return s.swap(ctx, s.Prefix+"private-head", old, next)
}

func (s *Etcd) swap(ctx context.Context, key string, old, next []byte) error {
	cmp := clientv3.Compare(clientv3.CreateRevision(key), "=", 0)
	if old != nil {
		cmp = clientv3.Compare(clientv3.Value(key), "=", string(old))
	}
	resp, err := s.Client.Txn(ctx).
		If(cmp).
		Then(clientv3.OpPut(key, string(next))).
		Commit()
	if err != nil {
		return fmt.Errorf("etcd cas head: %w", err)
	}
	if !resp.Succeeded {
		return ErrConflict
	}
	return nil
}

func (s *Etcd) PutEntry(ctx context.Context, hash cdschain.Hash, data []byte) error {
	return etcdPutError("etcd put entry", s.putOnce(ctx, s.entryKey(hash), data))
}

func (s *Etcd) PutObject(ctx context.Context, data []byte) (cdschain.Hash, error) {
	digest, err := objectDigest(data)
	if err != nil {
		return cdschain.Hash{}, fmt.Errorf("etcd put object: %w", err)
	}
	return digest, etcdPutError("etcd put object", s.putOnce(ctx, s.objectKey(digest), data))
}

func (s *Etcd) putOnce(ctx context.Context, key string, data []byte) error {
	_, err := s.Client.Txn(ctx).
		If(clientv3.Compare(clientv3.CreateRevision(key), "=", 0)).
		Then(clientv3.OpPut(key, string(data))).
		Commit()
	return err
}

// etcdPutError names the call and the refusal of a request above a size
// limit, etcd's or gRPC's: no retry of the same data passes it.
func etcdPutError(call string, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(rpctypes.Error(err), rpctypes.ErrRequestTooLarge), isGRPCMessageTooLarge(err):
		return fmt.Errorf("%w: %s: %w", ErrEntryTooLarge, call, err)
	}
	return fmt.Errorf("%s: %w", call, err)
}

// isGRPCMessageTooLarge is gRPC's refusal, on either end, of a message above its limit.
func isGRPCMessageTooLarge(err error) bool {
	s, ok := status.FromError(err)
	return ok && s.Code() == codes.ResourceExhausted && strings.Contains(s.Message(), "message larger than max")
}

func (s *Etcd) GetEntry(ctx context.Context, hash cdschain.Hash) ([]byte, error) {
	return s.get(ctx, s.entryKey(hash))
}

func (s *Etcd) GetObject(ctx context.Context, digest cdschain.Hash) ([]byte, error) {
	data, err := s.get(ctx, s.objectKey(digest))
	if err != nil {
		return nil, err
	}
	return verifiedObject(digest, data)
}

func (s *Etcd) get(ctx context.Context, key string) ([]byte, error) {
	resp, err := s.Client.Get(ctx, key)
	if err != nil {
		return nil, fmt.Errorf("etcd get: %w", err)
	}
	if len(resp.Kvs) == 0 {
		return nil, nil
	}
	// proto3 reads an empty value as nil: a present key reads as empty.
	return append([]byte{}, resp.Kvs[0].Value...), nil
}
