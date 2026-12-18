package ta

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/attestation"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/sandboxledger"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/secrets"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/taconfig"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/taha"
)

// A replica set releases the secrets its chain names, sealed under the set's
// key, and keeps no sandbox ledger; a single Trust Authority keeps both its own.
func TestNewSecretsHandlersForAReplicaSet(t *testing.T) {
	t.Parallel()
	endpoints := []string{"a:1", "b:1", "c:1"}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	replica, err := taha.New(taha.Config{
		Cluster:      "lane",
		Endpoints:    endpoints,
		OperatorKeys: []*ecdsa.PublicKey{&key.PublicKey},
		Gossip:       time.Minute,
		PeerTimeout:  time.Minute,
		StoreTimeout: time.Second,
		Mesh:         testMeshCA(t),
		SelfCheck:    func(context.Context, string) (bool, error) { return true, nil },
	}, taha.NewMemory())
	if err != nil {
		t.Fatal(err)
	}
	cfg := validRunConfig(t, "http://127.0.0.1:1")
	cfg.secretsMaxValueBytes = 4321
	nodes, err := newNodeSet(cfg.measured.Nodes)
	if err != nil {
		t.Fatal(err)
	}
	challenges := attestation.NewChallengeStore(time.Minute)
	bindings := sandboxledger.New(time.Hour, 10)
	authorize := func(*http.Request, []byte) error { return nil }
	handlers := func(ha *taconfig.HA) (*secrets.Handler, *secrets.OperatorHandler, *secrets.ExplainHandler) {
		cfg.measured.HA = ha
		return newSecretsHandlers(cfg, inMemoryStore(t), &challenges, nodes, nil, bindings, authorize, replica)
	}

	workload, operator, explain := handlers(&taconfig.HA{Endpoints: endpoints})
	if workload.Store != replica.Secrets() || workload.Bindings != nil || explain.Bindings != nil {
		t.Errorf("replica set: store %T, bindings %v and %v, want the chain's secrets and no ledger", workload.Store, workload.Bindings, explain.Bindings)
	}
	if operator.Seal == nil || operator.MaxValueBytes != 4321 {
		t.Errorf("replica set: operator writes are not sealed under the set's key with --secrets-max-value-bytes")
	}

	workload, operator, explain = handlers(&taconfig.HA{Endpoints: endpoints[:1]})
	if _, own := workload.Store.(*secrets.MemoryStore); !own || workload.Store != operator.Store || workload.Bindings != bindings || explain.Bindings != bindings {
		t.Errorf("single replica: store %T, bindings %v and %v, want its own store and ledger", workload.Store, workload.Bindings, explain.Bindings)
	}
	if operator.Seal != nil {
		t.Error("single replica: operator writes are sealed")
	}
}
