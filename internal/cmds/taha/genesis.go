package taha

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"

	"github.com/spf13/cobra"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/cmdsutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/taconn"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/localverify"
	haapi "github.com/confidential-dot-ai/confidential-kubernetes/internal/taha"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/operatorauth"
)

func newGenesisCmd(o *options) *cobra.Command {
	var cluster, version, extraKeys, policyKeys string
	cmd := &cobra.Command{
		Use:   "genesis",
		Short: "Sign a new replica set's entry 0",
		Long: `Collect the member keys of every genesis-pending replica of --endpoints and
the CA key of the first, sign entry 0 and post it there; the others join on
their own. The --image-policy-file the replicas are verified with becomes
the first accepted build, at --version. Entry 0 names --operator-key's public
key, and any in --operator-keys, as the writers. The genesis hash is printed:
node launch documents pin it.

With --policy-keys, only those keys sign the chain's policy entries for its
whole life, and the genesis carries every replica's genesis evidence; the
command also prints the policy pin clients verify the chain with. Before it
posts the genesis it verifies each slot's evidence in-process against the
--image-policy-file build: exactly one slot binds the CA key the genesis
names. A replica build that serves no genesis evidence cannot start such a
chain.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if len(o.endpoints) == 0 {
				return errors.New("genesis takes the whole set: pass --endpoints")
			}
			urls, err := o.urls()
			if err != nil {
				return err
			}
			pin, err := os.ReadFile(o.MeasurementsConfig)
			if err != nil {
				return fmt.Errorf("--image-policy-file pins the replicas and becomes the first accepted build: %w", err)
			}
			if policyKeys != "" {
				if o.policyKeys, err = os.ReadFile(policyKeys); err != nil {
					return fmt.Errorf("--policy-keys: %w", err)
				}
				if _, err := cdschain.NewPin(cluster, o.policyKeys); err != nil {
					return fmt.Errorf("--policy-keys: %w", err)
				}
			}
			return o.genesis(cmd.Context(), cmd.OutOrStdout(), urls, cluster, version, pin, extraKeys)
		},
	}
	f := cmd.Flags()
	f.StringVar(&cluster, "cluster", "", "the cluster ID of the replicas' configuration")
	f.StringVar(&version, "version", "", "release version of the Trust Authority build --image-policy-file pins, for example v1.4.0")
	f.StringVar(&extraKeys, "operator-keys", "", "PEM file of further operator public keys that may write")
	f.StringVar(&policyKeys, "policy-keys", "", "PEM file of the P-256 public keys that alone sign the chain's policy, routes, accepted, nodes and policy-keys entries")
	_ = cmd.MarkFlagRequired("cluster")
	_ = cmd.MarkFlagRequired("version")
	return cmd
}

// genesis signs entry 0 over the genesis-pending replicas at urls, accepting
// pin at version, posts it to the first and records it. With o.policyKeys
// it names those keys and collects every slot's genesis evidence.
func (o *options) genesis(ctx context.Context, out io.Writer, urls []string, cluster, version string, pin []byte, extraKeys string) error {
	policyKeys := o.policyKeys
	key, err := o.OperatorPrivateKey()
	if err != nil {
		return err
	}
	writers, err := publicPEM(&key.PublicKey, extraKeys)
	if err != nil {
		return err
	}
	g := cdschain.Genesis{
		Endpoints:    o.endpoints,
		OperatorKeys: writers,
		Accepted:     []cdschain.Build{{Measurements: string(pin), Version: version}},
	}
	for slot, url := range urls {
		s, err := o.status(ctx, url)
		switch {
		case err != nil:
			return fmt.Errorf("slot %d (%s) does not answer its status: %w", slot, url, err)
		case !s.Pending:
			return fmt.Errorf("slot %d (%s) is not a genesis-pending replica: it holds a chain, or its store does", slot, url)
		}
		g.Members = append(g.Members, s.Member)
		if policyKeys == nil {
			continue
		}
		evidence, err := o.genesisEvidence(ctx, url)
		if err != nil {
			return fmt.Errorf("slot %d (%s): %w", slot, url, err)
		}
		g.Evidence = append(g.Evidence, cdschain.Evidence{Slot: slot, Evidence: evidence})
	}
	g.PolicyKeys = string(policyKeys)
	client, err := o.client(ctx, urls[0])
	if err != nil {
		return err
	}
	var pending haapi.Pending
	if err := haapi.Call(ctx, client, http.MethodGet, urls[0]+haapi.GenesisPath, nil, &pending); err != nil {
		return err
	}
	if pending.Cluster != cluster || !slices.Equal(pending.Endpoints, o.endpoints) {
		return fmt.Errorf("the replicas serve cluster %q at %v", pending.Cluster, pending.Endpoints)
	}
	g.CAKey = pending.CAKey
	payload, _ := json.Marshal(g)
	e, err := cdschain.Sign(key, cdschain.Body{Cluster: cluster, Type: cdschain.TypeGenesis, Payload: payload})
	if err != nil {
		return err
	}
	state, err := cdschain.VerifyGenesis(e)
	if err != nil {
		return err
	}
	if policyKeys != nil {
		if err := o.verifyGenesisEvidence(ctx, state); err != nil {
			return fmt.Errorf("nothing was sent: %w", err)
		}
	}
	if err := o.prepareStateDir(); err != nil {
		return err
	}
	if rec, err := o.record(cluster); err != nil {
		return fmt.Errorf("the record of cluster %s cannot be read, so nothing was sent: %w", cluster, err)
	} else if rec != nil && rec.Genesis != e.Hash() {
		return fmt.Errorf("cluster %s is recorded with genesis %s, not %s, so nothing was sent; after a re-root, remove the record", cluster, rec.Genesis, e.Hash())
	}
	if err := haapi.Call(ctx, client, http.MethodPost, urls[0]+haapi.GenesisPath, e, nil); err != nil {
		var refusal *operatorauth.StatusError
		if errors.As(err, &refusal) && (refusal.Status < 500 || refusal.Status == http.StatusServiceUnavailable) {
			return fmt.Errorf("the replica refused the genesis: %w", err)
		}
		return &cmdsutil.ExitStatusError{Status: cmdsutil.ExitNotConfirmed, Err: fmt.Errorf(
			"no answer confirmed the genesis %s (%w): if c8s ta ha status shows the replicas hold it, write with --genesis %s", e.Hash(), err, e.Hash())}
	}
	head := cdschain.Head{V: cdschain.Version, Cluster: cluster, Hash: e.Hash()}
	if err := o.acknowledge(head.Hash, head); err != nil {
		return recordFailure(fmt.Sprintf("Trust Authority accepted genesis %s", head.Hash), err)
	}
	fmt.Fprintf(out, "genesis %s\n", head.Hash)
	if policyKeys != nil {
		policyPin, err := cdschain.NewPin(cluster, policyKeys)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "policy pin %s\n", policyPin)
	}
	return nil
}

// genesisEvidence reads the genesis evidence the pending replica at url
// serves for its slot.
func (o *options) genesisEvidence(ctx context.Context, url string) ([]byte, error) {
	client, err := o.client(ctx, url)
	if err != nil {
		return nil, err
	}
	var pending haapi.Pending
	if err := haapi.Call(ctx, client, http.MethodGet, url+haapi.GenesisPath, nil, &pending); err != nil {
		return nil, err
	}
	if len(pending.Evidence) == 0 {
		return nil, errors.New("the replica serves no genesis evidence: its build cannot start a chain with policy keys")
	}
	return pending.Evidence, nil
}

// verifyGenesisEvidence verifies, in-process, every slot's genesis evidence
// against the build g accepts, as the replicas will before they start: a
// policy key holder's first signature trusts the members and the CA key it
// names.
func (o *options) verifyGenesisEvidence(ctx context.Context, g *cdschain.State) error {
	pins := g.Pins()
	verifier := o.Verifier
	if verifier == nil {
		verifier = taconn.LocalVerifier{TDXCollateralProfile: o.TDXCollateralProfile}
	}
	check := taconn.ImagePinVerifier{Verifier: verifier, Images: pins.Images}
	return haapi.VerifyGenesisEvidence(ctx, g, func(ctx context.Context, evidence, reportData []byte) error {
		var envelope teetypes.AttestationEvidence
		if err := json.Unmarshal(evidence, &envelope); err != nil {
			return fmt.Errorf("evidence envelope: %w", err)
		}
		params := localverify.Params{Measurements: pins.Digests()}
		params.ExpectedReportData = reportData
		_, err := check.Verify(ctx, string(envelope.Platform), envelope.Evidence, params)
		return err
	})
}

func publicPEM(key *ecdsa.PublicKey, extraFile string) (string, error) {
	writers, err := cdschain.PublicKeyPEM(key)
	if err != nil || extraFile == "" {
		return writers, err
	}
	extra, err := os.ReadFile(extraFile)
	if err != nil {
		return "", err
	}
	if _, err := operatorauth.ParseKeyBundle([]byte(writers + string(extra))); err != nil {
		return "", fmt.Errorf("--operator-keys: %w", err)
	}
	return writers + string(extra), nil
}
