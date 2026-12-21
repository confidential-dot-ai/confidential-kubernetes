// Command chain-entry sends a Trust Authority replica set one policy or routes
// entry at POST /ha/entries: either a new entry with exactly one fault, or an
// entry the replica set already holds, unchanged. The c8s CLI signs only
// entries that verify, so the conformance harness sends the entries a replica
// must refuse with this tool (../../backends/remote.sh, chain_entry).
//
//	chain-entry head
//	chain-entry submit --type policy|routes --payload FILE --fault FAULT [--signature-of SEQ]
//	chain-entry resubmit --seq SEQ
//
// Every command reads the replica's chain over an attested connection
// (--url, --image-policy-file) and verifies it from the genesis --genesis
// names. head prints "<seq> <hash>" of the verified head. submit and
// resubmit print "<status> <seq>:<hash>" of the entry they sent, then the
// answer's body.
//
// submit builds the entry an operator would sign after the head, with the
// payload the file holds (an allowlist document, canonicalized, or a route
// manifest with the operator's write token for it), then applies FAULT:
//
//	unsigned            the signature is empty
//	foreign-key         a key that is no operator key signs it
//	captured-signature  it carries the signature of the entry at --signature-of
//	stale-head          it is placed after the entry before the head
//	payload             the payload is sent as the file holds it, and fails
//	                    the checks of its type
//	revision            the route manifest's revision is not above the stored one's
//
// Before sending, submit checks locally that the entry fails for that fault
// and for no other, so a refusal can only be the one the scenario names.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/taconn"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/readutil"
	haapi "github.com/confidential-dot-ai/confidential-kubernetes/internal/taha"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/operatorauth"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/routes"
)

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "chain-entry:", err)
		os.Exit(1)
	}
}

// Faults submit applies, one per entry.
const (
	faultUnsigned  = "unsigned"
	faultForeign   = "foreign-key"
	faultCaptured  = "captured-signature"
	faultStaleHead = "stale-head"
	faultPayload   = "payload"
	faultRevision  = "revision"
)

type options struct {
	conn        taconn.Options
	genesis     string
	typ         string
	payload     string
	fault       string
	signatureOf uint64
	seq         uint64
}

func run(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("name a command: head, submit or resubmit")
	}
	cmd := args[0]
	o := options{conn: taconn.Options{DirectTA: true, Timeout: 30 * time.Second}}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.StringVar(&o.conn.URL, "url", "", "the replica's base URL")
	fs.StringVar(&o.conn.MeasurementsConfig, "image-policy-file", "", "the pin document of the Trust Authority")
	fs.BoolVar(&o.conn.Insecure, "insecure", false, "tests only: a plaintext http:// replica, not attested")
	fs.StringVar(&o.conn.OperatorKey, "operator-key", "", "the operator's EC private key PEM file")
	fs.StringVar(&o.conn.TDXCollateralProfile, "tdx-collateral-profile", "", "the site profile that selects Intel collateral for a TDX replica, instead of Intel PCS")
	fs.StringVar(&o.genesis, "genesis", "", "the genesis hash the chain must start at")
	switch cmd {
	case "head":
	case "submit":
		fs.StringVar(&o.typ, "type", "", "policy or routes")
		fs.StringVar(&o.payload, "payload", "", "the allowlist document or route manifest file")
		fs.StringVar(&o.fault, "fault", "", "the one fault the entry carries")
		fs.Uint64Var(&o.signatureOf, "signature-of", 0, "with captured-signature: the seq of the entry whose signature it carries")
	case "resubmit":
		fs.Uint64Var(&o.seq, "seq", 0, "the seq of the held entry to send again")
	default:
		return fmt.Errorf("unknown command %q", cmd)
	}
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if o.genesis == "" {
		return errors.New("--genesis is required")
	}
	client, err := o.conn.HTTPClient(ctx)
	if err != nil {
		return err
	}
	r := replica{client: client, url: strings.TrimRight(o.conn.URL, "/")}
	switch cmd {
	case "head":
		_, state, err := r.verified(ctx, o.genesis)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "%d %s\n", state.Head.Seq, state.Head.Hash)
		return err
	case "resubmit":
		return r.send(ctx, out, func() (cdschain.Entry, error) {
			entries, _, err := r.verified(ctx, o.genesis)
			if err != nil {
				return cdschain.Entry{}, err
			}
			if o.seq == 0 || o.seq >= uint64(len(entries)) {
				return cdschain.Entry{}, fmt.Errorf("the chain holds no entry at seq %d to send again", o.seq)
			}
			return entries[o.seq], nil
		}, false)
	}
	op, err := o.conn.OperatorPrivateKey()
	if err != nil {
		return err
	}
	data, err := os.ReadFile(o.payload)
	if err != nil {
		return err
	}
	return r.send(ctx, out, func() (cdschain.Entry, error) {
		entries, state, err := r.verified(ctx, o.genesis)
		if err != nil {
			return cdschain.Entry{}, err
		}
		return faulted(entries, state, op, cdschain.Type(o.typ), data, o.fault, o.signatureOf)
	}, o.fault != faultStaleHead)
}

// replica is one replica of the set, over the attested connection.
type replica struct {
	client *http.Client
	url    string
}

// verified is the replica's chain, verified from the genesis pinned.
func (r replica) verified(ctx context.Context, genesis string) ([]cdschain.Entry, *cdschain.State, error) {
	entries, err := haapi.ReadChain(ctx, r.client, r.url, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("reading the replica's chain: %w", err)
	}
	state, err := cdschain.Verify(entries)
	if err != nil {
		return nil, nil, fmt.Errorf("the replica's chain: %w", err)
	}
	if state.Genesis.String() != genesis {
		return nil, nil, fmt.Errorf("the replica's chain starts at genesis %s, not %s", state.Genesis, genesis)
	}
	return entries, state, nil
}

// The pause between sends, and how long a 202 or 503 is sent again.
var retryPause, retryFor = 2 * time.Second, 90 * time.Second

// send posts the entry build makes and prints the answer. A 503 (an
// inactive replica) or a 202 (not yet confirmed) is sent again, the same
// entry, for up to retryFor: a quorum that confirms late is not a refusal.
// With rebuildOn409, a 409 builds the entry again on the head read then, at
// most twice, since a write the harness did not make moved the head.
func (r replica) send(ctx context.Context, out io.Writer, build func() (cdschain.Entry, error), rebuildOn409 bool) error {
	e, err := build()
	if err != nil {
		return err
	}
	var status int
	var answer []byte
	deadline, rebuilds := time.Now().Add(retryFor), 0
	for {
		if status, answer, err = r.post(ctx, e); err != nil {
			return err
		}
		pending := status == http.StatusServiceUnavailable || status == http.StatusAccepted
		rebuild := status == http.StatusConflict && rebuildOn409 && rebuilds < 2
		if again := pending && time.Now().Before(deadline) || rebuild; !again {
			break
		}
		time.Sleep(retryPause)
		if rebuild {
			rebuilds++
			if e, err = build(); err != nil {
				return err
			}
		}
	}
	b, err := e.Decode()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "%d %d:%s\n%s", status, b.Seq, e.Hash(), answer)
	return err
}

func (r replica) post(ctx context.Context, e cdschain.Entry) (int, []byte, error) {
	body, err := json.Marshal(e)
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.url+haapi.EntriesPath, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	answer, err := readutil.ReadAll(resp.Body, 1<<20)
	return resp.StatusCode, answer, err
}

// faulted is the entry an operator would sign after state's head with
// payload data, carrying fault. It refuses to return one that would fail for
// any reason but fault, or would not fail at all.
func faulted(entries []cdschain.Entry, state *cdschain.State, op *ecdsa.PrivateKey, typ cdschain.Type, data []byte, fault string, signatureOf uint64) (cdschain.Entry, error) {
	if typ != cdschain.TypePolicy && typ != cdschain.TypeRoutes {
		return cdschain.Entry{}, fmt.Errorf("--type %q: only policy and routes entries are written as a scenario's", typ)
	}
	signer := op
	switch fault {
	case faultUnsigned, faultForeign:
		// Whoever lacks an operator key signs the payload's write token too.
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return cdschain.Entry{}, err
		}
		signer = k
	}
	payload, err := payloadOf(typ, data, signer, fault == faultPayload)
	if err != nil {
		return cdschain.Entry{}, err
	}
	body := cdschain.Body{Cluster: state.Cluster, Seq: state.Head.Seq + 1, Prev: state.Head.Hash, Type: typ, Payload: payload}
	if fault == faultStaleHead {
		if state.Head.Seq == 0 {
			return cdschain.Entry{}, errors.New("the chain holds only its genesis: no entry comes before the head")
		}
		body.Seq, body.Prev = state.Head.Seq, entries[state.Head.Seq-1].Hash()
	}
	e, err := cdschain.Sign(signer, body)
	if err != nil {
		return cdschain.Entry{}, err
	}
	// What the operator would sign with this payload at the head: it must
	// verify, unless the payload is the fault.
	honest, err := cdschain.Sign(op, cdschain.Body{Cluster: body.Cluster, Seq: state.Head.Seq + 1, Prev: state.Head.Hash, Type: typ, Payload: payload})
	if err != nil {
		return cdschain.Entry{}, err
	}
	_, honestErr := state.Apply(honest)
	if honestErr == nil && typ == cdschain.TypeRoutes {
		honestErr = checkManifest(state, data)
	}
	if fault == faultPayload || fault == faultRevision {
		if honestErr == nil {
			return cdschain.Entry{}, errors.New("the payload passes the checks of its type")
		}
		if errors.Is(honestErr, cdschain.ErrNotNext) || e.VerifySignature(state.OperatorKeys) != nil {
			return cdschain.Entry{}, fmt.Errorf("the entry fails for another reason than its payload: %w", honestErr)
		}
		if fault == faultRevision && !errors.Is(honestErr, errRevision) {
			return cdschain.Entry{}, fmt.Errorf("the manifest fails for another reason than its revision: %w", honestErr)
		}
		if fault == faultPayload && errors.Is(honestErr, errRevision) {
			return cdschain.Entry{}, errors.New("the manifest fails its revision, not its payload checks")
		}
		return e, nil
	}
	if honestErr != nil {
		return cdschain.Entry{}, fmt.Errorf("signed by the operator at the head, the entry would be refused too: %w", honestErr)
	}
	switch fault {
	case faultUnsigned:
		e.Sig = ""
	case faultForeign:
	case faultCaptured:
		if signatureOf == 0 || signatureOf >= uint64(len(entries)) {
			return cdschain.Entry{}, fmt.Errorf("--signature-of %d names no entry after the genesis", signatureOf)
		}
		src := entries[signatureOf]
		if bytes.Equal(src.Body, honest.Body) {
			return cdschain.Entry{}, errors.New("the entry would be the captured one")
		}
		e = cdschain.Entry{Body: honest.Body, Sig: src.Sig}
	case faultStaleHead:
		if _, err := state.Apply(e); !errors.Is(err, cdschain.ErrNotNext) {
			return cdschain.Entry{}, fmt.Errorf("the entry placed before the head still follows it: %v", err)
		}
		return e, nil
	default:
		return cdschain.Entry{}, fmt.Errorf("unknown --fault %q", fault)
	}
	if err := e.VerifySignature(state.OperatorKeys); err == nil {
		return cdschain.Entry{}, errors.New("the entry's signature verifies under an operator key")
	}
	return e, nil
}

// payloadOf is the payload of an entry of typ for the file's data: a policy
// entry's canonical allowlist, kept as written when raw, or a routes entry's
// manifest with the write token key signs for it.
func payloadOf(typ cdschain.Type, data []byte, key *ecdsa.PrivateKey, raw bool) (json.RawMessage, error) {
	if typ == cdschain.TypeRoutes {
		signer, err := operatorauth.NewSigner(key)
		if err != nil {
			return nil, err
		}
		token, err := signer.Authorization(http.MethodPut, routes.Path, data)
		if err != nil {
			return nil, err
		}
		token, _ = strings.CutPrefix(token, "Bearer ")
		return json.Marshal(cdschain.Routes{Manifest: data, Token: token})
	}
	doc := bytes.TrimSpace(data)
	if !raw {
		parsed, err := allowlist.ParseJSON(doc)
		if err != nil {
			return nil, fmt.Errorf("the allowlist: %w", err)
		}
		if doc, err = parsed.Canonical(); err != nil {
			return nil, err
		}
	}
	return json.Marshal(cdschain.Policy{Allowlist: doc})
}

var errRevision = errors.New("the revision is not above the stored manifest's")

// checkManifest makes the checks of a route write a chain's own Apply leaves
// to the replica: the manifest parses and its revision is above the stored
// one's. The mesh CA and the revisions a replica served are the replica's
// to check.
func checkManifest(state *cdschain.State, manifest []byte) error {
	m, err := routes.Parse(manifest)
	if err != nil {
		return err
	}
	if state.Routes == nil {
		return nil
	}
	stored, err := routes.Parse(state.Routes.Manifest)
	if err != nil {
		return fmt.Errorf("the stored manifest: %w", err)
	}
	if m.Revision <= stored.Revision {
		return fmt.Errorf("%w: %d is not above %d", errRevision, m.Revision, stored.Revision)
	}
	return nil
}
