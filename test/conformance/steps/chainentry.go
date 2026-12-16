package steps

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/cucumber/godog"
)

// Sentences about the writes of a Trust Authority replica set, which takes
// an allowlist or route manifest write only as an entry of its chain, signed
// after the head (stateless-replica-set W1). An operator's entry is written
// as the c8s CLI writes it, through the backend's signed path; an entry the
// CLI would not sign is sent with the backend's chain_entry
// (tools/chain-entry), which checks that it carries only the fault the
// sentence names.
func registerChainEntry(sc *godog.ScenarioContext) {
	sc.Step(`^the Trust Authority is a replica set$`, taIsReplicaSet)
	sc.Step(`^the operator submits an entry that writes a workload entry "([^"]*)" admitting image "([^"]*)" under any argv$`, operatorSubmitsPolicy)
	sc.Step(`^a caller submits an entry (with no signature|signed with a key that is not an operator key) that writes a workload entry "([^"]*)" admitting image "([^"]*)" under any argv$`, callerSubmitsPolicy)
	sc.Step(`^a caller submits an entry (with no signature|signed with a key that is not an operator key) that writes a route manifest$`, callerSubmitsRoutes)
	sc.Step(`^a caller submits an entry carrying the signature of the entry that wrote "([^"]*)" that writes a workload entry "([^"]*)" admitting image "([^"]*)" under any argv$`, callerSubmitsCaptured)
	sc.Step(`^a caller submits again the entry that wrote "([^"]*)"$`, callerResubmits)
	sc.Step(`^the operator submits an entry placed after the entry before the head that writes a workload entry "([^"]*)" admitting image "([^"]*)" under any argv$`, operatorSubmitsStale)
	sc.Step(`^the operator submits an entry that writes a workload entry "([^"]*)" admitting image "([^"]*)" under any argv and carrying an unknown member$`, operatorSubmitsUnknownMember)
	sc.Step(`^the operator submits an entry that writes a route manifest (carrying an unknown member|whose backend is neither a workload backend nor an address backend|with the revision of the stored one)$`, operatorSubmitsBadRoutes)
	sc.Step(`^the Trust Authority answers that the entry is done$`, func(ctx context.Context) error {
		return getWorld(ctx).entryAnswered(http.StatusOK, "done")
	})
	sc.Step(`^the Trust Authority refuses the entry as invalid$`, func(ctx context.Context) error {
		return getWorld(ctx).entryAnswered(http.StatusUnprocessableEntity, "invalid")
	})
	sc.Step(`^the Trust Authority refuses the entry as not following its head$`, func(ctx context.Context) error {
		return getWorld(ctx).entryAnswered(http.StatusConflict, "not the next entry")
	})
	sc.Step(`^the Trust Authority serves the route manifest it served before$`, taServesEarlierManifest)
}

// Faults chain_entry applies (tools/chain-entry).
const (
	faultUnsigned  = "unsigned"
	faultForeign   = "foreign-key"
	faultCaptured  = "captured-signature"
	faultStaleHead = "stale-head"
	faultPayload   = "payload"
	faultRevision  = "revision"
)

// chainEntryState is the scenario's view of the replica set's chain: the seq
// of the entry that wrote each workload entry, and the answer to the last
// entry sent. A write the c8s CLI made was answered done naming its entry,
// which the CLI checked (stateless-replica-set D5), so it has no entry here.
type chainEntryState struct {
	wrote  map[string]uint64
	status int
	entry  string // "<seq>:<hash>"
	answer []byte
	// routesBefore is the route manifest read right before a routes entry
	// was sent, nil before one.
	routesBefore *routesRead
}

func taIsReplicaSet(ctx context.Context) error {
	_, err := getWorld(ctx).chainHead()
	return err
}

// chainHead is the seq of the replica set's head; a Trust Authority that is
// no replica set skips.
func (w *world) chainHead() (uint64, error) {
	out, err := w.be.call("chain_entry", "head")
	if err != nil {
		return 0, err
	}
	seq, _, _ := strings.Cut(strings.TrimSpace(out), " ")
	n, err := strconv.ParseUint(seq, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("chain_entry head: %q: %w", out, err)
	}
	return n, nil
}

// noteWrote records the head as the entry that wrote the workload entry
// name: the harness is the replica set's one writer.
func (w *world) noteWrote(name string) error {
	seq, err := w.chainHead()
	if err != nil {
		return err
	}
	if w.chain.wrote == nil {
		w.chain.wrote = map[string]uint64{}
	}
	w.chain.wrote[name] = seq
	return nil
}

func (w *world) wroteSeq(name string) (string, error) {
	seq, ok := w.chain.wrote[w.writtenName(name)]
	if !ok {
		return "", fmt.Errorf("the scenario has recorded no entry that wrote %q", name)
	}
	return strconv.FormatUint(seq, 10), nil
}

// operatorSubmitsPolicy writes the entry as the operator's c8s CLI does: an
// answer other than done fails the write.
func operatorSubmitsPolicy(ctx context.Context, name, image string) error {
	w := getWorld(ctx)
	if _, err := w.chainHead(); err != nil {
		return err
	}
	wr, err := w.putAnyArgv(name, image)
	if err != nil {
		return err
	}
	var doc struct {
		Workloads map[string]json.RawMessage `json:"workloads"`
	}
	if err := json.Unmarshal(wr.body, &doc); err != nil {
		return err
	}
	// Recorded first: an entry confirmed late is still the scenario's to remove.
	w.written[wr.entry] = true
	if err := w.putEntry(wr.entry, doc.Workloads[wr.entry]); err != nil {
		return err
	}
	w.chain = chainEntryState{wrote: w.chain.wrote, status: http.StatusOK}
	return w.noteWrote(wr.entry)
}

// submitPolicy sends the document of wr as a policy entry carrying fault.
// An entry the replica set took changed the served allowlist, which the
// scenario undoes.
func (w *world) submitPolicy(wr write, fault string, extra ...string) error {
	return withBodyFile(wr.body, func(path string) error {
		if err := w.submitEntry(append([]string{"submit", "policy", fault, path}, extra...)...); err != nil {
			return err
		}
		if w.chain.status == http.StatusOK || w.chain.status == http.StatusAccepted {
			w.written[wr.entry] = true
			return w.noteMutation()
		}
		return nil
	})
}

// submitEntry calls chain_entry with args and records its answer.
func (w *world) submitEntry(args ...string) error {
	out, err := w.be.call("chain_entry", args...)
	if err != nil {
		return err
	}
	status, entry, answer, err := statusLine(out)
	if err != nil {
		return fmt.Errorf("chain_entry: %w", err)
	}
	w.chain = chainEntryState{wrote: w.chain.wrote, status: status, entry: entry, answer: answer}
	return nil
}

// callerFault is the fault of an entry its caller signed as the sentence says.
func callerFault(signature string) string {
	if signature == "with no signature" {
		return faultUnsigned
	}
	return faultForeign
}

func callerSubmitsPolicy(ctx context.Context, signature, name, image string) error {
	w := getWorld(ctx)
	wr, err := w.putAnyArgv(name, image)
	if err != nil {
		return err
	}
	return w.submitPolicy(wr, callerFault(signature))
}

func callerSubmitsCaptured(ctx context.Context, wrote, name, image string) error {
	w := getWorld(ctx)
	seq, err := w.wroteSeq(wrote)
	if err != nil {
		return err
	}
	wr, err := w.putAnyArgv(name, image)
	if err != nil {
		return err
	}
	return w.submitPolicy(wr, faultCaptured, seq)
}

func callerResubmits(ctx context.Context, wrote string) error {
	w := getWorld(ctx)
	seq, err := w.wroteSeq(wrote)
	if err != nil {
		return err
	}
	return w.submitEntry("resubmit", seq)
}

func operatorSubmitsStale(ctx context.Context, name, image string) error {
	w := getWorld(ctx)
	wr, err := w.putAnyArgv(name, image)
	if err != nil {
		return err
	}
	return w.submitPolicy(wr, faultStaleHead)
}

func operatorSubmitsUnknownMember(ctx context.Context, name, image string) error {
	w := getWorld(ctx)
	wr, err := w.putAnyArgv(name, image)
	if err != nil {
		return err
	}
	var members map[string]any
	if err := json.Unmarshal(wr.body, &members); err != nil {
		return err
	}
	members["note"] = "a member no rule names"
	if wr.body, err = json.Marshal(members); err != nil {
		return err
	}
	return w.submitPolicy(wr, faultPayload)
}

// submitRoutes sends manifest as a routes entry carrying fault; before is
// the read the manifest was built from. readRoutes has kept the manifest
// stored before the scenario for its undo, which writes it back over one the
// replica set took.
func (w *world) submitRoutes(before routesRead, manifest map[string]any, fault string) error {
	return withBodyFile(mustJSON(manifest), func(path string) error {
		if err := w.submitEntry("submit", "routes", fault, path); err != nil {
			return err
		}
		w.chain.routesBefore = &before
		return nil
	})
}

func callerSubmitsRoutes(ctx context.Context, signature string) error {
	w := getWorld(ctx)
	r, err := w.readRoutes()
	if err != nil {
		return err
	}
	return w.submitRoutes(r, w.appManifest(r.next, closedBackend()), callerFault(signature))
}

func operatorSubmitsBadRoutes(ctx context.Context, fault string) error {
	w := getWorld(ctx)
	r, err := w.readRoutes()
	if err != nil {
		return err
	}
	switch fault {
	case "carrying an unknown member":
		m := w.appManifest(r.next, closedBackend())
		m["comment"] = "not a manifest member"
		return w.submitRoutes(r, m, faultPayload)
	case "with the revision of the stored one":
		if !r.found {
			return errors.New("the Trust Authority stores no route manifest")
		}
		return w.submitRoutes(r, w.appManifest(r.stored, closedBackend()), faultRevision)
	}
	return w.submitRoutes(r, w.appManifest(r.next, map[string]any{"address": "127.0.0.1:1"}), faultPayload)
}

// entryAnswered asserts the answer to the last entry sent. Done names the
// entry sent, whose original head an exact retry answers too
// (stateless-replica-set W6, W7).
func (w *world) entryAnswered(status int, what string) error {
	c := w.chain
	if c.status == 0 {
		return errors.New("the scenario has sent the Trust Authority no entry")
	}
	if c.status != status {
		return fmt.Errorf("the Trust Authority answered the entry %d, not %d (%s): %s", c.status, status, what, tail(string(c.answer), 5))
	}
	if status != http.StatusOK || c.entry == "" {
		return nil
	}
	var head struct {
		Seq  uint64 `json:"seq"`
		Hash string `json:"hash"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(c.answer), &head); err != nil {
		return fmt.Errorf("the answer to the entry: %w", err)
	}
	if got := fmt.Sprintf("%d:%s", head.Seq, head.Hash); got != c.entry {
		return fmt.Errorf("the Trust Authority answered done naming entry %s, not the entry sent, %s", got, c.entry)
	}
	return nil
}

// taServesEarlierManifest asserts that the manifest served now is the one
// served right before the last routes entry was sent.
func taServesEarlierManifest(ctx context.Context) error {
	w := getWorld(ctx)
	before := w.chain.routesBefore
	if before == nil {
		return errors.New("the scenario has sent the Trust Authority no routes entry")
	}
	now, err := w.readRoutes()
	if err != nil {
		return err
	}
	if now.found != before.found || !bytes.Equal(now.env.Manifest, before.env.Manifest) || now.env.Token != before.env.Token {
		return fmt.Errorf("the Trust Authority serves another route manifest than it served before:\n%s", tail(string(now.env.Manifest), 5))
	}
	return nil
}
