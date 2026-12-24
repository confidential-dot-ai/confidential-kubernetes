package taha

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/spf13/cobra"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/fileutil"
	haapi "github.com/confidential-dot-ai/confidential-kubernetes/internal/taha"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

func newResolveCmd(o *options) *cobra.Command {
	var seq uint64
	var keep, drop string
	var assumeLost []int
	var settle time.Duration
	var lostHead uint64
	cmd := &cobra.Command{
		Use:   "resolve",
		Short: "Settle a fork, or drop a store entry the replicas refuse",
		Long: `Read every replica's status (--endpoints), and send each an operator-signed
request to keep --keep at --seq and drop the other entry. It refuses when a
replica on the dropped side answered a write done at or after --seq, when
the dropped entry is this CLI's acknowledged head, or when a replica does not
answer; name a replica lost or restarted since the fork with --assume-lost.

Before --drop, check every operator record, fence lost slots and resolve forks.
All responders need can_drop. All their chains must lack the entry at --seq or
agree on a survivor other than the refused entry. On retries, including --keep,
repeat --lost-head once and --assume-lost for each still-missing fenced slot.

Once the set serves again it writes the kept chain's allowlist again, as a
policy entry above all held heads and verified refused tails, so a node that pulled the
dropped branch's allowlist sees a newer version and fetches the kept one. A
replica named by --assume-lost may have held a longer dropped branch than any
replica that answers: --lost-head then names the highest seq it may have
held. A replica still halted names the next seq to resolve.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if (keep == "") == (drop == "") {
				return errors.New("pass one of --keep and --drop")
			}
			var kept, dropped cdschain.Hash
			flag, value, target := "--keep", keep, &kept
			if drop != "" {
				flag, value, target = "--drop", drop, &dropped
			}
			hash, err := cdschain.ParseHash(value)
			if err != nil {
				return fmt.Errorf("%s: %w", flag, err)
			}
			if hash == (cdschain.Hash{}) {
				return fmt.Errorf("%s: the zero hash names no entry", flag)
			}
			*target = hash
			if len(o.endpoints) == 0 {
				return errors.New("pass --endpoints: a resolution needs every replica of the set")
			}
			urls, err := o.urls()
			if err != nil {
				return err
			}
			return o.resolve(cmd.Context(), cmd.OutOrStdout(), urls, seq, kept, dropped, assumeLost, lostHead, cmd.Flags().Changed("lost-head"), settle)
		},
	}

	cmd.Flags().Uint64Var(&seq, "seq", 0, "the seq of the fork or refused store entry")
	cmd.Flags().StringVar(&keep, "keep", "", "the hash of the entry to keep at --seq")
	cmd.Flags().StringVar(&drop, "drop", "", "instead of --keep: the hash of the store entry at --seq that the replicas refuse")
	cmd.Flags().IntSliceVar(&assumeLost, "assume-lost", nil, "lost or restarted slot with unknown confirmations. Repeat for each missing slot on every attempt. This does not fence it")
	cmd.Flags().DurationVar(&settle, "settle-timeout", 30*time.Second, "how long to wait for the set to serve again and take the allowlist refresh")
	cmd.Flags().Uint64Var(&lostHead, "lost-head", 0, "required with --assume-lost or --drop. Repeat on retries, covering verified refused tails and every seq possibly served")
	_ = cmd.MarkFlagRequired("seq")
	return cmd
}

func (o *options) resolve(ctx context.Context, out io.Writer, urls []string, seq uint64, kept, dropped cdschain.Hash, assumeLost []int, lostHead uint64, lostHeadSet bool, settle time.Duration) error {
	if kept == (cdschain.Hash{}) && (!lostHeadSet || lostHead < seq) {
		return errors.New("--drop requires --lost-head at least as high as --seq")
	}
	statuses := o.statuses(ctx, urls)
	cluster, observed, refused := "", seq, uint64(0)
	for _, s := range statuses {
		if s != nil && s.Held != nil {
			cluster = s.Held.Cluster
			refused = max(refused, s.StoreRefusedThrough)
			observed = max(observed, s.Held.Seq, refused)
		}
	}
	if cluster == "" {
		return errors.New("no replica of --endpoints holds a chain")
	}
	held, err := refreshAbove(statuses, assumeLost, lostHead, lostHeadSet)
	if err != nil {
		return err
	}
	plan, err := o.plan(cluster)
	if err != nil {
		return err
	}
	retry := plan != nil && plan.Seq == seq && plan.Keep == kept && (kept != (cdschain.Hash{}) || plan.Drop == dropped)
	if retry {
		// The current head may include this plan's own allowlist refresh.
		held = max(plan.Held, lostHead, refused)
	} else if plan != nil {
		supersedingKeep := kept == (cdschain.Hash{}) && plan.Keep != (cdschain.Hash{})
		if !haltedAt(statuses, seq) && !supersedingKeep {
			path, _ := o.planPath(cluster)
			return fmt.Errorf("the resolve of seq %d is not finished: run it again first, or remove %s to abandon it", plan.Seq, path)
		}
		held = max(held, plan.Held)
	}
	if retry && kept != (cdschain.Hash{}) {
		plan.Held = held
	} else {
		rec, err := o.record(cluster)
		if err != nil {
			return err
		}
		ackedAt, err := o.ackedAt(ctx, urls, statuses, seq, rec)
		if err != nil {
			return err
		}
		drop := dropped
		if kept != (cdschain.Hash{}) {
			drop, err = planResolution(statuses, seq, kept, assumeLost, ackedAt)
		} else if err = planDrop(statuses, seq, dropped, assumeLost, ackedAt, lostHead, retry); err == nil {
			err = o.checkDrop(ctx, urls, statuses, seq, dropped)
		}
		if err != nil {
			return err
		}
		if err := o.doneOnDropped(ctx, urls, statuses, seq, drop); err != nil {
			return err
		}
		if kept == (cdschain.Hash{}) && len(assumeLost) == 0 && lostHead > observed {
			fmt.Fprintln(out, "warning: --lost-head exceeds the reported heads. Each extra sequence costs a policy write")
		}
		plan = &resolvePlan{Seq: seq, Keep: kept, Drop: drop, Held: held}
	}
	if err := o.prepareStateDir(); err != nil {
		return err
	}
	if err := o.savePlan(cluster, plan); err != nil {
		return err
	}
	reqs := resolutions(statuses, cluster, seq, kept, plan.Drop)
	for _, slot := range slices.Sorted(maps.Keys(reqs)) {
		body, _ := json.Marshal(reqs[slot])
		if err := o.operatorPost(ctx, urls[slot], haapi.ResolvePath, body); err != nil {
			return fmt.Errorf("slot %d: %w; run the resolve again", slot, err)
		}
		if kept == (cdschain.Hash{}) {
			fmt.Fprintf(out, "slot %d: resolved, dropping %s at seq %d\n", slot, plan.Drop, seq)
			continue
		}
		fmt.Fprintf(out, "slot %d: resolved, keeping %s at seq %d\n", slot, kept, seq)
	}
	if err := o.afterResolve(ctx, urls, plan.Held, settle); err != nil {
		return err
	}
	return o.savePlan(cluster, nil)
}

// resolvePlan is a resolve in progress, kept as <cluster>.resolve until the
// set took the allowlist refresh, so a rerun after a failure resumes it.
type resolvePlan struct {
	Seq  uint64        `json:"seq"`
	Keep cdschain.Hash `json:"keep"`
	Drop cdschain.Hash `json:"drop"`
	// Held covers held heads, verified refused tails and lost replicas.
	Held uint64 `json:"held"`
}

func (o *options) planPath(cluster string) (string, error) {
	dir, err := o.recordDir()
	return filepath.Join(dir, cluster+".resolve"), err
}

// plan reads the cluster's resolve in progress, nil when there is none.
func (o *options) plan(cluster string) (*resolvePlan, error) {
	path, err := o.planPath(cluster)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var p resolvePlan
	return &p, json.Unmarshal(data, &p)
}

// savePlan keeps p, or removes the plan when p is nil.
func (o *options) savePlan(cluster string, p *resolvePlan) error {
	path, err := o.planPath(cluster)
	if err != nil {
		return err
	}
	if p == nil {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if err := fileutil.MkdirAllDurable(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	// A rerun after a crash resumes from this plan, so it must outlive one.
	return o.writeDurable(path, append(data, '\n'))
}

// ackedAt is the entry at seq on the chain of this CLI's acknowledged head,
// zero when that head is below seq.
func (o *options) ackedAt(ctx context.Context, urls []string, statuses []*haapi.Status, seq uint64, rec *record) (cdschain.Hash, error) {
	if rec == nil || rec.Acknowledged.Seq < seq {
		return cdschain.Hash{}, nil
	}
	at, err := o.entryAt(ctx, urls, statuses, seq, rec.Acknowledged)
	if err != nil {
		return at, fmt.Errorf("this CLI's acknowledged head: %w; it cannot tell whether the resolution drops it", err)
	}
	return at, nil
}

// entryAt is the entry at seq, at or below head, on head's chain. Above seq,
// a replica holding head shows it: its chain from seq links up to head by
// prev hashes.
func (o *options) entryAt(ctx context.Context, urls []string, statuses []*haapi.Status, seq uint64, head cdschain.Head) (cdschain.Hash, error) {
	if head.Seq == seq {
		return head.Hash, nil
	}
	for slot, s := range statuses {
		if s == nil || s.Held == nil || s.Held.Seq < head.Seq {
			continue
		}
		client, err := o.client(ctx, urls[slot])
		if err != nil {
			continue
		}
		entries, err := haapi.ReadChain(ctx, client, urls[slot], seq)
		if err == nil && linksUpTo(entries, seq, head) {
			return entries[0].Hash(), nil
		}
	}
	return cdschain.Hash{}, fmt.Errorf("no replica answers with head %d (%s)", head.Seq, head.Hash)
}

// doneOnDropped refuses a resolution dropping drop at seq when a replica
// answered a write done at or after seq on drop's branch, which
// Replica.Resolve refuses only once the lower slots were resolved. A replica
// halted on the fork at seq shows its branch; for any other, the done
// write's entry at seq is read (entryAt).
func (o *options) doneOnDropped(ctx context.Context, urls []string, statuses []*haapi.Status, seq uint64, drop cdschain.Hash) error {
	for slot, s := range statuses {
		if s == nil {
			continue
		}
		// Confirmations ascend on one chain and Resolve never cuts a confirmed prefix.
		for _, d := range s.Confirmed[max(0, len(s.Confirmed)-1):] {
			if d.Seq < seq {
				continue
			}
			var at cdschain.Hash
			var err error
			if s.Fork != nil && s.Fork.Seq == seq {
				at = s.Fork.Mine
			} else if at, err = o.entryAt(ctx, urls, statuses, seq, d); err != nil {
				return fmt.Errorf("slot %d answered a write done at seq %d: %w; it cannot tell whether the resolution drops it", slot, d.Seq, err)
			}
			if at == drop {
				return fmt.Errorf("slot %d answered a write done at seq %d on the branch the resolution drops", slot, d.Seq)
			}
		}
	}
	return nil
}

// ReadChain attempts a store refresh. Check every holder before posting to any slot.
func (o *options) checkDrop(ctx context.Context, urls []string, statuses []*haapi.Status, seq uint64, drop cdschain.Hash) error {
	var survivor *cdschain.Hash
	for slot, s := range statuses {
		if s == nil || s.Held == nil {
			continue
		}
		client, err := o.client(ctx, urls[slot])
		if err != nil {
			return err
		}
		entries, err := haapi.ReadChain(ctx, client, urls[slot], seq)
		if err != nil {
			return fmt.Errorf("slot %d: %w", slot, err)
		}
		if s.Held.Seq >= seq && !linksUpTo(entries, seq, *s.Held) {
			return fmt.Errorf("slot %d cannot show its held chain at seq %d", slot, seq)
		}
		var at cdschain.Hash // Zero means this replica has no entry at seq.
		if len(entries) != 0 {
			at = entries[0].Hash()
		}
		switch {
		case at == drop:
			return fmt.Errorf("slot %d adopted the refused entry at seq %d: stop and inspect it, use --keep only for a confirmed fork", slot, seq)
		case survivor != nil && *survivor != at:
			return fmt.Errorf("slot %d disagrees at seq %d: wait for agreement or resolve a reported fork with --keep", slot, seq)
		}
		survivor = &at
	}
	return nil
}

// linksUpTo: entries, from seq on, are linked by their prev hashes up to head.
func linksUpTo(entries []cdschain.Entry, seq uint64, head cdschain.Head) bool {
	n := head.Seq - seq
	if uint64(len(entries)) <= n || entries[n].Hash() != head.Hash {
		return false
	}
	for i := uint64(1); i <= n; i++ {
		b, err := entries[i].Decode()
		if err != nil || b.Seq != seq+i || b.Prev != entries[i-1].Hash() {
			return false
		}
	}
	return true
}

// The refreshed policy must outrank even a verified tail no respondent adopted.
func refreshAbove(statuses []*haapi.Status, assumeLost []int, lostHead uint64, lostHeadSet bool) (uint64, error) {
	if len(assumeLost) > 0 && !lostHeadSet {
		return 0, errors.New("--assume-lost needs --lost-head: the highest seq a lost replica may have held, so the allowlist refresh outranks its branch")
	}
	held := lostHead
	for _, s := range statuses {
		if s != nil && s.Held != nil {
			held = max(held, s.Held.Seq, s.StoreRefusedThrough)
		}
	}
	return held, nil
}

// afterResolve waits until a replica of urls takes the allowlist refresh
// (refreshPolicy), for at most settle. A replica still halted on a fork
// ends it: the resolve settled a fork above the one the chains split at.
func (o *options) afterResolve(ctx context.Context, urls []string, held uint64, settle time.Duration) error {
	key, err := o.OperatorPrivateKey()
	if err != nil {
		return err
	}
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, settle)
	defer cancel()
	for {
		for slot, s := range o.statuses(ctx, urls) {
			if s != nil && s.Fork != nil {
				return fmt.Errorf("slot %d is still halted on a fork at seq %d (%s, %s): resolve seq %d next", slot, s.Fork.Seq, s.Fork.Mine, s.Fork.Theirs, s.Fork.Seq)
			}
		}
		for _, url := range urls {
			client, cerr := o.client(ctx, url)
			if cerr != nil {
				err = cerr
				continue
			}
			if err = (&writer{o: o, url: url, client: client, key: key}).refreshPolicy(ctx, held); err == nil {
				return nil
			}
			// Local failures: another replica or another second changes nothing.
			if errors.Is(err, errRecordNotSaved) || errors.Is(err, ErrRecordConflict) || errors.Is(err, errStateDir) {
				return err
			}
		}
		if parent.Err() != nil {
			return parent.Err()
		}
		if ctx.Err() != nil {
			return fmt.Errorf("the set did not take the allowlist refresh before --settle-timeout; run the resolve again: %w", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}

// refreshPolicy writes the chain's allowlist again, as policy entries, until
// it is served at a version above held+1: the highest version a policy entry
// of a dropped branch, at seq held or below, was served at.
// INVARIANT: a node holding a dropped policy sees a newer version.
func (w *writer) refreshPolicy(ctx context.Context, held uint64) error {
	for {
		state, err := w.verified(ctx)
		switch {
		case err != nil:
			return err
		case state.Policy == nil:
			fmt.Fprintln(os.Stderr, "warning: the kept chain has no policy entry; write the allowlist (c8s allowlist) so nodes that pulled a dropped one fetch it again")
			return nil
		case state.PolicySeq > held:
			return w.acknowledgeRefresh(ctx, state)
		}
		if _, err := w.append(ctx, state, cdschain.TypePolicy, cdschain.Policy{Allowlist: state.Policy}); err != nil {
			return err
		}
	}
}

// acknowledgeRefresh reconfirms the exact policy entry before saving its head.
func (w *writer) acknowledgeRefresh(ctx context.Context, state *cdschain.State) error {
	entries, err := haapi.ReadChain(ctx, w.client, w.url, state.PolicySeq)
	if err != nil {
		return err
	}
	if len(entries) == 0 || entries[0].Hash() != w.chain.Hashes[state.PolicySeq] {
		return errors.New("the replica no longer serves the verified policy entry")
	}
	head, err := Submit(ctx, w.client, w.url, entries[0])
	if err != nil {
		return err
	}
	if head.Cluster != state.Cluster || head.Seq != state.PolicySeq {
		return fmt.Errorf("the replica confirmed another policy head: %w", ErrNotConfirmed)
	}
	if err := w.o.acknowledge(state.Genesis, head); err != nil {
		return recordFailure(fmt.Sprintf("Trust Authority confirmed head %d (%s)", head.Seq, head.Hash), err)
	}
	return nil
}

// planResolution is the entry a resolution drops: every replica must
// answer unless assumed lost, and the dropped entry must not be on the chain
// of this CLI's acknowledged head (ackedAt, its entry at seq).
func planResolution(statuses []*haapi.Status, seq uint64, keep cdschain.Hash, assumeLost []int, ackedAt cdschain.Hash) (cdschain.Hash, error) {
	var drop cdschain.Hash
	for slot, s := range statuses {
		switch {
		case s == nil && !slices.Contains(assumeLost, slot):
			return drop, fmt.Errorf("slot %d does not answer: a resolution needs every replica, or --assume-lost %d", slot, slot)
		case s == nil || s.Fork == nil || s.Fork.Seq != seq:
			continue
		case s.Fork.Mine == keep:
			drop = s.Fork.Theirs
		case s.Fork.Theirs == keep:
			drop = s.Fork.Mine
		default:
			return drop, fmt.Errorf("slot %d holds neither entry of the fork", slot)
		}
	}
	if drop == (cdschain.Hash{}) {
		return drop, fmt.Errorf("no replica is halted on a fork at seq %d holding %s", seq, keep)
	}
	if ackedAt == drop {
		return drop, fmt.Errorf("the dropped entry %s is on the chain of this CLI's acknowledged head", drop)
	}
	return drop, nil
}

// planDrop requires a matching refusal on the first attempt. A retry may
// find the store repaired, but must repeat the safety checks.
func planDrop(statuses []*haapi.Status, seq uint64, drop cdschain.Hash, assumeLost []int, ackedAt cdschain.Hash, lostHead uint64, retry bool) error {
	reported := false
	for slot, s := range statuses {
		switch {
		case s == nil && !slices.Contains(assumeLost, slot):
			return fmt.Errorf("slot %d does not answer: a resolution needs every replica, or --assume-lost %d", slot, slot)
		case s == nil:
		case !s.CanDrop:
			return fmt.Errorf("slot %d does not support --drop, upgrade first or follow the blocked-set recovery in docs/ta-ha.md", slot)
		case s.Fork != nil:
			return fmt.Errorf("slot %d is halted on a fork at seq %d: resolve it with --keep first", slot, s.Fork.Seq)
		case s.StoreRefused == nil && s.StoreError != "":
			return fmt.Errorf("slot %d cannot verify the store: %s", slot, s.StoreError)
		case s.StoreRefused == nil:
		case s.StoreRefused.Seq != seq || s.StoreRefused.Hash != drop:
			return fmt.Errorf("slot %d refuses another store entry at seq %d: %s", slot, s.StoreRefused.Seq, s.StoreRefused.Hash)
		case s.StoreRefusedThrough > lostHead:
			return fmt.Errorf("slot %d verified entries through %d, raise --lost-head to cover them", slot, s.StoreRefusedThrough)
		default:
			reported = true
		}
	}
	if !reported && !retry {
		return fmt.Errorf("no replica refuses the store entry %s at seq %d", drop, seq)
	}
	if ackedAt == drop {
		return fmt.Errorf("the dropped entry %s is on the chain of this CLI's acknowledged head", drop)
	}
	return nil
}

// haltedAt reports whether a replica is halted on a fork at seq.
func haltedAt(statuses []*haapi.Status, seq uint64) bool {
	return slices.ContainsFunc(statuses, func(s *haapi.Status) bool { return s != nil && s.Fork != nil && s.Fork.Seq == seq })
}

// resolutions are the requests by slot: a replica that holds no chain (or
// does not answer) has nothing to resolve and joins afterwards.
func resolutions(statuses []*haapi.Status, cluster string, seq uint64, keep, drop cdschain.Hash) map[int]haapi.Resolution {
	out := map[int]haapi.Resolution{}
	for slot, s := range statuses {
		if s != nil && s.Held != nil {
			out[slot] = haapi.Resolution{Cluster: cluster, Slot: slot, Seq: seq, Keep: keep, Drop: drop, Nonce: rand.Text(), DropRefused: keep == (cdschain.Hash{})}
		}
	}
	return out
}
