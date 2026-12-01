package allowlist

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	pkgallowlist "github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlistclient"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

// setChange is one command's change to the components section, made again
// onto a newer allowlist when another write lands first.
type setChange struct {
	// require are the versions the document first read must hold, so a
	// mistyped version stops the command before it writes anything.
	require []string
	// refuse reports why the change cannot be made to the document it would
	// be written onto. It runs on the document first read and on every newer
	// one a racing write leaves, where the change may no longer apply.
	refuse  func(live map[string]pkgallowlist.ComponentSet) error
	rebuild func(doc *pkgallowlist.Allowlist)
	removed []string
	force   bool
}

// addChange puts set in under version, retires the sets named in deadlines and
// removes the sets named in remove at now.
func addChange(version string, set pkgallowlist.ComponentSet, deadlines map[string]pkgallowlist.Deadline, remove []string, now time.Time) setChange {
	retired := slices.Collect(maps.Keys(deadlines))
	return setChange{
		require: slices.Concat(retired, remove),
		refuse: func(live map[string]pkgallowlist.ComponentSet) error {
			// The same entries under that version are the set being added,
			// by a write of this command that landed unconfirmed.
			if held, ok := live[version]; ok && held.DigestString() != set.DigestString() {
				return fmt.Errorf("the allowlist already holds component set %s; retire or remove it, or publish the components under a new version", version)
			}
			return requireSets(live, retired)
		},
		rebuild: func(doc *pkgallowlist.Allowlist) {
			doc.Components[version] = set
			for v, deadline := range deadlines {
				retireSet(doc.Components, v, &pkgallowlist.Retirement{Deadline: deadline})
			}
			removeSets(doc, remove, now)
		},
		removed: remove,
	}
}

func retireChange(version string, deadline pkgallowlist.Deadline, force bool) setChange {
	return setChange{
		require: []string{version},
		refuse:  func(live map[string]pkgallowlist.ComponentSet) error { return requireSets(live, []string{version}) },
		rebuild: func(doc *pkgallowlist.Allowlist) {
			retireSet(doc.Components, version, &pkgallowlist.Retirement{Deadline: deadline})
		},
		force: force,
	}
}

func unretireChange(version string) setChange {
	return setChange{
		require: []string{version},
		refuse:  func(live map[string]pkgallowlist.ComponentSet) error { return requireSets(live, []string{version}) },
		rebuild: func(doc *pkgallowlist.Allowlist) {
			retireSet(doc.Components, version, nil)
		},
	}
}

func removeChange(version string, now time.Time, force bool) setChange {
	return setChange{
		require: []string{version},
		refuse:  nothingToConflictWith,
		rebuild: func(doc *pkgallowlist.Allowlist) {
			removeSets(doc, []string{version}, now)
		},
		removed: []string{version},
		force:   force,
	}
}

// removeSets ends the sets at now, then drops each that no entry keeps.
func removeSets(doc *pkgallowlist.Allowlist, versions []string, now time.Time) {
	for _, version := range versions {
		endSet(doc.Components, version, now)
	}
	for _, version := range versions {
		if len(entriesKeeping(doc, version, now)) == 0 {
			delete(doc.Components, version)
		}
	}
}

// endSet gives a set in force the deadline now; an ended set keeps its own.
func endSet(sets map[string]pkgallowlist.ComponentSet, version string, now time.Time) {
	if set, ok := sets[version]; ok && set.InForce(now) {
		retireSet(sets, version, &pkgallowlist.Retirement{Deadline: pkgallowlist.Deadline{Time: now}})
	}
}

// entriesKeeping names the workload entries listing an image of the set, then
// the other sets in force at now listing an image it binds a role to.
func entriesKeeping(doc *pkgallowlist.Allowlist, version string, now time.Time) []string {
	var names []string
	images := setImages(doc.Components[version])
	for _, name := range slices.Sorted(maps.Keys(doc.Workloads)) {
		if listsAny(doc.Workloads[name], images) {
			names = append(names, "workload entry "+name)
		}
	}
	roleImages := setRoleImages(doc.Components[version])
	for _, ref := range doc.SetsInForce(now) {
		if ref.Version == version {
			continue
		}
		for _, entry := range doc.Components[ref.Version].Entries {
			if listsAny(entry, roleImages) {
				names = append(names, "component set "+ref.Version)
				break
			}
		}
	}
	return names
}

func setImages(set pkgallowlist.ComponentSet) map[string]bool {
	images := make(map[string]bool)
	for _, entry := range set.Entries {
		for _, digest := range entry.Digests() {
			images[digest.String()] = true
		}
	}
	return images
}

func setRoleImages(set pkgallowlist.ComponentSet) map[string]bool {
	images := make(map[string]bool)
	for _, entry := range set.Entries {
		for _, c := range slices.Concat(entry.InitContainers, entry.Containers) {
			if c.Role != "" {
				images[c.Digest.String()] = true
			}
		}
	}
	return images
}

func listsAny(w pkgallowlist.Workload, images map[string]bool) bool {
	return slices.ContainsFunc(w.Digests(), func(d types.Digest) bool { return images[d.String()] })
}

// nothingToConflictWith is the refusal of a change no other write can take
// away: another write removing the set it removes leaves the result it asks for.
func nothingToConflictWith(map[string]pkgallowlist.ComponentSet) error { return nil }

// applySetChange reads the live allowlist, writes the change onto it, and
// prints the sets the write left.
func applySetChange(cmd *cobra.Command, o *options, change setChange) error {
	c, err := o.client(ctx(cmd))
	if err != nil {
		return err
	}
	read, err := readForWrite(ctx(cmd), c)
	if err != nil {
		return err
	}
	if err := requireSets(read.document.Components, change.require); err != nil {
		return err
	}
	signer, err := o.signer()
	if err != nil {
		return err
	}
	doc, err := writeSets(cmd, c, read, change, signer)
	if err != nil {
		return err
	}
	printSetRows(cmd.OutOrStdout(), setRows(doc.Components, time.Now()))
	reportKeptSets(cmd, doc, change.removed)
	return nil
}

func reportKeptSets(cmd *cobra.Command, doc *pkgallowlist.Allowlist, removed []string) {
	for _, version := range removed {
		if _, ok := doc.Components[version]; !ok {
			continue
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "component set %s stays in the allowlist, ended, while %s list its images; remove it again once none does to drop it\n",
			version, strings.Join(entriesKeeping(doc, version, time.Now()), ", "))
	}
}

// result is the document the change builds from live.
func (change setChange) result(live *pkgallowlist.Allowlist) (*pkgallowlist.Allowlist, error) {
	doc := &pkgallowlist.Allowlist{
		Schema:     live.Schema,
		Workloads:  live.Workloads,
		Components: maps.Clone(live.Components),
	}
	if doc.Components == nil {
		doc.Components = map[string]pkgallowlist.ComponentSet{}
	}
	change.rebuild(doc)
	if change.force {
		return doc, nil
	}
	return doc, requireCurrentSet(doc.Components)
}

// writeSets writes read's document with the change made to its components
// section, conditional on the version it was read at, and returns the document
// it wrote. A document that already holds the result is left alone.
//
// When another write landed since, the change is made again onto the newer
// document, which is refused the same way the document first read was: the
// racing write may have taken the sets this change names away, or published
// the version it adds.
func writeSets(cmd *cobra.Command, c allowlistclient.Client, read allowlistRead,
	change setChange, signer allowlistclient.Authorizer) (*pkgallowlist.Allowlist, error) {
	for attempt := 1; ; attempt++ {
		if err := change.refuse(read.document.Components); err != nil {
			return nil, err
		}
		doc, err := change.result(read.document)
		if err != nil {
			return nil, err
		}
		made, err := sameDocument(doc, read.document)
		if err != nil {
			return nil, err
		}
		if made {
			return doc, nil
		}
		newer, err := conditionalWrite(cmd, c, doc, read, attempt, signer)
		if err != nil {
			return nil, writeFailure("change the component sets in one write", "no set changed", err)
		}
		if newer == nil {
			return doc, nil
		}
		reportRacingWrite(cmd, read, *newer)
		read = *newer
	}
}

func retireSet(sets map[string]pkgallowlist.ComponentSet, version string, retire *pkgallowlist.Retirement) {
	set, ok := sets[version]
	if !ok {
		return
	}
	set.Retire = retire
	sets[version] = set
}

// requireSets refuses a change to a set the allowlist does not hold.
func requireSets(live map[string]pkgallowlist.ComponentSet, versions []string) error {
	for _, version := range versions {
		if _, ok := live[version]; !ok {
			return fmt.Errorf("the allowlist holds no component set %s", version)
		}
	}
	return nil
}

// requireCurrentSet refuses a result no new pod can join: every set it holds
// is retiring, or it holds none at all.
func requireCurrentSet(sets map[string]pkgallowlist.ComponentSet) error {
	for _, set := range sets {
		if set.Current() {
			return nil
		}
	}
	return errors.New("the result leaves no current component set, so no new pod would get its c8s components; re-run with --force if that is intended")
}
