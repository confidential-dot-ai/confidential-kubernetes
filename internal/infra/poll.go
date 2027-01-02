// Package infra reads c8s.infra/v1: the router and Trust Authority settings an
// operator signs into the Trust Authority's private chain, which every worker
// polls for the latest revision.
package infra

import "github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"

// Decision is what a worker does with a polled revision. Its values are the
// spec's infra_poll decisions.
type Decision string

const (
	// Unchanged keeps the applied settings.
	Unchanged Decision = "unchanged"
	// Restore re-applies the applied revision after its settings were lost.
	Restore Decision = "restore"
	// Apply applies a higher revision.
	Apply Decision = "apply"
	// Reject keeps the applied settings and refuses the polled revision.
	Reject Decision = "reject"
)

// Applied is the revision a worker applied last and the chain entry that carried it.
type Applied struct {
	Revision        uint64
	EntryHash       cdschain.Hash
	SettingsPresent bool
}

// Polled is the authenticated chain entry one poll returned.
type Polled struct {
	Revision  uint64
	EntryHash cdschain.Hash
	// LiveConfirmed reports that this poll confirmed the latest commit status live.
	LiveConfirmed bool
}

// Decide returns what a worker in state applied does with polled.
func Decide(applied Applied, polled Polled) Decision {
	switch {
	case !polled.LiveConfirmed:
		return Reject
	case polled.Revision == 0:
		return Reject
	case polled.Revision > applied.Revision:
		return Apply
	case polled.Revision < applied.Revision:
		return Reject
	case polled.EntryHash != applied.EntryHash:
		return Reject
	case applied.SettingsPresent:
		return Unchanged
	default:
		return Restore
	}
}
