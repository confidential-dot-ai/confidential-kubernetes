// Package apart sets a guest's processors apart for the start of a session.
//
// A guest that waits for a session has every processor up and all but its
// first few apart: in a cpuset partition of their own that holds no task,
// which takes them out of the scheduler's balancing and out of the kernel's
// unbound work, with the interrupts that can be steered sent to the ones
// kept. Nothing runs on a processor set apart, so a session's start wakes
// none of them, waits on none and answers none. Bringing them back dissolves
// the partition, which boots no processor: whatever is running has them at
// once, and what starts later counts them all.
//
// What starts while they are apart runs on the processors kept, and the
// kernel says so of it (its affinity, and so nproc) until they are back.
package apart

import "time"

// Group is the cgroup that holds the processors set apart, under the root of
// the guest's cgroup tree.
const Group = "c8s-apart"

// Step is one step of bringing the processors back: how long it took, and
// how long of that its thread ran. The rest it waited inside the kernel: for
// a grace period, or for a processor that was coming back.
type Step struct{ Took, Ran time.Duration }

// Back is what bringing the processors back came to: how many came, and each
// step. Dissolve is the word to the kernel that ends the partition, after
// which whatever runs has every processor. Removal takes the emptied cgroup
// away, and Interrupts sends back the Steered interrupts, each to where it
// went before.
type Back struct {
	Processors, Steered           int
	Dissolve, Removal, Interrupts Step
}

// Set sets every processor of the guest beyond its first keep apart, and
// returns how many those are and what brings them back.
//
// It returns 0 and no function where the guest has no processor beyond keep,
// and an error where the kernel would not set them apart: the guest then has
// every processor, as it had before the call.
func Set(keep int) (int, func() (Back, error), error) { return set(keep) }
