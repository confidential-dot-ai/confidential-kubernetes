package sessionagent

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/agentheap"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/apart"
)

// collectAhead is the collection a guest runs before it first says it is
// prepared, and keepRoom the one it runs after a request it answered while
// it waits, where its heap has less room left than a bind needs.
var (
	collectAhead = agentheap.Collect
	keepRoom     = agentheap.KeepRoom
)

// ProcessorsBy is how long after a session's first command starts the guest
// has its other processors brought back at the latest: a first command that
// runs on, a build for one, does not keep the session to one processor.
const ProcessorsBy = 250 * time.Millisecond

// processors is the guest's processors beyond the ones a session starts on.
//
// A session's guest has every processor up and sets all but the agent's
// apart while it waits for a bind (package apart), so that a session's start
// runs on the agent's alone. The guest has the others back ProcessorsBy
// after the session's first command started, or when that command's answer
// is out where its image says so and that comes first, and at once where a
// bind brings no command, names a process of the session's own, or another
// command comes. Only a command that came with
// the bind starts while they are apart, and the kernel gives it the others
// the moment they are back: whatever starts later starts once every
// processor is back, so that a program which counts its processors as it
// starts counts them all, and a command can ask for the same.
//
// A guest that set none apart has none to bring back, and everything here
// returns at once. A guest whose processors will not come back ends: a
// session has every processor of its class, and what was kept from starting
// until they were back never starts.
type processors struct {
	// bring brings back every processor set apart, and says how many those
	// were and how long each step took. Nil where a guest set none apart.
	bring func() (apart.Back, error)
	// failed is told why they would not come back, before anything that
	// waits for them is.
	failed func(error)
	log    *slog.Logger

	once sync.Once
	// up is closed when the processors are back or would not come, and from
	// the start where none is apart.
	up  chan struct{}
	err error
}

// newProcessors returns the processors of a guest that has set apart of
// them apart, which bring brings back. failed ends the guest.
func newProcessors(others int, bring func() (apart.Back, error), failed func(error), log *slog.Logger) *processors {
	p := &processors{bring: bring, failed: failed, log: log, up: make(chan struct{})}
	if others <= 0 || bring == nil {
		p.bring = nil
		p.once.Do(func() { close(p.up) })
	}
	return p
}

// begin has the processors brought back, if nothing has, and returns without
// waiting.
func (p *processors) begin() {
	p.once.Do(func() {
		go func() {
			began := time.Now()
			came, err := p.bring()
			took := time.Since(began)
			if p.err = err; err != nil {
				p.log.Error("the guest's other processors did not come back", "apart", came.Processors, "error", err)
				p.failed(err)
				close(p.up)
				return
			}
			// What waits for them goes on before the log has the line: on
			// a console the line takes longer than they did.
			close(p.up)
			us := func(d time.Duration) int64 { return d.Microseconds() }
			p.log.Info("the guest's other processors are back", "back", came.Processors, "took_us", us(took),
				"dissolve_us", us(came.Dissolve.Took), "dissolve_ran_us", us(came.Dissolve.Ran),
				"removal_us", us(came.Removal.Took), "removal_ran_us", us(came.Removal.Ran),
				"interrupts_us", us(came.Interrupts.Took), "interrupts_ran_us", us(came.Interrupts.Ran), "steered", came.Steered)
		}()
	})
}

// beginWithin has the processors brought back after d, if nothing has by
// then.
func (p *processors) beginWithin(d time.Duration) {
	if p.bring == nil {
		return
	}
	select {
	case <-p.up:
		return
	default:
	}
	time.AfterFunc(d, p.begin)
}

// wait has the processors brought back, if nothing has, and returns when
// they are: with the error that kept them apart, or with ctx's.
func (p *processors) wait(ctx context.Context) error {
	p.begin()
	select {
	case <-p.up:
		return p.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// all reports whether the session has every processor: none is apart.
func (p *processors) all() bool {
	select {
	case <-p.up:
		return p.err == nil
	default:
		return false
	}
}

// owed returns what is closed when the processors are back, or nil where the
// guest set none apart and has nothing to say of them later.
func (p *processors) owed() <-chan struct{} {
	if p.bring == nil {
		return nil
	}
	return p.up
}
