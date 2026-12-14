package sessionagent

import (
	"bytes"
	"encoding/base64"
	"io"
	"log/slog"
	"runtime"
	"runtime/pprof"
	"sync"
	"sync/atomic"
	"time"
)

// BindProfile is an agent's own account of what its bind cost it, for a
// guest with a console: a debug build, whose measurements no verifier of
// real sessions accepts. The agent profiles its own CPU from the connection
// its bind comes on to the end of the bind's call, times the calls only a
// TD makes by the clocks of the threads that make them, since a sampler
// counts a long system call once, and writes both to its log once the call
// has ended, so that the writing is no part of what it measured.
//
// A guest that waits is asked for its state on connections of their own.
// Each begins a profile, which is dropped when its request turns out not to
// be the bind.
type BindProfile struct {
	mu sync.Mutex
	// taking says a profile is being taken into taken, and held that the
	// bind's request has come: nothing drops the profile from then on.
	taking, held, ended bool
	taken               bytes.Buffer
	// before is the agent's processor time, the kernel's own split of it,
	// as the profile began.
	before struct{ user, system time.Duration }
	// The agent's processor time in the calls only a TD makes, in the
	// writes of its own log and in beginning the profile, in nanoseconds,
	// by their threads' clocks.
	report, request, extend, logged, began atomic.Int64
}

// sampleRate is how many times a second of a thread's processor time the
// profile samples it. A kernel looks at a thread's timer on its own tick
// and no sooner. At a rate well above the tick's, every tick that finds one
// of the agent's threads running takes a sample, whatever that thread ran
// before: the samples then count the agent's time by the tick, in
// proportion, and a profile of a few milliseconds loses none of them to a
// timer that was not yet due when it ended.
const sampleRate = 10000

// NewBindProfile returns the account of one agent.
func NewBindProfile() *BindProfile { return &BindProfile{} }

// Writer returns a writer to w that counts the processor time its writes
// take: an agent's log goes through it, and a console's writes are system
// calls a sampler sees little of.
func (p *BindProfile) Writer(w io.Writer) io.Writer { return profiledWriter{to: w, spent: &p.logged} }

type profiledWriter struct {
	to    io.Writer
	spent *atomic.Int64
}

func (w profiledWriter) Write(data []byte) (n int, err error) {
	w.spent.Add(int64(onThread(func() { n, err = w.to.Write(data) })))
	return n, err
}

// onThread runs f on one thread and returns the processor time that thread
// spent in it, by the thread's own clock.
func onThread(f func()) time.Duration {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	before := threadCPU()
	f()
	return threadCPU() - before
}

// accepted begins a profile with a connection, if none is being taken.
func (p *BindProfile) accepted() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.begin()
}

// begin starts the profile. The caller holds mu.
func (p *BindProfile) begin() {
	if p.taking || p.ended {
		return
	}
	p.taken.Reset()
	p.before.user, p.before.system = agentTimes()
	p.report.Store(0)
	p.request.Store(0)
	p.extend.Store(0)
	p.logged.Store(0)
	// The profiling package samples a hundred times a second and takes no
	// other rate. The runtime keeps the rate it is told first, and says on
	// its standard error that it refused the package's: that line, on a
	// console, is the most of what beginning costs.
	p.began.Store(int64(onThread(func() {
		runtime.SetCPUProfileRate(sampleRate)
		p.taking = pprof.StartCPUProfile(&p.taken) == nil
	})))
}

// answered drops the profile of a request that was not the bind.
func (p *BindProfile) answered() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.taking && !p.held {
		pprof.StopCPUProfile()
		p.taking = false
	}
}

// bind holds the profile to the end of the bind's call: the bind's request
// has been read.
func (p *BindProfile) bind() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.begin()
	p.held = true
}

// stop ends the profile: the bind's call has ended. It returns what write
// then says, or nil where no profile was taken.
func (p *BindProfile) stop() []any {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.taking || !p.held || p.ended {
		return nil
	}
	pprof.StopCPUProfile()
	p.taking, p.ended = false, true
	user, system := agentTimes()
	return []any{
		"agent_user_us", (user - p.before.user).Microseconds(), "agent_system_us", (system - p.before.system).Microseconds(),
		"report_cpu_us", time.Duration(p.report.Load()).Microseconds(), "quote_request_cpu_us", time.Duration(p.request.Load()).Microseconds(),
		"extend_cpu_us", time.Duration(p.extend.Load()).Microseconds(), "log_write_cpu_us", time.Duration(p.logged.Load()).Microseconds(),
		"profile_begin_cpu_us", time.Duration(p.began.Load()).Microseconds(),
		"pprof", base64.StdEncoding.EncodeToString(p.taken.Bytes()),
	}
}

// write says what stop returned, in the agent's log.
func (p *BindProfile) write(log *slog.Logger, said []any) {
	if said != nil {
		log.Info("the agent's own account of its bind", said...)
	}
}

// quoted adds what a quote's parts cost the thread that took it.
func (p *BindProfile) quoted(times *quoteTimes) {
	if p != nil {
		p.report.Add(int64(times.ReportCPU))
		p.request.Add(int64(times.RequestCPU))
	}
}

// extended is where the processor time of the register's extends goes, or
// nil for an agent that keeps no account.
func (p *BindProfile) extended() *atomic.Int64 {
	if p == nil {
		return nil
	}
	return &p.extend
}
