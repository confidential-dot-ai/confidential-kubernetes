package sessionagent_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/apart"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/sessionagent"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/session"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/session/disclosure"
)

// others stands in for the processors a guest has set apart: bringing them
// back begins when the agent asks for it and ends when the test lets it.
type others struct {
	began, let chan struct{}
	asked      atomic.Int32
}

// threeApart has p's guest set three of its four processors apart.
func threeApart(p *pool) *others {
	d := &others{began: make(chan struct{}), let: make(chan struct{})}
	p.cfg.ProcessorsApart = 3
	p.cfg.BringBack = func() (apart.Back, error) {
		if d.asked.Add(1) == 1 {
			close(d.began)
		}
		<-d.let
		return apart.Back{Processors: 3}, nil
	}
	return d
}

// begun reports whether the agent asked for them back within wait.
func (d *others) begun(wait time.Duration) bool {
	select {
	case <-d.began:
		return true
	case <-time.After(wait):
		return false
	}
}

// oneOfFour is a guest that keeps to one processor of its four and waits for
// its bind.
func oneOfFour(t *testing.T) (*sealing, *others) {
	t.Helper()
	p := newPool(t)
	d := threeApart(p)
	p.start(t)
	return found(t, p), d
}

// sealed seals command for the guest, with nothing else.
func (c *sealing) sealed(t *testing.T, command *session.ExecRequest) *session.SealedMessage {
	t.Helper()
	message, err := session.SealWithBind(c.ready, c.bind, c.access, session.SealedParts{Command: command})
	if err != nil {
		t.Fatalf("SealWithBind: %v", err)
	}
	return message
}

// A session's guest waits with all but one processor set apart. The command
// that comes with the bind starts on that one and waits for no other. Its
// answer out, the guest brings the others back behind it, and whatever
// starts later starts once they are all back: a program that counts its
// processors as it starts counts every one. The guest's state says when
// they are.
func TestSessionStartsOnOneProcessorAndHasTheRestBehindItsFirstAnswer(t *testing.T) {
	c, d := oneOfFour(t)
	if c.state(t).AllProcessors {
		t.Fatal("a guest with three of its four processors apart says it has every one")
	}
	message := c.seal(t, c.access, c.bind, false)
	answer := c.post(t, c.bind, message.Sealed)
	// The others are still apart, and stay so until the test lets them back:
	// the command ran without them.
	if result := ran(t, message, answer); result.ExitCode != 0 || string(result.Stdout) != "first" {
		t.Fatalf("the command that came with the bind: %+v", result)
	}
	if !d.begun(10 * time.Second) {
		t.Fatal("the answer to the first command is out, and nothing brings the other processors back")
	}
	if c.state(t).AllProcessors {
		t.Fatal("the guest says it has every processor while they are being brought back")
	}
	client := c.boundClient(t, c.ready, c.bind)
	type answered struct {
		resp *session.ExecResponse
		err  error
	}
	next := make(chan answered, 1)
	go func() {
		resp, err := client.Exec(ctxT(t), session.ExecRequest{Argv: []string{"/bin/echo", "next"}})
		next <- answered{resp, err}
	}()
	select {
	case got := <-next:
		t.Fatalf("a later command ran before every processor was back: %v", got.err)
	case <-time.After(200 * time.Millisecond):
	}
	close(d.let)
	// Its answer says how long the processors kept it, and the answer of
	// one that found them all says nothing of it.
	got := <-next
	if got.err != nil {
		t.Fatalf("a later command, once every processor was back: %v", got.err)
	}
	if waited := time.Duration(got.resp.ProcessorsWaitMicros) * time.Microsecond; waited < 150*time.Millisecond || waited > 30*time.Second {
		t.Fatalf("the command waited over 200 ms for the processors, and its answer says %s", waited)
	}
	after, err := client.Exec(ctxT(t), session.ExecRequest{Argv: []string{"/bin/echo", "after"}})
	if err != nil || after.ProcessorsWaitMicros != 0 {
		t.Fatalf("a command that found every processor back: waited %d us, %v", after.ProcessorsWaitMicros, err)
	}
	if !c.state(t).AllProcessors {
		t.Fatal("every processor is back, and the guest's state does not say so")
	}
	if n := d.asked.Load(); n != 1 {
		t.Fatalf("the processors were brought back %d times", n)
	}
}

// A bind that brings no command has nothing start on one processor: the
// others come back at once, so that the session's first command, whenever it
// comes, finds them. A sealed message that holds credentials alone is such
// a bind too.
func TestBindWithoutACommandBringsTheProcessorsBackAtOnce(t *testing.T) {
	t.Run("no sealed message", func(t *testing.T) {
		c, d := oneOfFour(t)
		defer close(d.let)
		if answer := c.post(t, c.bind, nil); answer.status != http.StatusOK {
			t.Fatalf("the bind: %d", answer.status)
		}
		if !d.begun(10 * time.Second) {
			t.Fatal("a bind that brought no command left its guest on one processor")
		}
	})
	t.Run("credentials alone", func(t *testing.T) {
		c, d := oneOfFour(t)
		defer close(d.let)
		message, err := session.SealWithBind(c.ready, c.bind, c.access, session.SealedParts{Credentials: held()})
		if err != nil {
			t.Fatal(err)
		}
		if answer := c.post(t, c.bind, message.Sealed); answer.status != http.StatusOK {
			t.Fatalf("the bind: %d", answer.status)
		}
		if !d.begun(10 * time.Second) {
			t.Fatal("a bind whose sealed message held no command left its guest on one processor")
		}
	})
}

// A command that comes with the bind and asks for every processor starts
// once they are all back, as any later command does.
func TestCommandThatAsksForEveryProcessorStartsOnceTheyAreBack(t *testing.T) {
	c, d := oneOfFour(t)
	request := c.request()
	request.AllProcessors = true
	message := c.sealed(t, request)
	first := make(chan bindAnswer, 1)
	go func() { first <- c.post(t, c.bind, message.Sealed) }()
	if !d.begun(10 * time.Second) {
		t.Fatal("a command asked for every processor, and nothing brings them back")
	}
	select {
	case answer := <-first:
		t.Fatalf("the command was answered before every processor was back: %+v", answer.sealed)
	case <-time.After(200 * time.Millisecond):
	}
	if n := c.runs(t); n != 0 {
		t.Fatalf("the command ran %d times before every processor was back", n)
	}
	close(d.let)
	if result := ran(t, message, <-first); result.ExitCode != 0 {
		t.Fatalf("the command, once every processor was back: %+v", result)
	}
}

// A first command that runs on does not keep its session to one processor:
// the others come back a quarter of a second after it started, whether or
// not it has answered.
func TestFirstCommandThatRunsOnDoesNotKeepTheSessionToOneProcessor(t *testing.T) {
	c, d := oneOfFour(t)
	defer close(d.let)
	gate := filepath.Join(t.TempDir(), "go")
	message := c.sealed(t, &session.ExecRequest{
		Argv: []string{"/bin/sh", "-c", `while [ ! -e "$GATE" ]; do sleep 0.02; done`},
		Env:  map[string]string{"GATE": gate},
	})
	first := make(chan bindAnswer, 1)
	began := time.Now()
	go func() { first <- c.post(t, c.bind, message.Sealed) }()
	if !d.begun(10 * time.Second) {
		t.Fatal("a first command that runs on kept its session to one processor")
	}
	if early := time.Since(began); early < 200*time.Millisecond {
		t.Fatalf("the processors were brought back %s after the bind was sent, under a command that had not answered", early)
	}
	select {
	case answer := <-first:
		t.Fatalf("the command answered before it was let go: %+v", answer.sealed)
	default:
	}
	if err := os.WriteFile(gate, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if result := ran(t, message, <-first); result.ExitCode != 0 {
		t.Fatalf("the command: %+v", result)
	}
}

// A process of the session's own counts its processors as it starts, so the
// sandbox of a bind that names one starts once every processor is back.
func TestSessionsProcessStartsOnceEveryProcessorIsBack(t *testing.T) {
	p := newPool(t)
	d := threeApart(p)
	p.runner.starting, p.runner.started = make(chan struct{}), make(chan struct{})
	close(p.runner.started)
	p.start(t)
	c := found(t, p)
	bind := c.declaring(t, func(o *session.BindOptions) { o.Policy.Sandbox.Process = session.ProcessImage })
	done := make(chan bindAnswer, 1)
	go func() { done <- c.post(t, bind, nil) }()
	if !d.begun(10 * time.Second) {
		t.Fatal("a bind named a process of the session's, and nothing brings the other processors back")
	}
	select {
	case <-p.runner.starting:
		t.Fatal("the session's process started before every processor was back")
	case <-time.After(200 * time.Millisecond):
	}
	close(d.let)
	select {
	case <-p.runner.starting:
	case <-time.After(10 * time.Second):
		t.Fatal("every processor is back, and the session's process was not started")
	}
	if answer := <-done; answer.status != http.StatusOK {
		t.Fatalf("the bind: %d", answer.status)
	}
}

// A caller that reads on after its bind's answer is told, on the same call,
// when the guest's last processor is back: the guest says its state then.
func TestBindsCallSaysWhenEveryProcessorIsBack(t *testing.T) {
	c, d := oneOfFour(t)
	message := c.seal(t, c.access, c.bind, false)
	body, err := json.Marshal(session.BindRequest{Bind: c.bind.Raw, Signature: c.bind.Signature, Sealed: message.Sealed})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(ctxT(t), http.MethodPost, c.url+session.PathBind, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(session.BindQuoteHeader, session.BindQuoteFollows)
	client := insecureClient()
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the bind: %d", resp.StatusCode)
	}
	// Every document of the answer, as it comes: whether it says that the
	// session has every processor.
	said := make(chan bool, 8)
	ended := make(chan error, 1)
	go func() {
		documents := json.NewDecoder(resp.Body)
		for {
			var document struct {
				AllProcessors bool `json:"all_processors"`
			}
			if err := documents.Decode(&document); err != nil {
				ended <- err
				return
			}
			said <- document.AllProcessors
		}
	}()
	if !d.begun(10 * time.Second) {
		t.Fatal("nothing brings the other processors back")
	}
	// What the guest has said by now, the answer, the sealed answer and its
	// state with the quote, does not say that the others are back.
	for waited := time.After(300 * time.Millisecond); ; {
		select {
		case all := <-said:
			if all {
				t.Fatal("the guest said it had every processor while they were being brought back")
			}
			continue
		case err := <-ended:
			t.Fatalf("the call ended before the guest's last processor was back: %v", err)
		case <-waited:
		}
		break
	}
	close(d.let)
	for {
		select {
		case all := <-said:
			if !all {
				continue
			}
		case err := <-ended:
			t.Fatalf("the call ended with no word that every processor was back: %v", err)
		case <-time.After(10 * time.Second):
			t.Fatal("every processor is back, and the call does not say so")
		}
		break
	}
	// That was the guest's last word on the call.
	select {
	case err := <-ended:
		if !errors.Is(err, io.EOF) {
			t.Fatalf("the call ended with %v", err)
		}
	case all := <-said:
		t.Fatalf("the guest said more after its word on its processors (every one back: %v)", all)
	case <-time.After(10 * time.Second):
		t.Fatal("the call did not end after the guest's word on its processors")
	}
}

// A guest that set no processor apart brings none back and owes no word of
// them: its state says it has every one from the start, a command that did
// not come with the bind waits for nothing, and a caller that reads on is
// told nothing more.
func TestGuestThatSetNoProcessorApartOwesNothing(t *testing.T) {
	p := newPool(t)
	p.cfg.BringBack = func() (apart.Back, error) {
		t.Error("a guest with no processor apart was asked to bring some back")
		return apart.Back{}, nil
	}
	p.start(t)
	c := found(t, p)
	if !c.state(t).AllProcessors {
		t.Fatal("a guest that set no processor apart does not say it has every one")
	}
	if answer := c.post(t, c.bind, nil); answer.status != http.StatusOK {
		t.Fatalf("the bind: %d", answer.status)
	}
	client := c.boundClient(t, c.ready, c.bind)
	if _, err := client.Exec(ctxT(t), session.ExecRequest{Argv: []string{"/bin/echo", "next"}}); err != nil {
		t.Fatalf("a command: %v", err)
	}
}

// A guest may be given a time for it: the others then come back that long
// after the first command started, and not when its answer is out.
func TestProcessorsComeBackAtASetTimeAfterTheFirstCommandStarted(t *testing.T) {
	p := newPool(t)
	d := threeApart(p)
	p.cfg.ProcessorsAfter = 300 * time.Millisecond
	p.start(t)
	c := found(t, p)
	defer close(d.let)
	message := c.seal(t, c.access, c.bind, false)
	began := time.Now()
	if result := ran(t, message, c.post(t, c.bind, message.Sealed)); result.ExitCode != 0 {
		t.Fatalf("the command that came with the bind: %+v", result)
	}
	if answered := time.Since(began); answered < 200*time.Millisecond && d.begun(50*time.Millisecond) {
		t.Fatalf("the processors were brought back when the first answer was out, %s after the bind was sent", answered)
	}
	if !d.begun(10 * time.Second) {
		t.Fatal("the set time has passed, and nothing brings the other processors back")
	}
	if early := time.Since(began); early < 250*time.Millisecond {
		t.Fatalf("the processors were brought back %s after the bind was sent, and the guest was to wait 300 ms after the command started", early)
	}
}

// A guest whose processors will not come back ends, with a code of its own:
// a session has every processor of its class, and what was kept from
// starting until they were back does not start.
func TestGuestWhoseProcessorsWillNotComeBackEnds(t *testing.T) {
	p := newPool(t)
	p.cfg.ProcessorsApart = 3
	p.cfg.BringBack = func() (apart.Back, error) {
		return apart.Back{Processors: 3}, errors.New("the kernel kept them")
	}
	p.start(t)
	c := found(t, p)
	// A bind that brings no command has them brought back at once.
	if answer := c.post(t, c.bind, nil); answer.status != http.StatusOK {
		t.Fatalf("the bind: %d", answer.status)
	}
	select {
	case err := <-p.agent.Fatal():
		var ended *sessionagent.Ended
		if !errors.As(err, &ended) || ended.Code != disclosure.EndProcessors {
			t.Fatalf("the guest ends with %v, want the code %s", err, disclosure.EndProcessors)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the guest's processors would not come back, and it does not end")
	}
	if c.state(t).AllProcessors {
		t.Fatal("a guest whose processors would not come back says it has every one")
	}
	// In the moment the guest has left, what waits for them is refused.
	client := c.boundClient(t, c.ready, c.bind)
	if _, err := client.Exec(ctxT(t), session.ExecRequest{Argv: []string{"/bin/echo", "next"}}); err == nil {
		t.Fatal("a command ran on a guest whose processors would not come back")
	}
	if n := c.runs(t); n != 0 {
		t.Fatalf("%d commands ran on a guest whose processors would not come back", n)
	}
}

// A guest collects what its boot left on its heap before it first says it
// is prepared, which is before its host offers it, and once. While it waits
// it looks at its heap after every request it has answered, so that its
// bind finds the room a bind needs however long it waited, and once it is
// bound it looks no more.
func TestGuestCollectsBeforeItIsOfferedAndKeepsRoomWhileItWaits(t *testing.T) {
	var collections, looks atomic.Int32
	sessionagent.SetCollectAhead(t, func() { collections.Add(1) }, func() bool { looks.Add(1); return false })
	p := newPool(t)
	if n := collections.Load(); n != 0 {
		t.Fatalf("a guest that has said nothing yet collected %d times", n)
	}
	p.start(t)
	deadline := time.Now().Add(10 * time.Second)
	for !p.state(t).Prepared {
		if n := collections.Load(); n != 0 {
			t.Fatalf("a guest that is not prepared collected %d times for saying so", n)
		}
		if time.Now().After(deadline) {
			t.Fatal("the guest never said it was prepared")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if n := collections.Load(); n != 1 {
		t.Fatalf("the guest said it was prepared after %d collections, want 1", n)
	}
	before := looks.Load()
	if before == 0 {
		t.Fatal("a waiting guest answered requests and never looked at its heap")
	}
	if !p.state(t).Prepared || collections.Load() != 1 {
		t.Fatalf("a guest that says again that it is prepared collected again: %d", collections.Load())
	}
	// The look comes once the request is answered: the next request finds
	// it counted.
	_ = p.state(t)
	if n := looks.Load(); n <= before {
		t.Fatalf("a waiting guest looked at its heap %d times over two more requests", n-before)
	}
	c := found(t, p)
	if answer := c.post(t, c.bind, nil); answer.status != http.StatusOK {
		t.Fatalf("the bind: %d", answer.status)
	}
	bound := looks.Load()
	_ = c.state(t)
	_ = c.state(t)
	if n := looks.Load(); n != bound {
		t.Fatalf("a bound guest looked at its heap %d times, as if it still waited for a bind", n-bound)
	}
}
