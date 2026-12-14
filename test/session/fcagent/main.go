// Command fcagent is the agent in the guest of the Firecracker baselines of
// test/session/timing.sh and test/session/burst.sh. It takes one command a
// connection over vsock and answers with what the command wrote and how it
// ended.
//
//	fcagent [<port>]
//
// A request is one line of JSON, {"argv": ["true"]}. With "credentials", a
// name and its bytes in base64 each, the agent first writes each under
// $C8S_CREDENTIALS_DIR, where a session's first command finds a credential
// that came with its bind. The answer is one line too: {"exit_code": 0,
// "stdout": "...", "stderr": "..."}, both outputs in base64, or {"error":
// "..."} for a command that did not start. A request with "read", a
// directory, has the agent read every file of that directory's file system
// first, as a pooled session guest has its sandbox image unpacked, and in
// its memory, before anybody binds it. A request with "word" is answered
// twice: with the line {"taken": true} once the agent has the command and
// its credentials in place, before it runs it, and then with the answer.
//
// A request with "first" is a session's first command, for a guest that
// starts its sessions on one processor: started as init with
// C8S_START_APART=1 in its environment, the agent sets every processor but
// the first apart before it serves, the way a session's guest does and with
// the same code (internal/apart). It has them back a quarter of a second
// after the first command started, or with C8S_PROCESSORS_AFTER=0 when that
// command's answer is written, if that comes first: a session agent's two
// points. It then writes the line {"all_processors": true} after the
// answer, and in it, as "back", what bringing them back came to: how long
// each step took and how long of that its thread ran, in microseconds, and
// how many interrupts it sent back. A guest that set none apart writes that
// line at once, with nothing of it. A request
// with "later" is a command of the session's that is not its first: the
// agent has the processors brought back for it if nothing has, starts it
// once they are, and says in its answer how long that kept the command
// ("processors_wait_us"), as a session agent does for every later command.
//
// Its own threads are a session agent's, by the same code, where it is told
// so as init: with C8S_AGENT_PROCESSORS=1 it keeps its runtime to one run
// queue and its threads to the guest's first processor, and with
// C8S_AGENT_TIMER_SLACK=1ms it gives them that timer slack. A command it
// then starts with every processor and with the kernel's slack, as a
// session agent starts a session's (internal/apart, internal/timerslack).
//
// Started as a guest's init it is all the user space that guest has: the
// leanest guest that takes a command. It mounts what a command expects of a
// system, takes its environment from the file env beside it, a variable a
// line, keeps $C8S_CREDENTIALS_DIR in memory, and serves on port 5000. The
// guest's root file system is then the sandbox: the tree commands run in.
//
// It authenticates nobody, encrypts nothing and confines nothing: it is what
// a platform that runs sessions in such a guest would have to add to, and so
// a floor for one, reached the way a session's first command is reached.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/metrics"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/agentheap"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/apart"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/timerslack"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/vsock"
)

const (
	maxRequest = 64 << 10
	maxOutput  = 1 << 20
	// initPort is where an agent that is its guest's init serves.
	initPort = 5000
	// credentialsDir names the directory a command finds its credentials in.
	credentialsDir = "C8S_CREDENTIALS_DIR"
	// startApart, set to 1, has an agent that is its guest's init set every
	// processor but the first apart before it serves.
	startApart = "C8S_START_APART"
	// processorsAfter is how long after a session's first command started
	// the others are back, a duration of at most processorsBy, which is what
	// it is where it is not set. 0 has them back when that command's answer
	// is written, if that comes first.
	processorsAfter = "C8S_PROCESSORS_AFTER"
	// processorsBy is how long after a session's first command starts the
	// other processors are back at the latest: a session agent's own.
	processorsBy = 250 * time.Millisecond
	// agentProcessors is how many of the guest's first processors an agent
	// that is its guest's init keeps its own threads to, with as many run
	// queues, and agentTimerSlack the timer slack it gives them: a session
	// agent's --processors and --timer-slack. Unset or 0, the agent leaves
	// its threads as they are.
	agentProcessors = "C8S_AGENT_PROCESSORS"
	agentTimerSlack = "C8S_AGENT_TIMER_SLACK"
)

type request struct {
	Argv        []string          `json:"argv"`
	Credentials map[string][]byte `json:"credentials,omitempty"`
	Read        string            `json:"read,omitempty"`
	Word        bool              `json:"word,omitempty"`
	First       bool              `json:"first,omitempty"`
	Later       bool              `json:"later,omitempty"`
}

type answer struct {
	ExitCode int    `json:"exit_code"`
	Stdout   []byte `json:"stdout"`
	Stderr   []byte `json:"stderr"`
	Error    string `json:"error,omitempty"`
	// ProcessorsWait is how long a later command waited for the guest's
	// processors before it started, in microseconds.
	ProcessorsWait int64 `json:"processors_wait_us,omitempty"`
	// Collections is how many collections the agent's runtime ran while it
	// had a session's first command in hand.
	Collections uint64 `json:"collections,omitempty"`
}

// taken is the agent's word that it has a command and will now run it.
const taken = `{"taken":true}` + "\n"

// step is one step of bringing the guest's processors back, in microseconds:
// how long it took, and how long of that its thread ran.
type step struct {
	Took int64 `json:"took_us"`
	Ran  int64 `json:"ran_us"`
}

func stepOf(s apart.Step) step { return step{Took: s.Took.Microseconds(), Ran: s.Ran.Microseconds()} }

// broughtBack is what bringing them back came to, as the agent's word that
// its guest has every processor carries it: a session agent's own log line.
type broughtBack struct {
	Took       int64 `json:"took_us"`
	Steered    int   `json:"steered"`
	Dissolve   step  `json:"dissolve"`
	Removal    step  `json:"removal"`
	Interrupts step  `json:"interrupts"`
}

// allBack is the agent's word that its guest has every processor, with what
// bringing them back came to where some were apart.
func allBack() string {
	said := struct {
		AllProcessors bool         `json:"all_processors"`
		Back          *broughtBack `json:"back,omitempty"`
	}{AllProcessors: true, Back: others.came}
	data, _ := json.Marshal(said)
	return string(data) + "\n"
}

// others is the guest's processors beyond its first, where a guest starts
// its sessions on one: brought back once, and done when they are.
var others struct {
	// back brings them back. Nil where the guest set none apart.
	back func() (apart.Back, error)
	// came is what that came to, once up is closed. Nil where none came.
	came *broughtBack
	// after, when set, is how long after a session's first command started
	// they come back, whether or not it has answered.
	after time.Duration
	once  sync.Once
	up    chan struct{}
}

// ahead is the collection before the guest is offered.
var ahead sync.Once

// start starts a command. An agent that keeps its own threads as a session
// agent does starts one as that agent does: with every processor of the
// guest and the kernel's timer slack.
var start = (*exec.Cmd).Start

// ownThreads takes a session agent's steps for the agent's own threads, as
// the environment asks.
func ownThreads() error {
	processors, slack := 0, time.Duration(0)
	var err error
	if said := os.Getenv(agentProcessors); said != "" {
		if processors, err = strconv.Atoi(said); err != nil || processors < 0 {
			return fmt.Errorf("%s is a number of processors, and is %q", agentProcessors, said)
		}
	}
	if said := os.Getenv(agentTimerSlack); said != "" && said != "0" {
		if slack, err = time.ParseDuration(said); err != nil || slack < 0 {
			return fmt.Errorf("%s is a duration, and is %q", agentTimerSlack, said)
		}
	}
	if processors == 0 && slack == 0 {
		return nil
	}
	if processors > 0 {
		if err := apart.KeepTo(processors); err != nil {
			return err
		}
	}
	if err := timerslack.Set(slack); err != nil {
		return err
	}
	start = func(cmd *exec.Cmd) error {
		return apart.StartWide(func() error { return timerslack.StartWithDefault(cmd.Start) })
	}
	return nil
}

// bringBack brings back every processor set apart, if nothing has, and
// returns without waiting.
func bringBack() {
	others.once.Do(func() {
		go func() {
			defer close(others.up)
			if others.back == nil {
				return
			}
			began := time.Now()
			came, err := others.back()
			if err != nil {
				fmt.Fprintln(os.Stderr, "fcagent:", err)
				return
			}
			others.came = &broughtBack{Took: time.Since(began).Microseconds(), Steered: came.Steered,
				Dissolve: stepOf(came.Dissolve), Removal: stepOf(came.Removal), Interrupts: stepOf(came.Interrupts)}
		}()
	})
}

func init() { others.up = make(chan struct{}) }

func main() {
	port := uint64(initPort)
	// A session agent's own heap target, and its rule for collecting
	// before a session: see serve.
	agentheap.SetTarget()
	if os.Getpid() == 1 {
		// A kernel hands its init whatever words of its command line it
		// did not know: none of them is the agent's.
		if err := becomeInit(); err != nil {
			fmt.Fprintln(os.Stderr, "fcagent:", err)
			os.Exit(1)
		}
		// Its own threads first, as a session agent takes them: what is
		// set apart after is set apart from an agent already on the first.
		if err := ownThreads(); err != nil {
			fmt.Fprintln(os.Stderr, "fcagent:", err)
			os.Exit(1)
		}
		if os.Getenv(startApart) == "1" {
			// A guest that cannot start on one processor is no guest of a
			// run that says its guests do.
			n, back, err := apart.Set(1)
			if err != nil || n == 0 {
				fmt.Fprintln(os.Stderr, "fcagent: this guest set no processor apart:", err)
				os.Exit(1)
			}
			others.back, others.after = back, processorsBy
			if after := os.Getenv(processorsAfter); after != "" {
				if others.after, err = time.ParseDuration(after); err != nil || others.after < 0 || others.after > processorsBy {
					fmt.Fprintln(os.Stderr, "fcagent:", processorsAfter, "is a duration of at most", processorsBy, "and is", after)
					os.Exit(1)
				}
			}
		}
	} else {
		if len(os.Args) != 2 {
			fmt.Fprintln(os.Stderr, "usage: fcagent <port>")
			os.Exit(2)
		}
		var err error
		if port, err = strconv.ParseUint(os.Args[1], 10, 32); err != nil {
			fmt.Fprintln(os.Stderr, "fcagent: port:", err)
			os.Exit(2)
		}
	}
	listener, err := vsock.Listen(uint32(port), 128)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fcagent:", err)
		os.Exit(1)
	}
	for {
		conn, err := listener.Accept()
		if err != nil {
			fmt.Fprintln(os.Stderr, "fcagent:", err)
			os.Exit(1)
		}
		go serve(conn)
	}
}

func serve(conn net.Conn) {
	defer conn.Close()
	var first, later bool
	out := do(conn, func() { _, _ = io.WriteString(conn, taken) }, &first, &later)
	data, err := json.Marshal(out)
	if err != nil {
		return
	}
	// What is asked before a session starts makes the guest ready for one,
	// and its answer offers the guest: to a pool, or to a snapshot taken as
	// it is read. A session agent's rule: its heap is collected once before
	// the guest is offered, so before that answer, and again after a
	// request it answered while it waits, where less room is left than a
	// bind needs. A collection still running as a snapshot is taken would
	// run on in every guest loaded from it.
	before := !first && !later
	if before {
		ahead.Do(agentheap.Collect)
	}
	_, _ = conn.Write(append(data, '\n'))
	if before {
		agentheap.KeepRoom()
	}
	if first {
		// The session's first answer is out: the other processors come
		// back behind it, unless the guest has a set time for them, and the
		// agent says when they are.
		if others.after == 0 {
			bringBack()
		}
		<-others.up
		_, _ = io.WriteString(conn, allBack())
	}
}

// run reads a request and does what it asks. It calls word once the
// request's command is the next thing it does, if the request asked for it.
func run(conn io.Reader, word func()) answer {
	var first, later bool
	return do(conn, word, &first, &later)
}

// do is run, and says whether the request was a session's first command,
// or a later one of a session's.
func do(conn io.Reader, word func(), first, later *bool) answer {
	line, err := bufio.NewReaderSize(io.LimitReader(conn, maxRequest), maxRequest).ReadBytes('\n')
	if err != nil {
		return answer{Error: "the request is one line of at most " + strconv.Itoa(maxRequest) + " bytes"}
	}
	var req request
	if err := json.Unmarshal(line, &req); err != nil || len(req.Argv) == 0 && req.Read == "" {
		return answer{Error: "the request names no command"}
	}
	if req.Read != "" {
		if err := readTree(req.Read); err != nil {
			return answer{Error: err.Error()}
		}
		if len(req.Argv) == 0 {
			return answer{}
		}
	}
	for name, value := range req.Credentials {
		if err := putCredential(name, value); err != nil {
			return answer{Error: err.Error()}
		}
	}
	if req.Word {
		word()
	}
	*later = req.Later
	met := collections()
	if *first = req.First; req.First {
		// A first command that runs on does not keep its session to one
		// processor.
		by := processorsBy
		if others.after > 0 {
			by = others.after
		}
		time.AfterFunc(by, bringBack)
	}
	var waited int64
	if req.Later && others.back != nil {
		// A later command starts once every processor is back.
		select {
		case <-others.up:
		default:
			came := time.Now()
			bringBack()
			<-others.up
			waited = max(time.Since(came).Microseconds(), 1)
		}
	}
	var stdout, stderr bytes.Buffer
	cmd := exec.Command(req.Argv[0], req.Argv[1:]...)
	cmd.Stdout, cmd.Stderr = &capped{to: &stdout}, &capped{to: &stderr}
	if err = start(cmd); err == nil {
		err = cmd.Wait()
	}
	var exited *exec.ExitError
	switch {
	case errors.As(err, &exited):
		return answer{ExitCode: exited.ExitCode(), Stdout: stdout.Bytes(), Stderr: stderr.Bytes(), ProcessorsWait: waited}
	case err != nil:
		return answer{Error: err.Error()}
	}
	said := answer{Stdout: stdout.Bytes(), Stderr: stderr.Bytes(), ProcessorsWait: waited}
	if req.First {
		said.Collections = collections() - met
	}
	return said
}

// collections is how many collections this process's runtime has run.
func collections() uint64 {
	sample := []metrics.Sample{{Name: "/gc/cycles/total:gc-cycles"}}
	metrics.Read(sample)
	if sample[0].Value.Kind() != metrics.KindUint64 {
		return 0
	}
	return sample[0].Value.Uint64()
}

// putCredential writes a credential where the command that follows finds
// it, readable by the command's user alone.
func putCredential(name string, value []byte) error {
	dir := os.Getenv(credentialsDir)
	if dir == "" {
		return errors.New("this agent has no " + credentialsDir + " to put a credential in")
	}
	if name == "" || name == "." || name == ".." || name != filepath.Base(name) {
		return fmt.Errorf("%q is no name for a credential", name)
	}
	path := filepath.Join(dir, name)
	// One from a request before is replaced, whatever its mode.
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("credential %s: %w", name, err)
	}
	if err := os.WriteFile(path, value, 0o400); err != nil {
		return fmt.Errorf("credential %s: %w", name, err)
	}
	return nil
}

// readTree reads every regular file under root that is on root's own file
// system, and keeps nothing of them: they are then in the guest's memory.
func readTree(root string) error {
	top, err := os.Stat(root)
	if err != nil {
		return err
	}
	on, known := device(top)
	return filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			// A file that went away, or one of the kernel's that is not to
			// be read, is no part of the tree.
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return nil
		}
		if entry.IsDir() {
			if here, ok := device(info); known && ok && here != on {
				return filepath.SkipDir
			}
			return nil
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		file, err := os.Open(path)
		if err != nil {
			return nil
		}
		defer file.Close()
		_, _ = io.Copy(io.Discard, file)
		return nil
	})
}

// device is the file system a file is on, where the system says.
func device(info fs.FileInfo) (uint64, bool) {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return uint64(stat.Dev), true //nolint:unconvert // the field's type differs by system
	}
	return 0, false
}

// environment reads a variable a line, NAME=value, and skips any other line.
func environment(data []byte) [][2]string {
	var out [][2]string
	for _, line := range strings.Split(string(data), "\n") {
		if name, value, ok := strings.Cut(line, "="); ok && name != "" {
			out = append(out, [2]string{name, value})
		}
	}
	return out
}

// capped keeps the first maxOutput bytes written to it and drops the rest.
type capped struct{ to *bytes.Buffer }

func (c *capped) Write(p []byte) (int, error) {
	if room := maxOutput - c.to.Len(); room > 0 {
		c.to.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}
