package sessionagent

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/apart"
)

// written is a log that one goroutine writes while another reads.
type written struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (w *written) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *written) line() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	line, _, whole := bytes.Cut(w.buf.Bytes(), []byte("\n"))
	if !whole {
		return nil
	}
	return bytes.Clone(line)
}

// A guest says of bringing its processors back what each step came to: how
// long it took and how long of that its thread ran, and how many interrupts
// went back. What waited for them goes on before the line is written.
func TestProcessorsBackAreLoggedByStep(t *testing.T) {
	micros := func(n int) time.Duration { return time.Duration(n) * time.Microsecond }
	came := apart.Back{
		Processors: 3, Steered: 2,
		Dissolve:   apart.Step{Took: micros(700), Ran: micros(300)},
		Removal:    apart.Step{Took: micros(90), Ran: micros(80)},
		Interrupts: apart.Step{Took: micros(110), Ran: micros(60)},
	}
	var log written
	p := newProcessors(3, func() (apart.Back, error) { return came, nil },
		func(err error) { t.Errorf("processors that came back were said to have failed: %v", err) },
		slog.New(slog.NewJSONHandler(&log, nil)))
	if err := p.wait(t.Context()); err != nil {
		t.Fatalf("wait: %v", err)
	}
	if !p.all() {
		t.Fatal("the processors are back, and the guest does not have them all")
	}
	var line []byte
	for deadline := time.Now().Add(10 * time.Second); line == nil; time.Sleep(time.Millisecond) {
		if line = log.line(); line == nil && time.Now().After(deadline) {
			t.Fatal("nothing was logged of the processors that came back")
		}
	}
	var said map[string]any
	if err := json.Unmarshal(line, &said); err != nil {
		t.Fatalf("the line %s: %v", line, err)
	}
	if said["msg"] != "the guest's other processors are back" {
		t.Fatalf("the line says %q", said["msg"])
	}
	for member, want := range map[string]float64{
		"back": 3, "steered": 2,
		"dissolve_us": 700, "dissolve_ran_us": 300,
		"removal_us": 90, "removal_ran_us": 80,
		"interrupts_us": 110, "interrupts_ran_us": 60,
	} {
		if got, _ := said[member].(float64); got != want {
			t.Errorf("%s is %v in the line, want %v", member, said[member], want)
		}
	}
	if took, _ := said["took_us"].(float64); took < 0 {
		t.Errorf("the whole took %v", said["took_us"])
	}
}
