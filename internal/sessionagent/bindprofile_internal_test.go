package sessionagent

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

// An account holds the profile of the bind's call and nothing of a request
// that came before it, says the calls it timed, and is given once. An agent
// that keeps none calls the same and nothing happens.
func TestBindProfileHoldsTheBindsCallAlone(t *testing.T) {
	var none *BindProfile
	none.accepted()
	none.answered()
	none.bind()
	none.quoted(&quoteTimes{})
	if none.stop() != nil || none.extended() != nil {
		t.Fatal("an agent that keeps no account gave one")
	}

	p := NewBindProfile()
	// A request that was not the bind: its profile is dropped, and so is
	// what was timed under it.
	p.accepted()
	p.quoted(&quoteTimes{ReportCPU: time.Second})
	p.answered()
	if said := p.stop(); said != nil {
		t.Fatalf("an account with no bind: %v", said)
	}
	// The bind's connection, then its request: nothing drops it now.
	p.accepted()
	p.bind()
	p.answered()
	p.quoted(&quoteTimes{ReportCPU: 3 * time.Millisecond, RequestCPU: 5 * time.Millisecond})
	p.extended().Add(int64(7 * time.Millisecond))
	var log bytes.Buffer
	if _, err := p.Writer(&log).Write([]byte("a line\n")); err != nil || log.String() != "a line\n" {
		t.Fatalf("the log's writer wrote %q, %v", log.String(), err)
	}
	for began := time.Now(); time.Since(began) < 30*time.Millisecond; {
	}
	said := p.stop()
	members := map[string]any{}
	for i := 0; i+1 < len(said); i += 2 {
		members[said[i].(string)] = said[i+1]
	}
	for name, want := range map[string]int64{"report_cpu_us": 3000, "quote_request_cpu_us": 5000, "extend_cpu_us": 7000} {
		if members[name] != want {
			t.Fatalf("%s is %v, want %d: %v", name, members[name], want, said)
		}
	}
	if _, ok := members["profile_begin_cpu_us"].(int64); !ok {
		t.Fatalf("the account does not say what beginning its profile cost: %v", said)
	}
	// A profile as pprof writes one: gzip, in base64.
	if profile, _ := members["pprof"].(string); !strings.HasPrefix(profile, "H4sI") {
		t.Fatalf("the account's profile begins %.16q", profile)
	}
	if again := p.stop(); again != nil {
		t.Fatal("an account was given twice")
	}
	p.accepted()
	p.bind()
	if late := p.stop(); late != nil {
		t.Fatal("an agent has one bind, and its account was begun again")
	}
}
