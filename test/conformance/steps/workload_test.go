package steps

import "testing"

func TestWorkloadOf(t *testing.T) {
	const ref = "registry/model-server@sha256:aa"
	declaring := func(image string) *entry {
		return &entry{Containers: []entryContainer{{Image: image}}}
	}
	for _, tc := range []struct {
		name    string
		entries map[string]*entry
		bases   map[string]string
		want    string
	}{
		{name: "no entry", want: "alpha"},
		{name: "one entry declares the image", entries: map[string]*entry{"model-server": declaring(ref)}, want: "model-server-6f05"},
		{name: "an entry written under another base", entries: map[string]*entry{"model-server": declaring(ref)}, bases: map[string]string{"model-server": "generated"}, want: "generated-6f05"},
		{name: "two entries declare the image", entries: map[string]*entry{"model-server": declaring(ref), "copy": declaring(ref)}, want: "alpha"},
		{name: "the entry declares another image", entries: map[string]*entry{"web": declaring("registry/web@sha256:bb")}, want: "alpha"},
		{name: "the entry declares the image as an init container", entries: map[string]*entry{"model-server": {InitContainers: []entryContainer{{Image: ref}}}}, want: "alpha"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &world{namespace: "conf-6f05", bases: tc.bases}
			w.entries = tc.entries
			p := &pod{name: "alpha", containers: []*container{{ref: ref}}}
			if got := w.workloadOf(p); got != tc.want {
				t.Fatalf("workloadOf = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAllRunning(t *testing.T) {
	p := &pod{containers: []*container{{}, {}}}
	for _, tc := range []struct {
		name string
		st   []containerStatus
		want bool
	}{
		{name: "no container reported yet", want: false},
		{name: "every container running", st: []containerStatus{{running: true}, {running: true}}, want: true},
		{name: "one container not running", st: []containerStatus{{running: true}, {}}, want: false},
		{name: "one container not reported", st: []containerStatus{{running: true}}, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := p.allRunning(tc.st); got != tc.want {
				t.Fatalf("allRunning = %v, want %v", got, tc.want)
			}
		})
	}
}
