package steps

import (
	"maps"
	"testing"
)

func TestRuntimeValues(t *testing.T) {
	kubelet := map[string]string{
		"HOSTNAME":                      podHostname,
		"KUBERNETES_SERVICE_HOST":       "10.43.0.1",
		"KUBERNETES_SERVICE_PORT":       "443",
		"KUBERNETES_SERVICE_PORT_HTTPS": "443",
		"KUBERNETES_PORT":               "tcp://10.43.0.1:443",
		"KUBERNETES_PORT_443_TCP":       "tcp://10.43.0.1:443",
		"KUBERNETES_PORT_443_TCP_ADDR":  "10.43.0.1",
		"KUBERNETES_PORT_443_TCP_PORT":  "443",
		"KUBERNETES_PORT_443_TCP_PROTO": "tcp",
	}
	withImage := maps.Clone(kubelet)
	withImage["PATH"] = "/usr/bin:/bin"
	withImage["EMPTY"] = ""
	for _, tc := range []struct {
		name     string
		imageEnv string
		api      string
		want     map[string]string
	}{
		{name: "image sets nothing", api: "10.43.0.1 443\n", want: kubelet},
		{name: "image variables", imageEnv: "PATH=/usr/bin:/bin\nEMPTY=\n", api: "10.43.0.1 443", want: withImage},
		{name: "image line without a value", imageEnv: "PATH", api: "10.43.0.1 443"},
		{name: "no port", api: "10.43.0.1"},
		{name: "no Service", api: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := runtimeValues(tc.imageEnv, tc.api)
			if tc.want == nil {
				if err == nil {
					t.Fatalf("runtimeValues(%q, %q) = %v, want an error", tc.imageEnv, tc.api, got)
				}
				return
			}
			if err != nil || !maps.Equal(got, tc.want) {
				t.Fatalf("runtimeValues(%q, %q) = %v, %v, want %v", tc.imageEnv, tc.api, got, err, tc.want)
			}
		})
	}
}

func TestPinsHostname(t *testing.T) {
	const ref = "registry/model-server@sha256:aa"
	hostname, other := podHostname, "other"
	matching := func(image string, value *string) *entry {
		return &entry{Containers: []entryContainer{{Image: image, Env: envPolicy{Policy: "match", Variables: map[string]envMatcher{"HOSTNAME": {Exact: value}}}}}}
	}
	for _, tc := range []struct {
		name  string
		entry *entry
		want  bool
	}{
		{name: "the harness hostname", entry: matching(ref, &hostname), want: true},
		{name: "another hostname", entry: matching(ref, &other)},
		{name: "HOSTNAME present", entry: matching(ref, nil)},
		{name: "another image", entry: matching("registry/web@sha256:bb", &hostname)},
		{name: "env any", entry: &entry{Containers: []entryContainer{{Image: ref, Env: envPolicy{Policy: "any"}}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &world{entries: map[string]*entry{"e": tc.entry}}
			if got := w.pinsHostname(ref); got != tc.want {
				t.Fatalf("pinsHostname(%s) = %v, want %v", ref, got, tc.want)
			}
		})
	}
}
