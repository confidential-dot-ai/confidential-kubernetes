package allowlist

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
)

// acceptedAllowlistCases counts the allowlistSchemaCases of chains-schemas.json that are accepted.
const acceptedAllowlistCases = 3

func TestCanonicalV2SchemaVectors(t *testing.T) {
	accepted, refused := allowlistSchemaVectors(t)
	if len(accepted) != acceptedAllowlistCases || len(accepted)+len(refused) != allowlistSchemaCases {
		t.Fatalf("%d accepted and %d refused allowlist cases, want %d of %d accepted", len(accepted), len(refused), acceptedAllowlistCases, allowlistSchemaCases)
	}
	for _, tc := range accepted {
		if got, err := CanonicalV2(tc.Input); err != nil || !bytes.Equal(got, mustCanonicalize(t, tc.Input)) {
			t.Errorf("%s: CanonicalV2 did not return the canonical bytes", tc.Name)
		}
	}
	for _, tc := range refused {
		if got, err := CanonicalV2(tc.Input); err == nil || got != nil {
			t.Errorf("%s: CanonicalV2 accepted a refused document", tc.Name)
		}
	}
}

func TestCanonicalV2UndoesOrderWhiteSpaceAndEscapes(t *testing.T) {
	accepted, _ := allowlistSchemaVectors(t)
	for _, tc := range accepted {
		canonical := mustCanonicalize(t, tc.Input)
		var value any
		if err := json.Unmarshal(canonical, &value); err != nil {
			t.Fatal("decode the document")
		}
		input := []byte(respelled(value))
		got, err := CanonicalV2(input)
		if bytes.Equal(input, canonical) || err != nil || !bytes.Equal(got, canonical) || mustParseV2(t, got).Digest != DigestV2(canonical) {
			t.Errorf("%s: CanonicalV2 of the respelled document is not the canonical document", tc.Name)
		}
	}
}

func TestCanonicalV2SizeCap(t *testing.T) {
	doc := testV2Doc(t, oneTestSet(), digestOnlyWorkload())
	overCap := append(bytes.Repeat([]byte(" "), MaxV2Bytes+1-len(doc)), doc...)
	if _, err := CanonicalV2(overCap); !errors.Is(err, jcs.ErrTooLarge) {
		t.Fatal("CanonicalV2 did not refuse a document one byte over the cap by its size")
	}
	if got, err := CanonicalV2(overCap[1:]); err != nil || !bytes.Equal(got, doc) {
		t.Fatal("CanonicalV2 refused a document at the cap")
	}
}

func TestCanonicalV2KeepsAnExplicitDeny(t *testing.T) {
	explicit := containerDoc(t, "mounts", map[string]any{
		"policy": "deny",
	})
	omitted := testV2Doc(t, oneTestSet(), digestOnlyWorkload())
	if got, err := CanonicalV2(explicit); err != nil || !bytes.Equal(got, explicit) || bytes.Equal(got, omitted) {
		t.Fatal("CanonicalV2 dropped an explicit deny")
	}
	if !bytes.Equal(mustJCS(t, mustParseV2(t, explicit).Allowlist), mustJCS(t, mustParseV2(t, omitted).Allowlist)) {
		t.Fatal("an explicit deny and its omission parse to different models")
	}
}

func TestEntryV2RoundTrip(t *testing.T) {
	docs := map[string][]byte{"every member": withWorkloads(t, testV2Doc(t, oneTestSet(), digestOnlyWorkload()), json.RawMessage(everyMemberWorkloads))}
	accepted, _ := allowlistSchemaVectors(t)
	for _, tc := range accepted {
		docs[tc.Name] = mustCanonicalize(t, tc.Input)
	}
	for name, raw := range docs {
		t.Run(name, func(t *testing.T) {
			first := mustParseV2(t, raw)
			entries := writeEntries(t, first)
			second := mustParseV2(t, withWorkloads(t, raw, mustJCS(t, entries)))
			if !bytes.Equal(mustModelJSON(t, first), mustModelJSON(t, second)) || !maps.EqualFunc(first.Secrets, second.Secrets, slices.Equal[[]string]) {
				t.Fatal("the written entries parse to another model")
			}
			if !bytes.Equal(mustJCS(t, writeEntries(t, second)), mustJCS(t, entries)) {
				t.Fatal("writing the parsed entries again gave other bytes")
			}
		})
	}
}

func TestEntryV2KeepsContainerLaunchVerdicts(t *testing.T) {
	ran := 0
	for _, tc := range readSpecCases(t, "admission.json", admissionVectorsSHA256) {
		if !tc.isContainerLaunch() {
			continue
		}
		ran++
		var launch containerLaunch
		if err := json.Unmarshal(tc.Input, &launch); err != nil {
			t.Fatalf("%s: decode the vector input", tc.Name)
		}
		container := map[string]any{"digest": testDigest}
		if launch.Command != nil {
			container["command"] = launch.Command
		}
		parsed := mustParseV2(t, testV2Doc(t, oneTestSet(), workloadOf(container))).Allowlist.Workloads["example"]
		entry := mustEntryV2(t, parsed, nil)
		rewritten := parseEntry(t, entry)
		running := RunningContainer{
			Digest: testDigest,
			Argv:   launch.EffectiveArgv,
			Mounts: observedMounts(t, launch.ObservedMounts),
			Env:    noVariables,
		}
		verdict := parsed.Containers[0].admits(running)
		if verdict != tc.wantAccepted(t) || rewritten.Containers[0].admits(running) != verdict {
			t.Errorf("%s: the entry changed the verdict", tc.Name)
		}
		if !bytes.Equal(entry, mustJCS(t, workloadOf(container))) {
			t.Errorf("%s: the entry is not spelled as the vector", tc.Name)
		}
	}
	if ran != containerLaunchCases {
		t.Fatalf("ran %d container_launch cases, want %d", ran, containerLaunchCases)
	}
}

func TestEntryV2RefusesWhatV2DoesNotCarry(t *testing.T) {
	serviceLinks := EnvPolicy{
		Policy:       PolicyMatch,
		Variables:    map[string]EnvMatcher{},
		ServiceLinks: true,
	}
	nodeRule := MountPolicy{
		Policy: PolicyExact,
		Rules: []MountRule{{
			Destination: "/var/lib/" + planted,
			Kind:        MountData,
			Node:        true,
		}},
	}
	pathSecrets := &SecretsPolicy{
		Policy: PolicyAllow,
		Read:   []string{"/" + planted},
	}
	for name, edit := range map[string]func(*Workload){
		"label":                     func(w *Workload) { w.Label = planted },
		"path-based secrets policy": func(w *Workload) { w.Secrets = pathSecrets },
		"role":                      func(w *Workload) { w.Containers[0].Role = RoleMesh },
		"node-service mark":         func(w *Workload) { w.NodeService = true },
		"static-pod mark":           func(w *Workload) { w.StaticPod = true },
		"exec":                      func(w *Workload) { w.Containers[0].Execs = [][]string{{planted}} },
		"service links":             func(w *Workload) { w.Containers[0].Env = serviceLinks },
		"node mount rule":           func(w *Workload) { w.Containers[0].Mounts = nodeRule },
	} {
		t.Run(name, func(t *testing.T) { requireEntryRefused(t, edit, nil) })
	}
}

func TestEntryV2RefusesAGrant(t *testing.T) {
	for name, grants := range map[string][]string{
		"empty name":    {""},
		"repeated name": {planted, planted},
	} {
		t.Run(name, func(t *testing.T) { requireEntryRefused(t, func(*Workload) {}, grants) })
	}
	// A grant needs a launch the host cannot shape: ParseV2 refuses it with any argv, mounts or env.
	for name, edit := range map[string]func(*Workload){
		"any command": func(w *Workload) { w.Containers[0].Command = ArgvPolicy{Policy: PolicyAny} },
		"any args":    func(w *Workload) { w.Containers[0].Args = ArgvPolicy{Policy: PolicyAny} },
		"any mounts":  func(w *Workload) { w.Containers[0].Mounts = MountPolicy{Policy: PolicyAny} },
		"any env":     func(w *Workload) { w.Containers[0].Env = EnvPolicy{Policy: PolicyAny} },
	} {
		t.Run(name, func(t *testing.T) { requireEntryRefused(t, edit, []string{planted}) })
	}
}

func TestEntryV2RefusesAnEntryNoDocumentCanHold(t *testing.T) {
	w := mustParseV2(t, testV2Doc(t, oneTestSet(), digestOnlyWorkload())).Allowlist.Workloads["example"]
	w.Containers = slices.Clone(w.Containers)
	w.Containers[0].Command = ArgvPolicy{
		Policy: PolicyExact,
		Argv:   []string{"/" + strings.Repeat("a", MaxV2Bytes)},
	}
	if entry, err := EntryV2(w, nil); !errors.Is(err, jcs.ErrTooLarge) || entry != nil {
		t.Fatal("EntryV2 wrote an entry over the document size cap, or refused it by another check")
	}
}

func TestEntryV2NormalizesACopy(t *testing.T) {
	rules := []MountRule{
		{
			Destination: DataMountPrefix + "b",
			Kind:        MountData,
		},
		{
			Destination: DataMountPrefix + "a",
			Kind:        MountData,
		},
	}
	w := Workload{Containers: []Container{
		{
			Digest: mustDigest(t, testInitDigest),
			Mounts: MountPolicy{
				Policy: PolicyExact,
				Rules:  rules,
			},
		},
		{Digest: mustDigest(t, testDigest)},
	}}
	before := mustJCS(t, w)
	entry := mustEntryV2(t, w, nil)
	if !bytes.Equal(mustJCS(t, w), before) || !bytes.Equal(mustEntryV2(t, w, []string{}), entry) {
		t.Fatal("EntryV2 changed its input, or gave no grant two spellings")
	}
	asWritten := entryAsWritten(t, entry)
	if asWritten.Containers[0].Digest.String() != testDigest || asWritten.Containers[1].Mounts.Rules[0].Destination != DataMountPrefix+"a" {
		t.Fatal("the entry is not in the normalized order")
	}
	written := parseEntry(t, entry)
	if !errors.Is(requireEntryReadsBack(entry, Workload{}, nil), errEntryDiffers) || !errors.Is(requireEntryReadsBack(entry, written, []string{planted}), errEntryDiffers) {
		t.Fatal("the read-back check accepted another workload or other grants")
	}
	for _, c := range written.Containers {
		if c.Env.Policy != PolicyAny || c.Command.Policy != PolicyDeny || c.Args.Policy != PolicyDeny {
			t.Fatal("an empty policy was not written as the model's default")
		}
	}
}

func TestEntryV2KeepsTheCallersListOrder(t *testing.T) {
	w := Workload{
		Containers: []Container{{
			Digest:       mustDigest(t, testDigest),
			Env:          EnvPolicy{Policy: PolicyDeny},
			Capabilities: CapabilityList{"SYS_PTRACE", "IPC_LOCK"},
		}},
		HostPorts: HostPortList{
			{
				Protocol:      "TCP",
				HostPort:      18081,
				ContainerPort: 8081,
			},
			{
				Protocol:      "TCP",
				HostPort:      18080,
				ContainerPort: 8080,
			},
		},
		Egress: EgressList{
			{
				CIDR: netip.MustParsePrefix("203.0.113.9/32"),
				Port: 443,
			},
			{
				CIDR: netip.MustParsePrefix("203.0.113.7/32"),
				Port: 443,
			},
		},
	}
	before := mustJCS(t, w)
	written := entryAsWritten(t, mustEntryV2(t, w, nil))
	if !bytes.Equal(mustJCS(t, w), before) || written.Containers[0].Capabilities[0] != "IPC_LOCK" ||
		written.HostPorts[0].HostPort != 18080 || written.Egress[0].CIDR.Addr().String() != "203.0.113.7" {
		t.Fatal("EntryV2 changed the caller's lists, or did not write them in the normalized order")
	}
}

// allowlistSchemaVectors splits the allowlist cases of chains-schemas.json by their verdict.
func allowlistSchemaVectors(t *testing.T) (accepted, refused []specCase) {
	t.Helper()
	for _, tc := range readSpecCases(t, "chains-schemas.json", chainsSchemasSHA256) {
		switch {
		case tc.Schema != "allowlist.schema.json":
		case tc.wantAccepted(t):
			accepted = append(accepted, tc)
		default:
			refused = append(refused, tc)
		}
	}
	return accepted, refused
}

func mustCanonicalize(t *testing.T, raw []byte) []byte {
	t.Helper()
	canonical, err := jcs.Canonicalize(raw)
	if err != nil {
		t.Fatal("canonicalize the document")
	}
	return canonical
}

// respelled writes value with each object's members in reverse order, white space added and every string character escaped.
func respelled(value any) string {
	var parts []string
	switch v := value.(type) {
	case map[string]any:
		for _, key := range slices.Backward(slices.Sorted(maps.Keys(v))) {
			parts = append(parts, escaped(key)+" : "+respelled(v[key]))
		}
		return "{\n" + strings.Join(parts, ",\n") + "\n}"
	case []any:
		for _, element := range v {
			parts = append(parts, respelled(element))
		}
		return "[ " + strings.Join(parts, " , ") + " ]"
	case string:
		return escaped(v)
	}
	raw, _ := json.Marshal(value)
	return string(raw)
}

func escaped(s string) string {
	var out strings.Builder
	for _, unit := range utf16.Encode([]rune(s)) {
		fmt.Fprintf(&out, `\u%04X`, unit)
	}
	return `"` + out.String() + `"`
}

// everyMemberWorkloads has an any-policy workload, one with exact policies and host ports, and one with secret grants and egress.
const everyMemberWorkloads = `{
	"open": {"init_containers": [{"digest": "` + testInitDigest + `"}], "containers": [{"digest": "` + testDigest + `", "image": "registry.example/open",
		"command": {"policy": "any"}, "args": {"policy": "any"}, "env": {"policy": "any"}, "mounts": {"policy": "any"}}]},
	"pinned": {"init_containers": [], "host_ports": [{"protocol": "TCP", "host_port": 18080, "container_port": 8080}], "containers": [{"digest": "` + testDigest + `",
		"command": {"policy": "exact", "argv": ["/app", "serve"]}, "env": {"policy": "exact", "values": {"A": "1"}}, "capabilities": ["IPC_LOCK"],
		"mounts": {"policy": "exact", "service_account": true, "rules": [{"kind": "host", "destination": "/etc/x", "source": "/etc/x", "read_only": true}]}}]},
	"granted": {"init_containers": [], "secrets": ["db", "app/token"], "egress": [{"cidr": "203.0.113.7/32", "port": 443}], "containers": [{"digest": "` + testDigest + `",
		"args": {"policy": "exact", "argv": ["--ready"]}, "env": {"policy": "match", "variables": {"B": {"exact": "2"}}}, "mounts": {"policy": "deny", "service_account": true}}]}
}`

func writeEntries(t *testing.T, doc *V2) map[string]json.RawMessage {
	t.Helper()
	entries := map[string]json.RawMessage{}
	for name, w := range doc.Allowlist.Workloads {
		entries[name] = mustEntryV2(t, w, doc.Secrets[name])
	}
	return entries
}

func withWorkloads(t *testing.T, raw []byte, workloads json.RawMessage) []byte {
	t.Helper()
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal("decode the document")
	}
	doc["workloads"] = workloads
	return mustJCS(t, doc)
}

func mustModelJSON(t *testing.T, doc *V2) []byte {
	t.Helper()
	canonical, err := doc.Allowlist.Canonical()
	if err != nil {
		t.Fatal("serialize the model")
	}
	return canonical
}

func parseEntry(t *testing.T, entry []byte) Workload {
	t.Helper()
	doc := mustJCS(t, v2Fields(oneTestSet(), map[string]any{"example": json.RawMessage(entry)}))
	return mustParseV2(t, doc).Allowlist.Workloads["example"]
}

// entryAsWritten decodes entry with no normalization, so its lists keep the order EntryV2 wrote.
func entryAsWritten(t *testing.T, entry []byte) v2Workload {
	t.Helper()
	var written v2Workload
	if err := json.Unmarshal(entry, &written); err != nil {
		t.Fatal("decode the entry")
	}
	return written
}

// planted marks test input that no error text may quote.
const planted = "planted-input"

// requireEntryRefused edits a digest-only workload, then the same with the edited container as an init container,
// and requires EntryV2 to refuse both, by the member check when grants is nil, without quoting planted.
func requireEntryRefused(t *testing.T, edit func(*Workload), grants []string) {
	t.Helper()
	clean := mustParseV2(t, testV2Doc(t, oneTestSet(), digestOnlyWorkload())).Allowlist.Workloads["example"]
	w := clean
	w.Containers = slices.Clone(clean.Containers)
	edit(&w)
	asInit := w
	asInit.InitContainers, asInit.Containers = w.Containers, clean.Containers
	for _, refused := range []Workload{w, asInit} {
		if entry, err := EntryV2(refused, grants); err == nil || entry != nil || strings.Contains(err.Error(), planted) || errors.Is(err, errEntryNotV2Member) != (grants == nil) {
			t.Fatal("EntryV2 wrote the entry, quoted the input, or refused it by the wrong check")
		}
	}
}

func mustEntryV2(t *testing.T, w Workload, grants []string) []byte {
	t.Helper()
	entry, err := EntryV2(w, grants)
	if err != nil {
		t.Fatal("EntryV2 refused the workload")
	}
	return entry
}
