package allowlist

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
)

// Bump: re-copy admission.json and chains-schemas.json from test-vectors/ of
// github.com/confidential-dot-ai/attestation-spec, then set specCommit and both file pins.
const (
	specCommit             = "0c56475593261e5c5c97decb8aa2ac47d0c2f415"
	chainsSchemasSHA256    = "82a3f4c253c2d042ad9fc0fc6b2662b559c5a5a05ed4e4aceb6ac40118d75229"
	admissionVectorsSHA256 = "9aba77461bc219ccdddcd917063e1c02448f099cb7631b360791a257a1cc15bd"
	allowlistSchemaCases   = 9
	containerLaunchCases   = 7
)

const (
	testDigest      = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testSetDigest   = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	laterSetDigest  = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	testRetireAfter = "2030-01-01T00:00:00Z"
	testInitDigest  = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
)

type specCase struct {
	Name     string          `json:"name"`
	Schema   string          `json:"schema"`
	Input    json.RawMessage `json:"input"`
	Expected json.RawMessage `json:"expected"`
}

type containerLaunch struct {
	Command        *ArgvPolicy `json:"command"`
	EffectiveArgv  []string    `json:"effective_argv"`
	ObservedMounts []string    `json:"observed_mounts"`
}

var (
	noVariables           = fingerprintEnv(nil)
	verifiedPlatformMount = ObservedMount{Destination: "/etc/hosts", Class: MountPlatform, Storage: MountMemory}
	unclassifiedHostBind  = ObservedMount{Destination: "/extra", Class: MountHost, Storage: MountUnknown}
)

func readSpecCases(t *testing.T, name, wantSHA256 string) []specCase {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != wantSHA256 {
		t.Fatalf("testdata/%s is not the copy from spec commit %s", name, specCommit)
	}
	var vectors struct {
		Cases []specCase `json:"cases"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatalf("decode testdata/%s: %v", name, err)
	}
	return vectors.Cases
}

func (tc specCase) wantAccepted(t *testing.T) bool {
	t.Helper()
	var accepted bool
	if err := json.Unmarshal(tc.Expected, &accepted); err != nil {
		t.Fatalf("expected is not a boolean: %v", err)
	}
	return accepted
}

func (tc specCase) isContainerLaunch() bool {
	var input struct {
		Check string `json:"check"`
	}
	return json.Unmarshal(tc.Input, &input) == nil && input.Check == "container_launch"
}

func TestV2SchemaVectors(t *testing.T) {
	ran := 0
	for _, tc := range readSpecCases(t, "chains-schemas.json", chainsSchemasSHA256) {
		if tc.Schema != "allowlist.schema.json" {
			continue
		}
		ran++
		t.Run(tc.Name, func(t *testing.T) {
			raw, err := jcs.Canonicalize(tc.Input)
			if err != nil {
				t.Fatalf("canonicalize the vector input: %v", err)
			}
			if _, err := ParseV2(raw); (err == nil) != tc.wantAccepted(t) {
				t.Fatalf("ParseV2 error = %v", err)
			}
		})
	}
	if ran != allowlistSchemaCases {
		t.Fatalf("ran %d allowlist schema cases, want %d", ran, allowlistSchemaCases)
	}
}

func TestV2ContainerLaunchVectors(t *testing.T) {
	ran := 0
	for _, tc := range readSpecCases(t, "admission.json", admissionVectorsSHA256) {
		if !tc.isContainerLaunch() {
			continue
		}
		ran++
		t.Run(tc.Name, func(t *testing.T) {
			var launch containerLaunch
			if err := json.Unmarshal(tc.Input, &launch); err != nil {
				t.Fatalf("decode the vector input: %v", err)
			}
			container := map[string]any{"digest": testDigest}
			if launch.Command != nil {
				container["command"] = launch.Command
			}
			running := RunningContainer{
				Digest: testDigest,
				Argv:   launch.EffectiveArgv,
				Mounts: observedMounts(t, launch.ObservedMounts),
				Env:    noVariables,
			}
			if got := parseOneContainer(t, container).admits(running); got != tc.wantAccepted(t) {
				t.Fatalf("admits = %v", got)
			}
		})
	}
	if ran != containerLaunchCases {
		t.Fatalf("ran %d container_launch cases, want %d", ran, containerLaunchCases)
	}
}

// observedMounts maps the vector's mount labels to node-classified mounts; null labels mean no mount evidence.
func observedMounts(t *testing.T, labels []string) []ObservedMount {
	t.Helper()
	if labels == nil {
		return nil
	}
	mounts := []ObservedMount{}
	for _, label := range labels {
		switch label {
		case "verified_platform":
			mounts = append(mounts, verifiedPlatformMount)
		case "extra_bind":
			mounts = append(mounts, unclassifiedHostBind)
		default:
			t.Fatal("unknown mount label in the vector")
		}
	}
	return mounts
}

func parseOneContainer(t *testing.T, container map[string]any) Container {
	t.Helper()
	return mustParseV2(t, testV2Doc(t, oneTestSet(), workloadOf(container))).Allowlist.Workloads["example"].Containers[0]
}

// testV2Doc returns the canonical bytes of a document whose one workload is named example.
func testV2Doc(t *testing.T, sets []any, workload map[string]any) []byte {
	t.Helper()
	return mustJCS(t, v2Fields(sets, map[string]any{"example": workload}))
}

func v2Fields(sets []any, workloads map[string]any) map[string]any {
	return map[string]any{
		"schema":         SchemaV2,
		"component_sets": sets,
		"workloads":      workloads,
	}
}

func mustJCS(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := jcs.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mustParseV2(t *testing.T, raw []byte) *V2 {
	t.Helper()
	doc, err := ParseV2(raw)
	if err != nil {
		t.Fatalf("ParseV2: %v", err)
	}
	return doc
}

func testSet(digest, retireAfter string) map[string]any {
	return map[string]any{"sha256": digest, "retire_after": retireAfter}
}

func oneTestSet() []any {
	return []any{testSet(testSetDigest, testRetireAfter)}
}

func workloadOf(container map[string]any) map[string]any {
	return map[string]any{"init_containers": []any{}, "containers": []any{container}}
}

func digestOnlyWorkload() map[string]any {
	return workloadOf(map[string]any{"digest": testDigest})
}

// containerDoc is a document whose one container sets key to value beside its digest.
func containerDoc(t *testing.T, key string, value any) []byte {
	t.Helper()
	return testV2Doc(t, oneTestSet(), workloadOf(map[string]any{"digest": testDigest, key: value}))
}

// workloadDoc is a document whose one workload sets key to value.
func workloadDoc(t *testing.T, key string, value any) []byte {
	t.Helper()
	workload := digestOnlyWorkload()
	workload[key] = value
	return testV2Doc(t, oneTestSet(), workload)
}

// topLevelDoc is a document with key set to value.
func topLevelDoc(t *testing.T, key string, value any) []byte {
	t.Helper()
	fields := v2Fields(oneTestSet(), map[string]any{"example": digestOnlyWorkload()})
	fields[key] = value
	return mustJCS(t, fields)
}

func requireRefused(t *testing.T, cases map[string][]byte) {
	t.Helper()
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseV2(raw); err == nil {
				t.Fatal("ParseV2 accepted the document")
			}
		})
	}
}

func TestV2ActiveSets(t *testing.T) {
	sets := []any{testSet(testSetDigest, "2030-01-01T01:00:00+01:00"), testSet(laterSetDigest, "2031-01-01T00:00:00Z")}
	doc := mustParseV2(t, testV2Doc(t, sets, digestOnlyWorkload()))
	first := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	second := time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		at   time.Time
		want []string
	}{
		{"1ns before the first deadline", first.Add(-time.Nanosecond), []string{testSetDigest, laterSetDigest}},
		{"at the first deadline", first, []string{laterSetDigest}},
		{"1ns after the first deadline", first.Add(time.Nanosecond), []string{laterSetDigest}},
		{"a day after the first deadline", first.Add(24 * time.Hour), []string{laterSetDigest}},
		{"at the second deadline", second, nil},
	} {
		var got []string
		for _, set := range doc.ActiveSets(tc.at) {
			got = append(got, set.Digest)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("ActiveSets %s = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestV2RetireAfterSpelling(t *testing.T) {
	for spelling, accepted := range map[string]bool{
		"2030-01-01T00:00:00Z":            true,
		"2030-01-01T00:00:00+01:00":       true,
		"2030-01-01T00:00:00.5Z":          true,
		"2030-01-01T00:00:00.123456789Z":  true,
		"2030-01-01T00:00:00.1234567890Z": false,
		"2030-01-01t00:00:00z":            true,
		"2016-12-31T23:59:60Z":            true,
		"2030-01-01T00:00:00,5Z":          false,
		"2030-01-01T0:00:00Z":             false,
		"2030-01-01T00:00:00+24:00":       false,
		"2030-01-01T00:00:00+00:60":       false,
		"2030-01-01T12:34:60Z":            false,
		"2030-01-01":                      false,
		"2030-01-01T00:00:00":             false,
		"":                                false,
		"not a time":                      false,
	} {
		t.Run(spelling, func(t *testing.T) {
			_, err := ParseV2(testV2Doc(t, []any{testSet(testSetDigest, spelling)}, digestOnlyWorkload()))
			if (err == nil) != accepted {
				t.Fatalf("ParseV2 error = %v, want accepted = %v", err, accepted)
			}
		})
	}
}

func TestV2SecretGrantNamesAreExact(t *testing.T) {
	granted := digestOnlyWorkload()
	granted["secrets"] = []any{"DB", "db", "db/*"}
	emptyGrants := digestOnlyWorkload()
	emptyGrants["secrets"] = []any{}
	workloads := map[string]any{"granted": granted, "empty": emptyGrants, "none": digestOnlyWorkload()}
	doc := mustParseV2(t, mustJCS(t, v2Fields(oneTestSet(), workloads)))
	if len(doc.Secrets) != 1 || !slices.Equal(doc.Secrets["granted"], []string{"DB", "db", "db/*"}) {
		t.Fatalf("secret grants = %v", doc.Secrets)
	}
}

func TestV2DocumentRefused(t *testing.T) {
	set := oneTestSet()
	digestOnly := digestOnlyWorkload()
	noSchema := v2Fields(set, map[string]any{"example": digestOnly})
	delete(noSchema, "schema")
	requireRefused(t, map[string][]byte{
		"set repeated with another deadline": testV2Doc(t, append(set, testSet(testSetDigest, "2031-01-01T00:00:00Z")), digestOnly),
		"no component set":                   testV2Doc(t, []any{}, digestOnly),
		"set digest in upper case":           testV2Doc(t, []any{testSet(strings.ToUpper(testSetDigest), testRetireAfter)}, digestOnly),
		"set digest with upper-case hex":     testV2Doc(t, []any{testSet("sha256:"+strings.ToUpper(testSetDigest[len("sha256:"):]), testRetireAfter)}, digestOnly),
		"v1 schema":                          topLevelDoc(t, "schema", Schema),
		"schema in upper case":               topLevelDoc(t, "schema", strings.ToUpper(SchemaV2)),
		"empty schema":                       topLevelDoc(t, "schema", ""),
		"no schema":                          mustJCS(t, noSchema),
		"null schema":                        topLevelDoc(t, "schema", nil),
		"null component_sets":                topLevelDoc(t, "component_sets", nil),
		"null workloads":                     topLevelDoc(t, "workloads", nil),
		"not canonical":                      append(testV2Doc(t, set, digestOnly), '\n'),
		"over the size cap":                  containerDoc(t, "image", strings.Repeat("x", MaxV2Bytes)),
		"secrets spelled with a long s":      workloadDoc(t, "\u017fecrets", []any{}),
		"key Env":                            containerDoc(t, "Env", map[string]any{"policy": "deny"}),
		"null command":                       containerDoc(t, "command", nil),
		"null env":                           containerDoc(t, "env", nil),
		"null mounts":                        containerDoc(t, "mounts", nil),
		"null matcher":                       containerDoc(t, "env", map[string]any{"policy": "match", "variables": map[string]any{"A": nil}}),
		"null env values":                    containerDoc(t, "env", map[string]any{"policy": "exact", "values": nil}),
		"null secrets":                       workloadDoc(t, "secrets", nil),
		"null init_containers":               workloadDoc(t, "init_containers", nil),
		"repeated secret grant":              workloadDoc(t, "secrets", []any{"db", "db"}),
		"empty secret grant name":            workloadDoc(t, "secrets", []any{""}),
		"node service":                       workloadDoc(t, "node_service", true),
		"no container":                       workloadDoc(t, "containers", []any{}),
		"workload name with a slash":         mustJCS(t, v2Fields(set, map[string]any{"a/b": digestOnly})),
	})
}

func TestV2ExactEnvWithNoValues(t *testing.T) {
	mustParseV2(t, containerDoc(t, "env", map[string]any{"policy": "exact", "values": map[string]any{}}))
}

func TestV2DigestIsOfTheParsedBytes(t *testing.T) {
	zulu := testV2Doc(t, []any{testSet(testSetDigest, "2030-01-01T00:00:00Z")}, digestOnlyWorkload())
	offset := testV2Doc(t, []any{testSet(testSetDigest, "2030-01-01T00:00:00+00:00")}, digestOnlyWorkload())
	zuluDoc, offsetDoc := mustParseV2(t, zulu), mustParseV2(t, offset)
	if zuluDoc.Digest != DigestV2(zulu) || offsetDoc.Digest != DigestV2(offset) {
		t.Fatal("V2.Digest is not DigestV2 of the parsed bytes")
	}
	if zuluDoc.Digest == offsetDoc.Digest {
		t.Fatal("two spellings of one deadline share a digest")
	}
}

func TestDigestV2(t *testing.T) {
	const sha256OfEmptyObject = "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
	if got := DigestV2([]byte("{}")); got != sha256OfEmptyObject {
		t.Fatalf("DigestV2 = %s", got)
	}
}

func TestV2OmittedEnvDeniesEveryVariable(t *testing.T) {
	container := parseOneContainer(t, map[string]any{"digest": testDigest})
	if container.admits(RunningContainer{Digest: testDigest, Mounts: []ObservedMount{}, Env: fingerprintEnv(map[string]string{"A": "1"})}) {
		t.Fatal("a container with no env policy admitted a variable")
	}
	if !container.admits(RunningContainer{Digest: testDigest, Mounts: []ObservedMount{}, Env: noVariables}) {
		t.Fatal("a container with no env policy refused an empty environment")
	}
}

func TestV2PresentMatcherRequiresTheVariable(t *testing.T) {
	env := map[string]any{"policy": "match", "variables": map[string]any{"A": map[string]any{"present": true}}}
	container := parseOneContainer(t, map[string]any{"digest": testDigest, "env": env})
	for _, tc := range []struct {
		launchEnv []string
		admitted  bool
	}{
		{[]string{"A=x"}, true},
		{[]string{"A="}, true},
		{nil, false},
		{[]string{"A=x", "B=y"}, false},
	} {
		observed, err := ObserveEnv(tc.launchEnv)
		if err != nil {
			t.Fatal(err)
		}
		if got := container.admits(RunningContainer{Digest: testDigest, Mounts: []ObservedMount{}, Env: observed}); got != tc.admitted {
			t.Errorf("admits %q = %v, want %v", tc.launchEnv, got, tc.admitted)
		}
	}
}

func TestV2EmptyExactMountsIsDeny(t *testing.T) {
	container := parseOneContainer(t, map[string]any{"digest": testDigest, "mounts": map[string]any{"policy": "exact", "rules": []any{}, "service_account": true}})
	if container.Mounts.Policy != PolicyDeny || !container.Mounts.ServiceAccount {
		t.Fatalf("mounts = %+v, want deny with the service account", container.Mounts)
	}
}

func TestV2OmittedServiceAccountAndCapabilitiesGrantNone(t *testing.T) {
	for name, container := range map[string]map[string]any{
		"digest only": {"digest": testDigest},
		"deny mounts": {"digest": testDigest, "mounts": map[string]any{"policy": "deny"}},
	} {
		t.Run(name, func(t *testing.T) {
			got := parseOneContainer(t, container)
			if got.Mounts.ServiceAccount || len(got.Capabilities) != 0 {
				t.Fatalf("mounts = %+v, capabilities = %v, want no grant", got.Mounts, got.Capabilities)
			}
		})
	}
}

func TestV2ReadOnlyHostRuleRefusesAWritableBind(t *testing.T) {
	rule := map[string]any{"kind": "host", "destination": "/etc/x", "source": "/etc/x", "read_only": true}
	container := parseOneContainer(t, map[string]any{"digest": testDigest, "mounts": map[string]any{"policy": "exact", "rules": []any{rule}}})
	source, err := HostSourceDigest("/etc/x")
	if err != nil {
		t.Fatal(err)
	}
	readOnly := ObservedMount{Destination: "/etc/x", Class: MountHost, Storage: MountUnknown, HostSourceDigest: source, ReadOnly: true}
	writable := ObservedMount{Destination: "/etc/x", Class: MountHost, Storage: MountUnknown, HostSourceDigest: source}
	if !container.admits(RunningContainer{Digest: testDigest, Mounts: []ObservedMount{readOnly}, Env: noVariables}) {
		t.Fatal("the read-only host bind was refused")
	}
	if container.admits(RunningContainer{Digest: testDigest, Mounts: []ObservedMount{writable}, Env: noVariables}) {
		t.Fatal("a writable host bind was admitted")
	}
}

func TestV2ModelGrantsNoSecret(t *testing.T) {
	doc := mustParseV2(t, workloadDoc(t, "secrets", []any{"db"}))
	if doc.Allowlist.Workloads["example"].Secrets != nil {
		t.Fatal("the model grants a secret")
	}
}

func TestV2PolicyRefused(t *testing.T) {
	grantWithAnyArgs := workloadOf(map[string]any{"digest": testDigest, "args": map[string]any{"policy": "any"}})
	grantWithAnyArgs["secrets"] = []any{"db"}
	grantWithAnyInitArgs := digestOnlyWorkload()
	grantWithAnyInitArgs["init_containers"] = []any{map[string]any{"digest": testInitDigest, "args": map[string]any{"policy": "any"}}}
	grantWithAnyInitArgs["secrets"] = []any{"db"}
	requireRefused(t, map[string][]byte{
		"argv on a deny policy":                         containerDoc(t, "args", map[string]any{"policy": "deny", "argv": []any{"x"}}),
		"NUL in command":                                containerDoc(t, "command", map[string]any{"policy": "exact", "argv": []any{"a\x00"}}),
		"NUL in args":                                   containerDoc(t, "args", map[string]any{"policy": "exact", "argv": []any{"a\x00"}}),
		"rules on a deny mount policy":                  containerDoc(t, "mounts", map[string]any{"policy": "deny", "rules": []any{}}),
		"service account on an any mount policy":        containerDoc(t, "mounts", map[string]any{"policy": "any", "service_account": false}),
		"volume named on an emptyDir rule":              containerDoc(t, "mounts", map[string]any{"policy": "exact", "rules": []any{map[string]any{"kind": "emptyDir", "destination": "/cache", "source": "cache"}}}),
		"empty command policy":                          containerDoc(t, "command", map[string]any{"policy": ""}),
		"empty args policy":                             containerDoc(t, "args", map[string]any{"policy": ""}),
		"empty env policy":                              containerDoc(t, "env", map[string]any{"policy": ""}),
		"empty mounts policy":                           containerDoc(t, "mounts", map[string]any{"policy": ""}),
		"args policy Any":                               containerDoc(t, "args", map[string]any{"policy": "Any"}),
		"env policy Match":                              containerDoc(t, "env", map[string]any{"policy": "Match", "variables": map[string]any{"A": map[string]any{"present": true}}}),
		"mount kind Host":                               containerDoc(t, "mounts", map[string]any{"policy": "exact", "rules": []any{map[string]any{"kind": "Host", "destination": "/etc/x", "source": "/etc/x"}}}),
		"secrets grant with an any args policy":         testV2Doc(t, oneTestSet(), grantWithAnyArgs),
		"secrets grant with an any args init container": testV2Doc(t, oneTestSet(), grantWithAnyInitArgs),
	})
}

func TestV2KeepsInitContainers(t *testing.T) {
	workload := digestOnlyWorkload()
	workload["init_containers"] = []any{map[string]any{"digest": testInitDigest}}
	entry := mustParseV2(t, testV2Doc(t, oneTestSet(), workload)).Allowlist.Workloads["example"]
	if len(entry.InitContainers) != 1 || entry.InitContainers[0].Digest.String() != testInitDigest {
		t.Fatalf("init containers = %v", entry.InitContainers)
	}
}

func TestV2DataMountRuleAndEgress(t *testing.T) {
	workload := workloadOf(map[string]any{"digest": testDigest, "mounts": map[string]any{"policy": "exact", "rules": []any{map[string]any{"kind": "data", "destination": "/mnt/c8s-data/config"}}}})
	workload["egress"] = []any{map[string]any{"cidr": "203.0.113.7/32", "port": 443}}
	entry := mustParseV2(t, testV2Doc(t, oneTestSet(), workload)).Allowlist.Workloads["example"]
	if len(entry.Egress) != 1 || entry.Egress[0].Port != 443 {
		t.Fatalf("egress = %v", entry.Egress)
	}
	declared := ObservedMount{Destination: "/mnt/c8s-data/config", Class: MountData, Storage: MountMemory}
	undeclared := ObservedMount{Destination: "/mnt/c8s-data/other", Class: MountData, Storage: MountMemory}
	if !entry.Containers[0].admits(RunningContainer{Digest: testDigest, Mounts: []ObservedMount{declared}, Env: noVariables}) {
		t.Fatal("the declared data mount was refused")
	}
	if entry.Containers[0].admits(RunningContainer{Digest: testDigest, Mounts: []ObservedMount{undeclared}, Env: noVariables}) {
		t.Fatal("an undeclared data mount was admitted")
	}
}

func TestV2GrantsCapabilityAndHostPortToTheDeclaringLaunch(t *testing.T) {
	workload := workloadOf(map[string]any{"digest": testDigest, "capabilities": []any{"IPC_LOCK"}})
	workload["host_ports"] = []any{map[string]any{"container_port": 8080, "host_port": 18080, "protocol": "TCP"}}
	index := mustParseV2(t, testV2Doc(t, oneTestSet(), workload)).Allowlist.BuildIndex()
	launch := RunningContainer{Digest: testDigest, Mounts: []ObservedMount{}, Env: noVariables}
	if !index.GrantsCapabilities(launch, []string{"IPC_LOCK"}) || index.GrantsCapabilities(launch, []string{"SYS_PTRACE"}) {
		t.Fatal("capability grant differs from the declared IPC_LOCK")
	}
	declared := HostPort{Protocol: "TCP", HostPort: 18080, ContainerPort: 8080}
	reversed := HostPort{Protocol: "TCP", HostPort: 8080, ContainerPort: 18080}
	if !index.GrantsHostPorts(launch, []HostPort{declared}) || index.GrantsHostPorts(launch, []HostPort{reversed}) {
		t.Fatal("host port grant differs from the declared 18080 -> 8080 mapping")
	}
}

func TestV2ExactEnvWithNoValuesAdmitsOnlyAnEmptyEnvironment(t *testing.T) {
	container := parseOneContainer(t, map[string]any{"digest": testDigest, "env": map[string]any{"policy": "exact", "values": map[string]any{}}})
	if !container.admits(RunningContainer{Digest: testDigest, Mounts: []ObservedMount{}, Env: noVariables}) {
		t.Fatal("exact env with no values refused an empty environment")
	}
	if container.admits(RunningContainer{Digest: testDigest, Mounts: []ObservedMount{}, Env: fingerprintEnv(map[string]string{"A": "1"})}) {
		t.Fatal("exact env with no values admitted a variable")
	}
}

// The budget check finishes a document's worth of declarations of one
// match-listed image in seconds.
func TestVariableEvidenceBudgetOfAFullDocumentIsFast(t *testing.T) {
	t.Parallel()
	deny := ArgvPolicy{Policy: PolicyDeny}
	declaration := Container{Command: deny, Args: deny, Env: EnvPolicy{Policy: PolicyDeny}}
	w := Workload{Containers: slices.Repeat([]Container{declaration}, MaxV2Bytes/len(`{"digest":"`+testDigest+`"},`))}
	w.Containers[0].Env = EnvPolicy{Policy: PolicyMatch, Variables: map[string]EnvMatcher{}}
	start := time.Now()
	if err := w.CheckVariableEvidenceBudget(); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("CheckVariableEvidenceBudget(%d declarations) took %v", len(w.Containers), elapsed)
	}
}
