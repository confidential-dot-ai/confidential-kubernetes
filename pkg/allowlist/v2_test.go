package allowlist

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
)

const (
	testDigest      = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testSetDigest   = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	laterSetDigest  = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	testRetireAfter = "2030-01-01T00:00:00Z"
)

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
