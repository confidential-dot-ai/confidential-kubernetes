package allowlist

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
	pkgallowlist "github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
)

// Bump: set the digest and vector counts to those of the new chains-schemas.json, which pkg/allowlist/v2_test.go pins too.
const (
	chainsSchemasPath        = "../../../pkg/allowlist/testdata/chains-schemas.json"
	chainsSchemasSHA256      = "82a3f4c253c2d042ad9fc0fc6b2662b559c5a5a05ed4e4aceb6ac40118d75229"
	acceptedAllowlistVectors = 3
	refusedAllowlistVectors  = 6
)

// taggedComponentWorkloads has one lint error, open args on a component executable, and one warning, a tag-form image.
const taggedComponentWorkloads = `{"component":{"init_containers":[],"containers":[{"digest":"` + digA + `","image":"docker.io/library/busybox:latest",` +
	`"command":{"policy":"exact","argv":["/c8s"]},"args":{"policy":"any"},"mounts":{"policy":"exact","rules":[{"kind":"emptyDir","destination":"/tmp"}]}}]}}`

// pinnedWorkloads has an exact command, which lint reports no finding for.
const pinnedWorkloads = `{"pinned":{"init_containers":[],"containers":[{"digest":"` + digA + `","command":{"policy":"exact","argv":["/app"]}}]}}`

func TestLintV2ReportsWhatV1LintReportsForItsModel(t *testing.T) {
	t.Parallel()
	for name, doc := range lintableDocuments(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			v1File := writeFile(t, "model.json", v1ModelDocument(t, doc))
			v2File := writeFile(t, "allowlist.json", string(doc))
			for _, flags := range [][]string{{}, {"--strict"}} {
				v1Out, _, v1Err := runCmd(append([]string{"lint", v1File}, flags...)...)
				v2Out, _, v2Err := runCmd(append([]string{"lint", v2File}, flags...)...)
				if v2Out != v1Out || (v2Err != nil) != (v1Err != nil) {
					t.Fatalf("lint %v of the v2 document differs from lint of its v1 model", flags)
				}
			}
		})
	}
}

func TestLintV2ReportsAnErrorAndAWarning(t *testing.T) {
	t.Parallel()
	doc := writeFile(t, "allowlist.json", string(documentV2(t, taggedComponentWorkloads)))
	out, _, err := runCmd("lint", doc)
	if err == nil || strings.Count(out, "error: ") != 1 || strings.Count(out, "warning: ") != 1 {
		t.Fatal("lint did not fail with exactly one error and one warning")
	}
}

func TestLintV2RefusesEachRefusedVector(t *testing.T) {
	t.Parallel()
	_, refused := allowlistVectors(t)
	for name, doc := range refused {
		_, want := pkgallowlist.CanonicalV2(doc)
		_, _, err := runCmd("lint", writeFile(t, "allowlist.json", string(doc)))
		if want == nil || err == nil || err.Error() != want.Error() {
			t.Errorf("%s: lint did not give the v2 refusal", name)
		}
	}
}

func TestLintV2RefusesAMalformedDocument(t *testing.T) {
	t.Parallel()
	pinned := string(documentV2(t, pinnedWorkloads))
	for name, doc := range map[string]string{
		"duplicate member": strings.Replace(pinned, `"digest":`, `"digest":"`+digA+`","digest":`, 1),
		"invalid UTF-8":    strings.Replace(pinned, "/app", "/app\xff", 1),
		"byte order mark":  "\ufeff" + pinned,
		"trailing value":   pinned + "{}",
	} {
		if _, _, err := runCmd("lint", writeFile(t, "allowlist.json", doc)); err == nil {
			t.Errorf("%s: lint accepted a malformed document", name)
		}
	}
}

func TestLintV2WarnsOnANonCanonicalDocument(t *testing.T) {
	t.Parallel()
	for name, doc := range lintableDocuments(t) {
		var spaced bytes.Buffer
		if err := json.Indent(&spaced, doc, "", "  "); err != nil {
			t.Fatal("indent the document")
		}
		v1Out, _, v1Err := runCmd("lint", writeFile(t, "model.json", v1ModelDocument(t, doc)))
		indented := writeFile(t, "allowlist.json", spaced.String())
		out, _, err := runCmd("lint", indented)
		if (err != nil) != (v1Err != nil) || strings.Count(out, "warning: ") != strings.Count(v1Out, "warning: ")+1 {
			t.Errorf("%s: lint did not give one warning for the non-canonical form", name)
		}
		if _, _, err := runCmd("lint", "--strict", indented); err == nil {
			t.Errorf("%s: lint --strict accepted a non-canonical document", name)
		}
	}
}

func TestLintV2RefusesASeed(t *testing.T) {
	t.Parallel()
	accepted, _ := allowlistVectors(t)
	seed := writeFile(t, "seed.json", `{"schema":"c8s.allowlist/v1","workloads":{}}`)
	if _, _, err := runCmd("lint", "--seed", seed, writeFile(t, "allowlist.json", string(accepted["allowlist-rolling"]))); !errors.Is(err, errSeedWithV2) {
		t.Fatal("lint took a seed with a v2 document")
	}
}

// lintableDocuments returns the accepted vectors and the two built documents, all canonical.
func lintableDocuments(t *testing.T) map[string][]byte {
	t.Helper()
	docs, _ := allowlistVectors(t)
	docs["tagged component"] = documentV2(t, taggedComponentWorkloads)
	docs["pinned"] = documentV2(t, pinnedWorkloads)
	return docs
}

// allowlistVectors returns the canonical accepted and the verbatim refused allowlist vectors of chains-schemas.json.
func allowlistVectors(t *testing.T) (accepted, refused map[string][]byte) {
	t.Helper()
	data, err := os.ReadFile(chainsSchemasPath)
	if err != nil {
		t.Fatal("read the spec vectors")
	}
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != chainsSchemasSHA256 {
		t.Fatal("the spec vectors are not the pinned copy")
	}
	var vectors struct {
		Cases []struct {
			Name     string          `json:"name"`
			Schema   string          `json:"schema"`
			Input    json.RawMessage `json:"input"`
			Expected json.RawMessage `json:"expected"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal("decode the spec vectors")
	}
	accepted, refused = map[string][]byte{}, map[string][]byte{}
	for _, v := range vectors.Cases {
		switch {
		case v.Schema != "allowlist.schema.json":
		case string(v.Expected) == "true":
			accepted[v.Name] = mustCanonicalJSON(t, v.Input)
		default:
			refused[v.Name] = v.Input
		}
	}
	if len(accepted) != acceptedAllowlistVectors || len(refused) != refusedAllowlistVectors {
		t.Fatalf("%d accepted and %d refused allowlist vectors, want %d and %d", len(accepted), len(refused), acceptedAllowlistVectors, refusedAllowlistVectors)
	}
	return accepted, refused
}

// documentV2 wraps workloads in a canonical v2 document with the one component set ParseV2 requires.
func documentV2(t *testing.T, workloads string) []byte {
	t.Helper()
	doc, err := jcs.Marshal(map[string]any{
		"schema": pkgallowlist.SchemaV2,
		"component_sets": []any{
			map[string]string{
				"sha256":       digD,
				"retire_after": "2030-01-01T00:00:00Z",
			},
		},
		"workloads": json.RawMessage(workloads),
	})
	if err != nil {
		t.Fatal("build the document")
	}
	return doc
}

// v1ModelDocument returns the c8s.allowlist/v1 document of the model ParseV2 gives doc.
func v1ModelDocument(t *testing.T, doc []byte) string {
	t.Helper()
	parsed, err := pkgallowlist.ParseV2(doc)
	if err != nil {
		t.Fatal("ParseV2 refused the document")
	}
	return string(canonicalModel(t, parsed.Allowlist))
}

func mustCanonicalJSON(t *testing.T, raw []byte) []byte {
	t.Helper()
	canonical, err := jcs.Canonicalize(raw)
	if err != nil {
		t.Fatal("canonicalize the document")
	}
	return canonical
}
