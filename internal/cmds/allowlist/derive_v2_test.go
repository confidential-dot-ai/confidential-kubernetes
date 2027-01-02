package allowlist

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	pkgallowlist "github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
)

// unquotedInput marks test input that no error text may quote.
const unquotedInput = "planted-input"

func TestDeriveV2WritesTheModelOfTheV1Entry(t *testing.T) {
	t.Parallel()
	envFile := `{"seed":{"policy":"exact","values":{}},"frontend":{"policy":"match","variables":{"A":{"exact":"1"}}},"worker":{"policy":"any"}}`
	mountsFile := `{"seed":{"policy":"deny"},"frontend":{"policy":"exact","rules":[{"destination":"/config","kind":"emptyDir"}]},"worker":{"policy":"any"}}`
	serviceAccountFile := `{"seed":{"policy":"deny","serviceAccount":true},"frontend":{"policy":"deny","serviceAccount":true},"worker":{"policy":"deny"}}`
	for name, tc := range map[string]struct {
		pod   string
		flags []string
	}{
		"any env": {
			pod:   deployJSON(),
			flags: []string{"--env=any"},
		},
		"deny env, any mounts": {
			pod:   deployJSON(),
			flags: []string{"--env=deny", "--mounts=any"},
		},
		"policy files": {
			pod:   deployJSON(),
			flags: []string{"--env-file", writeFile(t, "env.json", envFile), "--mounts-file", writeFile(t, "mounts.json", mountsFile)},
		},
		"deny mounts with the service account": {
			pod:   deployJSON(),
			flags: []string{"--env=deny", "--mounts-file", writeFile(t, "mounts.json", serviceAccountFile)},
		},
		"injected secrets mount": {
			pod:   annotatedDeployJSON(`"confidential.ai/c8s-secrets": "db=/db/password"`),
			flags: []string{"--env=deny"},
		},
		"dropped injected containers": {
			pod:   admittedPodJSON(),
			flags: []string{"--env=any"},
		},
		"empty label": {
			pod:   deployJSON(),
			flags: []string{"--env=any", "--label="},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pod := writeFile(t, "pod.json", tc.pod)
			v1, _, v1Err := runCmd(append([]string{"derive", "app", pod}, tc.flags...)...)
			v2, _, v2Err := runCmd(append([]string{"derive", "app", pod, "--schema", pkgallowlist.SchemaV2}, tc.flags...)...)
			if v1Err != nil || v2Err != nil {
				t.Fatalf("derive refused an entry: v1 %v, v2 %v", v1Err, v2Err)
			}
			if !bytes.Equal(mustCanonicalJSON(t, []byte(v2)), []byte(v2)) {
				t.Fatal("derive did not write canonical JSON")
			}
			if !bytes.Equal(canonicalV1Model(t, v1), canonicalV2Model(t, v2)) {
				t.Fatal("the v2 entry does not parse to the model of the v1 entry")
			}
		})
	}
}

func TestDeriveRefusesAnUnwritableEntryBeforeReadingThePod(t *testing.T) {
	t.Parallel()
	absentPod := filepath.Join(t.TempDir(), "absent.json")
	for name, tc := range map[string]struct {
		args []string
		want error
	}{
		"v2 label": {
			args: []string{"derive", "app", absentPod, "--env=any", "--schema", pkgallowlist.SchemaV2, "--label", unquotedInput},
			want: errV2Label,
		},
		"v2 secret path": {
			args: []string{"derive", "app", absentPod, "--env=deny", "--schema", pkgallowlist.SchemaV2, "--secret-read", "/" + unquotedInput},
			want: errV2SecretRead,
		},
		"v2 invalid entry name": {
			args: []string{"derive", "_" + unquotedInput, absentPod, "--env=any", "--schema", pkgallowlist.SchemaV2},
			want: errEntryName,
		},
		"unknown schema": {
			args: []string{"derive", "app", absentPod, "--env=any", "--schema", unquotedInput},
			want: errSchemaFlag,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			out, _, err := runCmd(tc.args...)
			if !errors.Is(err, tc.want) {
				t.Fatalf("derive gave %v, want %v", err, tc.want)
			}
			if out != "" {
				t.Fatal("derive wrote an entry it refused")
			}
			if strings.Contains(err.Error(), unquotedInput) {
				t.Fatal("the error quotes the input")
			}
		})
	}
}

func canonicalV1Model(t *testing.T, derived string) []byte {
	t.Helper()
	entries, err := parseWorkloadEntries([]byte(derived))
	if err != nil {
		t.Fatal("parse the v1 entry")
	}
	return canonicalModel(t, &pkgallowlist.Allowlist{
		Schema:    pkgallowlist.Schema,
		Workloads: entries,
	})
}

func canonicalV2Model(t *testing.T, derived string) []byte {
	t.Helper()
	parsed, err := pkgallowlist.ParseV2(documentV2(t, derived))
	if err != nil || len(parsed.Secrets) != 0 {
		t.Fatal("ParseV2 refused the document, or the entry grants a secret")
	}
	return canonicalModel(t, parsed.Allowlist)
}

func canonicalModel(t *testing.T, al *pkgallowlist.Allowlist) []byte {
	t.Helper()
	canonical, err := al.Canonical()
	if err != nil {
		t.Fatal("serialize the model")
	}
	return canonical
}
