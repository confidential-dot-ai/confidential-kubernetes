package bootstrap

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

type schemaCase struct {
	Name     string          `json:"name"`
	Schema   string          `json:"schema"`
	Input    json.RawMessage `json:"input"`
	Expected bool            `json:"expected"`
}

// Each JSON input is verified as YAML for the role it names, and refused under a bad signature.
func TestVerifyMatchesSchemaVectors(t *testing.T) {
	key := newOperatorKey(t)
	cases := readBootstrapSchemaCases(t)
	if len(cases) != 9 {
		t.Fatalf("testdata/boot-schemas.json has %d bootstrap cases, want 9", len(cases))
	}
	for _, sc := range cases {
		t.Run(sc.Name, func(t *testing.T) {
			var header struct {
				Role string `json:"role"`
			}
			if err := json.Unmarshal(sc.Input, &header); err != nil {
				t.Fatal(err)
			}
			sig := signBootstrap(t, key, testClusterID, header.Role, string(sc.Input))
			_, err := verifyAs(t, header.Role, testClusterID, sc.Input, sig, key)
			if accepted := err == nil; accepted != sc.Expected || errors.Is(err, ErrSignature) {
				t.Errorf("err = %v, want accepted = %v", err, sc.Expected)
			}
			badSignature := signBootstrap(t, key, testClusterID, header.Role, "changed")
			if _, err := verifyAs(t, header.Role, testClusterID, sc.Input, badSignature, key); !errors.Is(err, ErrSignature) {
				t.Errorf("bad signature: err = %v, want ErrSignature", err)
			}
		})
	}
}

func TestVerifyRefusesValueFormats(t *testing.T) {
	ta := func(from, to string) string { return replaceOnce(t, testTA, from, to) }
	worker := func(from, to string) string { return replaceOnce(t, testWorker, from, to) }
	label63 := strings.Repeat("a", 63) + "."
	assertDocumentsRefused(t, map[string]string{
		"TA two endpoints":              ta(`["r0.example:8443"]`, `["r0.example:8443", "r1.example:8443"]`),
		"TA six endpoints":              ta(`["r0.example:8443"]`, `["a.example:1", "b.example:1", "c.example:1", "d.example:1", "e.example:1", "f.example:1"]`),
		"TA repeated endpoint":          ta(`["r0.example:8443"]`, `["r0.example:8443", "r1.example:8443", "r0.example:8443"]`),
		"TA endpoint without port":      ta(`"r0.example:8443"`, `"r0.example"`),
		"TA endpoint port 65536":        ta(`:8443"`, `:65536"`),
		"TA endpoint upper-case host":   ta(`"r0.example`, `"R0.example`),
		"TA endpoint empty label":       ta(`"r0.example`, `"r0..example`),
		"TA endpoint hyphen label":      ta(`"r0.example`, `"-r0.example`),
		"TA endpoint numeric non-IPv4":  ta(`"r0.example`, `"192.0.2.256`),
		"TA endpoint leading zero IPv4": ta(`"r0.example`, `"010.0.2.1`),
		"TA endpoint loopback":          ta(`"r0.example`, `"127.0.0.1`),
		"TA endpoint link-local":        ta(`"r0.example`, `"169.254.1.1`),
		"TA endpoint hex host":          ta(`"r0.example`, `"0x7f000001`),
		"TA endpoint trailing hyphen":   ta(`"r0.example`, `"r0-.example`),
		"TA endpoint 64-byte label":     ta(`"r0.example`, `"a`+label63+`example`),
		"TA endpoint 254-byte host":     ta(`"r0.example`, `"`+strings.Repeat(label63, 3)+strings.Repeat("a", 62)),
		"worker api_server hex label":   worker("api.example:443", "api.0x7f:443"),
		"TA repeated node CIDR":         ta(`["192.0.2.0/24"]`, `["192.0.2.0/24", "192.0.2.0/24"]`),
		"TA node CIDR host bits":        ta(`"192.0.2.0/24"`, `"192.0.2.1/24"`),
		"TA pod CIDR host bits":         ta("pod_cidr: 198.51.100.0/24", "pod_cidr: 198.51.100.1/24"),
		"TA pod CIDR reserved":          ta("pod_cidr: 198.51.100.0/24", "pod_cidr: 169.254.0.0/16"),
		"TA pod CIDR this network":      ta("pod_cidr: 198.51.100.0/24", "pod_cidr: 0.0.0.0/8"),
		"TA pod CIDR loopback":          ta("pod_cidr: 198.51.100.0/24", "pod_cidr: 127.1.0.0/16"),
		"TA service CIDR holds 127/8":   ta("service_cidr: 203.0.113.0/24", "service_cidr: 64.0.0.0/2"),
		"TA pod overlaps service":       ta("pod_cidr: 198.51.100.0/24", "pod_cidr: 203.0.113.0/25"),
		"TA input_configmap upper case": ta("input_configmap: demo", "input_configmap: Demo"),
		"TA input_configmap chain name": ta("input_configmap: demo", "input_configmap: cds-demo-head"),
		"TA input_configmap integer":    ta("input_configmap: demo", "input_configmap: 7"),
		"TA kms_url http":               testTA + "kms_url: http://kms.example/\n",
		"TA kms_url query":              testTA + "kms_url: https://kms.example/k?v=1\n",
		"TA kms_url port 0":             testTA + "kms_url: https://kms.example:0/\n",
		"TA kms_url port 0443":          testTA + "kms_url: https://kms.example:0443/\n",
		"TA kms_url bad escape":         testTA + "kms_url: https://kms.example/v1/%zz\n",
		"TA kms_url empty":              testTA + "kms_url: \"\"\n",
		"TA kms_url null":               testTA + "kms_url: null\n",
		"TA kms_url no-break space":     testTA + `kms_url: "https://kms.example/a\u00a0b"` + "\n",
		"TA kms_url line separator":     testTA + `kms_url: "https://kms.example/a\u2028b"` + "\n",
		"TA kms_url byte order mark":    testTA + `kms_url: "https://kms.example/a\ufeffb"` + "\n",
		"TA service CIDR /31":           ta("service_cidr: 203.0.113.0/24", "service_cidr: 203.0.113.0/31"),
		"TA tagged list":                ta(`node_cidrs: ["192.0.2.0/24"]`, `node_cidrs: !cidrs ["192.0.2.0/24"]`),
		"TA tagged list entry":          ta(`["r0.example:8443"]`, `[!ep "r0.example:8443"]`),
		"worker tagged mapping":         worker("kubernetes:\n", "kubernetes: !k8s\n"),
		"worker CA bad base64":          worker(`\nAQID\n`, `\nA\n`),
		"worker ta_address scheme":      worker("ta_address: ta.example:8443", "ta_address: https://ta.example:8443"),
		"worker api_server port 99999":  worker("api.example:443", "api.example:99999"),
		"worker CA other block":         worker("BEGIN CERTIFICATE", "BEGIN PUBLIC KEY"),
		"worker CA blank line":          worker(`\nAQID\n`, `\n\nAQID\n`),
		"worker cluster_dns outside":    worker("cluster_dns: 203.0.113.10", "cluster_dns: 198.51.100.10"),
		"worker cluster_dns network":    worker("cluster_dns: 203.0.113.10", "cluster_dns: 203.0.113.0"),
		"worker cluster_dns broadcast":  worker("cluster_dns: 203.0.113.10", "cluster_dns: 203.0.113.255"),
		"worker cluster_dns v4-mapped":  worker("cluster_dns: 203.0.113.10", `cluster_dns: "::ffff:203.0.113.10"`),
		"worker pod CIDR reserved":      worker("pod_cidr: 198.51.100.0/24", "pod_cidr: 224.0.0.0/24"),
		"worker mirror http":            worker("https://mirror.example", "http://mirror.example"),
		"worker mirror no port":         worker("https://mirror.example:5000", "https://mirror.example"),
		"worker mirror query":           worker("mirror.example:5000", "mirror.example:5000/v2?x=1"),
		"worker mirror upper-case":      worker("registry: docker.io", "registry: Docker.io"),
		"worker mirror port 70000":      worker("registry: docker.io", "registry: docker.io:70000"),
		"worker mirror endpoint 70000":  worker("mirror.example:5000", "mirror.example:70000"),
		"worker repeated registry":      worker(":5000\n", ":5000\n  - registry: docker.io\n    endpoint: https://other.example:5000\n"),
		"worker registry_mirrors null":  worker("registry_mirrors:\n  - registry: docker.io\n    endpoint: https://mirror.example:5000\n", "registry_mirrors: null\n"),
		"worker 17 mirrors":             testWorker + mirrorEntries(16),
	})
}

func TestVerifyAcceptsValueFormats(t *testing.T) {
	key := newOperatorKey(t)
	ta := func(from, to string) string { return replaceOnce(t, testTA, from, to) }
	worker := func(from, to string) string { return replaceOnce(t, testWorker, from, to) }
	label63 := strings.Repeat("a", 63) + "."
	for name, raw := range map[string]string{
		"TA 253-byte host":     ta(`"r0.example`, `"`+strings.Repeat(label63, 3)+strings.Repeat("a", 61)),
		"TA other chain store": ta("input_configmap: demo", "input_configmap: cds-other-x"),
		"TA longer cluster ID": ta("input_configmap: demo", "input_configmap: cds-demox-a"),
		"TA three endpoints":   ta(`["r0.example:8443"]`, `["r0.example:8443", "r1.example:8443", "r2.example:8443"]`),
		"TA five endpoints":    ta(`["r0.example:8443"]`, `["a.example:1", "b.example:2", "c.example:3", "d.example:4", "e.example:65535"]`),
		"TA IPv4 endpoint":     ta(`"r0.example:8443"`, `"10.0.0.5:8443"`),
		"TA kms_url with path": testTA + "kms_url: https://kms.example:8443/v1/keys\n",
		"worker registry port": worker("registry: docker.io", "registry: registry.example:5000"),
		"worker mirror path":   worker("mirror.example:5000", "mirror.example:5000/v2/docker.io"),
		"worker CRLF CA":       worker(`-----\nAQID\n-----`, `-----\r\nAQID\r\n-----`),
		"TA service CIDR /30":  ta("service_cidr: 203.0.113.0/24", "service_cidr: 203.0.113.0/30"),
		"worker no mirrors":    worker("registry_mirrors:\n  - registry: docker.io\n    endpoint: https://mirror.example:5000\n", "registry_mirrors: []\n"),
		"worker 16 mirrors":    testWorker + mirrorEntries(15),
	} {
		t.Run(name, func(t *testing.T) {
			role := roleOf(name)
			sig := signBootstrap(t, key, testClusterID, role, raw)
			if decodedClusterID, err := verifyAs(t, role, testClusterID, []byte(raw), sig, key); err != nil || decodedClusterID != testClusterID {
				t.Errorf("decoded cluster_id = %q, err = %v; want %q, nil", decodedClusterID, err, testClusterID)
			}
		})
	}
}

func TestVerifyRefusalDoesNotQuoteKMSURL(t *testing.T) {
	key := newOperatorKey(t)
	raw := testTA + "kms_url: https://operator:hunter2@kms.example/\n"
	_, err := verifyAs(t, roleTA, testClusterID, []byte(raw), signBootstrap(t, key, testClusterID, roleTA, raw), key)
	if err == nil || !strings.Contains(err.Error(), "kms_url") || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("err = %v, want a kms_url refusal that does not quote the URL", err)
	}
}

func readBootstrapSchemaCases(t *testing.T) []schemaCase {
	t.Helper()
	var vectors struct {
		Cases []schemaCase `json:"cases"`
	}
	readPinnedVectors(t, "boot-schemas.json", schemaVectorsSHA256, &vectors)
	var cases []schemaCase
	for _, sc := range vectors.Cases {
		if sc.Schema == "bootstrap.schema.json" {
			cases = append(cases, sc)
		}
	}
	return cases
}

func replaceOnce(t *testing.T, doc, from, to string) string {
	t.Helper()
	if strings.Count(doc, from) != 1 {
		t.Fatalf("%q does not occur exactly once", from)
	}
	return strings.Replace(doc, from, to, 1)
}

// mirrorEntries returns n registry_mirrors entries with distinct registries.
func mirrorEntries(n int) (entries string) {
	for i := range n {
		entries += "  - registry: " + strings.Repeat("r", i+1) + "\n    endpoint: https://mirror.example:5000\n"
	}
	return entries
}
