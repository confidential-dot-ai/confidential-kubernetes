package routes

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
)

// Spec vector digests at attestation-spec 0c56475593261e5c5c97decb8aa2ac47d0c2f415;
// bump by copying test-vectors/<name>.json from a newer commit, then update its SHA-256 and case count.
const (
	chainsSchemasSHA256 = "82a3f4c253c2d042ad9fc0fc6b2662b559c5a5a05ed4e4aceb6ac40118d75229"
)

const (
	validRouteV2 = `{"backend":{"port":8080,"workload":"gateway"},"host":"app.example.com","match":"prefix","path":"/"}`
	validV2      = `{"front_door":{"hostnames":["app.example.com"]},"max_age_seconds":300,"not_before":"2027-01-01T00:00:00Z","revision":1,` +
		`"routes":[` + validRouteV2 + `],"schema":"c8s.routes/v2"}`
)

// readVectors decodes a spec vector file after checking its pinned digest.
func readVectors[C any](t *testing.T, name, digest string) []C {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != digest {
		t.Fatalf("%s: digest differs from the pin", name)
	}
	var file struct {
		Cases []C `json:"cases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("%s: does not decode", name)
	}
	return file.Cases
}

func TestParseV2SchemaVectors(t *testing.T) {
	cases := readVectors[struct {
		Name     string          `json:"name"`
		Schema   string          `json:"schema"`
		Input    json.RawMessage `json:"input"`
		Expected bool            `json:"expected"`
	}](t, "chains-schemas.json", chainsSchemasSHA256)
	ran := 0
	for _, c := range cases {
		if c.Schema != "routes.schema.json" {
			continue
		}
		ran++
		if _, err := ParseV2(c.Input); (err == nil) != c.Expected {
			t.Errorf("%s: accepted is %t, want %t", c.Name, err == nil, c.Expected)
		}
	}
	if ran != 8 {
		t.Fatalf("ran %d routes schema cases, want 8", ran)
	}
}

func TestParseV2(t *testing.T) {
	tests := []struct {
		name, old, new string
		ok             bool
	}{
		{"valid", "", "", true},
		{"empty patterns", `"revision"`, `"patterns":[],"revision"`, true},
		{"port 1", `"port":8080`, `"port":1`, true},
		{"port 65535", `"port":8080`, `"port":65535`, true},
		{"shortest max age", `"max_age_seconds":300`, `"max_age_seconds":1`, true},
		{"longest max age", `"max_age_seconds":300`, `"max_age_seconds":2147483647`, true},
		{"port 0", `"port":8080`, `"port":0`, false},
		{"port 65536", `"port":8080`, `"port":65536`, false},
		{"svc route host", `"host":"app.example.com"`, `"host":"app.ns.svc"`, false},
		{"internal route host", `"host":"app.example.com"`, `"host":"app.corp.internal"`, false},
		{"local route host", `"host":"app.example.com"`, `"host":"app.cluster.local"`, false},
		{"localhost route host", `"host":"app.example.com"`, `"host":"app.localhost"`, false},
		{"upper-case route host", `"host":"app.example.com"`, `"host":"App.example.com"`, false},
		{"ip route host", `"host":"app.example.com"`, `"host":"10.0.0.1"`, false},
		{"single-label route host", `"host":"app.example.com"`, `"host":"gateway"`, false},
		{"route host over 253 octets", `"host":"app.example.com"`, `"host":"` + strings.Repeat("a.", 126) + `com"`, false},
		{"svc front door", `["app.example.com"]`, `["app.example.svc"]`, false},
		{"duplicate front door", `["app.example.com"]`, `["app.example.com","app.example.com"]`, false},
		{"null front door", `["app.example.com"]`, `null`, false},
		{"svc workload", `"workload":"gateway"`, `"workload":"gateway.ns.svc"`, false},
		{"ip workload", `"workload":"gateway"`, `"workload":"10.0.0.1"`, false},
		{"workload with a leading dash", `"workload":"gateway"`, `"workload":"-gw"`, false},
		{"workload with a slash", `"workload":"gateway"`, `"workload":"gate/way"`, false},
		{"63-byte workload", `"workload":"gateway"`, `"workload":"` + strings.Repeat("w", 63) + `"`, true},
		{"64-byte workload", `"workload":"gateway"`, `"workload":"` + strings.Repeat("w", 64) + `"`, false},
		{"address backend", `"port":8080,`, `"address":"10.0.0.1:8080","port":8080,`, false},
		{"nonempty patterns", `"revision"`, `"patterns":[{}],"revision"`, false},
		{"null patterns", `"revision"`, `"patterns":null,"revision"`, false},
		{"null routes", `"routes":[` + validRouteV2 + `]`, `"routes":null`, false},
		{"revision 0", `"revision":1`, `"revision":0`, false},
		{"revision above 2^53-1", `"revision":1`, `"revision":9007199254740992`, false},
		{"max age 0", `"max_age_seconds":300`, `"max_age_seconds":0`, false},
		{"max age above 2^31-1", `"max_age_seconds":300`, `"max_age_seconds":2147483648`, false},
		{"v1 schema", `"c8s.routes/v2"`, `"c8s.routes/v1"`, false},
		{"relative path", `"path":"/"`, `"path":"api"`, false},
		{"dot-dot path", `"path":"/"`, `"path":"/a/../b"`, false},
		{"dot path", `"path":"/"`, `"path":"/x/."`, false},
		{"empty segment path", `"path":"/"`, `"path":"/a//b"`, false},
		{"lower-case escape path", `"path":"/"`, `"path":"/a%3f"`, false},
		{"escaped unreserved path", `"path":"/"`, `"path":"/a%41"`, false},
		{"upper-case escape path", `"path":"/"`, `"path":"/a%3F"`, true},
		{"trailing slash path", `"path":"/"`, `"path":"/a/"`, true},
		{"escaped UTF-8 path", `"path":"/"`, `"path":"/caf%C3%A9"`, true},
		{"unknown match", `"match":"prefix"`, `"match":"regex"`, false},
		{"bad timestamp", `2027-01-01T00:00:00Z`, `2027-01-01 00:00:00Z`, false},
		{
			"nine fraction digits",
			`2027-01-01T00:00:00Z`,
			`2027-01-01T00:00:00.123456789Z`,
			true,
		},
		{
			"ten fraction digits",
			`2027-01-01T00:00:00Z`,
			`2027-01-01T00:00:00.1234567890Z`,
			false,
		},
		{"duplicate triple", `"path":"/"}]`, `"path":"/"},` + strings.Replace(validRouteV2, "8080", "9090", 1) + `]`, false},
		{"same host and path, other match", `"path":"/"}]`, `"path":"/"},` + strings.Replace(validRouteV2, "prefix", "exact", 1) + `]`, true},
		{"route path that normalizes to another", `"match":"prefix","path":"/"}]`,
			`"match":"exact","path":"/admin"},` + strings.Replace(validRouteV2, `"prefix","path":"/"`, `"exact","path":"/x/../admin"`, 1) + `]`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !strings.Contains(validV2, tt.old) {
				t.Fatal("edit does not apply")
			}
			_, err := ParseV2([]byte(strings.Replace(validV2, tt.old, tt.new, 1)))
			if (err == nil) != tt.ok {
				t.Fatalf("accepted is %t, want %t: %v", err == nil, tt.ok, err)
			}
		})
	}
}

func TestParseV2RefusalKinds(t *testing.T) {
	without := func(member string) string { return strings.Replace(validV2, member, "", 1) }
	tests := []struct {
		name, doc string
		want      error
	}{
		{"not canonical", strings.Replace(validV2, `"revision":1,`, `"revision": 1,`, 1), jcs.ErrNotCanonical},
		{"case-folded key", strings.Replace(validV2, `"port":8080,"workload"`, `"Port":8080,"workload"`, 1), jcs.ErrNotExact},
		{"empty route objects", strings.Replace(validV2, validRouteV2, strings.Repeat("{},", 999)+"{}", 1), jcs.ErrNotExact},
		{"no front door", without(`"front_door":{"hostnames":["app.example.com"]},`), jcs.ErrNotExact},
		{"no routes", without(`"routes":[` + validRouteV2 + `],`), jcs.ErrNotExact},
		{"no backend", without(`"backend":{"port":8080,"workload":"gateway"},`), jcs.ErrNotExact},
		{"unknown member", strings.Replace(validV2, `{"front_door"`, `{"extra":1,"front_door"`, 1), jcs.ErrNotExact},
	}
	for _, tt := range tests {
		if _, err := ParseV2([]byte(tt.doc)); !errors.Is(err, tt.want) {
			t.Errorf("%s: ParseV2 = %v, want %v", tt.name, err, tt.want)
		}
	}
}

func TestParseV2SizeLimit(t *testing.T) {
	sized := func(n int) []byte {
		pad := strings.Repeat("a", n-len(validV2))
		return []byte(strings.Replace(validV2, `"path":"/"`, `"path":"/`+pad+`"`, 1))
	}
	if _, err := ParseV2(sized(maxDocumentV2Bytes)); err != nil {
		t.Fatalf("refused a document at the size limit: %v", err)
	}
	if _, err := ParseV2(sized(maxDocumentV2Bytes + 1)); !errors.Is(err, jcs.ErrTooLarge) {
		t.Fatalf("ParseV2 over the size limit = %v, want ErrTooLarge", err)
	}
}

func TestDocumentV2Valid(t *testing.T) {
	d, err := ParseV2([]byte(validV2))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	end := start.Add(300 * time.Second)
	for at, want := range map[time.Time]bool{
		start.Add(-time.Nanosecond): false,
		start:                       true,
		end:                         true,
		end.Add(time.Nanosecond):    false,
	} {
		if d.Valid(at) != want {
			t.Errorf("Valid(%s) = %t, want %t", at, !want, want)
		}
	}
}
