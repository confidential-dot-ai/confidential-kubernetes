package infra

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// Copied and bumped like liveStateSHA256.
const (
	chainsSchemasSHA256           = "82a3f4c253c2d042ad9fc0fc6b2662b559c5a5a05ed4e4aceb6ac40118d75229"
	chainsSchemasInfraSchemaCases = 3
)

const (
	validRouter = `{"acme_directory_url":"https://acme.example.com/directory","acme_email":"ops@example.com",` +
		`"long_keep_alive_workloads":["gateway"],"max_request_body_bytes":1048576,"max_tunnel_connections_per_client":512,` +
		`"proxy_protocol_peers":["203.0.113.0/24"]}`
	validTA = `{"ha_endpoints":["ta-0.example.com:8443"],"input_configmap":"c8s-ta-input",` +
		`"leaf_dns_patterns":["^[a-z0-9-]+[.]example[.]com$"],"node_cidrs":["10.0.0.0/16"]}`
	validDocument = `{"cluster_id":"prod","revision":2,"router":` + validRouter + `,"schema":"c8s.infra/v1","ta":` + validTA +
		`,"ta_genesis":"` + genesis + `"}`
	genesis = "2222222222222222222222222222222222222222222222222222222222222222"
)

func testCluster(t *testing.T) Cluster {
	t.Helper()
	return Cluster{
		ID:           "prod",
		Genesis:      parseHash(t, genesis),
		ReplicaSlots: 1,
		PodCIDR:      netip.MustParsePrefix("10.42.0.0/16"),
		ServiceCIDR:  netip.MustParsePrefix("10.96.0.0/12"),
	}
}

func TestParseSchemaVectors(t *testing.T) {
	cases := readVectors[struct {
		Name     string          `json:"name"`
		Schema   string          `json:"schema"`
		Input    json.RawMessage `json:"input"`
		Expected bool            `json:"expected"`
	}](t, "chains-schemas.json", chainsSchemasSHA256)
	ran := 0
	for _, c := range cases {
		if c.Schema != "infra.schema.json" {
			continue
		}
		ran++
		if _, err := Parse(c.Input, vectorCluster(t, c.Input)); (err == nil) != c.Expected {
			t.Errorf("%s: accepted is %t, want %t", c.Name, err == nil, c.Expected)
		}
	}
	if ran != chainsSchemasInfraSchemaCases {
		t.Fatalf("ran %d infra schema cases, want %d", ran, chainsSchemasInfraSchemaCases)
	}
}

// vectorCluster is the cluster a schema vector names, with pod and service CIDRs outside its node CIDRs.
func vectorCluster(t *testing.T, input json.RawMessage) Cluster {
	t.Helper()
	var named struct {
		ClusterID string        `json:"cluster_id"`
		TAGenesis cdschain.Hash `json:"ta_genesis"`
		TA        struct {
			HAEndpoints []string `json:"ha_endpoints"`
		} `json:"ta"`
	}
	if err := json.Unmarshal(input, &named); err != nil {
		t.Fatal("schema vector does not decode")
	}
	return Cluster{
		ID:           named.ClusterID,
		Genesis:      named.TAGenesis,
		ReplicaSlots: len(named.TA.HAEndpoints),
		PodCIDR:      netip.MustParsePrefix("100.64.0.0/16"),
		ServiceCIDR:  netip.MustParsePrefix("100.65.0.0/16"),
	}
}

func TestParse(t *testing.T) {
	tests := []struct {
		name, old, new string
		ok             bool
	}{
		{"empty lists", `["gateway"]`, `[]`, true},
		{"IPv6 node CIDR", `"10.0.0.0/16"`, `"2001:db8::/32"`, true},
		{"upper-case endpoint", `"ta-0.example.com:8443"`, `"TA-0.example.com:8443"`, false},
		{"IPv6 endpoint", `"ta-0.example.com:8443"`, `"[2001:db8::1]:8443"`, false},
		{"port 65536", `"ta-0.example.com:8443"`, `"ta-0.example.com:65536"`, false},
		{"port with a leading zero", `"ta-0.example.com:8443"`, `"ta-0.example.com:08443"`, false},
		{"endpoint without a port", `"ta-0.example.com:8443"`, `"ta-0.example.com"`, false},
		{"revision 0", `"revision":2`, `"revision":0`, false},
		{"largest JSON-safe revision", `"revision":2`, `"revision":9007199254740991`, true},
		{"revision past the JSON-safe integers", `"revision":2`, `"revision":9007199254740992`, false},
		{"other schema", `"c8s.infra/v1"`, `"c8s.infra/v2"`, false},
		{"other cluster_id", `"cluster_id":"prod"`, `"cluster_id":"staging"`, false},
		{"other genesis", genesis, strings.Repeat("3", 64), false},
		{"upper-case genesis", genesis, strings.Repeat("A", 64), false},
		{"63-digit genesis", genesis, strings.Repeat("2", 63), false},
		{"65-digit genesis", genesis, strings.Repeat("2", 65), false},
		{"request body cap 0", `"max_request_body_bytes":1048576`, `"max_request_body_bytes":0`, false},
		{"tunnel cap 0", `"max_tunnel_connections_per_client":512`, `"max_tunnel_connections_per_client":0`, false},
		{"tunnel cap 65535", `"max_tunnel_connections_per_client":512`, `"max_tunnel_connections_per_client":65535`, true},
		{"tunnel cap 65536", `"max_tunnel_connections_per_client":512`, `"max_tunnel_connections_per_client":65536`, false},
		{"email without @", `"ops@example.com"`, `"ops.example.com"`, false},
		{"email with a no-break space", `"ops@example.com"`, "\"ops\u00a0x@example.com\"", false},
		{"email with an angle bracket", `"ops@example.com"`, `"ops>@example.com"`, false},
		{"quoted email", `"ops@example.com"`, `"\"ops\"@example.com"`, false},
		{"http directory", `"https://acme.example.com/directory"`, `"http://acme.example.com/directory"`, false},
		{"directory with a bad escape", `"https://acme.example.com/directory"`, `"https://acme.example.com/%zz"`, false},
		{"directory without a host", `"https://acme.example.com/directory"`, `"https://:8443/directory"`, false},
		{"directory with userinfo", `"https://acme.example.com/directory"`, `"https://ops@acme.example.com/directory"`, false},
		{"directory not as dialled", `"https://acme.example.com/directory"`, `"https://acme.example.com/dïr"`, false},
		{"64 proxy peers", `["203.0.113.0/24"]`, cidrList(64), true},
		{"65 proxy peers", `["203.0.113.0/24"]`, cidrList(65), false},
		{"upper-case proxy peer", `"203.0.113.0/24"`, `"2001:DB8::/32"`, false},
		{"uncompressed proxy peer", `"203.0.113.0/24"`, `"2001:db8:0::/48"`, false},
		{"every address a proxy peer", `"203.0.113.0/24"`, `"::/0"`, false},
		{"duplicate proxy peer", `"203.0.113.0/24"`, `"203.0.113.0/24","203.0.113.0/24"`, false},
		{"64 workloads", `["gateway"]`, workloadList(64), true},
		{"65 workloads", `["gateway"]`, workloadList(65), false},
		{"bad workload name", `["gateway"]`, `["-gateway"]`, false},
		{"duplicate workload", `["gateway"]`, `["gateway","gateway"]`, false},
		{"node CIDR with host bits", `"10.0.0.0/16"`, `"10.0.0.1/16"`, false},
		{"IPv4-mapped IPv6 node CIDR", `"10.0.0.0/16"`, `"::ffff:10.42.0.0/112"`, false},
		{"every address a node CIDR", `"10.0.0.0/16"`, `"::/0"`, false},
		{"duplicate node CIDR", `"10.0.0.0/16"`, `"10.0.0.0/16","10.0.0.0/16"`, false},
		{"node CIDR inside the pod CIDR", `"10.0.0.0/16"`, `"10.42.7.0/24"`, false},
		{"node CIDR inside the service CIDR", `"10.0.0.0/16"`, `"10.96.1.0/24"`, false},
		{"node CIDR over the pod CIDR", `"10.0.0.0/16"`, `"10.40.0.0/14"`, false},
		{"node CIDR over the service CIDR", `"10.0.0.0/16"`, `"10.64.0.0/10"`, false},
		{"empty leaf DNS pattern", `"^[a-z0-9-]+[.]example[.]com$"`, `""`, false},
		{"leaf DNS glob", `"^[a-z0-9-]+[.]example[.]com$"`, `"*.example.com"`, false},
		{"empty input_configmap", `"c8s-ta-input"`, `""`, false},
		{"input_configmap not a name", `"c8s-ta-input"`, `"../Not A Name"`, false},
		{"input_configmap reserved by the chain store", `"c8s-ta-input"`, `"cds-prod-private-head"`, false},
		{"input_configmap reserved for another cluster", `"c8s-ta-input"`, `"cds-other-x"`, true},
		{"missing field", `"input_configmap":"c8s-ta-input","leaf_dns_patterns"`, `"leaf_dns_patterns"`, false},
		{"unknown field", `"revision":2,`, `"env":[],"revision":2,`, false},
		{"unknown router field", `{"acme_directory_url"`, `{"extra":1,"acme_directory_url"`, false},
		{"container spec in ta", `"ha_endpoints"`, `"containers":[],"ha_endpoints"`, false},
		{"duplicate key", `"revision":2,`, `"revision":2,"revision":2,`, false},
		{"not canonical", `"revision":2`, `"revision": 2`, false},
		{"null proxy_protocol_peers", `["203.0.113.0/24"]`, `null`, false},
		{"null long_keep_alive_workloads", `["gateway"]`, `null`, false},
		{"null ha_endpoints", `["ta-0.example.com:8443"]`, `null`, false},
		{"null node_cidrs", `["10.0.0.0/16"]`, `null`, false},
		{"no node CIDR", `["10.0.0.0/16"]`, `[]`, false},
		{"null leaf_dns_patterns", `["^[a-z0-9-]+[.]example[.]com$"]`, `null`, false},
		{"null router", validRouter, `null`, false},
		{"null ta", validTA, `null`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !strings.Contains(validDocument, tt.old) {
				t.Fatal("edit does not apply")
			}
			_, err := Parse([]byte(strings.Replace(validDocument, tt.old, tt.new, 1)), testCluster(t))
			if (err == nil) != tt.ok {
				t.Fatalf("accepted is %t, want %t: %v", err == nil, tt.ok, err)
			}
			refuseQuotedInput(t, err, tt.old, tt.new)
		})
	}
}

// refuseQuotedInput fails if err quotes a key or value that replacing old with edit adds.
func refuseQuotedInput(t *testing.T, err error, old, edit string) {
	t.Helper()
	for _, piece := range strings.Split(edit, `"`) {
		value := strings.Trim(piece, `[]{},: `)
		if err != nil && value != "" && !strings.Contains(old, piece) && strings.Contains(err.Error(), value) {
			t.Fatal("error quotes the input")
		}
	}
}

func cidrList(n int) string {
	cidrs := make([]string, n)
	for i := range cidrs {
		cidrs[i] = fmt.Sprintf(`"198.51.%d.0/24"`, i)
	}
	return "[" + strings.Join(cidrs, ",") + "]"
}

func workloadList(n int) string {
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf(`"w%d"`, i)
	}
	return "[" + strings.Join(names, ",") + "]"
}

func TestParseReturnsTheDocument(t *testing.T) {
	d, err := Parse([]byte(validDocument), testCluster(t))
	if err != nil {
		t.Fatal(err)
	}
	if d.ClusterID != "prod" || d.TAGenesis != parseHash(t, genesis) || d.Revision != 2 {
		t.Fatal("returned cluster_id, ta_genesis or revision differs from the document")
	}
}

func TestParseSizeCap(t *testing.T) {
	const entryFieldsAndSignature = 1 << 10
	if base64.StdEncoding.EncodedLen(maxDocumentBytes+entryFieldsAndSignature) > cdschain.MaxEntryBytes {
		t.Fatal("a document at the cap does not fit a chain entry")
	}
	short := len(validDocument) - maxDocumentBytes
	padded := strings.Replace(validDocument, "/directory", "/directory"+strings.Repeat("a", -short), 1)
	if _, err := Parse([]byte(padded), testCluster(t)); err != nil {
		t.Fatalf("a document of exactly the cap: %v", err)
	}
	padded = strings.Replace(padded, "/directory", "/directorya", 1)
	if _, err := Parse([]byte(padded), testCluster(t)); err == nil {
		t.Fatal("accepted a document one byte over the cap")
	}
}

func TestParseHAEndpoints(t *testing.T) {
	tests := []struct {
		name, endpoints string
		slots           int
		ok              bool
	}{
		{"three", `"ta-0.example.com:8443","ta-1.example.com:8443","192.0.2.1:8443"`, 3, true},
		{"five", `"a:1","b:1","c:1","d:1","e:1"`, 5, true},
		{"none", ``, 0, false},
		{"two", `"a:1","b:1"`, 2, false},
		{"four", `"a:1","b:1","c:1","d:1"`, 4, false},
		{"six", `"a:1","b:1","c:1","d:1","e:1","f:1"`, 6, false},
		{"equal as dialled", `"a:1","[a]:1","b:1"`, 3, false},
		{"equal", `"a:1","a:1","b:1"`, 3, false},
		{"fewer than the replica slots", `"a:1"`, 3, false},
		{"more than the replica slots", `"a:1","b:1","c:1"`, 1, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cluster := testCluster(t)
			cluster.ReplicaSlots = tt.slots
			raw := strings.Replace(validDocument, `"ta-0.example.com:8443"`, tt.endpoints, 1)
			if _, err := Parse([]byte(raw), cluster); (err == nil) != tt.ok {
				t.Fatalf("accepted is %t, want %t: %v", err == nil, tt.ok, err)
			}
		})
	}
}

func TestParseRefusesBadCluster(t *testing.T) {
	tests := []struct {
		name string
		edit func(*Cluster)
	}{
		{"unset ID", func(c *Cluster) { c.ID = "" }},
		{"ID not a DNS label", func(c *Cluster) { c.ID = "Prod" }},
		{"unset genesis", func(c *Cluster) { c.Genesis = cdschain.Hash{} }},
		{"unset pod CIDR", func(c *Cluster) { c.PodCIDR = netip.Prefix{} }},
		{"unset service CIDR", func(c *Cluster) { c.ServiceCIDR = netip.Prefix{} }},
		{"IPv4-mapped IPv6 service CIDR", func(c *Cluster) { c.ServiceCIDR = netip.MustParsePrefix("::ffff:10.96.0.0/108") }},
		{"service CIDR with host bits", func(c *Cluster) { c.ServiceCIDR = netip.MustParsePrefix("10.96.0.1/12") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cluster := testCluster(t)
			tt.edit(&cluster)
			// The document names the edited cluster, so only the cluster check can refuse it.
			named := strings.NewReplacer(`"prod"`, `"`+cluster.ID+`"`, genesis, cluster.Genesis.String())
			if _, err := Parse([]byte(named.Replace(validDocument)), cluster); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}
