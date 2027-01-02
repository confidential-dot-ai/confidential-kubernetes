package infra

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/routersettings"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/taidentity"
)

const schemaID = "c8s.infra/v1"

// maxDocumentBytes leaves room in a cdschain.MaxEntryBytes entry for the private entry fields, base64 and signature.
const maxDocumentBytes = 1 << 20

// ecmaSpace is ECMAScript's \s: Go's \s plus \v, the Unicode Z categories and U+FEFF.
const ecmaSpace = `\s\v\p{Z}\x{feff}`

// Patterns of schemas/infra.schema.json and schemas/common.schema.json in github.com/confidential-dot-ai/attestation-spec.
var (
	emailPattern    = regexp.MustCompile(`^[^@` + ecmaSpace + `]+@[^@` + ecmaSpace + `]+$`)
	httpsPattern    = regexp.MustCompile(`^https://(?:\[[a-fA-F0-9:.]+\]|[a-zA-Z0-9.-]+)(?::[0-9]{1,5})?(?:[/?#][^\\` + ecmaSpace + `]*)?$`)
	endpointPattern = regexp.MustCompile(`^(?:[a-zA-Z0-9.-]+|\[[a-fA-F0-9:.]+\]):[1-9][0-9]{0,4}$`)
)

// Document is a c8s.infra/v1 document that Parse accepted.
type Document struct {
	Schema    string        `json:"schema"`
	ClusterID string        `json:"cluster_id"`
	TAGenesis cdschain.Hash `json:"ta_genesis"`
	Revision  uint64        `json:"revision"`
	Router    Router        `json:"router"`
	TA        TA            `json:"ta"`
}

// Router holds the settings every worker's router applies.
type Router struct {
	ProxyProtocolPeers            []string `json:"proxy_protocol_peers"`
	MaxRequestBodyBytes           uint64   `json:"max_request_body_bytes"`
	MaxTunnelConnectionsPerClient uint64   `json:"max_tunnel_connections_per_client"`
	LongKeepAliveWorkloads        []string `json:"long_keep_alive_workloads"`
	ACMEEmail                     string   `json:"acme_email"`
	ACMEDirectoryURL              string   `json:"acme_directory_url"`
}

// TA holds the settings of the Trust Authority replicas.
type TA struct {
	HAEndpoints []string `json:"ha_endpoints"`
	NodeCIDRs   []string `json:"node_cidrs"`
	// LeafDNSPatterns are regular expressions a leaf certificate's DNS SANs may match.
	LeafDNSPatterns []string `json:"leaf_dns_patterns"`
	InputConfigMap  string   `json:"input_configmap"`
}

// Cluster is what a document must fit: the chain that carried it and the cluster's own CIDRs.
type Cluster struct {
	ID           string
	Genesis      cdschain.Hash
	ReplicaSlots int
	PodCIDR      netip.Prefix
	ServiceCIDR  netip.Prefix
}

// Parse decodes raw as exact canonical JSON and returns it if it is a valid document for cluster.
// Errors quote no value.
func Parse(raw []byte, cluster Cluster) (*Document, error) {
	var d Document
	if err := jcs.UnmarshalExact(raw, maxDocumentBytes, &d); err != nil {
		return nil, fmt.Errorf("infra: %w", err)
	}
	if err := d.validate(cluster); err != nil {
		return nil, fmt.Errorf("infra: %w", err)
	}
	return &d, nil
}

func (d *Document) validate(cluster Cluster) error {
	switch {
	case len(validation.IsDNS1123Label(cluster.ID)) != 0 || cluster.Genesis == (cdschain.Hash{}):
		return errors.New("cluster: ID is not a DNS label or genesis is unset")
	case d.Schema != schemaID:
		return fmt.Errorf("schema: want %q", schemaID)
	case d.ClusterID != cluster.ID:
		return errors.New("cluster_id: not this cluster")
	case d.TAGenesis != cluster.Genesis:
		return errors.New("ta_genesis: not this chain's genesis")
	case d.Revision < 1:
		return errors.New("revision: must be at least 1")
	}
	if err := d.Router.validate(); err != nil {
		return err
	}
	return d.TA.validate(cluster)
}

func (r Router) validate() error {
	switch {
	case r.ProxyProtocolPeers == nil:
		return errors.New("router.proxy_protocol_peers: must be a list")
	case r.LongKeepAliveWorkloads == nil:
		return errors.New("router.long_keep_alive_workloads: must be a list")
	case r.MaxRequestBodyBytes < 1:
		return errors.New("router.max_request_body_bytes: must be at least 1")
	case !isTunnelConnectionLimit(r.MaxTunnelConnectionsPerClient):
		return fmt.Errorf("router.max_tunnel_connections_per_client: must be 1 to %d", routersettings.MaxTunnelConnectionsPerClient)
	case !isACMEEmail(r.ACMEEmail):
		return errors.New("router.acme_email: not a bare email address")
	case !isACMEDirectory(r.ACMEDirectoryURL):
		return errors.New("router.acme_directory_url: not an https URL written as it is dialled")
	}
	if _, err := routersettings.ParseProxyProtocolPeers(r.ProxyProtocolPeers); err != nil {
		return errors.New("router.proxy_protocol_peers: refused by the router's peer rule")
	}
	if routersettings.ValidateLongKeepAliveWorkloads(r.LongKeepAliveWorkloads) != nil {
		return errors.New("router.long_keep_alive_workloads: refused by the router's workload rule")
	}
	return nil
}

func (t TA) validate(cluster Cluster) error {
	switch {
	case t.HAEndpoints == nil:
		return errors.New("ta.ha_endpoints: must be a list")
	case len(t.NodeCIDRs) == 0:
		return errors.New("ta.node_cidrs: must name at least one subnet")
	case t.LeafDNSPatterns == nil:
		return errors.New("ta.leaf_dns_patterns: must be a list")
	case !isInputConfigMap(t.InputConfigMap, cluster.ID):
		return errors.New("ta.input_configmap: not a ConfigMap name outside the chain store's reserved names")
	}
	if err := validateHAEndpoints(t.HAEndpoints, cluster.ReplicaSlots); err != nil {
		return fmt.Errorf("ta.ha_endpoints: %w", err)
	}
	if err := validateNodeCIDRs(t.NodeCIDRs, cluster); err != nil {
		return fmt.Errorf("ta.node_cidrs: %w", err)
	}
	if err := validateLeafDNSPatterns(t.LeafDNSPatterns); err != nil {
		return fmt.Errorf("ta.leaf_dns_patterns: %w", err)
	}
	return nil
}

func isTunnelConnectionLimit(limit uint64) bool {
	return limit >= 1 && limit <= routersettings.MaxTunnelConnectionsPerClient
}

func isACMEEmail(email string) bool {
	return emailPattern.MatchString(email) && routersettings.BareEmail(email)
}

func isACMEDirectory(url string) bool {
	return httpsPattern.MatchString(url) && routersettings.ValidateACMEDirectory(url) == nil
}

func isInputConfigMap(name, clusterID string) bool {
	return len(validation.IsDNS1123Subdomain(name)) == 0 && !strings.HasPrefix(name, "cds-"+clusterID+"-")
}

func validateHAEndpoints(endpoints []string, replicaSlots int) error {
	for i, endpoint := range endpoints {
		if !endpointPattern.MatchString(endpoint) {
			return fmt.Errorf("[%d]: not the schema's host and port", i)
		}
	}
	if taidentity.ValidateEndpoints(endpoints) != nil {
		return errors.New("not 1, 3 or 5 distinct endpoints a node can dial")
	}
	if len(endpoints) != replicaSlots {
		return errors.New("not one endpoint per genesis replica slot")
	}
	return nil
}

func validateNodeCIDRs(cidrs []string, cluster Cluster) error {
	if !isNetworkPrefix(cluster.PodCIDR) || !isNetworkPrefix(cluster.ServiceCIDR) {
		return errors.New("the cluster's pod and service CIDRs must be network prefixes")
	}
	seen := make(map[netip.Prefix]bool, len(cidrs))
	for i, cidr := range cidrs {
		node, err := netip.ParsePrefix(cidr)
		switch {
		case err != nil || !isNetworkPrefix(node):
			return fmt.Errorf("[%d]: not a network prefix", i)
		case seen[node]:
			return fmt.Errorf("[%d]: duplicate", i)
		case node.Overlaps(cluster.PodCIDR):
			return fmt.Errorf("[%d]: overlaps the pod CIDR", i)
		case node.Overlaps(cluster.ServiceCIDR):
			return fmt.Errorf("[%d]: overlaps the service CIDR", i)
		}
		seen[node] = true
	}
	return nil
}

// isNetworkPrefix accepts a prefix without host bits that is not zero-length or IPv4-mapped IPv6.
func isNetworkPrefix(prefix netip.Prefix) bool {
	return prefix.IsValid() && prefix.Bits() > 0 && !prefix.Addr().Is4In6() && prefix == prefix.Masked()
}

func validateLeafDNSPatterns(patterns []string) error {
	for i, pattern := range patterns {
		if _, err := regexp.Compile(pattern); pattern == "" || err != nil {
			return fmt.Errorf("[%d]: not a non-empty regular expression", i)
		}
	}
	return nil
}
