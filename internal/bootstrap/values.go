package bootstrap

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/certutil"
)

// ecmaScriptWhitespace is the set ECMA-262 \s matches, which the schema's patterns use.
const ecmaScriptWhitespace = `\s\v\p{Z}\x{feff}`

const maxRegistryMirrors = 16 // INVARIANT: equals registrymirror.MaxMirrors.

// Patterns of bootstrap.schema.json and common.schema.json, with named host and port groups.
// Go's $ matches only at the end of the text, so the schema's newline guards hold.
var (
	addressPattern        = regexp.MustCompile(`^(?P<host>[a-z0-9.-]+):(?P<port>[1-9][0-9]{0,4})$`)
	registryPattern       = regexp.MustCompile(`^(?P<host>[a-z0-9.-]+)(?::(?P<port>[1-9][0-9]{0,4}))?$`)
	mirrorEndpointPattern = regexp.MustCompile(`^https://(?P<host>[a-z0-9.-]+):(?P<port>[1-9][0-9]{0,4})(?:/[A-Za-z0-9._-]+)*$`)
	caCertificatePattern  = regexp.MustCompile(`^-----BEGIN CERTIFICATE-----\r?\n(?:[A-Za-z0-9+/]+\r?\n)*[A-Za-z0-9+/]+={0,2}\r?\n-----END CERTIFICATE-----(?:\r?\n)?$`)
	httpsPattern          = regexp.MustCompile(`^https://(?:\[[a-fA-F0-9:.]+\]|[a-zA-Z0-9.-]+)(?::(?P<port>[0-9]{1,5}))?(?:[/?#][^` + ecmaScriptWhitespace + `\\]*)?$`)
	dnsLabelPattern       = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

// reservedRanges are the IPv4 blocks no pod or service range may reach into.
var reservedRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
}

// hasSchemaTypes reports whether every value under the document node is a
// non-empty !!str, a !!seq or a !!map, as the schema types every bootstrap value.
func hasSchemaTypes(document *yaml.Node) bool {
	return document.Kind == yaml.DocumentNode && areStringsListsOrMappings(document.Content)
}

func areStringsListsOrMappings(nodes []*yaml.Node) bool {
	return !slices.ContainsFunc(nodes, func(node *yaml.Node) bool { return !isStringListOrMapping(node) })
}

func isStringListOrMapping(node *yaml.Node) bool {
	switch node.Kind {
	case yaml.ScalarNode:
		return node.Tag == "!!str" && node.Value != ""
	case yaml.SequenceNode:
		return node.Tag == "!!seq" && areStringsListsOrMappings(node.Content)
	case yaml.MappingNode:
		return node.Tag == "!!map" && areStringsListsOrMappings(node.Content)
	}
	return false
}

func (ta TA) checkValues() error {
	return errors.Join(
		checkHAEndpoints(ta.HAEndpoints),
		checkNodeCIDRs(ta.NodeCIDRs),
		checkClusterRanges(ta.PodCIDR, ta.ServiceCIDR),
		checkInputConfigMap(ta.InputConfigMap, ta.ClusterID),
		checkOptionalKMSURL(ta.KMSURL),
	)
}

func (w Worker) checkValues() error {
	return errors.Join(
		checkAddress("ta_address", w.TAAddress),
		w.Kubernetes.checkValues(),
		checkRegistryMirrors(w.RegistryMirrors),
	)
}

func (k Kubernetes) checkValues() error {
	return errors.Join(
		checkAddress("kubernetes.api_server", k.APIServer),
		checkCACertificate(k.CACertificate),
		checkClusterRanges(k.PodCIDR, k.ServiceCIDR),
		checkClusterDNS(k.ClusterDNS, k.ServiceCIDR),
	)
}

func checkHAEndpoints(endpoints []string) error {
	if n := len(endpoints); n != 1 && n != 3 && n != 5 {
		return fmt.Errorf("ha_endpoints has %d entries; a replica set has 1, 3 or 5", n)
	}
	if hasDuplicate(endpoints) {
		return errors.New("ha_endpoints lists an endpoint twice")
	}
	for _, endpoint := range endpoints {
		if err := checkAddress("ha_endpoints", endpoint); err != nil {
			return err
		}
	}
	return nil
}

func checkNodeCIDRs(cidrs []string) error {
	if hasDuplicate(cidrs) {
		return errors.New("node_cidrs lists a CIDR twice")
	}
	return nil
}

func checkClusterRanges(podCIDR, serviceCIDR string) error {
	pod, podErr := parseClusterRange("pod_cidr", podCIDR)
	service, serviceErr := parseClusterRange("service_cidr", serviceCIDR)
	if err := errors.Join(podErr, serviceErr); err != nil {
		return err
	}
	if pod.Overlaps(service) {
		return fmt.Errorf("pod_cidr %s overlaps service_cidr %s", pod, service)
	}
	if service.Bits() > 30 {
		return fmt.Errorf("service_cidr %s must be a /30 or wider", service)
	}
	return nil
}

func parseClusterRange(field, cidr string) (netip.Prefix, error) {
	prefix, err := parseCIDR(field, cidr)
	if err != nil {
		return netip.Prefix{}, err
	}
	for _, reserved := range reservedRanges {
		if prefix.Overlaps(reserved) {
			return netip.Prefix{}, fmt.Errorf("%s %s reaches into the reserved range %s", field, prefix, reserved)
		}
	}
	return prefix, nil
}

// parseCIDR accepts a dotted IPv4 CIDR named by its network address.
func parseCIDR(field, cidr string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() {
		return netip.Prefix{}, fmt.Errorf("%s: %q is not an IPv4 CIDR named by its network address", field, cidr)
	}
	return prefix, nil
}

func checkClusterDNS(clusterDNS, serviceCIDR string) error {
	addr, addrErr := netip.ParseAddr(clusterDNS)
	service, serviceErr := netip.ParsePrefix(serviceCIDR)
	if addrErr != nil || serviceErr != nil || !addr.Is4() || !isHostAddressIn(service, addr) {
		return fmt.Errorf("kubernetes.cluster_dns %q must be a host address inside service_cidr", clusterDNS)
	}
	return nil
}

func isHostAddressIn(prefix netip.Prefix, addr netip.Addr) bool {
	isNetwork := addr == prefix.Masked().Addr()
	isBroadcast := !prefix.Contains(addr.Next())
	return prefix.Contains(addr) && !isNetwork && !isBroadcast
}

func checkCACertificate(certificate string) error {
	_, err := certutil.DecodePEMBlockStrict([]byte(certificate), "CERTIFICATE")
	if err != nil || !caCertificatePattern.MatchString(certificate) {
		return errors.New("kubernetes.ca_certificate must be one PEM CERTIFICATE block")
	}
	return nil
}

// checkInputConfigMap keeps the TA's input apart from the ConfigMaps of its chain store.
func checkInputConfigMap(name, clusterID string) error {
	chainStorePrefix := "cds-" + clusterID + "-"
	if !isDNSName(name) || strings.HasPrefix(name, chainStorePrefix) {
		return fmt.Errorf("input_configmap %q must be a ConfigMap name outside %s", name, chainStorePrefix)
	}
	return nil
}

// checkOptionalKMSURL accepts an absent kms_url, which decodes as "".
func checkOptionalKMSURL(kmsURL string) error {
	if kmsURL != "" && !isKMSURL(kmsURL) {
		return errors.New("kms_url must be an https URL with a port 1..65535 and no whitespace, query or fragment")
	}
	return nil
}

func isKMSURL(text string) bool {
	_, err := url.Parse(text)
	match := httpsPattern.FindStringSubmatch(text)
	return err == nil && match != nil && isAbsentOrValidPort(match[httpsPattern.SubexpIndex("port")]) && !strings.ContainsAny(text, "?#")
}

func checkRegistryMirrors(mirrors []RegistryMirror) error {
	registries := make([]string, 0, len(mirrors))
	for _, mirror := range mirrors {
		if !matchesHostPort(registryPattern, mirror.Registry) || !matchesHostPort(mirrorEndpointPattern, mirror.Endpoint) {
			return fmt.Errorf("registry_mirrors entry for %q needs registry <host>[:<port>] and endpoint https://<host>:<port>[/<path>]", mirror.Registry)
		}
		registries = append(registries, mirror.Registry)
	}
	if len(mirrors) > maxRegistryMirrors || hasDuplicate(registries) {
		return fmt.Errorf("registry_mirrors must name at most %d registries, each once", maxRegistryMirrors)
	}
	return nil
}

func checkAddress(field, address string) error {
	if !matchesHostPort(addressPattern, address) {
		return fmt.Errorf("%s %q must be <host>:<port>, the host a DNS name or global unicast IPv4 address", field, address)
	}
	return nil
}

// matchesHostPort reports whether pattern matches text with a valid host and,
// where the text has one, a valid port.
func matchesHostPort(pattern *regexp.Regexp, text string) bool {
	match := pattern.FindStringSubmatch(text)
	return match != nil && isHost(match[pattern.SubexpIndex("host")]) && isAbsentOrValidPort(match[pattern.SubexpIndex("port")])
}

// isHost accepts a lowercase DNS name, or a global unicast IPv4 address when
// the host ends in a number.
func isHost(host string) bool {
	if endsInNumber(host) {
		return isGlobalUnicastIPv4(host)
	}
	return isDNSName(host)
}

// endsInNumber reports whether the last label is decimal, or 0x and hex, as
// libc resolvers and WHATWG URL parsers read such a host as IPv4.
func endsInNumber(host string) bool {
	label := host[strings.LastIndex(host, ".")+1:]
	if hex, ok := strings.CutPrefix(label, "0x"); ok {
		return strings.Trim(hex, "0123456789abcdef") == ""
	}
	return strings.Trim(label, "0123456789") == ""
}

func isGlobalUnicastIPv4(text string) bool {
	addr, err := netip.ParseAddr(text)
	return err == nil && addr.Is4() && addr.IsGlobalUnicast()
}

func isDNSName(name string) bool {
	if len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if !dnsLabelPattern.MatchString(label) {
			return false
		}
	}
	return true
}

func isAbsentOrValidPort(text string) bool {
	if text == "" {
		return true
	}
	port, err := strconv.ParseUint(text, 10, 16)
	return err == nil && port >= 1 && strconv.FormatUint(port, 10) == text
}

func hasDuplicate(values []string) bool {
	sorted := slices.Sorted(slices.Values(values))
	return len(slices.Compact(sorted)) != len(values)
}
