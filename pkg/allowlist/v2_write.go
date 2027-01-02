package allowlist

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
)

// entryCheckName is the workload name an entry is checked under: ParseV2's entry checks take a named workload.
const entryCheckName = "entry"

var (
	errEntryNotV2Member = errors.New("allowlist v2: v2 cannot write a label, a secrets path policy, a role, a node-service or static-pod mark, an exec, service links or a node mount rule")
	errEntryDiffers     = errors.New("allowlist v2: the written entry does not read back as the workload and its grants")
)

// CanonicalV2 returns the RFC 8785 bytes of a c8s.allowlist/v2 document once ParseV2 accepts them.
// It keeps each member the author wrote, an explicit deny policy included.
func CanonicalV2(raw []byte) ([]byte, error) {
	if len(raw) > MaxV2Bytes {
		return nil, fmt.Errorf("allowlist v2: %w", jcs.ErrTooLarge)
	}
	canonical, err := jcs.Canonicalize(raw)
	if err != nil {
		return nil, fmt.Errorf("allowlist v2: %w", err)
	}
	if _, err := ParseV2(canonical); err != nil {
		return nil, err
	}
	return canonical, nil
}

// EntryV2 returns the canonical workloads member for w and its secret grant names, in their order.
// A member whose policy is deny, the value v2 gives an omitted member, is omitted.
// INVARIANT: ParseV2's entry checks read the returned bytes back as the normalized w with the same grant names.
// An entry over MaxV2Bytes is refused, as no document can hold it; other document checks belong to CanonicalV2.
func EntryV2(w Workload, grants []string) ([]byte, error) {
	if err := refuseMembersV2DoesNotCarry(w); err != nil {
		return nil, err
	}
	model, err := normalizedCopy(w)
	if err != nil {
		return nil, err
	}
	entry, err := jcs.MarshalWithin(v2WorkloadOf(model, grants), MaxV2Bytes)
	if err != nil {
		return nil, fmt.Errorf("allowlist v2: %w", err)
	}
	if err := requireEntryReadsBack(entry, model, grants); err != nil {
		return nil, err
	}
	return entry, nil
}

// refuseMembersV2DoesNotCarry refuses members v2 has no field for. samePolicy cannot see the json:"-" ones.
func refuseMembersV2DoesNotCarry(w Workload) error {
	if w.Label != "" || w.Secrets != nil || w.NodeService || w.StaticPod || slices.ContainsFunc(w.containers(), containerHoldsMemberV2DoesNotCarry) {
		return errEntryNotV2Member
	}
	return nil
}

func containerHoldsMemberV2DoesNotCarry(c Container) bool {
	return c.Role != noRole || len(c.Execs) > 0 || c.Env.ServiceLinks || slices.ContainsFunc(c.Mounts.Rules, func(r MountRule) bool { return r.Node })
}

// normalizedCopy runs ParseV2's model normalization on w, after cloning every list it sorts in place.
func normalizedCopy(w Workload) (Workload, error) {
	w.InitContainers = copyContainers(w.InitContainers)
	w.Containers = copyContainers(w.Containers)
	w.HostPorts = slices.Clone(w.HostPorts)
	w.Egress = slices.Clone(w.Egress)
	a := &Allowlist{
		Schema: Schema,
		Workloads: map[string]Workload{
			entryCheckName: w,
		},
	}
	if err := checkAsAuthoredV1(a); err != nil {
		return Workload{}, err
	}
	return a.Workloads[entryCheckName], nil
}

// copyContainers clones the container lists normalization sorts: capabilities and mount rules.
// A nil list becomes empty, as ParseV2 gives it.
func copyContainers(cs []Container) []Container {
	copied := make([]Container, 0, len(cs))
	for _, c := range cs {
		c.Capabilities = slices.Clone(c.Capabilities)
		c.Mounts.Rules = slices.Clone(c.Mounts.Rules)
		copied = append(copied, c)
	}
	return copied
}

// requireEntryReadsBack parses entry through ParseV2's entry checks and requires the model and grants it was written from.
func requireEntryReadsBack(entry []byte, model Workload, grants []string) error {
	var written v2Workload
	if err := jcs.UnmarshalExact(entry, MaxV2Bytes, &written); err != nil {
		return err
	}
	doc := v2Document{
		Schema: SchemaV2,
		Workloads: map[string]v2Workload{
			entryCheckName: written,
		},
	}
	if err := doc.checkSchemaAndWorkloads(); err != nil {
		return err
	}
	parsed, err := doc.model()
	if err != nil {
		return err
	}
	if !samePolicy(parsed.Workloads[entryCheckName], model) || !slices.Equal(written.Secrets, grants) {
		return errEntryDiffers
	}
	return nil
}

// samePolicy compares the json form of two models; a marshal error counts as a difference.
func samePolicy(a, b Workload) bool {
	aJSON, aErr := json.Marshal(a)
	bJSON, bErr := json.Marshal(b)
	return aErr == nil && bErr == nil && string(aJSON) == string(bJSON)
}

func v2WorkloadOf(w Workload, grants []string) v2Workload {
	return v2Workload{
		InitContainers: v2ContainersOf(w.InitContainers),
		Containers:     v2ContainersOf(w.Containers),
		Secrets:        grantsOrOmit(grants),
		HostPorts:      v2HostPortsOf(w.HostPorts),
		Egress:         w.Egress,
	}
}

// grantsOrOmit omits an empty grant list, so nil and [] give the same bytes.
func grantsOrOmit(grants []string) []string {
	if len(grants) == 0 {
		return nil
	}
	return grants
}

func v2ContainersOf(cs []Container) []v2Container {
	written := make([]v2Container, 0, len(cs))
	for _, c := range cs {
		written = append(written, v2ContainerOf(c))
	}
	return written
}

func v2ContainerOf(c Container) v2Container {
	return v2Container{
		Digest:       c.Digest,
		Image:        c.Image,
		Command:      argvOrOmit(c.Command),
		Args:         argvOrOmit(c.Args),
		Env:          envOrOmit(c.Env),
		Mounts:       mountsOrOmit(c.Mounts),
		Capabilities: c.Capabilities,
	}
}

func argvOrOmit(p ArgvPolicy) *ArgvPolicy {
	if p.Policy == PolicyDeny {
		return nil
	}
	return &p
}

func envOrOmit(p EnvPolicy) *v2Env {
	if p.Policy == PolicyDeny {
		return nil
	}
	return &v2Env{
		Policy:    p.Policy,
		Values:    p.Values,
		Variables: p.Variables,
	}
}

// mountsOrOmit writes a deny policy that grants the service account: only the mounts member carries service_account.
func mountsOrOmit(p MountPolicy) *v2Mounts {
	if p.Policy == PolicyDeny && !p.ServiceAccount {
		return nil
	}
	return &v2Mounts{
		Policy:         p.Policy,
		ServiceAccount: trueOrOmit(p.ServiceAccount),
		Rules:          v2MountRulesOf(p.Rules),
	}
}

// v2MountRulesOf returns nil, not an empty list, for no rule, so the rules member is omitted.
func v2MountRulesOf(rules []MountRule) []v2MountRule {
	var written []v2MountRule
	for _, r := range rules {
		written = append(written, v2MountRule{
			Kind:         r.Kind,
			Destination:  r.Destination,
			Source:       r.Source,
			ReadOnly:     trueOrOmit(r.ReadOnly),
			VerityDigest: r.VerityDigest,
		})
	}
	return written
}

func v2HostPortsOf(ports HostPortList) []v2HostPort {
	var written []v2HostPort
	for _, p := range ports {
		written = append(written, v2HostPort(p))
	}
	return written
}

func trueOrOmit(set bool) *bool {
	if !set {
		return nil
	}
	return &set
}
