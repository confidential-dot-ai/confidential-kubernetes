package allowlist

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/timestamp"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/workloadname"
)

// SchemaV2 is the schema of the allowlist document a chain entry's allowlist_digest names.
const SchemaV2 = "c8s.allowlist/v2"

// MaxV2Bytes is the largest allowlist document the protocol accepts.
const MaxV2Bytes = 2 << 20

// V2 is a parsed c8s.allowlist/v2 document.
type V2 struct {
	// Digest is DigestV2 of the bytes ParseV2 accepted: the document's name on a chain.
	Digest string
	// Allowlist is the v1 enforcement model: each omitted policy is deny, and it grants no secret.
	// INVARIANT: Digest names the document; Allowlist.CanonicalDigest names only this model.
	Allowlist *Allowlist
	// Secrets maps each workload that lists secret grants to its grant names, matched exactly and never as paths or patterns.
	Secrets map[string][]string
	// INVARIANT: read only through ActiveSets, so no caller uses a retired set.
	componentSets []ComponentSetRef
}

// ComponentSetRef names a component set body by its tagged SHA-256; the set is retired from the instant RetireAfter.
type ComponentSetRef struct {
	Digest      string
	RetireAfter time.Time
}

type v2Document struct {
	Schema        string                `json:"schema"`
	ComponentSets []v2ComponentSet      `json:"component_sets"`
	Workloads     map[string]v2Workload `json:"workloads"`
}

type v2ComponentSet struct {
	SHA256      string `json:"sha256"`
	RetireAfter string `json:"retire_after"`
}

type v2Workload struct {
	InitContainers []v2Container `json:"init_containers"`
	Containers     []v2Container `json:"containers"`
	Secrets        []string      `json:"secrets,omitzero"`
	NodeService    *bool         `json:"node_service,omitzero"`
	HostPorts      []v2HostPort  `json:"host_ports,omitzero"`
	Egress         EgressList    `json:"egress,omitzero"`
}

type v2HostPort struct {
	Protocol      string `json:"protocol"`
	HostPort      int    `json:"host_port"`
	ContainerPort int    `json:"container_port"`
}

type v2Container struct {
	Digest       types.Digest   `json:"digest"`
	Image        string         `json:"image,omitzero"`
	Command      *ArgvPolicy    `json:"command,omitzero"`
	Args         *ArgvPolicy    `json:"args,omitzero"`
	Env          *v2Env         `json:"env,omitzero"`
	Mounts       *v2Mounts      `json:"mounts,omitzero"`
	Capabilities CapabilityList `json:"capabilities,omitzero"`
}

// v2Env keeps an exact policy's empty values, which the schema accepts.
type v2Env struct {
	Policy    string                `json:"policy"`
	Values    map[string]string     `json:"values,omitzero"`
	Variables map[string]EnvMatcher `json:"variables,omitzero"`
}

type v2Mounts struct {
	Policy         string        `json:"policy"`
	ServiceAccount *bool         `json:"service_account,omitzero"`
	Rules          []v2MountRule `json:"rules,omitzero"`
}

type v2MountRule struct {
	Kind         MountClass `json:"kind"`
	Destination  string     `json:"destination"`
	Source       string     `json:"source,omitzero"`
	ReadOnly     *bool      `json:"read_only,omitzero"`
	VerityDigest string     `json:"verity_digest,omitzero"`
}

// DigestV2 returns the tagged SHA-256 of an allowlist document's exact bytes.
func DigestV2(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ParseV2 parses a canonical c8s.allowlist/v2 document of at most MaxV2Bytes.
func ParseV2(raw []byte) (*V2, error) {
	doc, err := parseV2(raw)
	if err != nil {
		return nil, fmt.Errorf("allowlist v2: %w", err)
	}
	return doc, nil
}

func parseV2(raw []byte) (*V2, error) {
	var doc v2Document
	if err := jcs.UnmarshalExact(raw, MaxV2Bytes, &doc); err != nil {
		return nil, err
	}
	if err := doc.checkSchemaAndWorkloads(); err != nil {
		return nil, err
	}
	sets, err := doc.componentSetRefs()
	if err != nil {
		return nil, err
	}
	model, err := doc.model()
	if err != nil {
		return nil, err
	}
	return &V2{
		Digest:        DigestV2(raw),
		Allowlist:     model,
		Secrets:       doc.secretGrants(),
		componentSets: sets,
	}, nil
}

// ActiveSets returns the component sets whose RetireAfter is after evalTime.
func (d *V2) ActiveSets(evalTime time.Time) []ComponentSetRef {
	var active []ComponentSetRef
	for _, set := range d.componentSets {
		if evalTime.Before(set.RetireAfter) {
			active = append(active, set)
		}
	}
	return active
}

// componentSetRefs refuses a repeated digest whatever its deadline.
func (doc *v2Document) componentSetRefs() ([]ComponentSetRef, error) {
	if len(doc.ComponentSets) == 0 {
		return nil, errors.New("component_sets lists no set")
	}
	refs := make([]ComponentSetRef, 0, len(doc.ComponentSets))
	listed := make(map[string]bool, len(doc.ComponentSets))
	for _, set := range doc.ComponentSets {
		if listed[set.SHA256] {
			return nil, fmt.Errorf("component set %s is listed twice", set.SHA256)
		}
		listed[set.SHA256] = true
		ref, err := set.ref()
		if err != nil {
			return nil, err
		}
		refs = append(refs, ref)
	}
	return refs, nil
}

func (set v2ComponentSet) ref() (ComponentSetRef, error) {
	if !types.IsCanonicalDigest(set.SHA256) {
		return ComponentSetRef{}, fmt.Errorf("component set digest %q is not sha256:<64 lowercase hex>", set.SHA256)
	}
	retireAfter, err := timestamp.Parse(set.RetireAfter)
	if err != nil {
		return ComponentSetRef{}, fmt.Errorf("component set %s retire_after: %w", set.SHA256, err)
	}
	return ComponentSetRef{
		Digest:      set.SHA256,
		RetireAfter: retireAfter,
	}, nil
}

func (doc *v2Document) checkSchemaAndWorkloads() error {
	if doc.Schema != SchemaV2 {
		return fmt.Errorf("unknown schema %q", doc.Schema)
	}
	if doc.Workloads == nil {
		return errors.New("workloads is null")
	}
	for name, w := range doc.Workloads {
		if !workloadname.Valid(name) {
			return fmt.Errorf("workload name %q does not match [A-Za-z0-9][A-Za-z0-9._-]{0,62}", name)
		}
		if err := w.checkEntry(); err != nil {
			return fmt.Errorf("workload %q: %w", name, err)
		}
	}
	return nil
}

func (doc *v2Document) secretGrants() map[string][]string {
	grants := map[string][]string{}
	for name, w := range doc.Workloads {
		if len(w.Secrets) > 0 {
			grants[name] = w.Secrets
		}
	}
	return grants
}

// model converts every workload, then checks the result as an authored v1 document.
func (doc *v2Document) model() (*Allowlist, error) {
	a := &Allowlist{
		Schema:    Schema,
		Workloads: make(map[string]Workload, len(doc.Workloads)),
	}
	for name, w := range doc.Workloads {
		converted, err := w.workload()
		if err != nil {
			return nil, fmt.Errorf("workload %q: %w", name, err)
		}
		a.Workloads[name] = converted
	}
	if err := checkAsAuthoredV1(a); err != nil {
		return nil, err
	}
	return a, nil
}

// checkAsAuthoredV1 applies ParseJSON's checks, including capabilities, host ports and egress.
func checkAsAuthoredV1(a *Allowlist) error {
	if err := a.refuseVolumeBindings(); err != nil {
		return err
	}
	return a.Normalize()
}

func (w v2Workload) workload() (Workload, error) {
	initContainers, err := v2Containers(w.InitContainers)
	if err != nil {
		return Workload{}, err
	}
	containers, err := v2Containers(w.Containers)
	if err != nil {
		return Workload{}, err
	}
	converted := Workload{
		InitContainers: initContainers,
		Containers:     containers,
		Egress:         w.Egress,
	}
	for _, p := range w.HostPorts {
		converted.HostPorts = append(converted.HostPorts, HostPort(p))
	}
	if err := refuseUnpinnedGrant(converted, w.Secrets); err != nil {
		return Workload{}, err
	}
	return converted, nil
}

// refuseUnpinnedGrant refuses secret grants on a workload whose argv, mounts or env the host can shape.
func refuseUnpinnedGrant(w Workload, grants []string) error {
	if len(grants) == 0 {
		return nil
	}
	return w.PinnedForGrant()
}

func (w v2Workload) checkEntry() error {
	if !w.listsContainers() {
		return errors.New("init_containers is null, or containers lists no container")
	}
	if w.claimsNodeService() {
		return errors.New("node_service is reserved for trusted components")
	}
	if !distinctGrantNames(w.Secrets) {
		return errors.New("secrets is not a list of distinct grant names")
	}
	return nil
}

// listsContainers reports an init_containers list, empty or not, and at least one container.
func (w v2Workload) listsContainers() bool {
	return w.InitContainers != nil && len(w.Containers) > 0
}

func (w v2Workload) claimsNodeService() bool {
	return w.NodeService != nil && *w.NodeService
}

func distinctGrantNames(names []string) bool {
	listed := make(map[string]bool, len(names))
	for _, name := range names {
		if name == "" || listed[name] {
			return false
		}
		listed[name] = true
	}
	return true
}

func v2Containers(list []v2Container) ([]Container, error) {
	converted := make([]Container, 0, len(list))
	for _, c := range list {
		container, err := c.container()
		if err != nil {
			return nil, fmt.Errorf("container %s: %w", c.Digest, err)
		}
		converted = append(converted, container)
	}
	return converted, nil
}

// container sets each policy the document omits to deny.
func (c v2Container) container() (Container, error) {
	if c.hasEmptyPolicy() {
		return Container{}, errors.New("a policy is empty; omit it to deny")
	}
	if argvHasNUL(c.Command) || argvHasNUL(c.Args) {
		return Container{}, errors.New("argv holds a NUL byte")
	}
	mounts, err := c.Mounts.policy()
	if err != nil {
		return Container{}, fmt.Errorf("mounts: %w", err)
	}
	return Container{
		Digest:       c.Digest,
		Image:        c.Image,
		Command:      argvOrDeny(c.Command),
		Args:         argvOrDeny(c.Args),
		Env:          envOrDeny(c.Env),
		Mounts:       mounts,
		Capabilities: c.Capabilities,
	}, nil
}

func argvOrDeny(p *ArgvPolicy) ArgvPolicy {
	if p == nil {
		return ArgvPolicy{Policy: PolicyDeny}
	}
	return *p
}

func envOrDeny(p *v2Env) EnvPolicy {
	if p == nil {
		return EnvPolicy{Policy: PolicyDeny}
	}
	return EnvPolicy{
		Policy:    p.Policy,
		Values:    p.Values,
		Variables: p.Variables,
	}
}

// hasEmptyPolicy reports a policy given as "", which v1 reads as deny, or as any for env.
func (c v2Container) hasEmptyPolicy() bool {
	return (c.Command != nil && c.Command.Policy == "") ||
		(c.Args != nil && c.Args.Policy == "") ||
		(c.Env != nil && c.Env.Policy == "") ||
		(c.Mounts != nil && c.Mounts.Policy == "")
}

func argvHasNUL(p *ArgvPolicy) bool {
	return p != nil && slices.ContainsFunc(p.Argv, func(arg string) bool {
		return strings.ContainsRune(arg, 0)
	})
}

// policy is deny when the document omits mounts or gives an exact policy no rule.
func (p *v2Mounts) policy() (MountPolicy, error) {
	if p == nil {
		return MountPolicy{Policy: PolicyDeny}, nil
	}
	if err := p.check(); err != nil {
		return MountPolicy{}, err
	}
	converted := MountPolicy{
		Policy:         p.Policy,
		ServiceAccount: p.ServiceAccount != nil && *p.ServiceAccount,
	}
	for _, r := range p.Rules {
		converted.Rules = append(converted.Rules, r.rule())
	}
	if p.Policy == PolicyExact && len(p.Rules) == 0 {
		converted.Policy = PolicyDeny
	}
	return converted, nil
}

func (p *v2Mounts) check() error {
	if !p.rulesFitPolicy() {
		return errors.New("rules are required by an exact policy and taken by no other")
	}
	if p.Policy == PolicyAny && p.ServiceAccount != nil {
		return errors.New("an any policy admits every mount and takes no service_account")
	}
	return nil
}

// rulesFitPolicy reports a rule list, empty or not, on an exact policy and none on any other.
func (p *v2Mounts) rulesFitPolicy() bool {
	if p.Policy == PolicyExact {
		return p.Rules != nil
	}
	return p.Rules == nil
}

func (r v2MountRule) rule() MountRule {
	return MountRule{
		Destination:  r.Destination,
		Kind:         r.Kind,
		Source:       r.Source,
		ReadOnly:     r.ReadOnly != nil && *r.ReadOnly,
		VerityDigest: r.VerityDigest,
	}
}
