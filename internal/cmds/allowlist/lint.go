package allowlist

import (
	"bytes"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"maps"
	"path"
	"reflect"
	"slices"
	"sort"
	"strings"

	"github.com/distribution/reference"
	"github.com/spf13/cobra"

	taallowlist "github.com/confidential-dot-ai/confidential-kubernetes/internal/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/crane"
	pkgallowlist "github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
)

var errSeedWithV2 = fmt.Errorf("--seed does not apply to a %s document", pkgallowlist.SchemaV2)

func newLintCmd(o *options) *cobra.Command {
	var online, strict bool
	var seedPath string
	cmd := &cobra.Command{
		Use:   "lint <file|->",
		Short: "Validate an allowlist file and report semantic warnings",
		Long: `Parse and validate an allowlist file (or stdin with '-') and report semantic
findings: entries with no containers, a container that can never start, digests
whose effective policy is unconstrained, tag-form image labels (TOCTOU),
root-subtree path grants, pinned search paths that overlap data mounts, and
C8s component containers that leave args, mounts or env open.
--online additionally checks each digest exists in
its registry via crane.

The file is either a full or partial c8s.allowlist/v1 document or a name-keyed
map of v1 entries, the shapes 'apply' accepts and 'derive' emits by default, or
a whole c8s.allowlist/v2 document.

Two entries declaring the same containers with the same launch policies are an
error: release requires exactly one entry to match, so both are refused
forever. Errors exit non-zero on their own; --strict makes warnings do the
same.

--seed names the release's allowlist seed (allowlist-seed.json in the Trust Authority seed
ConfigMap). Lint then names each chart-generated entry, "<image>-<digest>-<policy>",
whose image the seed generates under another name: the stale shape of an
earlier configuration, safe to delete once no pod runs it.

A document whose schema is c8s.allowlist/v2 must pass every check of that
schema. One that is not in its RFC 8785 canonical form gives a warning. Its
secret grants get no finding. --seed is refused with a c8s.allowlist/v2
document.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			data, err := readFileOrStdin(cmd, args[0])
			if err != nil {
				return err
			}
			al, findings, err := lintDocument(cmd, data, seedPath)
			if err != nil {
				return err
			}
			if online {
				if err := crane.Require(); err != nil {
					return err
				}
				findings = append(findings, lintOnline(ctx(cmd), al)...)
			}
			for _, f := range findings {
				fmt.Fprintf(cmd.OutOrStdout(), "%s\n", f)
			}
			if len(findings) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "ok: no findings")
			}
			if errs := countErrors(findings); errs > 0 {
				cmd.SilenceErrors = true
				return fmt.Errorf("%d lint error(s)", errs)
			}
			if strict && len(findings) > 0 {
				cmd.SilenceErrors = true
				return fmt.Errorf("%d lint warning(s) with --strict", len(findings))
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&online, "online", false, "also check each digest exists in its registry via crane")
	cmd.Flags().BoolVar(&strict, "strict", false, "exit non-zero if there are any warnings")
	cmd.Flags().StringVar(&seedPath, "seed", "", "the release's allowlist seed, to name stale chart-generated entries")
	return cmd
}

// lintDocument reads data by its schema member and returns its model with the offline findings.
func lintDocument(cmd *cobra.Command, data []byte, seedPath string) (*pkgallowlist.Allowlist, []finding, error) {
	if schemaMember(data) == pkgallowlist.SchemaV2 {
		return lintV2(data, seedPath)
	}
	return lintV1(cmd, data, seedPath)
}

// schemaMember returns "" when data is not a JSON object with a string schema member.
func schemaMember(data []byte) string {
	var probe struct {
		Schema string `json:"schema"`
	}
	if jsonv2.Unmarshal(data, &probe, jsonv2.MatchCaseInsensitiveNames(false)) != nil {
		return ""
	}
	return probe.Schema
}

func lintV1(cmd *cobra.Command, data []byte, seedPath string) (*pkgallowlist.Allowlist, []finding, error) {
	entries, err := parseWorkloadEntries(data)
	if err != nil {
		return nil, nil, err
	}
	al := &pkgallowlist.Allowlist{
		Schema:    pkgallowlist.Schema,
		Workloads: entries,
	}
	findings := lintOffline(al)
	if seedPath == "" {
		return al, findings, nil
	}
	seedData, err := readFileOrStdin(cmd, seedPath)
	if err != nil {
		return nil, nil, err
	}
	seed, err := pkgallowlist.ParseJSON(seedData)
	if err != nil {
		return nil, nil, fmt.Errorf("seed: %w", err)
	}
	return al, append(findings, staleShapes(al, seed)...), nil
}

func lintV2(data []byte, seedPath string) (*pkgallowlist.Allowlist, []finding, error) {
	if seedPath != "" {
		return nil, nil, errSeedWithV2
	}
	canonical, err := pkgallowlist.CanonicalV2(data)
	if err != nil {
		return nil, nil, err
	}
	parsed, err := pkgallowlist.ParseV2(canonical)
	if err != nil {
		return nil, nil, err
	}
	findings := lintOffline(parsed.Allowlist)
	if !bytes.Equal(canonical, data) {
		findings = append(findings, warnf("the document is not in its RFC 8785 canonical form"))
	}
	return parsed.Allowlist, findings, nil
}

func newInspectImageCmd(o *options) *cobra.Command {
	return &cobra.Command{
		Use:   "inspect-image <ref>",
		Short: "Show an image's resolved digest and baked Entrypoint/Cmd (viewer only)",
		Long: `Resolve an image reference via crane and print its digest plus the image's
default Entrypoint and Cmd, so you can see the baked argv before writing an exact
policy. This reads the registry only; it never contacts Trust Authority.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := crane.Require(); err != nil {
				return err
			}
			ref := args[0]
			digest, err := crane.Digest(ctx(cmd), ref)
			if err != nil {
				return err
			}
			cfg, err := crane.Config(ctx(cmd), ref)
			if err != nil {
				return err
			}
			if o.output == "json" {
				return writeJSON(cmd.OutOrStdout(), map[string]any{
					"ref":        ref,
					"digest":     digest,
					"entrypoint": cfg.Config.Entrypoint,
					"cmd":        cfg.Config.Cmd,
				})
			}
			w := cmd.OutOrStdout()
			fmt.Fprintf(w, "ref:        %s\n", ref)
			fmt.Fprintf(w, "digest:     %s\n", digest)
			fmt.Fprintf(w, "entrypoint: %s\n", shellJoin(cfg.Config.Entrypoint))
			fmt.Fprintf(w, "cmd:        %s\n", shellJoin(cfg.Config.Cmd))
			return nil
		},
	}
}

// finding is one lint result.
//
// An error is a document that cannot work rather than a judgement an operator
// may accept, so it fails a lint whatever --strict says and blocks a write.
type finding struct {
	err bool
	msg string
}

func (f finding) String() string {
	if f.err {
		return "error: " + f.msg
	}
	return "warning: " + f.msg
}

func warnf(format string, args ...any) finding {
	return finding{msg: fmt.Sprintf(format, args...)}
}

func errorf(format string, args ...any) finding {
	return finding{err: true, msg: fmt.Sprintf(format, args...)}
}

// countErrors reports how many findings are errors.
func countErrors(findings []finding) int {
	n := 0
	for _, f := range findings {
		if f.err {
			n++
		}
	}
	return n
}

// lintOffline reports semantic findings for an allowlist without any registry or
// Trust Authority access. Its entries are assumed already parsed and validated.
func lintOffline(al *pkgallowlist.Allowlist) []finding {
	var warnings []finding
	for _, name := range slices.Sorted(maps.Keys(al.Workloads)) {
		warnings = append(warnings, workloadFindings(name, al.Workloads[name])...)
	}
	warnings = append(warnings, unconstrainedDigestFindings(al)...)
	warnings = append(warnings, indistinguishableEntries(al)...)
	warnings = append(warnings, shadowedEntries(al)...)
	warnings = append(warnings, searchPathFindings(al)...)
	return warnings
}

// workloadFindings reports what one entry carries on its own: its shape, its
// image references, and what its secret grant leaves to the host.
func workloadFindings(name string, w pkgallowlist.Workload) []finding {
	var out []finding
	if len(w.InitContainers) == 0 && len(w.Containers) == 0 {
		out = append(out, warnf("workload %q has no init or main containers", name))
	}
	if w.Label != "" && isTagForm(w.Label) {
		out = append(out, warnf("workload %q label %q is a tag, not a digest (informational, but tags are mutable — TOCTOU)", name, w.Label))
	}
	for _, c := range allContainers(w) {
		d := c.Digest.String()
		if argvPolicyName(c.Command) == pkgallowlist.PolicyDeny {
			out = append(out, warnf("workload %q container %s command is deny; the effective argv must be empty, so the container can never start", name, d))
		}
		out = append(out, componentFindings(name, c)...)
		if c.Image != "" && isTagForm(c.Image) {
			out = append(out, warnf("workload %q container %s image %q is a tag, not a digest (informational, but tags are mutable — TOCTOU)", name, d, c.Image))
		}
	}
	if w.Secrets == nil {
		return out
	}
	for _, g := range slices.Concat(w.Secrets.Read, w.Secrets.Write) {
		if g == "/**" {
			out = append(out, warnf("workload %q grants the root secret subtree %q (every secret in the store)", name, g))
		}
	}
	return out
}

// unconstrainedDigestFindings reports each digest several entries admit while one
// leaves its launch to the host: admission is the union across entries, so the
// digest runs unconstrained whatever the other entries pin.
func unconstrainedDigestFindings(al *pkgallowlist.Allowlist) []finding {
	entriesByDigest := map[string]map[string]bool{}
	fullyAny := map[string]bool{}
	for name, w := range al.Workloads {
		for _, c := range allContainers(w) {
			d := c.Digest.String()
			if entriesByDigest[d] == nil {
				entriesByDigest[d] = map[string]bool{}
			}
			entriesByDigest[d][name] = true
			if c.IsUnconstrained() {
				fullyAny[d] = true
			}
		}
	}
	var out []finding
	for _, d := range slices.Sorted(maps.Keys(fullyAny)) {
		if len(entriesByDigest[d]) > 1 {
			out = append(out, warnf("digest %s appears in %d entries and one grants 'any'; the effective admission for that digest is 'any' (union across entries)", d, len(entriesByDigest[d])))
		}
	}
	return out
}

// staleShapes names each generated entry of al that seed lacks while seed
// generates another entry for the same image: a shape an earlier
// configuration seeded, which Trust Authority keeps until an operator deletes it.
func staleShapes(al, seed *pkgallowlist.Allowlist) []finding {
	current := map[string]string{}
	for name := range seed.Workloads {
		if key := taallowlist.GeneratedKey(name); key != "" {
			current[key] = name
		}
	}
	var out []finding
	for _, name := range slices.Sorted(maps.Keys(al.Workloads)) {
		key := taallowlist.GeneratedKey(name)
		if key == "" {
			continue
		}
		if _, ok := seed.Workloads[name]; ok {
			continue
		}
		if now, ok := current[key]; ok {
			out = append(out, warnf("workload %q is a stale shape: the seed now generates %q for its image; once no pod runs it, run 'c8s allowlist delete %s'", name, now, name))
		}
	}
	return out
}

// componentFindings reports a container pinned to a component executable that
// leaves its args, mounts or env to the pod (taallowlist.OpenComponent).
func componentFindings(name string, c pkgallowlist.Container) []finding {
	openArgs, openMounts, openEnv := taallowlist.OpenComponent(c)
	argv := c.Command.Argv
	var out []finding
	if openArgs {
		out = append(out, errorf("workload %q container %s pins the component executable %q but leaves args any; pin them exact, as the chart's component entries do", name, c.Digest, strings.Join(argv, " ")))
	}
	if openMounts {
		out = append(out, errorf("workload %q container %s pins the component executable %q but leaves mounts any; pin them exact, as the chart's component entries do", name, c.Digest, strings.Join(argv, " ")))
	}
	if openEnv {
		out = append(out, errorf("workload %q container %s pins the component executable %q but leaves env any; match it by name, as the chart's component entries do", name, c.Digest, strings.Join(argv, " ")))
	}
	return out
}

// shadowedEntries reports entries that can never be the unique match because
// another entry describes every running set they describe. Like an
// indistinguishable pair this is an error: release and the matched-workload
// stamp are refused for every pod the narrower entry was written for.
func shadowedEntries(al *pkgallowlist.Allowlist) []finding {
	var out []finding
	for _, pair := range shadowPairs(al) {
		out = append(out, shadowFinding(pair[0], pair[1]))
	}
	return out
}

// shadowPairs returns every (wide, narrow) name pair where wide shadows narrow.
// A mutual pair is returned once, and not at all when the two share a shape,
// which indistinguishableEntries already reports.
func shadowPairs(al *pkgallowlist.Allowlist) [][2]string {
	var out [][2]string
	names := slices.Sorted(maps.Keys(al.Workloads))
	for _, wide := range names {
		for _, narrow := range names {
			if wide == narrow {
				continue
			}
			if !shadows(al.Workloads[wide], al.Workloads[narrow]) {
				continue
			}
			if shadows(al.Workloads[narrow], al.Workloads[wide]) && (narrow < wide || sameShape(al.Workloads[wide], al.Workloads[narrow])) {
				continue
			}
			out = append(out, [2]string{wide, narrow})
		}
	}
	return out
}

func sameShape(a, b pkgallowlist.Workload) bool {
	shapeA, errA := entryShape(a)
	shapeB, errB := entryShape(b)
	return errA != nil || errB != nil || shapeA == shapeB
}

func shadowFinding(wide, narrow string) finding {
	return errorf(
		"workload %q can never be the unique match: %q admits every launch of every container it declares and needs nothing more running, so every pod %q describes matches both (edit %q instead of adding a narrower entry beside it, or delete it)",
		narrow, wide, narrow, wide)
}

// shadows reports whether wide describes every running set narrow describes:
// each of wide's mains subsumes one of narrow's mains, so it is running whenever
// narrow matches, and each container narrow declares is subsumed by one of
// wide's.
func shadows(wide, narrow pkgallowlist.Workload) bool {
	for _, w := range wide.Containers {
		if !slices.ContainsFunc(narrow.Containers, func(n pkgallowlist.Container) bool { return subsumes(w, n) }) {
			return false
		}
	}
	for _, n := range allContainers(narrow) {
		if !slices.ContainsFunc(allContainers(wide), func(w pkgallowlist.Container) bool { return subsumes(w, n) }) {
			return false
		}
	}
	return true
}

// subsumes reports whether every launch narrow admits, wide admits too: the
// same digest, argv and mounts either left to the host by wide or pinned the
// same way by both, and an env policy wide covers. For argv, an exact command whose
// arguments are open also subsumes any exact command it is a prefix of — the
// seeded component shape, `/c8s` under any args, subsumes `/c8s ta-attest`
// under any policy.
func subsumes(wide, narrow pkgallowlist.Container) bool {
	if wide.Digest != narrow.Digest {
		return false
	}
	if !wide.AnyArgv() && !argvPrefixSubsumes(wide, narrow) && !reflect.DeepEqual(processOf(wide), processOf(narrow)) {
		return false
	}
	if !mountsSubsume(wide.Mounts, narrow.Mounts) {
		return false
	}
	if shadowRestricted(wide) && !shadowRestricted(narrow) && declaresMountOverExecutable(narrow) {
		return false
	}
	if !wide.Env.Covers(narrow.Env) {
		return false
	}
	return true
}

// mountsSubsume reports whether every mount set narrow admits, wide admits
// too: wide leaves mounts to the host, or both pin the same policy and rules
// and wide admits the service-account volume wherever narrow does. The
// declaration admits that volume without requiring it, so a declaring policy
// covers the same policy without it, and not the other way round.
func mountsSubsume(wide, narrow pkgallowlist.MountPolicy) bool {
	if wide.Policy == pkgallowlist.PolicyAny {
		return true
	}
	samePins := wide.Policy == narrow.Policy && slices.Equal(wide.Rules, narrow.Rules)
	return samePins && (wide.ServiceAccount || !narrow.ServiceAccount)
}

// shadowRestricted mirrors admission: an exact command under `mounts: any`
// refuses any mount covering its executable.
func shadowRestricted(c pkgallowlist.Container) bool {
	return c.Command.Policy == pkgallowlist.PolicyExact && c.Mounts.Policy == pkgallowlist.PolicyAny
}

// declaresMountOverExecutable reports whether c's exact mounts may cover its
// pinned executable; with no pinned executable it conservatively says yes.
func declaresMountOverExecutable(c pkgallowlist.Container) bool {
	if c.Mounts.Policy != pkgallowlist.PolicyExact {
		return false
	}
	if len(c.Command.Argv) == 0 {
		return true
	}
	exe := c.Command.Argv[0]
	if !strings.HasPrefix(exe, "/") {
		return false
	}
	exe = path.Clean(exe)
	return slices.ContainsFunc(c.Mounts.Rules, func(rule pkgallowlist.MountRule) bool {
		dest := path.Clean(rule.Destination)
		return dest == exe || strings.HasPrefix(exe, strings.TrimSuffix(dest, "/")+"/")
	})
}

func argvPrefixSubsumes(wide, narrow pkgallowlist.Container) bool {
	if wide.Args.Policy != pkgallowlist.PolicyAny || wide.Command.Policy != pkgallowlist.PolicyExact || narrow.Command.Policy != pkgallowlist.PolicyExact {
		return false
	}
	return len(narrow.Command.Argv) >= len(wide.Command.Argv) && slices.Equal(narrow.Command.Argv[:len(wide.Command.Argv)], wide.Command.Argv)
}

func processOf(c pkgallowlist.Container) [2]pkgallowlist.ArgvPolicy {
	return [2]pkgallowlist.ArgvPolicy{c.Command, c.Args}
}

// loaderVariables choose where the loader, a shell or an interpreter finds
// code, so the host must not pick their values.
var loaderVariables = []string{
	"PATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "GLIBC_TUNABLES", "BASH_ENV", "ENV",
	"PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "NODE_PATH", "NODE_OPTIONS",
	"JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "PERL5LIB", "PERL5OPT", "RUBYLIB", "RUBYOPT",
}

// searchPathFindings rejects loader variables the host chooses, and pinned
// search paths overlapping operator-supplied data: either way, content outside
// the measured image could be loaded as code.
func searchPathFindings(al *pkgallowlist.Allowlist) []finding {
	var out []finding
	for _, name := range slices.Sorted(maps.Keys(al.Workloads)) {
		for _, c := range allContainers(al.Workloads[name]) {
			pinnedValues := c.Env.ExactValues()
			for _, variable := range loaderVariables {
				if _, matched := c.Env.Variables[variable]; matched {
					if _, pinned := pinnedValues[variable]; !pinned {
						out = append(out, errorf("workload %q container %s leaves %s to the host; the host could choose what code is loaded (pin it with exact, or leave it unlisted)", name, c.Digest.String(), variable))
					}
				}
			}
			if c.Mounts.Policy != pkgallowlist.PolicyExact {
				continue
			}
			for _, variable := range []string{"PATH", "LD_LIBRARY_PATH", "PYTHONPATH", "NODE_PATH"} {
				value, set := pinnedValues[variable]
				if !set {
					continue
				}
				for _, rule := range c.Mounts.Rules {
					if searchPathLoadsMountedContent(value, rule) {
						out = append(out, errorf("workload %q container %s pins %s to a search path overlapping %s mount %q; operator-supplied content could be loaded as code", name, c.Digest.String(), variable, rule.Kind, rule.Destination))
					}
				}
			}
		}
	}
	return out
}

func searchPathLoadsMountedContent(value string, rule pkgallowlist.MountRule) bool {
	// A nodeRootFile rule requires evidence that the bytes come from the
	// measured node image, so it is not operator-supplied.
	operatorSupplied := rule.Kind == pkgallowlist.MountData || rule.Kind == pkgallowlist.MountHost
	return operatorSupplied && searchPathReachesMount(value, rule.Destination)
}

func searchPathReachesMount(value, destination string) bool {
	destination = path.Clean(destination)
	for _, element := range strings.Split(value, ":") {
		element = path.Clean(element)
		if element == destination || strings.HasPrefix(element, strings.TrimSuffix(destination, "/")+"/") || strings.HasPrefix(destination, strings.TrimSuffix(element, "/")+"/") {
			return true
		}
	}
	return false
}

// indistinguishableEntries reports entries that no running set can tell apart.
//
// Release requires exactly one entry to describe the containers a sandbox runs,
// so entries with the same shape both match or neither does — the match is
// ambiguous forever and every pod resolving to them is refused, whichever grant
// an operator meant. Nothing a workload can do fixes it, so this is an error.
func indistinguishableEntries(al *pkgallowlist.Allowlist) []finding {
	groups, err := indistinguishableGroups(al)
	if err != nil {
		return []finding{errorf("workload entries could not be compared: %v", err)}
	}
	out := make([]finding, 0, len(groups))
	for _, names := range groups {
		out = append(out, ambiguousGroupFinding(names))
	}
	return out
}

// indistinguishableGroups returns each set of two or more entry names sharing a
// shape, in a stable order.
func indistinguishableGroups(al *pkgallowlist.Allowlist) ([][]string, error) {
	byShape := map[string][]string{}
	for _, name := range slices.Sorted(maps.Keys(al.Workloads)) {
		shape, err := entryShape(al.Workloads[name])
		if err != nil {
			// A shape that will not marshal cannot be compared; say so rather
			// than silently treating the entry as unique.
			return nil, fmt.Errorf("workload %q: %w", name, err)
		}
		byShape[shape] = append(byShape[shape], name)
	}
	var out [][]string
	for _, shape := range slices.Sorted(maps.Keys(byShape)) {
		if names := byShape[shape]; len(names) > 1 {
			out = append(out, names)
		}
	}
	return out, nil
}

func ambiguousGroupFinding(names []string) finding {
	return errorf(
		"workloads [%s] declare the same containers with the same command, args, mounts and env policy; release requires exactly one entry to match, so all of them are refused (merge them, or narrow the launch policy so a running pod resolves to one)",
		strings.Join(names, ", "))
}

// entryShape is the part of an entry a release decision reads: the digests and
// launch policies of each container list. Image labels and the secret grant are
// excluded — two entries differing only in those are exactly the dangerous
// case, since the grant an operator intended is the thing that never resolves.
func entryShape(w pkgallowlist.Workload) (string, error) {
	type containerShape struct {
		Digest  string                   `json:"digest"`
		Command pkgallowlist.ArgvPolicy  `json:"command"`
		Args    pkgallowlist.ArgvPolicy  `json:"args"`
		Env     pkgallowlist.EnvPolicy   `json:"env"`
		Mounts  pkgallowlist.MountPolicy `json:"mounts"`
	}
	shape := func(cs []pkgallowlist.Container) ([]string, error) {
		out := make([]string, 0, len(cs))
		for _, c := range cs {
			env := c.Env
			if env.Policy == "" {
				env = pkgallowlist.EnvPolicy{Policy: pkgallowlist.PolicyAny}
			}
			mounts := c.Mounts
			if mounts.Policy == "" {
				mounts = pkgallowlist.MountPolicy{Policy: pkgallowlist.PolicyDeny}
			}
			b, err := json.Marshal(containerShape{Digest: c.Digest.String(), Command: c.Command, Args: c.Args, Env: env, Mounts: mounts})
			if err != nil {
				return nil, err
			}
			out = append(out, string(b))
		}
		// Sorted so declaration order is not mistaken for a difference.
		sort.Strings(out)
		return out, nil
	}
	mains, err := shape(w.Containers)
	if err != nil {
		return "", err
	}
	inits, err := shape(w.InitContainers)
	if err != nil {
		return "", err
	}
	// The two lists stay distinct: a main is required to be present and an init
	// is not, so moving a container between them changes what matches.
	b, err := json.Marshal([][]string{mains, inits})
	return string(b), err
}

// lintOnline checks each workload container digest is resolvable in its
// registry via crane. It needs the container image label to know the repo.
func lintOnline(ctx context.Context, al *pkgallowlist.Allowlist) []finding {
	var warnings []finding
	checked := map[string]bool{}
	for _, name := range slices.Sorted(maps.Keys(al.Workloads)) {
		w := al.Workloads[name]
		for _, c := range allContainers(w) {
			if c.Image == "" {
				warnings = append(warnings, warnf("workload %q container %s has no image label; cannot check the digest online", name, c.Digest))
				continue
			}
			named, err := reference.ParseDockerRef(c.Image)
			if err != nil {
				warnings = append(warnings, warnf("workload %q container %s image %q: %v", name, c.Digest, c.Image, err))
				continue
			}
			ref := reference.TrimNamed(named).String() + "@" + c.Digest.String()
			if checked[ref] {
				continue
			}
			checked[ref] = true
			if err := crane.ManifestExists(ctx, ref); err != nil {
				warnings = append(warnings, warnf("workload %q container digest not found in registry: %s (%v)", name, ref, err))
			}
		}
	}
	return warnings
}

// isTagForm reports whether an image reference carries a tag rather than a
// digest. A parse failure is treated as not-a-tag (the label is informational).
func isTagForm(image string) bool {
	named, err := reference.ParseDockerRef(image)
	if err != nil {
		return false
	}
	_, digested := named.(reference.Digested)
	return !digested
}
