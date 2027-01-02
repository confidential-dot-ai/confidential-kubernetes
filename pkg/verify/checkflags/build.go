package checkflags

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/verify/policy"
)

// Flags holds the check flag values of one command line; an empty field is a flag not given.
type Flags struct {
	PolicyFile    string
	Boot          []string
	Cluster       []string
	Policy        []string
	PolicyHistory string
}

type document struct {
	Schema string                     `json:"schema"`
	Checks map[string]json.RawMessage `json:"checks"`
}

// Build returns the policy that f gives over its policy file, read with readFile, and the
// canonical bytes that policy.Parse accepted, for a caller that stores the policy.
// Errors name the flag or the policy check and do not quote values.
func Build(f Flags, readFile func(name string) ([]byte, error)) (*policy.Policy, []byte, error) {
	doc, err := readPolicyFile(f.PolicyFile, readFile)
	if err != nil {
		return nil, nil, fmt.Errorf("--policy-file: %w", err)
	}
	if err := applyFlags(doc.Checks, f); err != nil {
		return nil, nil, err
	}
	canonical, err := jcs.Marshal(doc)
	if err != nil {
		return nil, nil, err
	}
	p, err := policy.Parse(canonical)
	if err != nil {
		return nil, nil, fmt.Errorf("check flags over --policy-file: %w", err)
	}
	return p, canonical, nil
}

// readPolicyFile returns the document of a policy file that policy.Parse accepts by itself.
func readPolicyFile(name string, readFile func(name string) ([]byte, error)) (*document, error) {
	if name == "" {
		return nil, errors.New("required: the tee and operator checks come from the policy file")
	}
	raw, err := readFile(name)
	if err != nil {
		return nil, errors.New("cannot read the file")
	}
	if _, err := policy.Parse(raw); err != nil {
		return nil, err
	}
	return decodeDocument(raw)
}

func decodeDocument(raw []byte) (*document, error) {
	canonical, err := jcs.Canonicalize(raw)
	if err != nil {
		return nil, err
	}
	var doc document
	if err := json.Unmarshal(canonical, &doc); err != nil {
		return nil, err
	}
	return &doc, nil
}

// applyFlags replaces the check of each release check flag given, then sets the history of checks.policy.
func applyFlags(checks map[string]json.RawMessage, f Flags) error {
	if err := replaceReleaseChecks(checks, f); err != nil {
		return err
	}
	if f.PolicyHistory == "" {
		return nil
	}
	history, err := withHistory(checks["policy"], f.PolicyHistory)
	if err != nil {
		return fmt.Errorf("--policy-history: %w", err)
	}
	checks["policy"] = history
	return nil
}

func replaceReleaseChecks(checks map[string]json.RawMessage, f Flags) error {
	return errors.Join(
		replaceCheck(checks, "boot", "--boot", f.Boot, bootCheck),
		replaceCheck(checks, "cluster", "--cluster", f.Cluster, clusterCheck),
		replaceCheck(checks, "policy", "--policy", f.Policy, workloadCheck),
	)
}

func replaceCheck(checks map[string]json.RawMessage, member, flag string, values []string, read func([]string) (any, error)) error {
	if len(values) == 0 {
		return nil
	}
	check, err := read(values)
	if err != nil {
		return fmt.Errorf("%s: %w", flag, err)
	}
	raw, err := jcs.Marshal(check)
	if err != nil {
		return errors.New(flag + ": cannot encode the check")
	}
	checks[member] = raw
	return nil
}

// withHistory sets the history member of a workload check that is not omitted.
func withHistory(check json.RawMessage, history string) (json.RawMessage, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(check, &members); err != nil {
		return nil, err
	}
	var mode string
	if err := json.Unmarshal(members["mode"], &mode); err != nil {
		return nil, err
	}
	if mode == "omit" {
		return nil, errors.New("checks.policy is omitted")
	}
	raw, err := json.Marshal(history)
	if err != nil {
		return nil, err
	}
	members["history"] = raw
	return jcs.Marshal(members)
}
