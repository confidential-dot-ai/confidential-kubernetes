// Package checkflags turns the check flags of a verify command line into a verify policy.
package checkflags

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/verify/policy"
)

var (
	taggedDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	hexDigest    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// httpsURL is the url rule of policy.ManifestDigest.
	httpsURL = regexp.MustCompile(`^https://(?:\[[a-fA-F0-9:.]+\]|[a-zA-Z0-9.-]+)(?::[0-9]{1,5})?(?:[/?#][^\s\v\p{Z}\x{feff}\\]*)?$`)
)

// channelLookup returns the built-in channel check of a name, with semverRange replacing its range when not empty.
type channelLookup func(name, semverRange string) (any, bool)

// pinReader returns the ref of a pin value, or false when the flag does not accept the value.
type pinReader func(value string) (any, bool)

type pinSet struct {
	Mode string `json:"mode"`
	Refs []any  `json:"refs"`
}

func bootCheck(values []string) (any, error) {
	return releaseCheck(values, manifestPin, bootChannel)
}

func clusterCheck(values []string) (any, error) {
	return releaseCheck(values, manifestPin, clusterChannel)
}

func workloadCheck(values []string) (any, error) {
	return releaseCheck(values, allowlistPin, workloadChannel)
}

// releaseCheck reads one mode value, or one or more pins that make a set.
func releaseCheck(values []string, pin pinReader, channel channelLookup) (any, error) {
	if len(values) == 0 {
		return nil, errors.New("want a mode or a pin")
	}
	if !slices.ContainsFunc(values, isMode) {
		return setCheck(values, pin)
	}
	if len(values) > 1 {
		return nil, errors.New("a mode must be the only value")
	}
	return modeCheck(values[0], channel)
}

func isMode(value string) bool {
	return value == "omit" || value == "operator" || strings.HasPrefix(value, "channel:")
}

func setCheck(values []string, pin pinReader) (any, error) {
	refs := make([]any, len(values))
	for i, value := range values {
		ref, ok := pin(value)
		if !ok {
			return nil, fmt.Errorf("value %d of %d: not a pin this flag accepts", i+1, len(values))
		}
		if slices.Contains(values[:i], value) {
			return nil, fmt.Errorf("value %d of %d: repeats a pin", i+1, len(values))
		}
		refs[i] = ref
	}
	return pinSet{
		Mode: "set",
		Refs: refs,
	}, nil
}

func modeCheck(value string, channel channelLookup) (any, error) {
	switch value {
	case "omit":
		return policy.Omitted{
			Mode: "omit",
		}, nil
	case "operator":
		return policy.Delegated{
			Mode: "operator",
		}, nil
	}
	return channelCheck(strings.TrimPrefix(value, "channel:"), channel)
}

// channelCheck reads <name>[@<range>].
func channelCheck(ref string, channel channelLookup) (any, error) {
	name, semverRange, hasRange := strings.Cut(ref, "@")
	if hasRange && semverRange == "" {
		return nil, errors.New("channel: empty version range")
	}
	check, ok := channel(name, semverRange)
	if !ok {
		return nil, errors.New("channel: not a built-in channel of this flag")
	}
	return check, nil
}

// manifestPin reads sha256:<64-hex> or https://...#<64-hex>.
func manifestPin(value string) (any, bool) {
	if taggedDigest.MatchString(value) {
		return policy.ManifestDigest{
			SHA256: value,
		}, true
	}
	return manifestURLPin(value)
}

// manifestURLPin reads an https URL, then after its first # the 64-hex digest of the manifest.
func manifestURLPin(value string) (any, bool) {
	url, fragment, found := strings.Cut(value, "#")
	if !found || !httpsURL.MatchString(url) || !hexDigest.MatchString(fragment) {
		return nil, false
	}
	return policy.ManifestDigest{
		URL:    url,
		SHA256: "sha256:" + fragment,
	}, true
}

// allowlistPin reads sha256:<64-hex>, the digest of an allowlist body.
func allowlistPin(value string) (any, bool) {
	if !taggedDigest.MatchString(value) {
		return nil, false
	}
	return policy.AllowlistDigest{
		SHA256: value,
	}, true
}
