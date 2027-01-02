// Package semverrange parses release version ranges and matches release
// versions against them, as section 4 of PROTOCOL.md in
// github.com/confidential-dot-ai/attestation-spec defines with the npm semver 7
// range grammar in strict mode. It accepts this subset of that grammar:
//
//	range      = branch *( " || " branch )
//	branch     = comparator *( " " comparator )
//	comparator = [ "<" / "<=" / ">" / ">=" / "^" ] version
//	version    = number "." number "." number [ "-" prerelease ]  ; SemVer 2.0.0
//
// Versions are SemVer 2.0.0 without build metadata, and numeric identifiers
// have at most 15 digits: npm semver changes behaviour for numbers above
// 2^53 - 1. Every other form of the npm grammar is refused, and so are the
// comparators >=0.0.0 and ^0.0.0, whose lower bound npm semver reads as "*".
package semverrange

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/mod/semver"
)

// maxLength is npm semver's version length limit, applied to ranges too.
const maxLength = 256

// versionPattern is the SemVer 2.0.0 pattern of semver.org without build
// metadata, with numeric identifiers of at most 15 digits.
var versionPattern = regexp.MustCompile(`^(0|[1-9]\d{0,14})\.(0|[1-9]\d{0,14})\.(0|[1-9]\d{0,14})` +
	`(?:-((?:0|[1-9]\d{0,14}|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d{0,14}|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?$`)

var (
	errTooLong             = errors.New("version range is longer than 256 bytes")
	errMalformedComparator = errors.New("version range has a missing or malformed comparator")
)

// Range is a parsed version range. Its zero value matches no version.
type Range struct {
	branches []branch
}

// branch holds when all of its comparators hold.
type branch []comparator

type comparator struct {
	// INVARIANT: operator is "", "<", "<=", ">" or ">=".
	operator string
	version  version
}

type version struct {
	core       [3]uint64
	prerelease string
}

// Parse parses a version range. Its errors do not quote the range.
func Parse(text string) (Range, error) {
	if len(text) > maxLength {
		return Range{}, errTooLong
	}
	var branches []branch
	for _, branchText := range strings.Split(text, " || ") {
		parsed, ok := parseBranch(branchText)
		if !ok {
			return Range{}, errMalformedComparator
		}
		branches = append(branches, parsed)
	}
	return Range{
		branches: branches,
	}, nil
}

// Matches reports whether a release version, after one leading "v" is
// removed, is in the range.
func (r Range) Matches(release string) bool {
	compared := strings.TrimPrefix(release, "v")
	if len(compared) > maxLength {
		return false
	}
	v, ok := parseVersion(compared)
	return ok && slices.ContainsFunc(r.branches, func(b branch) bool {
		return b.admits(v)
	})
}

func (b branch) admits(v version) bool {
	allHold := !slices.ContainsFunc(b, func(c comparator) bool {
		return !c.holds(v)
	})
	return allHold && (v.prerelease == "" || b.namesPrereleaseOfCore(v.core))
}

func (b branch) namesPrereleaseOfCore(core [3]uint64) bool {
	return slices.ContainsFunc(b, func(c comparator) bool {
		return c.version.prerelease != "" && c.version.core == core
	})
}

func (c comparator) holds(v version) bool {
	switch order := semver.Compare(v.semver(), c.version.semver()); {
	case order < 0:
		return strings.Contains(c.operator, "<")
	case order > 0:
		return strings.Contains(c.operator, ">")
	default:
		return c.operator == "" || strings.Contains(c.operator, "=")
	}
}

func parseBranch(text string) (branch, bool) {
	var comparators branch
	for _, field := range strings.Split(text, " ") {
		parsed, ok := parseComparator(field)
		if !ok {
			return nil, false
		}
		comparators = append(comparators, parsed...)
	}
	return comparators, true
}

func parseComparator(field string) ([]comparator, bool) {
	versionText := strings.TrimLeft(field, "<>=^")
	operator := field[:len(field)-len(versionText)]
	v, ok := parseVersion(versionText)
	if !ok || meansAnyVersion(operator, v) {
		return nil, false
	}
	switch operator {
	case "^":
		return expandCaret(v), true
	case "", "<", "<=", ">", ">=":
		return []comparator{
			{
				operator: operator,
				version:  v,
			},
		}, true
	default:
		return nil, false
	}
}

// npm semver reads >=0.0.0, also inside ^0.0.0, as "*".
func meansAnyVersion(operator string, v version) bool {
	return (operator == ">=" || operator == "^") && v == version{}
}

// expandCaret rewrites ^v as npm semver does: at least v, and below the next
// release that changes v's leftmost nonzero component.
func expandCaret(lower version) []comparator {
	return []comparator{
		{
			operator: ">=",
			version:  lower,
		},
		{
			operator: "<",
			version:  caretUpperBound(lower),
		},
	}
}

// caretUpperBound carries prerelease 0, the lowest prerelease, so that no
// prerelease of its own core is below it.
func caretUpperBound(lower version) version {
	bumped := slices.IndexFunc(lower.core[:2], func(n uint64) bool {
		return n > 0
	})
	if bumped < 0 {
		bumped = 2
	}
	upper := version{
		prerelease: "0",
	}
	upper.core[bumped] = lower.core[bumped] + 1
	return upper
}

func parseVersion(text string) (version, bool) {
	match := versionPattern.FindStringSubmatch(text)
	if match == nil {
		return version{}, false
	}
	v := version{
		prerelease: match[4],
	}
	for i := range v.core {
		// INVARIANT: the pattern leaves only decimal integers of at most 15 digits.
		v.core[i], _ = strconv.ParseUint(match[i+1], 10, 64)
	}
	return v, true
}

// semver is v in the form golang.org/x/mod/semver compares.
func (v version) semver() string {
	text := fmt.Sprintf("v%d.%d.%d", v.core[0], v.core[1], v.core[2])
	if v.prerelease == "" {
		return text
	}
	return text + "-" + v.prerelease
}
