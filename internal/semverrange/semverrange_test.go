package semverrange

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Bump: re-copy test-vectors/provenance.json from the spec repo at a new commit, then update specCommit and specVectorsSHA256.
const (
	specCommit        = "0c56475593261e5c5c97decb8aa2ac47d0c2f415"
	specVectorsSHA256 = "9cc83b1fb35bc3c6b7cd73f1b85e32b5e0c1e7304aba9b00ae6155aec68443a2"
)

type vectorCase struct {
	Name  string `json:"name"`
	Input struct {
		Step        string `json:"step"`
		SemverRange string `json:"semver_range"`
		Version     string `json:"version"`
	} `json:"input"`
	Expected bool `json:"expected"`
}

func TestSpecVectors(t *testing.T) {
	counts := map[string]int{}
	for _, vc := range readSpecVectors(t) {
		if vc.Input.Step != "semver_range" && vc.Input.Step != "semver_match" {
			continue
		}
		counts[vc.Input.Step]++
		t.Run(vc.Name, func(t *testing.T) {
			r, err := Parse(vc.Input.SemverRange)
			accepted := err == nil && (vc.Input.Step == "semver_range" || r.Matches(vc.Input.Version))
			if accepted != vc.Expected {
				t.Errorf("accepted = %v, want %v", accepted, vc.Expected)
			}
		})
	}
	if counts["semver_range"] != 4 || counts["semver_match"] != 8 {
		t.Errorf("ran %d semver_range and %d semver_match cases, want 4 and 8", counts["semver_range"], counts["semver_match"])
	}
}

func readSpecVectors(t *testing.T) []vectorCase {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "provenance.json"))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	if hex.EncodeToString(digest[:]) != specVectorsSHA256 {
		t.Fatalf("testdata/provenance.json is not the copy from spec commit %s", specCommit)
	}
	var vectors struct {
		Cases []vectorCase `json:"cases"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal("testdata/provenance.json does not decode")
	}
	return vectors.Cases
}

var longestRange = strings.Repeat(">=1.0.0 ", 31) + "<=1.2.30"

func TestLongestRangeIsAccepted(t *testing.T) {
	if _, err := Parse(longestRange); len(longestRange) != maxLength || err != nil {
		t.Errorf("longestRange has %d bytes and Parse returned %v", len(longestRange), err)
	}
}

// Each accepted form with its npm semver 7 meaning: versions in and out of the range.
// Every row lists at least one version in the range.
func TestAcceptedForms(t *testing.T) {
	tests := map[string]struct {
		in  []string
		out []string
	}{
		"1.2.3": {
			in:  []string{"1.2.3", "v1.2.3"},
			out: []string{"1.2.2", "1.2.4", "1.2.3-rc.1"},
		},
		">1.2.3": {
			in:  []string{"1.2.4", "2.0.0"},
			out: []string{"1.2.3", "1.2.4-rc.1"},
		},
		">=1.2.3": {
			in:  []string{"1.2.3"},
			out: []string{"1.2.2"},
		},
		"<1.2.3": {
			in:  []string{"0.0.0", "1.2.2"},
			out: []string{"1.2.3", "1.2.3-rc.1"},
		},
		"<=1.2.3": {
			in:  []string{"1.2.3"},
			out: []string{"1.2.4"},
		},
		"^1.2.3": {
			in:  []string{"1.2.3", "1.9.0", "1.99.0"},
			out: []string{"1.2.2", "2.0.0", "2.0.0-rc.1", "1.3.0-rc.1"},
		},
		"^0.2.3": {
			in:  []string{"0.2.9"},
			out: []string{"0.2.2", "0.3.0"},
		},
		"^0.0.3": {
			in:  []string{"0.0.3"},
			out: []string{"0.0.4"},
		},
		"^1.2.3-rc.1": {
			in:  []string{"1.2.3-rc.2", "1.2.3"},
			out: []string{"1.2.4-rc.1"},
		},
		"^1.2.3-rc.2": {
			in:  []string{"1.2.3-rc.2", "1.2.3-rc.10", "1.2.3", "1.5.0"},
			out: []string{"1.2.3-rc.1", "1.2.4-rc.1", "2.0.0"},
		},
		">=1.2.3 <1.3.0": {
			in:  []string{"1.2.9"},
			out: []string{"1.2.2", "1.3.0"},
		},
		">=1.2.3 <2.0.0": {
			in:  []string{"1.9.9"},
			out: []string{"1.9.9-rc.1"},
		},
		">=1.2.3-rc.1 <1.3.0": {
			in:  []string{"1.2.3-rc.1", "1.2.3"},
			out: []string{"1.2.3-beta", "1.2.4-rc.1"},
		},
		">=1.2.3-rc.2": {
			in:  []string{"1.2.3-rc.10"},
			out: []string{"1.2.3-rc.1"},
		},
		">=1.2.3-beta": {
			in:  []string{"1.2.3-beta"},
			out: []string{"1.2.3-alpha"},
		},
		">=1.2.3-alpha": {
			in:  []string{"1.2.3-alpha.1"},
			out: []string{"1.2.3-0"},
		},
		">=0.0.0-0": {
			in:  []string{"0.0.0-rc.1", "1.2.3"},
			out: []string{"1.2.3-rc.1"},
		},
		">=1.2.3-0": {
			in:  []string{"1.2.3-x-y.0"},
			out: []string{"1.2.2"},
		},
		"1.2.3-0a": {
			in:  []string{"1.2.3-0a"},
			out: []string{"1.2.3-0b"},
		},
		">=1.2.3-0a": {
			in:  []string{"1.2.3-0b"},
			out: []string{"1.2.3-1"},
		},
		"1.2.3--": {
			in:  []string{"1.2.3--"},
			out: []string{"1.2.3-0"},
		},
		"1.2.3 || ^2.0.0": {
			in:  []string{"1.2.3", "2.1.0"},
			out: []string{"1.2.4", "3.0.0"},
		},
		"1.2.3 || >=2.0.0": {
			in:  []string{"1.2.3", "2.1.0"},
			out: []string{"1.5.0"},
		},
		">=1.0.0 <1.1.0 || >=2.0.0 <2.1.0": {
			in:  []string{"1.0.5"},
			out: []string{"1.5.0"},
		},
		">=1.0.0 || >=2.0.0-rc.1": {
			in:  []string{"2.0.0-rc.2"},
			out: []string{"1.5.0-rc.1"},
		},
		"1.2.3-rc.1 || >=1.0.0": {
			in:  []string{"1.2.3-rc.1", "1.5.0"},
			out: []string{"1.2.3-rc.2"},
		},
		">1.2.3-1": {
			in:  []string{"1.2.3-alpha"},
			out: []string{"1.2.3-0"},
		},
		">1.2.3-rc": {
			in:  []string{"1.2.3-rc.1", "1.2.3-rc-1", "1.2.3-rd"},
			out: []string{"1.2.3-rc"},
		},
		"999999999999999.0.0": {
			in:  []string{"999999999999999.0.0"},
			out: []string{"999999999999999.0.1"},
		},
		"999999999999999.0.0-999999999999999": {
			in:  []string{"999999999999999.0.0-999999999999999"},
			out: []string{"999999999999999.0.0-999999999999998"},
		},
		"^999999999999999.0.0": {
			in:  []string{"999999999999999.5.0"},
			out: []string{"999999999999998.0.0"},
		},
		longestRange: {
			in:  []string{"1.2.3"},
			out: []string{"1.2.31"},
		},
	}
	for rangeText, tt := range tests {
		t.Run(rangeText, func(t *testing.T) {
			if len(tt.in) == 0 {
				t.Fatal("an accepted form lists no version in the range")
			}
			r, err := Parse(rangeText)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			for _, v := range tt.in {
				if !r.Matches(v) {
					t.Errorf("%q is not in the range", v)
				}
			}
			for _, v := range tt.out {
				if r.Matches(v) {
					t.Errorf("%q is in the range", v)
				}
			}
		})
	}
}

func TestCaretUpperBoundAdmitsNoPrereleaseOfItsCore(t *testing.T) {
	r, err := Parse("^1.2.3 >=2.0.0-rc.1")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"2.0.0-rc.1", "2.0.0"} {
		if r.Matches(v) {
			t.Errorf("%q is in the range", v)
		}
	}
}

func TestUppercasePrereleasesSortBeforeLowercase(t *testing.T) {
	r, err := Parse(">1.2.3-rc")
	if err != nil {
		t.Fatal(err)
	}
	if r.Matches("1.2.3-RC.1") {
		t.Error("1.2.3-RC.1 is above 1.2.3-rc")
	}
}

func TestRefusedForms(t *testing.T) {
	tests := map[string]string{
		"empty":                    "",
		"blank":                    " ",
		"star":                     "*",
		"x":                        "x",
		"capital x":                "X",
		"x range":                  "1.x",
		"x patch":                  "1.2.x",
		"star patch":               "1.2.*",
		"partial major":            "1",
		"partial minor":            "1.2",
		"partial after operator":   ">=1.2",
		"partial after caret":      "^1.2",
		"four components":          "1.2.3.4",
		"tilde":                    "~1.2.3",
		"tilde greater":            "~>1.2.3",
		"hyphen range":             "1.2.3 - 2.0.0",
		"equals sign":              "=1.2.3",
		"leading v":                "v1.2.3",
		"v after operator":         ">=v1.2.3",
		"space after operator":     ">= 1.2.3",
		"space after caret":        "^ 1.2.3",
		"two spaces":               ">=1.2.3  <2.0.0",
		"leading space":            " 1.2.3",
		"trailing space":           "1.2.3 ",
		"or without spaces":        "1.2.3||2.0.0",
		"or without right space":   "1.2.3 ||2.0.0",
		"trailing or":              "1.2.3 || ",
		"leading or":               " || 1.2.3",
		"bare or":                  "||",
		"empty middle branch":      "1.2.3 ||  || 2.0.0",
		"single bar":               "1.2.3 | 2.0.0",
		"comma":                    ">=1.2.3, <2.0.0",
		"build metadata":           "1.2.3+build",
		"leading zero major":       "01.2.3",
		"leading zero minor":       "1.02.3",
		"leading zero patch":       "1.2.03",
		"leading zero prerelease":  "1.2.3-rc.01",
		"empty prerelease":         "1.2.3-",
		"empty prerelease part":    "1.2.3-rc..1",
		"underscore in prerelease": "1.2.3-rc_1",
		"negative major":           "-1.2.3",
		"tab separator":            "1.2.3\t<2.0.0",
		"tab after comparator":     ">=1.2.3\t<2.0.0",
		"newline separator":        "1.2.3\n<2.0.0",
		"trailing newline":         "1.2.3\n",
		"no-break space separator": "1.2.3\u00a0<2.0.0",
		"double equals":            "==1.2.3",
		"reversed operator":        "=>1.2.3",
		"double caret":             "^^1.2.3",
		"operator before caret":    ">=^1.2.3",
		"negation":                 "!1.2.3",
		"tag name":                 "latest",
		"16-digit major":           "1000000000000000.0.0",
		"16-digit prerelease":      "1.2.3-1000000000000000",
		"zero lower bound":         ">=0.0.0",
		"zero lower bound branch":  "1.2.3-rc.1 || >=0.0.0",
		"zero caret":               "^0.0.0",
		"zero caret in a branch":   "^0.0.0 0.0.0-rc.1",
		"longer than 256 bytes":    longestRange + "0",
	}
	for name, rangeText := range tests {
		t.Run(name, func(t *testing.T) {
			if r, err := Parse(rangeText); err == nil || r.Matches("1.2.3") {
				t.Error("Parse accepted the range or its result matched")
			}
		})
	}
}

func TestMatchesRefusesMalformedReleaseVersions(t *testing.T) {
	oneTwoThreeAndItsPrereleases := ">=1.2.3-0 <=1.2.3"
	r, err := Parse(oneTwoThreeAndItsPrereleases)
	if err != nil {
		t.Fatal(err)
	}
	for _, release := range []string{
		"vv1.2.3",
		"V1.2.3",
		"=1.2.3",
		" 1.2.3",
		"1.2.3 ",
		"1.2.3+build",
		"01.2.3",
		"1.2",
		"1000000000000000.0.0",
		"1.2.3-01",
		"1.2.3-rc..1",
		"1.2.3\n",
		"v",
		"",
		"v1.2.3-" + strings.Repeat("a", 251),
	} {
		if r.Matches(release) {
			t.Errorf("%q matched", release)
		}
	}
	if !r.Matches("v1.2.3-" + strings.Repeat("a", 250)) {
		t.Error("a release version of 256 bytes after its leading v did not match")
	}
}

func TestZeroRangeMatchesNothing(t *testing.T) {
	if (Range{}).Matches("1.2.3") {
		t.Error("the zero Range matched a version")
	}
}

func TestParseErrorsDoNotQuoteTheRange(t *testing.T) {
	for _, rangeText := range []string{
		"^1.2.3-marker ||",
		"1.2.3 marker",
		strings.Repeat("marker", 50),
	} {
		if _, err := Parse(rangeText); err == nil || strings.Contains(err.Error(), "marker") {
			t.Errorf("Parse error %v", err)
		}
	}
}
