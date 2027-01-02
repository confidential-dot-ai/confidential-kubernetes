package checkflags

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/verify/policy"
)

const (
	digest           = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	otherDigest      = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	pin              = "sha256:" + digest
	urlPinWithComma  = "https://r.example/a,b#" + otherDigest
	digestSet        = `{"mode":"set","refs":[{"sha256":"sha256:` + digest + `"}]}`
	urlSet           = `{"mode":"set","refs":[{"sha256":"sha256:` + otherDigest + `","url":"https://r.example/a,b"}]}`
	bothSet          = `{"mode":"set","refs":[{"sha256":"sha256:` + digest + `"},{"sha256":"sha256:` + otherDigest + `","url":"https://r.example/a,b"}]}`
	omitted          = `{"mode":"omit"}`
	identityOperator = `{"identities":[{"url":"https://o.example"}],"mode":"set"}`
	tdxOnly          = `{"platforms":["tdx"],"tdx_tcb_statuses":["UpToDate"]}`
)

var readers = map[string]func([]string) (any, error){
	"--boot":    bootCheck,
	"--cluster": clusterCheck,
	"--policy":  workloadCheck,
}

var members = map[string]string{
	"--boot":    "boot",
	"--cluster": "cluster",
	"--policy":  "policy",
}

func requireParses(t *testing.T, flag string, check any) {
	t.Helper()
	if err := parseWith(flag, check); err != nil {
		t.Errorf("%s: %v", flag, err)
	}
}

// parseWith parses a policy with check as the member of flag, an identity operator, TDX only and the other release checks omitted.
func parseWith(flag string, check any) error {
	raw, err := jcs.Marshal(check)
	if err != nil {
		return err
	}
	checks := map[string]json.RawMessage{
		"boot":     json.RawMessage(omitted),
		"cluster":  json.RawMessage(omitted),
		"operator": json.RawMessage(identityOperator),
		"policy":   json.RawMessage(omitted),
		"tee":      json.RawMessage(tdxOnly),
	}
	checks[members[flag]] = raw
	doc, err := jcs.Marshal(map[string]any{
		"checks": checks,
		"schema": "c8s.verify-policy/v1",
	})
	if err != nil {
		return err
	}
	_, err = policy.Parse(doc)
	return err
}

func TestReleaseCheckValuesGiveTheirCheck(t *testing.T) {
	tests := map[string]struct {
		flag   string
		values []string
		want   string
	}{
		"digest pin": {
			flag:   "--boot",
			values: []string{pin},
			want:   digestSet,
		},
		"url pin keeps a comma": {
			flag:   "--boot",
			values: []string{urlPinWithComma},
			want:   urlSet,
		},
		"two pins": {
			flag:   "--cluster",
			values: []string{pin, urlPinWithComma},
			want:   bothSet,
		},
		"allowlist digest": {
			flag:   "--policy",
			values: []string{pin},
			want:   digestSet,
		},
		"operator": {
			flag:   "--cluster",
			values: []string{"operator"},
			want:   `{"mode":"operator"}`,
		},
		"operator on policy": {
			flag:   "--policy",
			values: []string{"operator"},
			want:   `{"mode":"operator"}`,
		},
		"omit": {
			flag:   "--boot",
			values: []string{"omit"},
			want:   omitted,
		},
	}
	for name, tt := range tests {
		check, err := readers[tt.flag](tt.values)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if raw, _ := jcs.Marshal(check); string(raw) != tt.want {
			t.Errorf("%s: check differs from the want", name)
		}
		requireParses(t, tt.flag, check)
	}
}

func TestReleaseCheckValuesRefused(t *testing.T) {
	tests := map[string]map[string][]string{
		"--boot": {
			"no values":                  nil,
			"upper-case hex":             {"sha256:" + strings.ToUpper(digest)},
			"63 digits":                  {pin[:len(pin)-1]},
			"sha256 alone":               {"sha256:"},
			"untagged digest":            {digest},
			"pins in one value":          {pin + ",sha256:" + otherDigest},
			"url pins in one value":      {"https://r.example/a#" + digest + "," + urlPinWithComma},
			"two modes":                  {"operator", "omit"},
			"omit with a pin":            {"omit", pin},
			"a pin with omit":            {pin, "omit"},
			"unknown mode":               {"Omit"},
			"empty value":                {""},
			"leading space":              {" " + pin},
			"trailing newline":           {pin + "\n"},
			"mode with a trailing space": {"operator "},
		},
		"--cluster": {
			"upper-case hex in a url": {"https://r.example/a#" + strings.ToUpper(digest)},
			"url without a fragment":  {"https://r.example/a"},
			"http url":                {"http://r.example/a#" + digest},
			"a mode twice":            {"omit", "omit"},
			"unknown channel":         {"channel:nightly"},
			"channel without a name":  {"channel:"},
		},
		"--policy": {
			"65 digits":     {pin + "0"},
			"url on policy": {urlPinWithComma},
			"a pin twice":   {pin, pin},
		},
	}
	for flag, rows := range tests {
		for name, values := range rows {
			_, err := readers[flag](values)
			if err == nil || strings.Contains(err.Error(), digest[:16]) || strings.Contains(err.Error(), "example") {
				t.Errorf("%s %s: accepted, or the error quotes the value: %v", flag, name, err)
			}
		}
	}
}

func TestAURLPinFollowsThePolicyURLRule(t *testing.T) {
	urls := map[string]string{
		"no host":            "https://",
		"userinfo":           "https://user@r.example/a",
		"space":              "https://r.example/a b",
		"newline":            "https://r.example/a\n",
		"backslash":          `https://r.example/a\b`,
		"no-break space":     "https://r.example/a\u00a0b",
		"byte order mark":    "https://r.example/a\ufeffb",
		"underscore in host": "https://r_example/a",
		"six-digit port":     "https://r.example:123456/a",
		"port not a number":  "https://r.example:ab/a",
		"comma in the path":  "https://r.example/a,b",
		"ipv6 host and port": "https://[::1]:8443/a",
		"host only":          "https://r.example",
		"query":              "https://r.example?x=1",
	}
	for name, url := range urls {
		_, pinErr := bootCheck([]string{url + "#" + digest})
		parseErr := parseWith("--boot", pinSet{
			Mode: "set",
			Refs: []any{
				policy.ManifestDigest{
					URL:    url,
					SHA256: pin,
				},
			},
		})
		if (pinErr == nil) != (parseErr == nil) {
			t.Errorf("%s: --boot and policy.Parse disagree: %v, %v", name, pinErr, parseErr)
		}
	}
}

func TestNoChannelIsBuiltIn(t *testing.T) {
	if len(bootChannels) != 0 || len(clusterChannels) != 0 || len(workloadChannels) != 0 {
		t.Fatal("a channel table has entries")
	}
	flags := map[string]string{
		"channel:confos-boot": "--boot",
		"channel:c8s":         "--cluster",
		"channel:confidential-inference:production": "--policy",
		"channel:confidential-inference:staging":    "--policy",
	}
	for value, flag := range flags {
		if _, err := readers[flag]([]string{value}); err == nil || !strings.Contains(err.Error(), "not a built-in channel") {
			t.Errorf("%s %s: accepted, or refused by another rule: %v", flag, value, err)
		}
	}
}

func TestAChannelGivesItsTableCheckOnItsFlagOnly(t *testing.T) {
	addFixtureChannels(t)
	tests := map[string]struct {
		flag   string
		table  any
		ranged any
	}{
		"fixture-boot": {
			flag:   "--boot",
			table:  bootFixture(fixtureSigned(">=1.0.0")),
			ranged: bootFixture(fixtureSigned(">=1.2.0")),
		},
		"fixture-cluster": {
			flag:   "--cluster",
			table:  clusterFixture(fixtureSigned(">=1.0.0")),
			ranged: clusterFixture(fixtureSigned(">=1.2.0")),
		},
		"fixture-workload": {
			flag:   "--policy",
			table:  workloadFixture(fixtureSigned(">=1.0.0")),
			ranged: workloadFixture(fixtureSigned(">=1.2.0")),
		},
	}
	for name, tt := range tests {
		requireCheck(t, tt.flag, "channel:"+name, tt.table)
		requireCheck(t, tt.flag, "channel:"+name+"@>=1.2.0", tt.ranged)
		requireRefused(t, tt.flag, "channel:"+name+"@")
		requireRefused(t, tt.flag, "channel:"+strings.ToUpper(name))
		for flag := range readers {
			if flag != tt.flag {
				requireRefused(t, flag, "channel:"+name)
			}
		}
	}
}

// addFixtureChannels adds one channel to each table until the test ends.
func addFixtureChannels(t *testing.T) {
	bootChannels["fixture-boot"] = bootFixture(fixtureSigned(">=1.0.0"))
	clusterChannels["fixture-cluster"] = clusterFixture(fixtureSigned(">=1.0.0"))
	workloadChannels["fixture-workload"] = workloadFixture(fixtureSigned(">=1.0.0"))
	t.Cleanup(func() {
		delete(bootChannels, "fixture-boot")
		delete(clusterChannels, "fixture-cluster")
		delete(workloadChannels, "fixture-workload")
	})
}

func fixtureSigned(semverRange string) policy.SignedChannel {
	return policy.SignedChannel{
		Mode:             "signed_channel",
		URLPrefix:        "https://r.example/releases/",
		SigstoreWorkflow: "https://r.example/org/repo/.github/workflows/release.yml",
		SemverRange:      semverRange,
	}
}

func bootFixture(signed policy.SignedChannel) policy.BootChannel {
	return policy.BootChannel{
		SignedChannel: signed,
		AllowedNames:  []policy.BootName{policy.BootTA},
	}
}

func clusterFixture(signed policy.SignedChannel) policy.ClusterChannel {
	return policy.ClusterChannel{
		SignedChannel: signed,
	}
}

func workloadFixture(signed policy.SignedChannel) policy.WorkloadChannel {
	return policy.WorkloadChannel{
		SignedChannel: signed,
		Product:       "fixture-product",
		Channel:       "production",
	}
}

func requireCheck(t *testing.T, flag, value string, want any) {
	t.Helper()
	check, err := readers[flag]([]string{value})
	if err != nil || !reflect.DeepEqual(check, want) {
		t.Errorf("%s %s: check differs from the want: %v", flag, value, err)
		return
	}
	requireParses(t, flag, check)
}

func requireRefused(t *testing.T, flag, value string) {
	t.Helper()
	if _, err := readers[flag]([]string{value}); err == nil {
		t.Errorf("%s %s: accepted", flag, value)
	}
}
