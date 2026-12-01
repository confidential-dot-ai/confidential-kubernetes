package setversion

import "testing"

func TestCheck(t *testing.T) {
	for version, valid := range map[string]bool{
		"0.43.0":                true,
		"0.44.0-beta.1":         true,
		"0.44.0-rc1":            true,
		"":                      false,
		"v0.43.0":               false,
		"0.43":                  false,
		"0.043.0":               false,
		"0.44.0-beta.01":        false,
		"0.44.0-":               false,
		"0.44.0+build.1":        false,
		"0.44.0-beta.1+build.1": false,
	} {
		if err := Check(version); (err == nil) != valid {
			t.Errorf("Check(%q) = %v, want valid %t", version, err, valid)
		}
	}
}
