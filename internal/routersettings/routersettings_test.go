package routersettings

import (
	"strconv"
	"testing"
)

func TestLongKeepAliveWorkloadLimit(t *testing.T) {
	names := make([]string, 65)
	for i := range names {
		names[i] = "api-" + strconv.Itoa(i)
	}
	if err := ValidateLongKeepAliveWorkloads(names[:64]); err != nil {
		t.Fatal(err)
	}
	if err := ValidateLongKeepAliveWorkloads(names); err == nil {
		t.Fatal("accepted 65 names")
	}
}
