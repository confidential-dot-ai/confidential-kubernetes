package workflows

import (
	"os"
	"regexp"
	"testing"
)

// TestKubectlPinFollowsTheKindNode holds install-cluster-tools.sh's kubectl
// to the Kubernetes version of the kind node the cluster harness starts: a
// node bump that leaves kubectl behind fails here, not inside the harness.
func TestKubectlPinFollowsTheKindNode(t *testing.T) {
	find := func(file, pattern string) string {
		t.Helper()
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		m := regexp.MustCompile(pattern).FindSubmatch(raw)
		if m == nil {
			t.Fatalf("%s: no match for %s", file, pattern)
		}
		return string(m[1])
	}
	node := find("../../test/integration/cluster/lib.sh", `kindest/node:(v[0-9]+\.[0-9]+\.[0-9]+)@sha256:`)
	kubectl := find("../../.github/scripts/install-cluster-tools.sh", `(?m)^version=(v[0-9]+\.[0-9]+\.[0-9]+)$`)
	if node != kubectl {
		t.Errorf("kubectl is pinned at %s and the kind node at %s: move version and sha256 in install-cluster-tools.sh with the node image", kubectl, node)
	}
}
