package workloadclaims

import (
	"strings"
	"testing"
)

func TestParseMeshPeerWorkloadsErrorsOmitTheValue(t *testing.T) {
	const secret = "s3cr3t!token"
	for _, value := range []string{secret, "worker," + secret, secret + "," + secret} {
		_, err := ParseMeshPeerWorkloads(value)
		if err == nil {
			t.Fatalf("ParseMeshPeerWorkloads(%q) = nil error", value)
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("ParseMeshPeerWorkloads(%q) error %q quotes the value", value, err)
		}
	}
	if _, err := ParseMeshPeerWorkloads("worker,worker"); err == nil || strings.Contains(err.Error(), "worker") {
		t.Errorf("ParseMeshPeerWorkloads(duplicate) = %v, want a refusal without the value", err)
	}
}
