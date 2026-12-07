package worker

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/nodeservices"
)

// Stage publishes the chain pin of a document that names one, which sends
// the router to the route keys the NRI plugin stages from that chain, and
// none for a document that pins no chain.
func TestStagePublishesTheChainPin(t *testing.T) {
	pin := "3:" + strings.Repeat("ab", 32)
	for _, tc := range []struct {
		name  string
		chain string
	}{
		{name: "pinned", chain: pin},
		{name: "unpinned"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := testDocument(t)
			doc.Kubernetes.PodCIDR = "10.100.0.0/16"
			doc.Kubernetes.ServiceCIDR = "10.200.0.0/16"
			doc.Kubernetes.ClusterDNS = "10.200.0.10"
			doc.TA.Chain = tc.chain
			data := marshalDocument(t, doc)
			root := workerRoot(t)
			if err := stage(context.Background(), root, stagedDocument(t, data), tokenFile(t), launchedWith(t, data)); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(filepath.Join(root, nodeservices.PublicDir, nodeservices.ChainOutput))
			switch {
			case tc.chain == "" && !errors.Is(err, fs.ErrNotExist):
				t.Errorf("%s = %q, %v; want none", nodeservices.ChainOutput, got, err)
			case tc.chain != "" && (err != nil || string(got) != tc.chain+"\n"):
				t.Errorf("%s = %q, %v; want %q", nodeservices.ChainOutput, got, err, tc.chain+"\n")
			}
		})
	}
}
