//go:build !c8s_node

package taha

import (
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/confidential-dot-ai/attestation-go/refvalues"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/taconn"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// A worker image accepted on the chain is removed with one entry, only once
// confirmed, and removing it again writes nothing.
func TestRemoveNodeUndoesAcceptNode(t *testing.T) {
	f := newNodeFixture(t)
	replica := &racedReplica{entries: []cdschain.Entry{f.chain.Genesis}}
	srv := httptest.NewServer(replica)
	defer srv.Close()
	dir := t.TempDir()
	documentPath, imagePath := filepath.Join(dir, "worker.yaml"), filepath.Join(dir, "worker-image.json")
	if err := errors.Join(os.WriteFile(documentPath, marshal(t, f.doc), 0o600), os.WriteFile(imagePath, f.image, 0o600)); err != nil {
		t.Fatal(err)
	}
	o := &options{Options: taconn.Options{URL: srv.URL, Insecure: true, OperatorKey: writeOperatorKey(t, f.key), Timeout: 5 * time.Second}, stateDir: t.TempDir()}
	accept := newAcceptNodeCmd(o)
	accept.SetArgs([]string{"--worker-document", documentPath, "--worker-image", imagePath})
	accept.SetIn(strings.NewReader("y\n"))
	if err := accept.Execute(); err != nil {
		t.Fatal(err)
	}
	remove := func(answer string) (string, error) {
		cmd := newRemoveNodeCmd(o)
		cmd.SetArgs([]string{"--worker-image", imagePath})
		var out strings.Builder
		cmd.SetIn(strings.NewReader(answer))
		cmd.SetOut(&out)
		err := cmd.Execute()
		return out.String(), err
	}

	if _, err := remove("n\n"); err == nil || replica.head().Seq != 1 {
		t.Fatalf("not confirmed: %v, head %d, want an error and head 1", err, replica.head().Seq)
	}
	if _, err := remove("y\n"); err != nil {
		t.Fatal(err)
	}
	state, err := cdschain.Verify(replica.entries)
	if err != nil {
		t.Fatal(err)
	}
	left, err := refvalues.Parse([]byte(state.Nodes))
	if err != nil || state.Head.Seq != 2 || len(left.Images) != 1 || left.Images[0].Name != f.launched.Name {
		t.Fatalf("at head %d the chain certifies %+v, %v, want the launch file's node alone at head 2", state.Head.Seq, left.Images, err)
	}
	out, err := remove("")
	if want := fmt.Sprintf("not certified at head 2 (%s): nothing written\n", state.Head.Hash); err != nil || out != want || replica.head().Seq != 2 {
		t.Fatalf("the second removal printed %q, %v, want %q", out, err, want)
	}
}
