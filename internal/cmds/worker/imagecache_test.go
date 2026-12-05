package worker

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/nodeservices"
)

// containerd-data-disk.sh backs containerd's root with the host's disk only on
// the "true" this publishes; any other content keeps the root in memory.
func TestStagePublishesTheImageCacheChoice(t *testing.T) {
	root := workerRoot(t)
	marker := filepath.Join(root, nodeservices.PublicDir, nodeservices.ImageCacheDiskOutput)
	for _, tc := range []struct {
		name string
		disk bool
		want string
	}{
		{"opted in", true, "true\n"},
		{"default", false, "false\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := testDocument(t)
			doc.ImageCacheDisk = tc.disk
			data := marshalDocument(t, doc)
			if err := stage(context.Background(), root, stagedDocument(t, data), tokenFile(t), launchedWith(t, data)); err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(marker); err != nil || string(got) != tc.want {
				t.Fatalf("%s = %q, %v; want %q", nodeservices.ImageCacheDiskOutput, got, err, tc.want)
			}
		})
	}
}

func TestStageRemovesTheImageCacheChoiceWhenItFails(t *testing.T) {
	doc := testDocument(t)
	doc.ImageCacheDisk = true
	data := marshalDocument(t, doc)
	root := workerRoot(t)
	if err := stage(context.Background(), root, stagedDocument(t, data), tokenFile(t), launchedWith(t, data)); err != nil {
		t.Fatal(err)
	}
	if err := stage(context.Background(), root, stagedDocument(t, data), tokenFile(t), launchedWith(t, []byte("another document"))); err == nil {
		t.Fatal("staged a document the launch did not bind")
	}
	if _, err := os.Stat(filepath.Join(root, nodeservices.PublicDir, nodeservices.ImageCacheDiskOutput)); !os.IsNotExist(err) {
		t.Fatalf("the opt-in survived a failed staging: %v", err)
	}
}

func TestNewDraftsTheImageCacheDisk(t *testing.T) {
	pinPath, caPath := newFiles(t, "192.168.0.0/16")
	base := append([]string{"--ta-address", "ta.acme.example:8443", "--ta-pin", pinPath, "--tls-san", "c8s.acme.example"}, kubernetesFlags(caPath)...)
	for _, tc := range []struct {
		name string
		args []string
		want bool
	}{
		{"flag", []string{"--image-cache-disk"}, true},
		{"no flag", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stdout, err := runNew(t, append(append([]string{}, base...), tc.args...)...)
			if err != nil {
				t.Fatal(err)
			}
			doc, err := Parse([]byte(stdout))
			if err != nil {
				t.Fatal(err)
			}
			if doc.ImageCacheDisk != tc.want {
				t.Fatalf("imageCacheDisk = %v, want %v", doc.ImageCacheDisk, tc.want)
			}
			if !tc.want && strings.Contains(stdout, "imageCacheDisk") {
				t.Fatalf("drafted imageCacheDisk no flag named:\n%s", stdout)
			}
		})
	}
}
