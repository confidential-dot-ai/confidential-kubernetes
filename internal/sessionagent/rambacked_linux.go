//go:build linux

package sessionagent

import (
	"os"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/fileutil"
)

func requireRAMBacked(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	return fileutil.RequireRAMBackedRoot(root)
}
