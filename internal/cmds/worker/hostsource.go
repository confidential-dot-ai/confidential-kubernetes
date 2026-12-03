package worker

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// maxSymlinkHops bounds the links one host source may follow, as the kernel's
// MAXSYMLINKS does.
const maxSymlinkHops = 40

// boundHostSource is the source containerd's CRI binds for the hostPath p on
// the image staged at root: p's last component, if it is a symlink, resolved
// to its target, and p as written otherwise (containerd's
// ResolveSymbolicLink). nri-image-policy compares a static pod's host mounts
// against the floor by that bound source, so the floor must pin it. A path the
// staged image does not hold, such as one a unit creates at boot, stays as
// written; so does every path with no root, for a floor built without one.
func boundHostSource(root, p string) (string, error) {
	if root == "" {
		return p, nil
	}
	parent, err := resolveInRoot(root, path.Dir(p))
	if err != nil {
		return "", err
	}
	info, err := os.Lstat(filepath.Join(root, parent, path.Base(p)))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return p, nil
	case err != nil:
		return "", err
	case info.Mode()&fs.ModeSymlink == 0:
		return p, nil
	}
	return resolveInRoot(root, p)
}

// resolveInRoot resolves every symlink of the clean absolute path p as the
// image at root sees it, absolute targets naming paths under root. The part
// of p the image does not hold is kept lexically.
func resolveInRoot(root, p string) (string, error) {
	resolved := "/"
	pending := splitPath(p)
	for hops := 0; len(pending) > 0; {
		next := path.Join(resolved, pending[0])
		pending = pending[1:]
		info, err := os.Lstat(filepath.Join(root, next))
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return path.Join(append([]string{next}, pending...)...), nil
		case err != nil:
			return "", err
		case info.Mode()&fs.ModeSymlink == 0:
			resolved = next
			continue
		}
		if hops++; hops > maxSymlinkHops {
			return "", fmt.Errorf("host source %s follows more than %d symlinks", p, maxSymlinkHops)
		}
		target, err := os.Readlink(filepath.Join(root, next))
		if err != nil {
			return "", err
		}
		if path.IsAbs(target) {
			resolved = "/"
		}
		pending = append(splitPath(target), pending...)
	}
	return resolved, nil
}

// splitPath is p's components, without empty or "." ones.
func splitPath(p string) []string {
	var parts []string
	for _, part := range strings.Split(p, "/") {
		if part != "" && part != "." {
			parts = append(parts, part)
		}
	}
	return parts
}
