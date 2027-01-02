package fileutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// NewFile is one member of a file set written together.
type NewFile struct {
	Name string
	Data []byte
	Mode os.FileMode
}

// WriteNewDir creates dir, which must not exist, and writes files into it,
// each of which must not exist either. A failed write removes dir again, so
// no caller leaves half a set behind. dir's parent is resolved once and dir is
// created, written and removed through handles from it, so a later change to
// dir's ancestors does not redirect the files or the cleanup.
func WriteNewDir(dir string, mode os.FileMode, files []NewFile) error {
	return writeNewDir(dir, mode, files, writeMember)
}

func writeNewDir(dir string, mode os.FileMode, files []NewFile, write func(*os.Root, NewFile) error) error {
	parentPath, name, err := splitNewDir(dir)
	if err != nil {
		return err
	}
	parent, err := os.OpenRoot(parentPath)
	if err != nil {
		return fmt.Errorf("open the parent of %s: %w", dir, err)
	}
	defer parent.Close()
	if err := parent.Mkdir(name, mode); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	if err := writeAll(parent, name, files, write); err != nil {
		// A directory that could not be removed is named: a rerun refuses dir.
		if rmErr := parent.RemoveAll(name); rmErr != nil {
			err = errors.Join(err, fmt.Errorf("the unfinished directory was left behind: %w", rmErr))
		}
		return fmt.Errorf("write %s: %w", dir, err)
	}
	return nil
}

func splitNewDir(dir string) (parent, name string, err error) {
	parent, name = filepath.Split(strings.TrimRight(dir, "/"))
	if name == "" || name == "." || name == ".." {
		return "", "", fmt.Errorf("create %s: not a new directory name", dir)
	}
	if parent == "" {
		parent = "."
	}
	return parent, name, nil
}

func writeAll(parent *os.Root, name string, files []NewFile, write func(*os.Root, NewFile) error) error {
	created, err := parent.OpenRoot(name)
	if err != nil {
		return err
	}
	defer created.Close()
	for _, file := range files {
		if err := write(created, file); err != nil {
			return err
		}
	}
	return nil
}

func writeMember(dir *os.Root, file NewFile) error {
	f, err := dir.OpenFile(file.Name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, file.Mode)
	if err != nil {
		return err
	}
	_, err = f.Write(file.Data)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}

// WriteNew writes data to path, which must not exist. A failed write removes
// path again.
func WriteNew(path string, data []byte, mode os.FileMode) error {
	return writeNew(path, data, mode, (*os.File).Close)
}

func writeNew(path string, data []byte, mode os.FileMode, closeFile func(*os.File) error) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if closeErr := closeFile(f); err == nil {
		err = closeErr
	}
	if err != nil {
		// A file that could not be removed is named: a rerun refuses the path.
		if rmErr := os.Remove(path); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			err = errors.Join(err, fmt.Errorf("the unfinished file was left behind: %w", rmErr))
		}
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// WriteNewDurable is WriteNew, synced: the data, then the directory that
// names it. A failed write or sync removes path again. The file is created,
// removed and synced through one handle on its directory, so the directory
// synced is the one the kernel resolved path to, symlinks included.
func WriteNewDurable(path string, data []byte, mode os.FileMode) error {
	return writeNewDurable(path, data, mode, (*os.File).Sync)
}

func writeNewDurable(path string, data []byte, mode os.FileMode, syncFile func(*os.File) error) error {
	// Split keeps a ".." that follows a symlink, which Dir would resolve lexically.
	dir, name := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	_, err = f.Write(data)
	if err == nil {
		err = syncFile(f)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		var directory *os.File
		if directory, err = root.Open("."); err == nil {
			err = syncAndClose(directory, syncFile)
		}
	}
	if err != nil {
		// A file that could not be removed is named: a rerun refuses the path.
		if rmErr := root.Remove(name); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			err = errors.Join(err, fmt.Errorf("the unfinished file was left behind: %w", rmErr))
		}
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}
