package fileutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// NewFile is one member of a file set written together.
type NewFile struct {
	Name string
	Data []byte
	Mode os.FileMode
}

// WriteNewDir creates dir, which must not exist, and writes files into it,
// each of which must not exist either. A failed write removes dir again, so
// no caller leaves half a set behind.
func WriteNewDir(dir string, mode os.FileMode, files []NewFile) error {
	if err := os.Mkdir(dir, mode); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	if err := writeAll(dir, files); err != nil {
		os.RemoveAll(dir)
		return err
	}
	return nil
}

func writeAll(dir string, files []NewFile) error {
	for _, file := range files {
		if err := WriteNew(filepath.Join(dir, file.Name), file.Data, file.Mode); err != nil {
			return err
		}
	}
	return nil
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
