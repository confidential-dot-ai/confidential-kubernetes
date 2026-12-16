// Package readutil reads complete documents with a byte limit.
package readutil

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
)

// ErrTooLarge reports a document exceeding its byte limit.
var ErrTooLarge = errors.New("document exceeds byte limit")

// ReadAll reads at most maxBytes+1 bytes and returns no data on failure.
// Read errors take precedence over overflow. The caller owns the reader.
func ReadAll(r io.Reader, maxBytes int64) ([]byte, error) {
	if maxBytes < 0 || maxBytes == math.MaxInt64 {
		return nil, fmt.Errorf("invalid byte limit %d", maxBytes)
	}
	body, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > maxBytes {
		return nil, ErrTooLarge
	}
	return body, nil
}

// ReadRegularFile requires a non-empty file of 1..maxBytes (follows symlinks; blocks on FIFOs).
func ReadRegularFile(path string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 || maxBytes == math.MaxInt64 {
		return nil, fmt.Errorf("invalid byte limit %d", maxBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 {
		return nil, fmt.Errorf("%s must be a regular file containing 1..%d bytes", path, maxBytes)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("%s must be a regular file containing 1..%d bytes: %w", path, maxBytes, ErrTooLarge)
	}
	data, err := ReadAll(f, maxBytes)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("%s must be a regular file containing 1..%d bytes", path, maxBytes)
	}
	return data, nil
}
