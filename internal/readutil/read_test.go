package readutil

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestReadAllBoundary(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		limit       int64
		tooLarge    bool
	}{
		{"empty", "", 4, false},
		{"below", "abc", 4, false},
		{"exact", "abcd", 4, false},
		{"above", "abcde", 4, true},
		{"zero empty", "", 0, false},
		{"zero nonempty", "a", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, err := ReadAll(strings.NewReader(tc.input), tc.limit)
			if tc.tooLarge {
				if !errors.Is(err, ErrTooLarge) || body != nil {
					t.Fatalf("overflow = %q, %v", body, err)
				}
			} else if err != nil || body == nil || string(body) != tc.input {
				t.Fatalf("read = %q, %v; want %q", body, err, tc.input)
			}
		})
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

func TestReadAllStopsAfterOverflowByte(t *testing.T) {
	var read int
	endless := readerFunc(func(p []byte) (int, error) {
		read += len(p)
		return len(p), nil
	})
	body, err := ReadAll(endless, 4096)
	if body != nil || !errors.Is(err, ErrTooLarge) || read != 4097 {
		t.Fatalf("read = %d bytes, body length = %d, error = %v", read, len(body), err)
	}
}

func TestReadAllPreservesReadErrors(t *testing.T) {
	cause := errors.New("broken stream")
	failure := fmt.Errorf("reader: %w", cause)
	for _, input := range []string{"", "abc", "abcd", "abcde"} {
		t.Run(input, func(t *testing.T) {
			r := readerFunc(func(p []byte) (int, error) {
				return copy(p, input), failure
			})
			body, err := ReadAll(r, 4)
			if body != nil || err != failure || !errors.Is(err, cause) {
				t.Fatalf("read = %q, %v; want original read error", body, err)
			}
		})
	}
}

func TestReadAllDataWithEOF(t *testing.T) {
	for _, input := range []string{"abcd", "abcde"} {
		r := readerFunc(func(p []byte) (int, error) { return copy(p, input), io.EOF })
		body, err := ReadAll(r, 4)
		if len(input) == 4 {
			if err != nil || string(body) != input {
				t.Fatalf("exact body with EOF = %q, %v", body, err)
			}
		} else if body != nil || !errors.Is(err, ErrTooLarge) {
			t.Fatalf("overflow with EOF = %q, %v", body, err)
		}
	}
}

func TestReadAllInvalidLimitsDoNotRead(t *testing.T) {
	r := readerFunc(func([]byte) (int, error) {
		t.Fatal("read with invalid limit")
		return 0, io.EOF
	})
	for _, limit := range []int64{-1, math.MinInt64, math.MaxInt64} {
		if body, err := ReadAll(r, limit); err == nil || body != nil {
			t.Fatalf("limit %d: got %q, %v", limit, body, err)
		}
	}
}

func TestReadRegularFile(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "absent")
	for _, limit := range []int64{0, -1, math.MinInt64, math.MaxInt64} {
		if data, err := ReadRegularFile(missing, limit); data != nil || err == nil || errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "invalid byte limit") {
			t.Fatalf("limit %d: got %q, %v; want invalid byte limit before open", limit, data, err)
		}
	}

	if data, err := ReadRegularFile(missing, 8); data != nil || !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "read ") {
		t.Fatalf("missing: got %q, %v; want read error wrapping os.ErrNotExist", data, err)
	}

	write := func(name, content string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	for _, tc := range []struct {
		name    string
		content string
	}{
		{"one byte", "a"},
		{"exact limit", "12345678"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ReadRegularFile(write(strings.ReplaceAll(tc.name, " ", "_"), tc.content), 8)
			if err != nil || string(got) != tc.content {
				t.Fatalf("ReadRegularFile = %q, %v; want %q", got, err, tc.content)
			}
		})
	}

	for _, tc := range []struct {
		name     string
		path     string
		tooLarge bool
	}{
		{"directory", dir, false},
		{"empty", write("empty", ""), false},
		{"over limit", write("big", "123456789"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ReadRegularFile(tc.path, 8)
			if got != nil || err == nil || !strings.Contains(err.Error(), "must be a regular file containing 1..8 bytes") {
				t.Fatalf("ReadRegularFile = %q, %v; want regular file size error", got, err)
			}
			if errors.Is(err, ErrTooLarge) != tc.tooLarge {
				t.Fatalf("errors.Is(err, ErrTooLarge) = %v, want %v: %v", errors.Is(err, ErrTooLarge), tc.tooLarge, err)
			}
		})
	}

	if runtime.GOOS != "windows" {
		target := write("target", "hello")
		link := filepath.Join(dir, "link")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if got, err := ReadRegularFile(link, 8); err != nil || string(got) != "hello" {
			t.Fatalf("symlink to regular file = %q, %v; want hello", got, err)
		}

		dirLink := filepath.Join(dir, "dirlink")
		if err := os.Symlink(dir, dirLink); err != nil {
			t.Fatal(err)
		}
		if got, err := ReadRegularFile(dirLink, 8); got != nil || err == nil {
			t.Fatalf("symlink to dir = %q, %v; want error", got, err)
		}

		bigLink := filepath.Join(dir, "biglink")
		if err := os.Symlink(filepath.Join(dir, "big"), bigLink); err != nil {
			t.Fatal(err)
		}
		if got, err := ReadRegularFile(bigLink, 8); got != nil || !errors.Is(err, ErrTooLarge) {
			t.Fatalf("symlink to oversized file = %q, %v; want ErrTooLarge", got, err)
		}
	}
}
