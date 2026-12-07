// Command allowlist-canonical reads an allowlist document on stdin and
// writes its canonical bytes, the ones a Trust Authority stores and a policy
// entry of a replica set's chain carries, to stdout with no trailing newline.
// The conformance backends use it to write a scenario's document as a chain
// entry (../../backends/remote.sh).
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
)

func main() {
	if err := run(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "allowlist-canonical:", err)
		os.Exit(1)
	}
}

func run(in io.Reader, out io.Writer) error {
	data, err := io.ReadAll(in)
	if err != nil {
		return err
	}
	parsed, err := allowlist.ParseJSON(data)
	if err != nil {
		return err
	}
	canonical, err := parsed.Canonical()
	if err != nil {
		return err
	}
	_, err = out.Write(canonical)
	return err
}
