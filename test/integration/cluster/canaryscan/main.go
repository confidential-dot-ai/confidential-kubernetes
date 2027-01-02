// Command canaryscan reports the canaries a privacy audit planted that occur in
// responses or in the layers the scan decodes from them.
//
//	canaryscan CANARIES RESPONSE...
//
// CANARIES is a JSON object from each private field to the token or address
// planted in it: "canary-" and 32 lowercase hex characters, or an IP address
// in a documentation range. Each hit prints as "<response>: <field> at
// <path>", where path names the decodings that reveal it. The exit status is
// 0 when no response holds a canary, 1 when one does, and 2 on any other error,
// including a response that could not be scanned to the end. A hit found
// before an error still gives 1.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/strictjson"
	"github.com/confidential-dot-ai/confidential-kubernetes/test/integration/cluster/canaryscan/canary"
)

func main() {
	leaked, err := run(os.Args[1:], os.Stdout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "canaryscan:", err)
	}
	os.Exit(exitStatus(leaked, err))
}

// exitStatus ranks a hit above an error, so a leak found before an error
// still reads as a leak.
func exitStatus(leaked bool, err error) int {
	switch {
	case leaked:
		return 1
	case err != nil:
		return 2
	}
	return 0
}

func run(args []string, out io.Writer) (bool, error) {
	if len(args) < 2 {
		return false, errors.New("usage: canaryscan CANARIES RESPONSE [RESPONSE ...]")
	}
	canaries, err := readCanaries(args[0])
	if err != nil {
		return false, err
	}
	leaked := false
	for _, response := range args[1:] {
		hits, err := scanFile(response, canaries)
		for _, hit := range hits {
			fmt.Fprintf(out, "%s: %s at %s\n", response, hit.Field, hit.Path)
		}
		leaked = leaked || len(hits) > 0
		if err != nil {
			return leaked, err
		}
	}
	return leaked, nil
}

func readCanaries(path string) ([]canary.Canary, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var values map[string]string
	if err := strictjson.Unmarshal(data, &values); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	canaries := make([]canary.Canary, 0, len(values))
	for field, value := range values {
		c, err := canary.New(field, value)
		if err != nil {
			return nil, err
		}
		canaries = append(canaries, c)
	}
	return canaries, nil
}

func scanFile(path string, canaries []canary.Canary) ([]canary.Hit, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	hits, err := canary.Scan(data, canaries)
	if err != nil {
		return hits, fmt.Errorf("%s: %w", path, err)
	}
	return hits, nil
}
