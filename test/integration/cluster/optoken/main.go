// optoken mints the operator Authorization header for a Trust Authority write, using the
// production signer (pkg/operatorauth). The cluster harness needs it because
// the `c8s allowlist` CLI verifies Trust Authority's armTLS evidence in-process, which
// the mock attestation-api's synthetic evidence cannot pass; Trust Authority's own
// server-side token verification is unaffected and fully exercised.
package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/operatorauth"
)

func main() {
	hdr, err := run(os.Args)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Print(hdr)
}

// run is main, extracted for the test: args includes argv[0]. The optional
// validity (a Go duration) replaces the signer's default token lifetime, so a
// harness can mint a token the Trust Authority must refuse as too long-lived.
// -audience names the Trust Authority instance the token is for, as that Trust
// Authority names it in its operatorauth.InstanceHeader response header.
func run(args []string) (string, error) {
	flags := flag.NewFlagSet("optoken", flag.ContinueOnError)
	audience := flags.String("audience", "", "the Trust Authority instance the token is for")
	if err := flags.Parse(args[1:]); err != nil {
		return "", err
	}
	args = flags.Args()
	if len(args) != 4 && len(args) != 5 {
		return "", fmt.Errorf("usage: optoken [-audience <instance>] <key.pem> <method> <path> <body-file> [validity]")
	}
	keyPEM, err := os.ReadFile(args[0])
	if err != nil {
		return "", err
	}
	body, err := os.ReadFile(args[3])
	if err != nil {
		return "", err
	}
	signer, err := operatorauth.NewSignerFromKeyPEM(keyPEM)
	if err != nil {
		return "", err
	}
	if len(args) == 5 {
		ttl, err := time.ParseDuration(args[4])
		if err != nil {
			return "", fmt.Errorf("validity %q: %w", args[4], err)
		}
		signer = signer.WithTTL(ttl)
	}
	var auth operatorauth.Authorizer = signer
	if *audience != "" {
		auth = signer.WithAudience(*audience)
	}
	return auth.Authorization(args[1], args[2], body)
}
