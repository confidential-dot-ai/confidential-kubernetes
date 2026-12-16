// armtls-dial is a mesh peer the conformance steps drive: it dials a pod's
// mesh endpoint over TLS 1.3 presenting a chosen client certificate, sends one
// HTTP GET and prints a JSON report of what came back. It exercises the
// endpoint's verification of its peer, so it does not verify the server's
// certificate. See README.md.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"
)

const (
	exitUsage = 2
	usageText = `usage: armtls-dial [flags] <pod-ip:port>

Dials a pod's application address over TLS 1.3 negotiating the mesh ALPN,
presents a client certificate, sends GET / and prints one JSON report on
stdout. Exactly one of --cert/--key, --self-signed or --foreign-ca is required.

Flags:
`
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run parses args, builds the certificate, dials the mesh endpoint and writes
// the JSON report. It returns 0 whenever a report was produced, exitUsage otherwise.
func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("armtls-dial", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, usageText)
		fs.PrintDefaults()
	}
	var (
		certFile   = fs.String("cert", "", "PEM certificate chain to present (a Trust Authority-issued leaf written by get-cert)")
		keyFile    = fs.String("key", "", "PEM private key of --cert")
		selfSigned = fs.Bool("self-signed", false, "mint a P-256 key and a self-signed certificate")
		foreignCA  = fs.Bool("foreign-ca", false, "present a leaf signed by a throwaway CA, sent along with it: a mesh leaf from another cluster")
		timeout    = fs.Duration("timeout", 10*time.Second, "dial, handshake and read timeout")
		// Kept while test/conformance/backends/common.sh pins an older mesh-dialer digest; drop with peerverify.go's --mesh once republished.
		mesh = fs.Bool("mesh", true, "dial <pod-ip:port> as a mesh peer using the mesh ALPN")
	)
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}

	usage := func(msg string) int {
		fmt.Fprintf(stderr, "armtls-dial: %s\n", msg)
		fs.Usage()
		return exitUsage
	}
	if !*mesh {
		return usage("--mesh must be true")
	}
	if fs.NArg() != 1 {
		return usage("expected <pod-ip:port>")
	}
	if *timeout <= 0 {
		return usage("--timeout must be positive")
	}

	fromFile := *certFile != "" || *keyFile != ""
	sources := 0
	for _, on := range []bool{fromFile, *selfSigned, *foreignCA} {
		if on {
			sources++
		}
	}
	switch {
	case sources > 1:
		return usage("--cert/--key, --self-signed and --foreign-ca are mutually exclusive")
	case sources == 0:
		return usage("one of --cert/--key, --self-signed or --foreign-ca is required")
	case fromFile && (*certFile == "" || *keyFile == ""):
		return usage("--cert and --key go together")
	}

	var cert tls.Certificate
	var err error
	switch {
	case fromFile:
		cert, err = tls.LoadX509KeyPair(*certFile, *keyFile)
	case *foreignCA:
		cert, err = foreignCALeaf()
	default:
		cert, err = selfSignedCert()
	}
	if err != nil {
		fmt.Fprintf(stderr, "armtls-dial: build certificate: %v\n", err)
		return exitUsage
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	r := dial(ctx, fs.Arg(0), cert, *timeout)
	out, err := json.Marshal(r)
	if err != nil {
		fmt.Fprintf(stderr, "armtls-dial: encode report: %v\n", err)
		return exitUsage
	}
	fmt.Fprintln(stdout, string(out))
	return 0
}
