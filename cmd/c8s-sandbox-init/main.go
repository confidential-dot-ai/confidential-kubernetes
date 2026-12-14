//go:build linux

// Command c8s-sandbox-init is the first process of a session's sandbox until
// its session is bound, and then becomes the image's process. See
// internal/sandboxinit.
package main

import (
	"os"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/sandboxinit"
)

func main() { os.Exit(sandboxinit.Main()) }
