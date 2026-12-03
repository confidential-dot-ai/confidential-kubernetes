// Package dnsname holds the hostname rule shared by every name a C8s component
// dials or serves under.
package dnsname

import (
	"errors"
	"fmt"
	"net"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"
)

// ErrNotHostname marks a name that is not a lowercase DNS hostname.
var ErrNotHostname = errors.New("must be a lowercase DNS hostname")

// Validate accepts a lowercase DNS hostname: no IP, no wildcard.
func Validate(name string) error {
	if len(name) > 253 {
		return fmt.Errorf("%q exceeds DNS name length", name)
	}
	if name == "" || net.ParseIP(name) != nil {
		return fmt.Errorf("%q %w", name, ErrNotHostname)
	}
	for _, label := range strings.Split(name, ".") {
		if problems := validation.IsDNS1123Label(label); len(problems) > 0 {
			return fmt.Errorf("%q %w: label %q %s", name, ErrNotHostname, label, strings.Join(problems, "; "))
		}
	}
	return nil
}
