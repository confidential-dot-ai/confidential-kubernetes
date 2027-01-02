package routes

import (
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/timestamp"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/workloadname"
)

// SchemaV2 identifies the route document a public chain routes entry carries.
const SchemaV2 = "c8s.routes/v2"

const maxDocumentV2Bytes = 1 << 20

// The patterns of github.com/confidential-dot-ai/attestation-spec schemas/routes.schema.json.
var (
	publicHostPattern   = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?[.])+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	internalNamePattern = regexp.MustCompile(`[.](?:[sS][vV][cC]|[lL][oO][cC][aA][lL](?:[hH][oO][sS][tT])?|[iI][nN][tT][eE][rR][nN][aA][lL])(?:[.]|$)`)
	ipv4Pattern         = regexp.MustCompile(`^[0-9]+(?:[.][0-9]+){3}[.]?$`)
)

// DocumentV2 is a c8s.routes/v2 document. ParseV2 returns it validated.
type DocumentV2 struct {
	Schema        string      `json:"schema"`
	Revision      uint64      `json:"revision"`
	NotBefore     string      `json:"not_before"`
	MaxAgeSeconds uint32      `json:"max_age_seconds"`
	FrontDoor     FrontDoorV2 `json:"front_door"`
	Routes        []RouteV2   `json:"routes"`
	// Patterns is absent or []: ParseV2 refuses null and any entry.
	Patterns  *[]struct{} `json:"patterns,omitempty"`
	notBefore time.Time
}

// FrontDoorV2 lists the public names the routers serve.
type FrontDoorV2 struct {
	Hostnames []string `json:"hostnames"`
}

// RouteV2 sends requests to Host whose path matches Path under Match to Backend.
type RouteV2 struct {
	Host    string    `json:"host"`
	Match   MatchKind `json:"match"`
	Path    string    `json:"path"`
	Backend BackendV2 `json:"backend"`
}

// BackendV2 names a workload and the port it serves on.
type BackendV2 struct {
	Workload string `json:"workload"`
	Port     uint16 `json:"port"`
}

// ParseV2 validates raw as a c8s.routes/v2 document and returns it.
func ParseV2(raw []byte) (*DocumentV2, error) {
	var d DocumentV2
	if err := jcs.UnmarshalExact(raw, maxDocumentV2Bytes, &d); err != nil {
		return nil, fmt.Errorf("routes v2: %w", err)
	}
	if err := d.parseFields(); err != nil {
		return nil, fmt.Errorf("routes v2: %w", err)
	}
	return &d, nil
}

// parseFields checks the decoded fields and sets notBefore.
func (d *DocumentV2) parseFields() error {
	if err := d.parseHeader(); err != nil {
		return err
	}
	if d.Patterns != nil && len(*d.Patterns) > 0 {
		return errors.New("patterns: must be empty")
	}
	if err := validateFrontDoor(d.FrontDoor.Hostnames); err != nil {
		return fmt.Errorf("front_door.hostnames: %w", err)
	}
	return validateRoutesV2(d.Routes)
}

func (d *DocumentV2) parseHeader() error {
	if d.Schema != SchemaV2 {
		return fmt.Errorf("schema: want %q", SchemaV2)
	}
	if d.Revision < 1 {
		return errors.New("revision: must be at least 1")
	}
	if d.MaxAgeSeconds < 1 || d.MaxAgeSeconds > maxMaxAgeSeconds {
		return fmt.Errorf("max_age_seconds: must be an integer from 1 to %d", maxMaxAgeSeconds)
	}
	notBefore, err := timestamp.Parse(d.NotBefore)
	if err != nil {
		return fmt.Errorf("not_before: %w", err)
	}
	d.notBefore = notBefore
	return nil
}

func validateFrontDoor(hostnames []string) error {
	if hostnames == nil {
		return errors.New("must be a list")
	}
	seen := make(map[string]bool, len(hostnames))
	for i, h := range hostnames {
		if !isPublicHost(h) {
			return fmt.Errorf("[%d]: not a public DNS name", i)
		}
		if seen[h] {
			return fmt.Errorf("[%d]: duplicate", i)
		}
		seen[h] = true
	}
	return nil
}

func validateRoutesV2(routes []RouteV2) error {
	if routes == nil {
		return errors.New("routes: must be a list")
	}
	type triple struct {
		host  string
		match MatchKind
		path  string
	}
	seen := make(map[triple]bool, len(routes))
	for i, r := range routes {
		if err := r.validate(); err != nil {
			return fmt.Errorf("routes[%d]: %w", i, err)
		}
		t := triple{r.Host, r.Match, r.Path}
		if seen[t] {
			return fmt.Errorf("routes[%d]: another route has the same host, match and path", i)
		}
		seen[t] = true
	}
	return nil
}

func (r RouteV2) validate() error {
	switch {
	case !isPublicHost(r.Host):
		return errors.New("host: not a public DNS name")
	case r.Match != MatchExact && r.Match != MatchPrefix:
		return fmt.Errorf("match: want %q or %q", MatchExact, MatchPrefix)
	case !isNormalized(r.Path):
		return errors.New("path: not normalized")
	case !isWorkloadBackend(r.Backend.Workload):
		return errors.New("backend.workload: not a workload name")
	case r.Backend.Port == 0:
		return errors.New("backend.port: must be from 1 to 65535")
	}
	return nil
}

// isPublicHost accepts lower-case multi-label DNS names with a letter-led last label and no later svc, local, localhost or internal label.
func isPublicHost(name string) bool {
	return len(name) <= 253 && publicHostPattern.MatchString(name) && !internalNamePattern.MatchString(name)
}

func isWorkloadBackend(name string) bool {
	return workloadname.Valid(name) && !internalNamePattern.MatchString(name) && !ipv4Pattern.MatchString(name)
}

// isNormalized reports whether p is its own NormalizePath result.
func isNormalized(p string) bool {
	n, ok := NormalizePath(p)
	return ok && n == p
}

// Valid reports whether now lies in [not_before, not_before + max_age_seconds]
// of a document ParseV2 returned.
func (d *DocumentV2) Valid(now time.Time) bool {
	end := d.notBefore.Add(time.Duration(d.MaxAgeSeconds) * time.Second)
	return !now.Before(d.notBefore) && !now.After(end)
}

// TableV2 selects the route of a DocumentV2 for a request. It is immutable,
// and a nil TableV2 selects nothing.
type TableV2 struct {
	hosts    map[string]*hostTableV2
	reserved []string
}

type hostTableV2 struct {
	exact  map[string]RouteV2
	prefix []RouteV2 // longest path first
}

// CompileV2 builds the TableV2 of d, which may be nil. No route serves a reserved
// path or its descendants on any host, and each reserved path must be isNormalized.
func CompileV2(d *DocumentV2, reserved []string) (*TableV2, error) {
	if !allNormalized(reserved) {
		return nil, errors.New("routes v2: reserved path is not its own NormalizePath result")
	}
	t := &TableV2{
		hosts:    map[string]*hostTableV2{},
		reserved: slices.Clone(reserved),
	}
	if d == nil {
		return t, nil
	}
	for _, r := range d.Routes {
		t.add(r)
	}
	for _, ht := range t.hosts {
		slices.SortFunc(ht.prefix, func(a, b RouteV2) int { return cmp.Compare(len(b.Path), len(a.Path)) })
	}
	return t, nil
}

func allNormalized(paths []string) bool {
	return !slices.ContainsFunc(paths, func(p string) bool { return !isNormalized(p) })
}

func (t *TableV2) add(r RouteV2) {
	ht, ok := t.hosts[r.Host]
	if !ok {
		ht = &hostTableV2{exact: map[string]RouteV2{}}
		t.hosts[r.Host] = ht
	}
	if r.Match == MatchExact {
		ht.exact[r.Path] = r
	} else {
		ht.prefix = append(ht.prefix, r)
	}
}

// Select returns the route for a request to host, which may carry a port, and
// rawPath, its request-target path as received without the query. It also returns
// the normalized path it matched, and reports false when rawPath does not
// normalize, lies at or under a reserved path or matches no route.
func (t *TableV2) Select(host, rawPath string) (RouteV2, string, bool) {
	path, ok := NormalizePath(rawPath)
	if t == nil || !ok || t.isReserved(path) {
		return RouteV2{}, "", false
	}
	ht, ok := t.hosts[canonicalHost(host)]
	if !ok {
		return RouteV2{}, "", false
	}
	if r, ok := ht.exact[path]; ok {
		return r, path, true
	}
	for _, r := range ht.prefix {
		if prefixMatches(r.Path, path) {
			return r, path, true
		}
	}
	return RouteV2{}, "", false
}

func (t *TableV2) isReserved(path string) bool {
	return slices.ContainsFunc(t.reserved, func(r string) bool { return prefixMatches(r, path) })
}
