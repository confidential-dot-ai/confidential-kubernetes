package allowlist

import "time"

// VersionHeader names the response header in which GET /allowlist carries the
// store version of the document it serves.
const VersionHeader = "X-C8s-Allowlist-Version"

// EntityTag is the ETag GET /allowlist serves a document under: its policy
// digest, "sha256:<hex>", quoted.
func EntityTag(digest string) string {
	return `"` + digest + `"`
}

// CertificateLifetimeHeader names the response header in which GET /allowlist
// carries, in seconds, the longest lifetime the Trust Authority issues a leaf
// for.
const CertificateLifetimeHeader = "X-C8s-Certificate-Lifetime"

// NodeQuery is the query with which a node asks GET /allowlist for the
// allowlist in effect.
const NodeQuery = "requester=node"

// DefaultNodeDelay is how long after the Trust Authority adopts an allowlist
// write it takes effect on nodes, unless the Trust Authority is configured
// otherwise. On a node that pins a chain it is the longest the node keeps
// enforcing the allowlist a newer position replaced.
const DefaultNodeDelay = 90 * time.Second
