package cdschain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// Ref names one entry of a log.
type Ref struct {
	Seq  uint64
	Hash [sha256.Size]byte
}

// String is the "<seq>:<hash hex>" form a floor uses.
func (r Ref) String() string { return fmt.Sprintf("%d:%x", r.Seq, r.Hash) }

// Documents are the documents in force at one position of a log. A nil or
// empty document is none in force: an entry never sets an empty one.
type Documents struct {
	// Allowlist is the canonical allowlist bytes exactly as the policy entry
	// body carries them.
	Allowlist []byte
	// Routes is the route manifest.
	Routes []byte
	// Nodes is the measurements document of the node images.
	Nodes string
	// Accepted names the entry that set AcceptedBuilds: the genesis or an
	// accepted entry.
	Accepted       Ref
	AcceptedBuilds []Build
	// PolicyKeys is the KeySetDigest of the policy keys in force.
	PolicyKeys [sha256.Size]byte
}

// Digests are the digests of documents, as "sha256:<hex>", "" for a document
// not in force.
type Digests struct {
	Allowlist  string `json:"allowlist"`
	Routes     string `json:"routes"`
	Nodes      string `json:"nodes"`
	Accepted   string `json:"accepted"`
	PolicyKeys string `json:"policy_keys"`
}

// Digests returns the digests of d. Accepted is the "<seq>:<hash hex>" of
// the entry that set the accepted builds.
func (d Documents) Digests() Digests {
	return Digests{
		Allowlist:  digest(d.Allowlist),
		Routes:     digest(d.Routes),
		Nodes:      digest([]byte(d.Nodes)),
		Accepted:   d.Accepted.String(),
		PolicyKeys: sha256Name(d.PolicyKeys),
	}
}

func digest(document []byte) string {
	if len(document) == 0 {
		return ""
	}
	return sha256Name(sha256.Sum256(document))
}

// sha256Name is the "sha256:<hex>" name of a SHA-256 digest.
func sha256Name(sum [sha256.Size]byte) string {
	return "sha256:" + hex.EncodeToString(sum[:])
}

// PolicyEntry is one verified policy entry.
type PolicyEntry struct {
	Seq  uint64
	Hash [sha256.Size]byte
	Type string
}

// Ref names the entry.
func (e PolicyEntry) Ref() Ref { return Ref{Seq: e.Seq, Hash: e.Hash} }

// object decodes data as one JSON object holding every required member and
// no member outside required and optional. Names match exactly, not
// case-insensitively as encoding/json matches them. Validate data with
// strictjson first: a map keeps the last of duplicate members.
func object(data []byte, required, optional []string) (map[string]json.RawMessage, error) {
	var fields map[string]json.RawMessage
	if len(data) == 0 || data[0] != '{' {
		return nil, fmt.Errorf("not a JSON object")
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return nil, err
	}
	known := map[string]bool{}
	for _, name := range required {
		if _, ok := fields[name]; !ok {
			return nil, fmt.Errorf("member %q is missing", name)
		}
		known[name] = true
	}
	for _, name := range optional {
		known[name] = true
	}
	for name := range fields {
		if !known[name] {
			return nil, fmt.Errorf("unknown member %q", name)
		}
	}
	return fields, nil
}

func str(raw json.RawMessage) (string, error) {
	var s string
	if len(raw) == 0 || raw[0] != '"' {
		return "", fmt.Errorf("not a JSON string")
	}
	return s, json.Unmarshal(raw, &s)
}
