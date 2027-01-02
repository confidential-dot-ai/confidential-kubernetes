package release

import (
	"errors"
	"fmt"
	"regexp"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
)

const (
	bootManifestSchema      = "confos.boot-manifest/v1"
	allowlistManifestSchema = "c8s.allowlist-manifest/v1"
	operatorIdentitySchema  = "c8s.operator-identity/v1"

	taBootName     = "boot-ta"
	workerBootName = "boot-worker"

	maxBootManifestBytes      = 64 << 10
	maxAllowlistManifestBytes = 16 << 10
	maxOperatorIdentityBytes  = 64 << 10
)

// The spec schemas' patterns, matched as text.
var (
	hex384    = regexp.MustCompile(`^[0-9a-f]{96}$`)
	timestamp = regexp.MustCompile(`^[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])[Tt](?:[01][0-9]|2[0-3]):[0-5][0-9]:(?:[0-5][0-9]|60)(?:\.[0-9]+)?(?:[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])$`)
	publicKey = regexp.MustCompile(`^-----BEGIN PUBLIC KEY-----\r?\n(?:[A-Za-z0-9+/]+\r?\n)*[A-Za-z0-9+/]+={0,2}\r?\n-----END PUBLIC KEY-----(?:\r?\n)?$`)
)

// BootManifest is a confos.boot-manifest/v1 document: the launch measurements of one node role's image.
// Its objects are value structs, so jcs.UnmarshalExact refuses a null or absent object.
type BootManifest struct {
	Schema              string          `json:"schema"`
	Name                string          `json:"name"`
	Version             string          `json:"version"`
	Source              Source          `json:"source"`
	KernelVersion       string          `json:"kernel_version"`
	NvidiaDriverVersion string          `json:"nvidia_driver_version,omitempty"` // present but empty fails the exact round trip
	TDX                 TDXMeasurements `json:"tdx"`
	SNP                 SNPMeasurements `json:"snp"`
}

// TDXMeasurements is the TDX launch tuple of a boot manifest, each register as 96 lowercase hex digits.
type TDXMeasurements struct {
	MRTD  string `json:"mrtd"`
	RTMR1 string `json:"rtmr1"`
	RTMR2 string `json:"rtmr2"`
}

// SNPMeasurements lists the SEV-SNP launch measurements a boot manifest allows.
type SNPMeasurements struct {
	Measurements []string `json:"measurements"`
}

// AllowlistManifest is a c8s.allowlist-manifest/v1 document: one product channel's allowlist
// release, referring to its c8s release manifest and allowlist by URL and digest.
type AllowlistManifest struct {
	Schema          string      `json:"schema"`
	Product         string      `json:"product"`
	Channel         string      `json:"channel"`
	Version         string      `json:"version"`
	Source          Source      `json:"source"`
	C8sRef          ManifestRef `json:"c8s_ref"`
	AllowlistURL    string      `json:"allowlist_url"`
	AllowlistSHA256 string      `json:"allowlist_sha256"`
}

// OperatorIdentity is a c8s.operator-identity/v1 document: an operator's name and its ES256 keys.
type OperatorIdentity struct {
	Schema      string        `json:"schema"`
	ID          string        `json:"id"`
	DisplayName string        `json:"display_name"`
	Keys        []OperatorKey `json:"keys"`
}

// OperatorKey is one PEM-encoded operator public key and the RFC 3339 times it is valid between.
type OperatorKey struct {
	KID          string `json:"kid"`
	Alg          string `json:"alg"`
	NotBefore    string `json:"not_before"`
	NotAfter     string `json:"not_after"`
	PublicKeyPEM string `json:"public_key_pem"`
}

// document is a decoded document that checks the values its schema allows.
type document interface {
	validate() error
}

// ParseBootManifest decodes at most 64 KiB of exact canonical bytes and refuses any value the schema does not allow.
func ParseBootManifest(raw []byte) (BootManifest, error) {
	return decodeExact[BootManifest](raw, maxBootManifestBytes)
}

// ParseAllowlistManifest decodes at most 16 KiB of exact canonical bytes and refuses any value the schema does not allow.
func ParseAllowlistManifest(raw []byte) (AllowlistManifest, error) {
	return decodeExact[AllowlistManifest](raw, maxAllowlistManifestBytes)
}

// ParseOperatorIdentity decodes at most 64 KiB of strict JSON with any whitespace and member order
// and refuses any value the schema does not allow.
func ParseOperatorIdentity(raw []byte) (OperatorIdentity, error) {
	if len(raw) > maxOperatorIdentityBytes {
		return OperatorIdentity{}, jcs.ErrTooLarge
	}
	canonical, err := jcs.Canonicalize(raw)
	if err != nil {
		return OperatorIdentity{}, err
	}
	// INVARIANT: the canonical form is never longer than raw, so this cap refuses nothing more.
	return decodeExact[OperatorIdentity](canonical, maxOperatorIdentityBytes)
}

// decodeExact returns the zero document with any error.
func decodeExact[T document](raw []byte, maxBytes int) (T, error) {
	var doc, zero T
	if err := jcs.UnmarshalExact(raw, maxBytes, &doc); err != nil {
		return zero, err
	}
	if err := doc.validate(); err != nil {
		return zero, err
	}
	return doc, nil
}

func (m BootManifest) validate() error {
	return errors.Join(
		require(m.Schema == bootManifestSchema, "schema must be "+bootManifestSchema),
		require(m.Name == taBootName || m.Name == workerBootName, "name must be "+taBootName+" or "+workerBootName),
		require(semanticVersion.MatchString(m.Version), "version must be a semantic version"),
		m.Source.validate(),
		require(m.KernelVersion != "", "kernel_version must not be empty"),
		require((m.NvidiaDriverVersion != "") == (m.Name == workerBootName), "nvidia_driver_version must be set on boot-worker only"),
		m.TDX.validate(),
		m.SNP.validate(),
	)
}

func (t TDXMeasurements) validate() error {
	return errors.Join(
		require(hex384.MatchString(t.MRTD), "tdx.mrtd must be 96 lowercase hex digits"),
		require(hex384.MatchString(t.RTMR1), "tdx.rtmr1 must be 96 lowercase hex digits"),
		require(hex384.MatchString(t.RTMR2), "tdx.rtmr2 must be 96 lowercase hex digits"),
	)
}

func (s SNPMeasurements) validate() error {
	problems := []error{require(len(s.Measurements) > 0, "snp.measurements must not be empty")}
	for i, measurement := range s.Measurements {
		field := fmt.Sprintf("snp.measurements[%d]", i)
		problems = append(problems, require(hex384.MatchString(measurement), field+" must be 96 lowercase hex digits"))
	}
	return errors.Join(problems...)
}

func (m AllowlistManifest) validate() error {
	return errors.Join(
		require(m.Schema == allowlistManifestSchema, "schema must be "+allowlistManifestSchema),
		require(m.Product != "", "product must not be empty"),
		require(m.Channel != "", "channel must not be empty"),
		require(semanticVersion.MatchString(m.Version), "version must be a semantic version"),
		m.Source.validate(),
		m.C8sRef.validate("c8s_ref"),
		require(httpsURL.MatchString(m.AllowlistURL), "allowlist_url must be an https URL"),
		require(taggedSHA256.MatchString(m.AllowlistSHA256), "allowlist_sha256 must be a tagged SHA-256"),
	)
}

func (d OperatorIdentity) validate() error {
	problems := []error{
		require(d.Schema == operatorIdentitySchema, "schema must be "+operatorIdentitySchema),
		require(d.ID != "", "id must not be empty"),
		require(d.DisplayName != "", "display_name must not be empty"),
		require(len(d.Keys) > 0, "keys must not be empty"),
	}
	seen := map[OperatorKey]bool{}
	for i, key := range d.Keys {
		field := fmt.Sprintf("keys[%d]", i)
		problems = append(problems, key.validate(field), require(!seen[key], field+" repeats an earlier key"))
		seen[key] = true
	}
	return errors.Join(problems...)
}

func (k OperatorKey) validate(field string) error {
	return errors.Join(
		require(k.KID != "", field+".kid must not be empty"),
		require(k.Alg == "ES256", field+".alg must be ES256"),
		require(timestamp.MatchString(k.NotBefore), field+".not_before must match the RFC 3339 time pattern"),
		require(timestamp.MatchString(k.NotAfter), field+".not_after must match the RFC 3339 time pattern"),
		require(publicKey.MatchString(k.PublicKeyPEM), field+".public_key_pem must match the PEM public key pattern"),
	)
}
