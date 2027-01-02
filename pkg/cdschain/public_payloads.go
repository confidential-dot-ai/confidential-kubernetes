package cdschain

import (
	"encoding/json"
	"encoding/json/jsontext"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"regexp"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
)

var (
	hex384Pattern       = regexp.MustCompile(`^[0-9a-f]{96}$`)
	taggedSHA256Pattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	// INVARIANT: URL characters are visible ASCII other than backslash (spec format uri).
	httpsURLPattern     = regexp.MustCompile(`^https://(?:\[[a-fA-F0-9:.]+\]|[a-zA-Z0-9.-]+)(?::[0-9]{1,5})?(?:[/?#][!-\[\]-~]*)?$`)
	publicKeyPEMPattern = regexp.MustCompile(`^-----BEGIN PUBLIC KEY-----\r?\n(?:[A-Za-z0-9+/]+\r?\n)*[A-Za-z0-9+/]+={0,2}\r?\n-----END PUBLIC KEY-----(?:\r?\n)?$`)
)

// PublicEntry is the body of a verified public chain entry.
type PublicEntry struct {
	Cluster string
	Seq     uint64
	Prev    Hash
	Payload PublicPayload
}

// PublicPayload is a PublicGenesis, OperatorKeyRotation, AcceptedTA, WorkerPools, AllowlistDigest or PublicRoutes.
type PublicPayload interface {
	validatePublic() error
}

// PublicGenesis is entry 0 of the public chain. Its keys are PEM text in signed order, checked for format only.
type PublicGenesis struct {
	OperatorKeys   []string  `json:"operator_keys"`
	CAPublicKeyPEM string    `json:"ca_pubkey_pem"`
	AcceptedTA     []TABuild `json:"accepted_ta"`
	ReplicaSlots   int       `json:"replica_slots"`
}

// OperatorKeyRotation replaces the operator key set, as PEM text in signed order.
type OperatorKeyRotation struct {
	Keys []string `json:"keys"`
}

// AcceptedTA replaces the accepted Trust Authority builds.
type AcceptedTA struct {
	Builds []TABuild `json:"builds"`
}

// WorkerPools replaces the worker pools.
type WorkerPools struct {
	Pools []WorkerPool `json:"pools"`
}

// AllowlistDigest activates the allowlist whose tagged SHA-256 is SHA256, from the manifest at ManifestRef.
type AllowlistDigest struct {
	SHA256      string      `json:"sha256"`
	ManifestRef ManifestRef `json:"manifest_ref"`
}

// PublicRoutes is a canonical JSON object for the caller to read as a c8s.routes/v2 document.
type PublicRoutes []byte

// LaunchPins are the launch measurements and manifests a build pins.
type LaunchPins struct {
	Platform  string      `json:"platform"`
	Boot      BootTuple   `json:"boot"`
	C8sRootfs string      `json:"c8s_rootfs"`
	BootRef   ManifestRef `json:"boot_ref"`
	C8sRef    ManifestRef `json:"c8s_ref"`
}

// TABuild pins a Trust Authority build, with its trust anchor by digest.
type TABuild struct {
	LaunchPins
	TrustAnchorSHA256 string `json:"trust_anchor_sha256"`
}

// WorkerPool pins a worker build, with its trust anchor's unparsed bytes.
type WorkerPool struct {
	Pool string `json:"pool"`
	LaunchPins
	TrustAnchor []byte `json:"trust_anchor_b64"`
}

// BootTuple holds the launch registers of exactly one platform.
type BootTuple struct {
	TDX TDXBoot `json:"tdx,omitzero"`
	SNP SNPBoot `json:"snp,omitzero"`
}

// TDXBoot holds a TDX guest's MRTD, RTMR1 and RTMR2 launch registers.
type TDXBoot struct {
	MRTD  string `json:"mrtd"`
	RTMR1 string `json:"rtmr1"`
	RTMR2 string `json:"rtmr2"`
}

// SNPBoot holds an SNP guest's launch measurement.
type SNPBoot struct {
	Measurement string `json:"measurement"`
}

// ManifestRef names a manifest by its https URL and tagged SHA-256.
type ManifestRef struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

// INVARIANT: a SignedBody has v 2, and a zero prev at seq 0 (checkBodyFormat).
type publicBody struct {
	V       int             `json:"v"`
	Cluster string          `json:"cluster"`
	Seq     uint64          `json:"seq"`
	Prev    Hash            `json:"prev"`
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
}

// ParsePublicEntry reads a public chain entry from body. Its errors quote no input.
func ParsePublicEntry(body SignedBody) (PublicEntry, error) {
	if body.Side() != Public {
		return PublicEntry{}, errors.New("entry did not verify as a public chain entry")
	}
	var wire publicBody
	if err := jcs.UnmarshalExact(body.raw, MaxEntryBytes, &wire); err != nil {
		return PublicEntry{}, fmt.Errorf("public entry body: %w", err)
	}
	if err := checkClusterAndGenesis(wire); err != nil {
		return PublicEntry{}, err
	}
	payload, err := decodePublicPayload(wire.Type, wire.Payload)
	if err != nil {
		return PublicEntry{}, fmt.Errorf("public entry payload: %w", err)
	}
	return PublicEntry{
		Cluster: wire.Cluster,
		Seq:     wire.Seq,
		Prev:    wire.Prev,
		Payload: payload,
	}, nil
}

func checkClusterAndGenesis(wire publicBody) error {
	if wire.Cluster == "" {
		return errors.New("public entry cluster must not be empty")
	}
	if (wire.Seq == 0) != (wire.Type == "genesis") {
		return errors.New("a public entry must be genesis exactly when its seq is 0")
	}
	return nil
}

func decodePublicPayload(entryType string, raw json.RawMessage) (PublicPayload, error) {
	switch entryType {
	case "genesis":
		return decodePayload[PublicGenesis](raw)
	case "operator_keys":
		return decodePayload[OperatorKeyRotation](raw)
	case "accepted_ta":
		return decodePayload[AcceptedTA](raw)
	case "nodes":
		return decodePayload[WorkerPools](raw)
	case "allowlist_digest":
		return decodePayload[AllowlistDigest](raw)
	case "routes":
		return validated(PublicRoutes(raw))
	}
	return nil, errors.New("entry type is not a public chain type")
}

// decodePayload decodes raw, a canonical JSON value, exactly into P and validates it.
func decodePayload[P PublicPayload](raw []byte) (PublicPayload, error) {
	var payload P
	if err := jcs.UnmarshalExact(raw, MaxEntryBytes, &payload); err != nil {
		return nil, err
	}
	return validated(payload)
}

func validated(payload PublicPayload) (PublicPayload, error) {
	if err := payload.validatePublic(); err != nil {
		return nil, err
	}
	return payload, nil
}

func (g PublicGenesis) validatePublic() error {
	return errors.Join(
		checkNonEmptySet("operator_keys", g.OperatorKeys, checkOperatorKey),
		checkPublicKeyPEM("ca_pubkey_pem", g.CAPublicKeyPEM),
		checkNonEmptySet("accepted_ta", g.AcceptedTA, TABuild.validate),
		checkReplicaSlots(g.ReplicaSlots),
	)
}

func (r OperatorKeyRotation) validatePublic() error {
	return checkNonEmptySet("keys", r.Keys, checkOperatorKey)
}
func (a AcceptedTA) validatePublic() error {
	return checkNonEmptySet("builds", a.Builds, TABuild.validate)
}
func (w WorkerPools) validatePublic() error { return checkSet("pools", w.Pools, WorkerPool.validate) }

func (a AllowlistDigest) validatePublic() error {
	return errors.Join(
		matches(taggedSHA256Pattern, a.SHA256, "sha256"),
		a.ManifestRef.validateAs("manifest_ref"),
	)
}

func (r PublicRoutes) validatePublic() error {
	if jsontext.Value(r).Kind() != '{' {
		return errors.New("routes payload is not a JSON object")
	}
	return nil
}

func (b TABuild) validate() error {
	return errors.Join(
		b.LaunchPins.validate(),
		matches(taggedSHA256Pattern, b.TrustAnchorSHA256, "trust_anchor_sha256"),
	)
}

func (p WorkerPool) validate() error {
	return errors.Join(
		checkNotEmpty("pool", len(p.Pool)),
		p.LaunchPins.validate(),
		checkNotEmpty("trust_anchor_b64", len(p.TrustAnchor)),
	)
}

func (l LaunchPins) validate() error {
	return errors.Join(
		checkBootMatchesPlatform(l.Platform, l.Boot),
		matches(taggedSHA256Pattern, l.C8sRootfs, "c8s_rootfs"),
		l.BootRef.validateAs("boot_ref"),
		l.C8sRef.validateAs("c8s_ref"),
	)
}

func (m ManifestRef) validateAs(field string) error {
	return errors.Join(
		checkManifestURL(field, m.URL),
		matches(taggedSHA256Pattern, m.SHA256, field+" sha256"),
	)
}

func checkBootMatchesPlatform(platform string, boot BootTuple) error {
	if (platform == "tdx" && boot.holdsOnlyTDX()) || (platform == "snp" && boot.holdsOnlySNP()) {
		return nil
	}
	return errors.New("boot must hold only its platform's registers, each 96 lowercase hex characters")
}

func (b BootTuple) holdsOnlyTDX() bool {
	return allHex384(b.TDX.MRTD, b.TDX.RTMR1, b.TDX.RTMR2) && b.SNP == SNPBoot{}
}

func (b BootTuple) holdsOnlySNP() bool {
	return allHex384(b.SNP.Measurement) && b.TDX == TDXBoot{}
}

func allHex384(registers ...string) bool {
	for _, register := range registers {
		if !hex384Pattern.MatchString(register) {
			return false
		}
	}
	return true
}

func checkNonEmptySet[T any](name string, items []T, check func(T) error) error {
	if err := checkNotEmpty(name, len(items)); err != nil {
		return err
	}
	return checkSet(name, items, check)
}

// checkSet requires items to be a JSON array of distinct values that each pass check.
func checkSet[T any](name string, items []T, check func(T) error) error {
	if items == nil {
		return fmt.Errorf("%s must be an array", name)
	}
	if err := checkDistinct(name, items); err != nil {
		return err
	}
	for i, item := range items {
		if err := check(item); err != nil {
			return fmt.Errorf("%s %d: %w", name, i, err)
		}
	}
	return nil
}

// checkDistinct requires that no two items encode to the same JSON value.
func checkDistinct[T any](name string, items []T) error {
	seen := make(map[string]bool, len(items))
	for _, item := range items {
		key, err := jcs.Marshal(item)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if seen[string(key)] {
			return fmt.Errorf("%s must hold distinct values", name)
		}
		seen[string(key)] = true
	}
	return nil
}

func checkReplicaSlots(slots int) error {
	switch slots {
	case 1, 3, 5:
		return nil
	}
	return errors.New("replica_slots must be 1, 3 or 5")
}

func checkOperatorKey(key string) error { return checkPublicKeyPEM("operator key", key) }

func checkPublicKeyPEM(field, key string) error {
	if !publicKeyPEMPattern.MatchString(key) || !hasBase64PEMBody(key) {
		return fmt.Errorf("%s must be one PEM block labelled PUBLIC KEY", field)
	}
	return nil
}

func hasBase64PEMBody(key string) bool {
	block, _ := pem.Decode([]byte(key))
	return block != nil
}

func checkManifestURL(field, text string) error {
	_, err := url.Parse(text)
	if !httpsURLPattern.MatchString(text) || err != nil {
		return fmt.Errorf("%s url must be an https URL", field)
	}
	return nil
}

func matches(pattern *regexp.Regexp, value, field string) error {
	if !pattern.MatchString(value) {
		return fmt.Errorf("%s does not have its required format", field)
	}
	return nil
}

func checkNotEmpty(field string, length int) error {
	if length == 0 {
		return fmt.Errorf("%s must not be empty", field)
	}
	return nil
}
