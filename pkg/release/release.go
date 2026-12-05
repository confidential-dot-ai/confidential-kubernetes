// Package release verifies what a C8s release publishes against its signed
// statements (docs/releases.md): the release statement, which lists the
// component images and each CPU TEE's allowlist seed and component set, and
// the guest statement, which lists the guest images.
package release

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/refvalues"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/published"
)

// SeedPrefix marks a pinned_policies entry naming a release seed.
const SeedPrefix = "seed:"

// signerIssuer is the OIDC issuer of the release workflow's certificate.
const signerIssuer = "https://token.actions.githubusercontent.com"

// signerRepositoryID is GitHub's numeric ID of confidential-kubernetes, which
// Fulcio certifies as the source repository identifier. It survives the rename
// from C8s, and a repository later created under either name does not get it.
const signerRepositoryID = "1040957973"

// signerRepositories are the names releases were signed under: the
// repository was C8s before it became confidential-kubernetes.
var signerRepositories = []string{
	"confidential-dot-ai/confidential-kubernetes",
	"confidential-dot-ai/C8s",
}

// Platforms are the CPU TEEs a statement lists seeds for.
var Platforms = []string{"tdx", "sev-snp"}

var hexSHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// SeedPin is a parsed "seed:<statement>:<platform>" entry.
type SeedPin struct {
	// Statement is the path of release-statement.json.
	Statement string
	// Platform is "tdx" or "sev-snp".
	Platform string
}

// Bundle is the path of the statement's Sigstore bundle, named as cosign
// and the release do: release-statement.sigstore.json beside it.
func (p SeedPin) Bundle() string {
	return strings.TrimSuffix(p.Statement, ".json") + ".sigstore.json"
}

// ParseSeedPin parses a "seed:<statement>:<platform>" entry. ok is false
// when entry does not start with SeedPrefix.
func ParseSeedPin(entry string) (pin SeedPin, ok bool, err error) {
	rest, ok := strings.CutPrefix(entry, SeedPrefix)
	if !ok {
		return SeedPin{}, false, nil
	}
	i := strings.LastIndexByte(rest, ':')
	if i <= 0 {
		return SeedPin{}, true, fmt.Errorf("seed pin %q is not seed:<release-statement.json>:<platform>", entry)
	}
	pin = SeedPin{Statement: rest[:i], Platform: rest[i+1:]}
	if !slices.Contains(Platforms, pin.Platform) {
		return SeedPin{}, true, fmt.Errorf("seed pin %q: platform %q is not one of %s", entry, pin.Platform, strings.Join(Platforms, ", "))
	}
	return pin, true, nil
}

type statement struct {
	Repository     string                `json:"repository"`
	Tag            string                `json:"tag"`
	Commit         string                `json:"commit"`
	Images         map[string]string     `json:"images"`
	AllowlistSeeds map[string]statedFile `json:"allowlistSeeds"`
	ComponentSets  map[string]statedFile `json:"componentSets"`
}

type statedFile struct {
	Asset  string `json:"asset"`
	SHA256 string `json:"sha256"`
}

// VerifySeed returns the seed document, exactly as read. It reads the
// statement, its bundle and the seed it lists for p.Platform, which sits
// beside the statement under its asset name. The bundle must verify offline
// under trustedRoot (a Sigstore trusted_root.json) as signed by the release
// workflow, semver-tag.yml on main, of the repository the statement names;
// the seed must hash to the listed SHA-256.
func VerifySeed(p SeedPin, trustedRoot string) ([]byte, error) {
	st, err := readStatement(p.Statement, trustedRoot)
	if err != nil {
		return nil, err
	}
	return st.asset(p.Statement, "allowlist seed", st.AllowlistSeeds, p.Platform)
}

// readStatement reads the release statement at path and verifies it under
// its bundle.
func readStatement(path, trustedRoot string) (statement, error) {
	var st statement
	raw, err := os.ReadFile(path)
	if err != nil {
		return st, fmt.Errorf("read release statement: %w", err)
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return st, fmt.Errorf("release statement %s: %w", path, err)
	}
	if err := verifyStatement(raw, st.Repository, signerRepositoryID, "semver-tag.yml", SeedPin{Statement: path}.Bundle(), trustedRoot); err != nil {
		return st, fmt.Errorf("release statement %s: %w", path, err)
	}
	return st, nil
}

// asset returns the file of kind the statement at path lists in files for
// platform, read from beside the statement and checked against its SHA-256.
func (st statement) asset(path, kind string, files map[string]statedFile, platform string) ([]byte, error) {
	if files == nil {
		return nil, fmt.Errorf("release statement %s (%s) lists no %s: the release predates them", path, st.Tag, kind)
	}
	listed, ok := files[platform]
	if !ok {
		return nil, fmt.Errorf("release statement %s (%s) lists no %s for %s", path, st.Tag, kind, platform)
	}
	if !hexSHA256.MatchString(listed.SHA256) {
		return nil, fmt.Errorf("release statement %s: %s %s sha256 %q is not 64 lowercase hex", path, kind, platform, listed.SHA256)
	}
	if listed.Asset == "" || filepath.Base(listed.Asset) != listed.Asset || listed.Asset == "." || listed.Asset == ".." {
		return nil, fmt.Errorf("release statement %s: %s asset %q is not a file name", path, kind, listed.Asset)
	}
	assetPath := filepath.Join(filepath.Dir(path), listed.Asset)
	data, err := os.ReadFile(assetPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", kind, err)
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != listed.SHA256 {
		return nil, fmt.Errorf("%s %s has sha256 %s, release statement %s (%s) lists %s", kind, assetPath, got, path, st.Tag, listed.SHA256)
	}
	return data, nil
}

// verifyStatement checks the bundle signs raw under the identity of
// workflow on main of repository, the statement's own field, so the field is
// bound to the signer, from the repository whose GitHub ID is repositoryID.
func verifyStatement(raw []byte, repository, repositoryID, workflow, bundlePath, trustedRoot string) error {
	if !slices.Contains(signerRepositories, repository) {
		return fmt.Errorf("repository %q is not one of %s", repository, strings.Join(signerRepositories, ", "))
	}
	san, err := verify.NewSANMatcher("https://github.com/"+repository+"/.github/workflows/"+workflow+"@refs/heads/main", "")
	if err != nil {
		return err
	}
	return verifySigned(raw, bundlePath, trustedRoot, san, certificate.Extensions{SourceRepositoryIdentifier: repositoryID})
}

// verifySigned checks the bundle signs raw under a GitHub Actions certificate
// whose SAN san matches and that carries extensions.
func verifySigned(raw []byte, bundlePath, trustedRoot string, san verify.SubjectAlternativeNameMatcher, extensions certificate.Extensions) error {
	tr, err := root.NewTrustedRootFromPath(trustedRoot)
	if err != nil {
		return fmt.Errorf("sigstore trusted root: %w", err)
	}
	b, err := bundle.LoadJSONFromPath(bundlePath)
	if err != nil {
		return fmt.Errorf("sigstore bundle: %w", err)
	}
	v, err := verify.NewVerifier(tr,
		verify.WithSignedCertificateTimestamps(1),
		verify.WithTransparencyLog(1),
		verify.WithObserverTimestamps(1))
	if err != nil {
		return err
	}
	issuer, err := verify.NewIssuerMatcher(signerIssuer, "")
	if err != nil {
		return err
	}
	identity, err := verify.NewCertificateIdentity(san, issuer, extensions)
	if err != nil {
		return err
	}
	if _, err := v.Verify(b, verify.NewPolicy(verify.WithArtifact(bytes.NewReader(raw)), verify.WithCertificateIdentity(identity))); err != nil {
		return fmt.Errorf("signature of %s: %w", bundlePath, err)
	}
	return nil
}

// LoadImages verifies the document at path, an application release, and
// returns the digests of its images: its top-level "images" object, whose
// values are <repository>@sha256:<hex> references. Its Sigstore bundle sits
// beside it as <name>.sigstore.json and must verify offline under
// trustedRoot, signed through GitHub Actions by a workflow whose identity
// (the certificate SAN) matches the regular expression identity.
func LoadImages(path, identity, trustedRoot string) ([]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read application release: %w", err)
	}
	san, err := verify.NewSANMatcher("", identity)
	if err != nil {
		return nil, fmt.Errorf("identity: %w", err)
	}
	if err := verifySigned(raw, SeedPin{Statement: path}.Bundle(), trustedRoot, san, certificate.Extensions{}); err != nil {
		return nil, fmt.Errorf("application release %s: %w", path, err)
	}
	var doc struct {
		Images map[string]string `json:"images"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("application release %s: %w", path, err)
	}
	if len(doc.Images) == 0 {
		return nil, fmt.Errorf("application release %s lists no images", path)
	}
	var digests []string
	for name, ref := range doc.Images {
		_, digest, ok := strings.Cut(ref, "@")
		if !ok || !strings.HasPrefix(digest, "sha256:") || !hexSHA256.MatchString(strings.TrimPrefix(digest, "sha256:")) {
			return nil, fmt.Errorf("application release %s: image %s is %q, not <repository>@sha256:<hex>", path, name, ref)
		}
		digests = append(digests, digest)
	}
	return digests, nil
}

// The statements Load reads from a release's directory, beside the assets
// they list.
const (
	StatementFile      = "release-statement.json"
	GuestStatementFile = "guest-statement.json"
)

// WorkerManifestFile is the name Load reads the manifest.json of platform's
// worker guest under.
func WorkerManifestFile(platform string) string { return "worker-" + platform + "-manifest.json" }

type guestStatement struct {
	Repository string `json:"repository"`
	Tag        string `json:"tag"`
	Commit     string `json:"commit"`
	Guests     struct {
		Worker map[string]struct {
			ManifestJSON string `json:"manifestJson"`
		} `json:"worker"`
	} `json:"guests"`
}

// Load verifies the release in dir for worker nodes of family and returns
// what it lets a chain hold: the release statement (semver-tag.yml) with its
// images, allowlist seed and component set, and the guest statement
// (c8s-image-publish.yml) of the same tag and commit, whose worker
// manifest.json gives the node images. Every file must verify offline under
// trustedRoot.
func Load(dir string, family teetypes.Family, trustedRoot string) (published.Release, error) {
	platform := string(family)
	path := filepath.Join(dir, StatementFile)
	st, err := readStatement(path, trustedRoot)
	if err != nil {
		return published.Release{}, err
	}
	seed, err := st.asset(path, "allowlist seed", st.AllowlistSeeds, platform)
	if err != nil {
		return published.Release{}, err
	}
	set, err := st.asset(path, "component set", st.ComponentSets, platform)
	if err != nil {
		return published.Release{}, err
	}
	guestPath := filepath.Join(dir, GuestStatementFile)
	raw, err := os.ReadFile(guestPath)
	if err != nil {
		return published.Release{}, fmt.Errorf("read guest statement: %w", err)
	}
	var gs guestStatement
	if err := json.Unmarshal(raw, &gs); err != nil {
		return published.Release{}, fmt.Errorf("guest statement %s: %w", guestPath, err)
	}
	if err := verifyStatement(raw, gs.Repository, signerRepositoryID, "c8s-image-publish.yml", SeedPin{Statement: guestPath}.Bundle(), trustedRoot); err != nil {
		return published.Release{}, fmt.Errorf("guest statement %s: %w", guestPath, err)
	}
	if gs.Repository != st.Repository || gs.Tag != st.Tag || gs.Commit != st.Commit {
		return published.Release{}, fmt.Errorf("guest statement %s is of %s %s, the release statement of %s %s", guestPath, gs.Tag, gs.Commit, st.Tag, st.Commit)
	}
	manifest := filepath.Join(dir, WorkerManifestFile(platform))
	data, err := os.ReadFile(manifest)
	if err != nil {
		return published.Release{}, fmt.Errorf("read worker manifest: %w", err)
	}
	sum := sha256.Sum256(data)
	if want := gs.Guests.Worker[platform].ManifestJSON; "sha256:"+hex.EncodeToString(sum[:]) != want {
		return published.Release{}, fmt.Errorf("worker manifest %s is not the %s one guest statement %s (%s) lists", manifest, platform, guestPath, st.Tag)
	}
	nodes, err := refvalues.FromImageManifest(manifest, "worker-"+st.Tag, family)
	if err != nil {
		return published.Release{}, err
	}
	return published.NewRelease(slices.Collect(maps.Values(st.Images)), seed, set, refvalues.ReferenceValues{Family: family, Images: nodes})
}
