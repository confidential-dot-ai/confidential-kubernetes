// Credential generations on the pod's private credential volume, under the
// directory the leaf, key and CA paths share:
//
//	generations/<n>/     one complete credential set, written before it is named
//	current              symlink to the published generation
//	<leaf> <key> <ca>    hard links into it: the paths readers keep
//	issuer               the CA key the pod is bound to, written once
//
// Readers resolve current once and read that immutable directory for a
// consistent generation. The stable reader paths are replaced independently,
// key first, then CA, then leaf; they can span generations during renewal.

package getcert

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/credvolume"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/fileutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/certutil"
)

const (
	generationsSubdir = "generations"
	pointerName       = "current"
	issuerRecordName  = "issuer"
)

var (
	errNoGeneration   = errors.New("no generation is published")
	errNoIssuerRecord = errors.New("no issuer record")
	errUnboundIssuer  = errors.New("certificate is issued under another CA key")

	// errGenerationExpired separates a set that simply ran out from one that
	// does not hold together: only the first is the ordinary end of a
	// generation's life.
	errGenerationExpired = errors.New("generation has expired")

	// errFailClosed is the one state a pod cannot leave: its issuer record
	// cannot be read, so the CA key it is bound to is unrecoverable and it
	// publishes nothing until the pod is recreated.
	errFailClosed = errors.New("the CA key binding cannot be recovered; fail closed until the pod is recreated")
)

// generation is one credential set: a key, the leaf Trust Authority issued for it, and the
// mesh CA that leaf chains to.
type generation struct {
	ChainPEM []byte
	KeyPEM   []byte
	CAPEM    []byte
	Leaf     *x509.Certificate
	Key      *ecdsa.PrivateKey
	CA       *x509.Certificate
	// deadline is the issuance deadline (issuanceDeadline), zero for a set
	// read back from the volume: a restart has lost the monotonic reading.
	deadline time.Time
}

// credentialVolume is the private volume a pod publishes on, named by the file
// names its readers use.
type credentialVolume struct {
	root     *os.Root
	dir      string
	leafName string
	keyName  string
	caName   string
}

// credentialVolumeFor requires the three published files in one directory under
// distinct names: one pointer covers a generation only if it covers all three.
func credentialVolumeFor(certPath, keyPath, caPath string) (credentialVolume, error) {
	var dir string
	for _, path := range []string{certPath, keyPath, caPath} {
		// Resolved, not compared as written: two spellings of one directory
		// are one directory.
		resolved, err := filepath.Abs(filepath.Dir(path))
		if err != nil {
			return credentialVolume{}, err
		}
		if dir == "" {
			dir = resolved
		}
		if resolved != dir {
			return credentialVolume{}, fmt.Errorf("--cert-path, --key-path and --ca-path must name files in one directory; %q is not in %q", path, dir)
		}
	}
	v := credentialVolume{
		dir:      dir,
		leafName: filepath.Base(certPath),
		keyName:  filepath.Base(keyPath),
		caName:   filepath.Base(caPath),
	}
	if err := requireDistinctNames(v.names()); err != nil {
		return credentialVolume{}, err
	}
	return v, nil
}

// requireDistinctNames rejects a reader name that collides with another reader
// path or with the volume's own entries.
func requireDistinctNames(names []string) error {
	taken := reservedVolumeNames()
	for _, name := range names {
		if taken[name] {
			return fmt.Errorf("%q is reserved by the credential volume or names two of --cert-path, --key-path and --ca-path", name)
		}
		taken[name] = true
	}
	return nil
}

func reservedVolumeNames() map[string]bool {
	return map[string]bool{
		generationsSubdir:               true,
		pointerName:                     true,
		issuerRecordName:                true,
		credvolume.ExpectedWorkloadName: true,
		string(credvolume.SecretsReady): true,
		string(credvolume.VolumesReady): true,
	}
}

func (v credentialVolume) validateDiscoveryOut(path string) error {
	if path == "" {
		return nil
	}
	cleaned := filepath.Clean(path)
	outDir, err := canonicalDir(filepath.Dir(cleaned))
	if err != nil {
		return err
	}
	volDir, err := canonicalDir(v.dir)
	if err != nil {
		return err
	}
	if outDir != volDir {
		return nil
	}
	base := filepath.Base(cleaned)
	if reservedVolumeNames()[base] || slices.Contains(v.names(), base) {
		return fmt.Errorf("--discovery-out %q collides with reserved credential volume entry %q", path, base)
	}
	return nil
}

func canonicalDir(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved, nil
	}
	return abs, nil
}

func (v credentialVolume) names() []string {
	return []string{v.leafName, v.keyName, v.caName}
}

func (v credentialVolume) pointerPath() string {
	return filepath.Join(v.dir, pointerName)
}

func (v credentialVolume) issuerPath() string {
	return filepath.Join(v.dir, issuerRecordName)
}

// readPublished reads one file at the volume's top level: under the guest's
// opened root where there is one, by path on a node.
func (v credentialVolume) readPublished(name string) ([]byte, error) {
	if v.root != nil {
		return v.root.ReadFile(name)
	}
	return os.ReadFile(filepath.Join(v.dir, name))
}

func (v credentialVolume) generationsPath() string {
	return filepath.Join(v.dir, generationsSubdir)
}

// publishedName is the generation the pointer names, empty on a volume that has
// published nothing.
func (v credentialVolume) publishedName() (string, error) {
	target, err := os.Readlink(v.pointerPath())
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read generation pointer: %w", err)
	}
	return filepath.Base(target), nil
}

// nextName is one past the highest generation the volume holds. A name is never
// handed out twice, so the directory a reader resolved through the pointer holds
// that generation for as long as it exists.
func (v credentialVolume) nextName() (string, error) {
	entries, err := os.ReadDir(v.generationsPath())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("read generations directory: %w", err)
	}
	var highest uint64
	for _, entry := range entries {
		n, err := strconv.ParseUint(entry.Name(), 10, 64)
		if err != nil {
			return "", fmt.Errorf("generations directory holds %q, which is not a generation", entry.Name())
		}
		if n > highest {
			highest = n
		}
	}
	return strconv.FormatUint(highest+1, 10), nil
}

// pruneGenerations removes every generation but the ones named: the published
// one and the one it replaced, which a reader that resolved the pointer just
// before the flip is still entitled to read.
func (v credentialVolume) pruneGenerations(published, previous string) error {
	entries, err := os.ReadDir(v.generationsPath())
	if err != nil {
		return fmt.Errorf("read generations directory: %w", err)
	}
	for _, entry := range entries {
		if entry.Name() == published || entry.Name() == previous {
			continue
		}
		if err := os.RemoveAll(filepath.Join(v.generationsPath(), entry.Name())); err != nil {
			return fmt.Errorf("remove generation %s: %w", entry.Name(), err)
		}
	}
	return nil
}

// issuedGeneration is the set Trust Authority just returned: the chain is leaf first with
// its CA trailing.
func issuedGeneration(chainPEM string, key *ecdsa.PrivateKey, keyPEM []byte) (*generation, error) {
	caPEM, err := caBundleFromChain([]byte(chainPEM))
	if err != nil {
		return nil, err
	}
	return newGeneration([]byte(chainPEM), keyPEM, caPEM, key)
}

// storedGeneration is the published set, read from the directory the pointer
// names so a flip part-way through cannot mix two generations.
func storedGeneration(v credentialVolume) (*generation, error) {
	target, err := os.Readlink(v.pointerPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, errNoGeneration
	}
	if err != nil {
		return nil, fmt.Errorf("read generation pointer: %w", err)
	}
	return generationIn(v, target)
}

// generationIn reads the set in one generation directory, which is what a reader
// holds once it has resolved the pointer.
func generationIn(v credentialVolume, target string) (*generation, error) {
	dir := filepath.Join(v.dir, target)
	chainPEM, err := os.ReadFile(filepath.Join(dir, v.leafName))
	if err != nil {
		return nil, fmt.Errorf("read published generation: %w", err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, v.keyName))
	if err != nil {
		return nil, fmt.Errorf("read published generation: %w", err)
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, v.caName))
	if err != nil {
		return nil, fmt.Errorf("read published generation: %w", err)
	}
	key, err := certutil.ParseECPrivateKey(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("published generation key: %w", err)
	}
	return newGeneration(chainPEM, keyPEM, caPEM, key)
}

func newGeneration(chainPEM, keyPEM, caPEM []byte, key *ecdsa.PrivateKey) (*generation, error) {
	leaf, err := certutil.ParseCertificatePEM(chainPEM)
	if err != nil {
		return nil, fmt.Errorf("generation leaf: %w", err)
	}
	ca, err := soleCA(caPEM)
	if err != nil {
		return nil, fmt.Errorf("generation CA: %w", err)
	}
	return &generation{
		ChainPEM: chainPEM,
		KeyPEM:   keyPEM,
		CAPEM:    caPEM,
		Leaf:     leaf,
		Key:      key,
		CA:       ca,
	}, nil
}

// soleCA is the one mesh CA a generation's CA file holds. Trust Authority holds one mesh
// CA, so any other count is a response or a file this pod does not accept.
func soleCA(caPEM []byte) (*x509.Certificate, error) {
	cas, err := certutil.ParsePEMCertificates(caPEM)
	if err != nil {
		return nil, err
	}
	if len(cas) != 1 {
		return nil, fmt.Errorf("holds %d certificates, want the one mesh CA", len(cas))
	}
	return cas[0], nil
}

// generationExpiry is when the set stops being usable: the first NotAfter of
// the leaf and of the CA it chains to, or its issuance deadline when that
// comes first. A set without a leaf has no expiry.
func generationExpiry(g *generation) time.Time {
	return generationExpiryAt(g, time.Now())
}

// generationExpiryAt is generationExpiry judged at now. NotAfter counts on the
// wall clock and the deadline on the monotonic one, so the one that comes
// first is the one with less time left from now: a wall clock stepped back
// after issuance does not let NotAfter outrun the deadline.
func generationExpiryAt(g *generation, now time.Time) time.Time {
	if g == nil || g.Leaf == nil {
		return time.Time{}
	}
	expiry := g.Leaf.NotAfter
	if g.CA != nil && g.CA.NotAfter.Before(expiry) {
		expiry = g.CA.NotAfter
	}
	if !g.deadline.IsZero() && g.deadline.Sub(now) < expiry.Sub(now) {
		return g.deadline
	}
	return expiry
}

// issuanceDeadline is requested, read from time.Now just before the issuance
// request, plus the lifetime the leaf states. It keeps requested's monotonic
// reading, so the pod's wall clock cannot extend a leaf past the lifetime the
// Trust Authority gave it.
func issuanceDeadline(requested time.Time, leaf *x509.Certificate) time.Time {
	return requested.Add(leaf.NotAfter.Sub(leaf.NotBefore))
}

// clockSkewTolerance is how far the Trust Authority's clock may be from this
// node's before get-cert warns: a little above NotBefore's one-second
// resolution. Mesh verifiers allow no skew on NotBefore, so a Trust Authority
// ahead by more than the issuance round trip already fails publication.
const clockSkewTolerance = 2 * time.Second

// clockSkewBounds bounds the Trust Authority's clock minus this node's from one
// issuance. The Trust Authority stamps NotBefore from its clock after the
// request leaves (t0) and before the response arrives (t1), and X.509 drops the
// fraction of a second, so the stamp lies in [NotBefore, NotBefore+1s). A slow
// issuance widens the bounds instead of looking like skew.
func clockSkewBounds(notBefore, t0, t1 time.Time) (lo, hi time.Duration) {
	return notBefore.Sub(t1), notBefore.Add(time.Second).Sub(t0)
}

// clockSkewed is whether the bounds rule out a skew within clockSkewTolerance.
func clockSkewed(lo, hi time.Duration) bool {
	return lo > clockSkewTolerance || hi < -clockSkewTolerance
}

// noteClockSkew logs when an issuance shows the Trust Authority's clock off
// this node's, and when a later one no longer does.
func (c *credentials) noteClockSkew(leaf *x509.Certificate, t0, t1 time.Time) {
	lo, hi := clockSkewBounds(leaf.NotBefore, t0, t1)
	skewed := clockSkewed(lo, hi)
	if skewed == c.clockSkewed {
		return
	}
	c.clockSkewed = skewed
	if skewed {
		slog.Warn("the Trust Authority's clock is off this node's; check the time sync of both",
			"skew_min", lo, "skew_max", hi, "not_before", leaf.NotBefore, "local_time", t1)
		return
	}
	slog.Info("the Trust Authority's clock is back in sync with this node's",
		"skew_min", lo, "skew_max", hi)
}

// issuerKeyID identifies a CA key: SHA-256 over its SPKI DER, so a CA
// certificate renewed under the same key keeps one identity.
type issuerKeyID string

func issuerKeyIDOf(cert *x509.Certificate) (issuerKeyID, error) {
	der, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return "", fmt.Errorf("marshal CA public key: %w", err)
	}
	sum := sha256.Sum256(der)
	return issuerKeyID(hex.EncodeToString(sum[:])), nil
}

// verifyGeneration is the check Trust Authority's response does not get to skip: the leaf
// matches the key it was issued for, names the pod's workload instance, and
// chains to the generation's own CA at now. It returns the issuing CA key.
func verifyGeneration(g *generation, instanceID string, now time.Time) (issuerKeyID, error) {
	if !leafMatchesKey(g) {
		return "", errors.New("leaf public key does not match the private key it was requested for")
	}
	if err := requireInstanceID(g.Leaf, instanceID); err != nil {
		return "", err
	}
	if err := chainIssuer(g, now); err != nil {
		return "", err
	}
	return issuerKeyIDOf(g.CA)
}

// validateGeneration accepts a generation only under the CA key the pod is
// bound to, so neither a renewal nor a restart adopts a replacement key.
func validateGeneration(g *generation, instanceID string, bound issuerKeyID, now time.Time) error {
	issuer, err := verifyGeneration(g, instanceID, now)
	if err != nil {
		return err
	}
	if issuer != bound {
		return fmt.Errorf("%w: issued under %s, the pod is bound to %s", errUnboundIssuer, issuer, bound)
	}
	return nil
}

func leafMatchesKey(g *generation) bool {
	pub, ok := g.Leaf.PublicKey.(*ecdsa.PublicKey)
	return ok && g.Key.PublicKey.Equal(pub)
}

// requireInstanceID compares the leaf's instance-ID extension byte-exactly with
// the instance the node inventory asserted for this pod.
func requireInstanceID(leaf *x509.Certificate, instanceID string) error {
	id, err := armtls.SandboxIDFromCert(leaf)
	if err != nil {
		return fmt.Errorf("leaf instance ID: %w", err)
	}
	if id != instanceID {
		return fmt.Errorf("leaf names workload instance %q, the inventory asserted %q", id, instanceID)
	}
	return nil
}

// chainIssuer checks the leaf against the generation's own CA at now. That CA
// is the only anchor a consumer of this generation has.
func chainIssuer(g *generation, now time.Time) error {
	if expiry := generationExpiryAt(g, now); !expiry.IsZero() && !now.Before(expiry) {
		return fmt.Errorf("%w at %s", errGenerationExpired, expiry.Format(time.RFC3339))
	}
	roots := x509.NewCertPool()
	roots.AddCert(g.CA)
	if _, err := g.Leaf.Verify(x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return fmt.Errorf("leaf does not chain to the generation's CA: %w", err)
	}
	return nil
}

// publishGeneration writes one generation and atomically replaces current.
// Readers resolve current once before opening files in that directory.
func publishGeneration(v credentialVolume, g *generation) error {
	if v.root != nil {
		return publishRootGeneration(v, g)
	}
	previous, err := v.publishedName()
	if err != nil {
		return err
	}
	name, err := v.nextName()
	if err != nil {
		return err
	}
	target := filepath.Join(generationsSubdir, name)
	dir := filepath.Join(v.dir, target)
	if err := os.MkdirAll(v.generationsPath(), 0o755); err != nil {
		return fmt.Errorf("create generations directory: %w", err)
	}
	// Mkdir, not MkdirAll: a name in use would carry files this set does not
	// write, and no two generations share a name.
	if err := os.Mkdir(dir, 0o755); err != nil {
		return fmt.Errorf("create generation directory: %w", err)
	}
	keyMode, err := privateKeyMode(filepath.Join(dir, v.keyName))
	if err != nil {
		return fmt.Errorf("determine key permissions: %w", err)
	}
	write := func(name string, data []byte, mode os.FileMode) error {
		if err := fileutil.WriteAtomic(filepath.Join(dir, name), data, mode); err != nil {
			return fmt.Errorf("write generation %s: %w", name, err)
		}
		return nil
	}
	if err := write(v.keyName, g.KeyPEM, keyMode); err != nil {
		return err
	}
	if err := write(v.caName, g.CAPEM, 0o644); err != nil {
		return err
	}
	if err := write(v.leafName, g.ChainPEM, 0o644); err != nil {
		return err
	}
	if err := replaceSymlink(v.pointerPath(), target); err != nil {
		return fmt.Errorf("publish generation: %w", err)
	}
	// After the flip, so a reader path never resolves to a pointer that names
	// no generation.
	if err := linkReaderPaths(v, target); err != nil {
		return err
	}
	if err := v.pruneGenerations(name, previous); err != nil {
		return err
	}
	slog.Info("credential generation published", "generation", target, "expires", generationExpiry(g))
	return nil
}

// withdrawGeneration removes the pointer and the reader paths, so no consumer
// can read the withdrawn set.
func withdrawGeneration(v credentialVolume) error {
	if v.root != nil {
		return withdrawRootGeneration(v)
	}
	paths := []string{v.pointerPath()}
	for _, name := range v.names() {
		paths = append(paths, filepath.Join(v.dir, name))
	}
	for _, path := range paths {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("withdraw generation: %w", err)
		}
	}
	slog.Warn("credential generation withdrawn", "dir", v.dir)
	return nil
}

// linkReaderPaths points each reader path at the generation just published.
// Hard links, not symlinks through the pointer: the volume root is a
// world-writable sticky tmpfs, where fs.protected_symlinks refuses a symlink to
// every reader whose UID is not the publisher's — the workload container's.
func linkReaderPaths(v credentialVolume, target string) error {
	for _, name := range []string{v.keyName, v.caName, v.leafName} {
		if err := replaceLink(filepath.Join(v.dir, name), filepath.Join(v.dir, target, name)); err != nil {
			return fmt.Errorf("link reader path %s: %w", name, err)
		}
	}
	return nil
}

// replaceSymlink points path at target in one rename, so a reader following
// path resolves either the old target or the new one and never nothing.
func replaceSymlink(path, target string) error {
	tmp, err := linkTempPath(path)
	if err != nil {
		return err
	}
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// replaceLink points path at target's inode in one rename, so a reader opening
// path gets either the old file or the new one and never nothing.
func replaceLink(path, target string) error {
	tmp, err := linkTempPath(path)
	if err != nil {
		return err
	}
	if err := os.Link(target, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// linkTempPath is the same-directory name a replacement link is created under
// before its rename onto path.
func linkTempPath(path string) (string, error) {
	var suffix [12]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return "", fmt.Errorf("generate link temp name: %w", err)
	}
	name := "." + filepath.Base(path) + "." + hex.EncodeToString(suffix[:]) + ".tmp"
	return filepath.Join(filepath.Dir(path), name), nil
}

// loadIssuerRecord reads the CA key the pod is bound to. The record outlives
// withdrawal, so errNoIssuerRecord means no generation was ever published here.
func loadIssuerRecord(v credentialVolume) (issuerKeyID, error) {
	data, err := v.readPublished(issuerRecordName)
	if errors.Is(err, os.ErrNotExist) {
		return "", errNoIssuerRecord
	}
	if err != nil {
		return "", fmt.Errorf("read issuer record: %w", err)
	}
	id := issuerKeyID(strings.TrimSpace(string(data)))
	if raw, err := hex.DecodeString(string(id)); err != nil || len(raw) != sha256.Size {
		return "", fmt.Errorf("issuer record %s is not a CA key fingerprint", v.issuerPath())
	}
	return id, nil
}

// writeExpectedWorkload records --expected-workload in the volume, for the
// mesh endpoint's readiness (credvolume.ExpectedWorkloadName).
func writeExpectedWorkload(v credentialVolume, name string) error {
	data := []byte(name + "\n")
	var err error
	if v.root != nil {
		err = fileutil.WriteAtomicRoot(v.root, credvolume.ExpectedWorkloadName, data, 0o644)
	} else {
		err = fileutil.WriteAtomic(filepath.Join(v.dir, credvolume.ExpectedWorkloadName), data, 0o644)
	}
	if err != nil {
		return fmt.Errorf("write expected workload: %w", err)
	}
	return nil
}

func writeIssuerRecord(v credentialVolume, id issuerKeyID) error {
	record := []byte(string(id) + "\n")
	var err error
	if v.root != nil {
		err = fileutil.WriteAtomicRoot(v.root, issuerRecordName, record, 0o644)
	} else {
		err = fileutil.WriteAtomic(v.issuerPath(), record, 0o644)
	}
	if err != nil {
		return fmt.Errorf("write issuer record: %w", err)
	}
	slog.Info("pod bound to the Trust Authority CA key", "issuer_key", id)
	return nil
}

// credentials is the pod's credential state: the volume it publishes on, the
// workload instance every leaf must name, the CA key it is bound to, and the
// generation it holds. A key belongs to its generation, never to the pod.
type credentials struct {
	volume     credentialVolume
	instanceID string
	issuer     issuerKeyID
	current    *generation
	// clockSkewed is whether the last issuance showed the Trust Authority's
	// clock off this node's, so each change is logged once.
	clockSkewed bool
}

// loadCredentials reads what the volume holds. A readable issuer record is the
// pod's binding: with it, a generation that is missing, partial or unreadable
// is withdrawn and the pod stays bound but empty, issuing again under the
// recorded key. A volume holding neither record nor generation is a first
// start. A record that cannot be read is fail-closed.
func loadCredentials(v credentialVolume, instanceID string) (*credentials, error) {
	record, recordErr := loadIssuerRecord(v)
	stored, storedErr := storedGeneration(v)
	switch {
	case errors.Is(recordErr, errNoIssuerRecord) && errors.Is(storedErr, errNoGeneration):
		return &credentials{
			volume:     v,
			instanceID: instanceID,
		}, nil
	case recordErr != nil:
		return nil, fmt.Errorf("%w: issuer record: %w", errFailClosed, recordErr)
	case errors.Is(storedErr, errNoGeneration):
		return &credentials{
			volume:     v,
			instanceID: instanceID,
			issuer:     record,
		}, nil
	case storedErr != nil:
		slog.Error("the published generation cannot be read, withdrawing it", "error", storedErr)
		if err := withdrawGeneration(v); err != nil {
			return nil, err
		}
		return &credentials{
			volume:     v,
			instanceID: instanceID,
			issuer:     record,
		}, nil
	default:
		return &credentials{
			volume:     v,
			instanceID: instanceID,
			issuer:     record,
			current:    stored,
		}, nil
	}
}

// adoptStoredGeneration keeps a restart's generation while it still validates
// under the recorded issuer. A generation that does not is withdrawn, and the
// pod carries on bound but empty, issuing again under the recorded key.
func (c *credentials) adoptStoredGeneration(now time.Time) error {
	if err := c.withdrawUnusable(now); err != nil {
		return err
	}
	if c.current != nil {
		slog.Info("adopted the published generation", "expires", generationExpiry(c.current))
	}
	return nil
}

// publish is the only way a generation becomes readable: validate it, bind the
// pod's issuer at the first publication, then flip the pointer.
func (c *credentials) publish(g *generation, now time.Time) error {
	issuer, err := verifyGeneration(g, c.instanceID, now)
	if err != nil {
		return err
	}
	if err := c.bindIssuer(issuer); err != nil {
		return err
	}
	if err := publishGeneration(c.volume, g); err != nil {
		return err
	}
	c.current = g
	return nil
}

// bindIssuer records the pod's CA key at its first publication and refuses any
// other key for the pod's lifetime, so a replaced key is never adopted.
func (c *credentials) bindIssuer(issuer issuerKeyID) error {
	if c.issuer == "" {
		if err := writeIssuerRecord(c.volume, issuer); err != nil {
			return err
		}
		c.issuer = issuer
		return nil
	}
	if issuer != c.issuer {
		return fmt.Errorf("%w: issued under %s, the pod is bound to %s", errUnboundIssuer, issuer, c.issuer)
	}
	return nil
}

// withdrawUnusable withdraws the published generation once it stops validating
// under the pod's binding, leaving the pod bound but empty.
func (c *credentials) withdrawUnusable(now time.Time) error {
	if c.current == nil {
		return nil
	}
	err := validateGeneration(c.current, c.instanceID, c.issuer, now)
	if err == nil {
		return nil
	}
	slog.Error("published generation is no longer usable, withdrawing it",
		"error", err,
		"expires", generationExpiry(c.current),
		"local_time", now,
	)
	return c.withdraw()
}

// withdrawAfterFailure is withdrawUnusable after a request that failed with
// requestErr, except that a Trust Authority refusal withdraws the published
// generation outright: the Trust Authority would not issue it again.
func (c *credentials) withdrawAfterFailure(requestErr error, now time.Time) error {
	if c.current == nil || !refusedByTA(requestErr) {
		return c.withdrawUnusable(now)
	}
	slog.Error("the Trust Authority refused to renew the published generation, withdrawing it", "error", requestErr)
	return c.withdraw()
}

// withdraw withdraws the published generation, leaving the pod bound but empty.
func (c *credentials) withdraw() error {
	if err := withdrawGeneration(c.volume); err != nil {
		return err
	}
	c.current = nil
	return nil
}
