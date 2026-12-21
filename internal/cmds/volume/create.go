package volume

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"

	"github.com/spf13/cobra"
	"k8s.io/apimachinery/pkg/api/resource"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/taconn"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/fileutil"
	pkgallowlist "github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
)

type createConfig struct {
	name      string
	source    string
	out       string
	path      string
	escrowOut string
	node      string
	size      string
	sizeBytes uint64
	workDir   string
	jobs      int
	mutable   bool
	// unencrypted builds an immutable volume with no dm-crypt layer.
	unencrypted bool
	// veritySalt fixes an unencrypted volume's salt, for a reproducible root hash.
	veritySalt string
	dryRun     bool
	gate       taconn.MeshCAGate

	// run executes the build tools. Not a flag: tests set it so the whole
	// create flow is exercised without erofs-utils and cryptsetup installed.
	run Runner
}

func newCreateCmd(o *options) *cobra.Command {
	cfg := createConfig{gate: taconn.MeshCAGate{What: "volume key blob"}}
	cmd := &cobra.Command{
		Use:   "create",
		Short: "Build a volume and store its key blob",
		Long: `Build an image at --out and store its key blob at --path in the Trust Authority
secret store.

By default the volume is immutable: --source is packaged into an erofs image
with a dm-verity tree inside the encryption, and every read is checked against
the root hash in the key blob.

With --mutable the volume is a writable ext4 of --size bytes, preloaded from
--source when one is given. A mutable volume has no integrity protection: the
host can flip bits or roll it back, and c8s cannot detect that.

With --unencrypted an immutable volume is built without encryption, for public
data such as open model weights: the host can read it, and every read is still
checked against the root hash, which the Trust Authority holds in place of a key.

An encrypted image is ciphertext, and an unencrypted one is public, so either
can travel by any means, including through the untrusted host. Attach it to the node as a raw block device whose
disk serial is c8s-vol-<name>. On QEMU/KVM, cold-plug virtio-blk at VM launch
or hot-attach scsi-hd on a virtio-scsi controller provisioned at launch.
'c8s volume attach' requires a Linux node with LIO support and is unsupported
on the c8s node image. See docs/volumes.md for attachment recipes.

The key is generated here and exists in exactly two places: the Trust Authority process, and
the escrow file. A Trust Authority restart empties the store, and without the escrow file
the volume is unopenable — keep it somewhere durable and access-controlled. An
unencrypted volume's escrow file holds no key, but its root hash decides what
pods read, so keep it where nobody can edit it.

The write names the Trust Authority it trusts with --mesh-ca: the mesh CA Trust Authority serves must be
one you pinned, or the key is refused. --force writes without that check.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runCreate(cmd, o, cfg)
		},
	}
	f := cmd.Flags()
	f.StringVar(&cfg.name, "name", "", "volume name; forms the device serial c8s-vol-<name> (required, max 12 chars)")
	f.StringVar(&cfg.source, "source", "", "directory whose contents become the volume (required for immutable, optional preload for mutable)")
	f.StringVar(&cfg.out, "out", "", "where to write the encrypted image; must not exist (required)")
	f.StringVar(&cfg.path, "path", "", "secret-store path for the key, e.g. /tenant-a/volumes/weights (required)")
	f.StringVar(&cfg.escrowOut, "escrow-out", "", "where to write the key blob you must keep (required)")
	f.StringVar(&cfg.node, "node", "", "node holding the device; emitted as a nodeSelector on the printed annotations")
	f.BoolVar(&cfg.mutable, "mutable", false, "build a writable ext4 volume instead of an immutable, verified one")
	f.BoolVar(&cfg.unencrypted, "unencrypted", false, "build an immutable volume without encryption, for data the host may read")
	f.StringVar(&cfg.veritySalt, "verity-salt", "", "with --unencrypted, the verity salt as 64 lowercase hex (default: a fresh one); the same source, salt and erofs-utils version then give the same root hash")
	f.StringVar(&cfg.size, "size", "", "mutable filesystem size, e.g. 50Gi (default: inferred from --source; required without one)")
	f.StringVar(&cfg.workDir, "work-dir", "", "directory for build intermediates (default: a temp dir); they are removed either way")
	f.IntVar(&cfg.jobs, "jobs", 0, "goroutines encrypting the image (default 0: one per CPU, at most 16)")
	f.BoolVar(&cfg.dryRun, "dry-run", false, "build the image and write escrow, but do not call Trust Authority")
	cfg.gate.BindFlags(f)
	return cmd
}

func runCreate(cmd *cobra.Command, o *options, cfg createConfig) error {
	path, err := validateCreate(&cfg)
	if err != nil {
		return err
	}
	// Every refusal that needs no Trust Authority response, a router front door included,
	// runs before the build, so it leaves no image or escrow behind. The mesh CA
	// check waits until the write, so the CA compared is the one Trust Authority serves when
	// the key is sent.
	var signer authorizer
	var hc *http.Client
	if !cfg.dryRun {
		if err := o.Validate(); err != nil {
			return err
		}
		if err := o.CheckEndpoint(); err != nil {
			return err
		}
		s, err := o.Signer()
		if err != nil {
			return err
		}
		signer = s
		if err := cfg.gate.Precheck(o.URL); err != nil {
			return err
		}
		if hc, err = o.HTTPClient(cmd.Context()); err != nil {
			return err
		}
	}

	blob, size, verity, err := buildVolume(cmd.Context(), cfg)
	if err != nil {
		return err
	}

	// Escrow before Trust Authority. The image already exists at this point, so a key that
	// reached neither the operator's disk nor the store would leave ciphertext
	// nothing can ever open.
	if err := writeEscrow(cfg.escrowOut, blob); err != nil {
		return err
	}

	out := cmd.OutOrStdout()
	if cfg.dryRun {
		fmt.Fprintf(out, "built %s (%s); key blob escrowed to %s; Trust Authority not called\n",
			cfg.out, buildSummary(cfg, size, verity), cfg.escrowOut)
		return nil
	}

	if err := cfg.gate.Check(cmd.Context(), cmd.ErrOrStderr(), hc, o.URL); err != nil {
		if errors.Is(err, taconn.ErrMeshCAMismatch) {
			return notStored(err, cfg, path, "once you reach the Trust Authority your bundle names, store it with")
		}
		return notStored(err, cfg, path, "retry with")
	}
	if err := putBlob(cmd.Context(), hc, strings.TrimRight(o.URL, "/"), path, blob, signer); errors.Is(err, errReplicaSet) {
		return notStored(err, cfg, path, "run")
	} else if err != nil {
		return err
	}

	printResult(out, cfg, path, size, verity)
	return nil
}

// buildVolume builds the image cfg describes and returns its blob, with the
// size of a mutable volume or the tree of an immutable one.
func buildVolume(ctx context.Context, cfg createConfig) (Blob, uint64, Verity, error) {
	if cfg.unencrypted {
		verity, err := BuildUnencrypted(ctx, UnencryptedBuildConfig{Source: cfg.source, Out: cfg.out, Salt: cfg.veritySalt, Run: cfg.run})
		if err != nil {
			return Blob{}, 0, Verity{}, err
		}
		blob, err := NewUnencryptedBlob(cfg.name, verity)
		return blob, 0, verity, err
	}
	key, err := GenerateKey()
	if err != nil {
		return Blob{}, 0, Verity{}, err
	}
	if cfg.mutable {
		size, err := BuildMutable(ctx, MutableBuildConfig{
			Source: cfg.source, Out: cfg.out, Key: key, Size: cfg.sizeBytes, WorkDir: cfg.workDir, Run: cfg.run, Jobs: cfg.jobs,
		})
		if err != nil {
			return Blob{}, 0, Verity{}, err
		}
		blob, err := NewMutableBlob(cfg.name, key)
		return blob, size, Verity{}, err
	}
	verity, err := Build(ctx, BuildConfig{
		Source: cfg.source, Out: cfg.out, Key: key, WorkDir: cfg.workDir, Run: cfg.run, Jobs: cfg.jobs,
	})
	if err != nil {
		return Blob{}, 0, Verity{}, err
	}
	blob, err := NewBlob(cfg.name, key, verity)
	return blob, 0, verity, err
}

// notStored explains a failure after the image and escrow exist but before the
// key was sent: the escrow file is the key, and `secrets put` stores it.
func notStored(err error, cfg createConfig, path, how string) error {
	return fmt.Errorf("%w\nthe key was not stored; %s and %s were written. To store the key, %s "+
		"'c8s secrets put %s --from-file %s --mesh-ca <bundle.pem>'", err, cfg.out, cfg.escrowOut, how, path, cfg.escrowOut)
}

func validateCreate(cfg *createConfig) (string, error) {
	switch {
	case cfg.name == "":
		return "", fmt.Errorf("--name is required")
	case cfg.out == "":
		return "", fmt.Errorf("--out is required")
	case cfg.escrowOut == "":
		return "", fmt.Errorf("--escrow-out is required: it is the only copy of the key blob outside Trust Authority")
	}
	if cfg.jobs < 0 {
		return "", fmt.Errorf("--jobs must not be negative")
	}
	if cfg.unencrypted {
		switch {
		case cfg.mutable:
			return "", fmt.Errorf("--unencrypted is only valid for an immutable volume: a mutable one has no tree, so it would have no protection at all")
		case cfg.jobs != 0, cfg.workDir != "":
			return "", fmt.Errorf("--jobs and --work-dir are only valid for an encrypted volume: --unencrypted builds in place at --out")
		}
	}
	if cfg.veritySalt != "" && !cfg.unencrypted {
		return "", fmt.Errorf("--verity-salt is only valid with --unencrypted: an encrypted volume's root hash is inside its encryption")
	}
	if !cfg.mutable {
		if cfg.source == "" {
			return "", fmt.Errorf("--source is required for an immutable volume")
		}
		if cfg.size != "" {
			return "", fmt.Errorf("--size is only valid with --mutable: an immutable image sizes itself to its contents")
		}
	}
	if cfg.size != "" {
		sizeBytes, err := parseSize(cfg.size)
		if err != nil {
			return "", err
		}
		cfg.sizeBytes = sizeBytes
	}
	if cfg.mutable && cfg.source == "" && cfg.size == "" {
		return "", fmt.Errorf("--size is required for a mutable volume without --source")
	}
	if err := ValidVolumeName(cfg.name); err != nil {
		return "", fmt.Errorf("--name: %w", err)
	}
	path, err := pkgallowlist.CanonicalSecretPath(cfg.path)
	if err != nil {
		return "", fmt.Errorf("--path: %w", err)
	}
	return path, nil
}

// parseSize reads --size as a byte count or a quantity like 50Gi.
func parseSize(s string) (uint64, error) {
	q, err := resource.ParseQuantity(s)
	if err != nil {
		return 0, fmt.Errorf("--size: %v (want a byte count or a quantity like 50Gi)", err)
	}
	v := q.Value()
	if v <= 0 {
		return 0, fmt.Errorf("--size must be positive")
	}
	return uint64(v), nil
}

// writeEscrow saves the blob, O_EXCL and 0600. It is the whole key: an operator
// who loses it and restarts Trust Authority has ciphertext and nothing that opens it.
func writeEscrow(dest string, blob Blob) error {
	raw, err := blob.Marshal()
	if err != nil {
		return err
	}
	if err := fileutil.WriteNew(dest, raw, 0o600); err != nil {
		return fmt.Errorf("--escrow-out: %w", err)
	}
	return nil
}

// buildSummary is the one-line description of what a build produced: a size
// for mutable, a block count for immutable, and whether the host can read it.
func buildSummary(cfg createConfig, size uint64, v Verity) string {
	if cfg.mutable {
		return fmt.Sprintf("%s, mutable, read-write", resource.NewQuantity(int64(size), resource.BinarySI))
	}
	if cfg.unencrypted {
		return fmt.Sprintf("%d data blocks, unencrypted", v.DataBlocks)
	}
	return fmt.Sprintf("%d data blocks", v.DataBlocks)
}

func printResult(w io.Writer, cfg createConfig, path string, size uint64, v Verity) {
	fmt.Fprintf(w, "+ %s (%s)\n", cfg.out, buildSummary(cfg, size, v))
	if cfg.mutable {
		fmt.Fprintf(w, "  mutable volumes have no integrity protection: the host can flip bits or roll back undetected\n")
	}
	if cfg.unencrypted {
		fmt.Fprintf(w, "  unencrypted: the host can read the contents; every read is still checked against the root hash\n")
	}
	fmt.Fprintf(w, "+ key blob stored at %s\n", path)
	fmt.Fprintf(w, "+ key blob escrowed to %s — keep it; a Trust Authority restart needs it\n\n", cfg.escrowOut)

	fmt.Fprintf(w, "Attach %s to the node as a raw block device with serial %s%s.\n\n", cfg.out, SerialPrefix, cfg.name)

	fmt.Fprintf(w, "Pod annotations:\n")
	fmt.Fprintf(w, "  confidential.ai/cw: <workload-id>\n")
	fmt.Fprintf(w, "  confidential.ai/c8s-volumes: %q\n", cfg.name+"="+path)
	if cfg.node != "" {
		fmt.Fprintf(w, "\nPod nodeSelector (the device is on one node):\n")
		fmt.Fprintf(w, "  kubernetes.io/hostname: %s\n", cfg.node)
	}

	fmt.Fprintf(w, "\nAllowlist grant for the workload entry (read-only, exact path):\n")
	fmt.Fprintf(w, "  \"secrets\": {\"policy\": \"allow\", \"read\": [%q]}\n", path)
	fmt.Fprintf(w, "\nA subtree grant would cover every volume beneath it, so this names one path.\n")

	fmt.Fprintf(w, "\nAllowlist mount policy for every container in the entry (a grant requires exact):\n")
	fmt.Fprintf(w, "  \"mounts\": %s\n", grantMounts(cfg.name))
	fmt.Fprintf(w, "\nThe webhook mounts this volume, under %s, into every container. Add one data\nrule per further volume, and {\"destination\": \"/run/c8s/secrets\",\n\"kind\": \"emptyDir\"} if the pod also requests secrets. docs/volumes.md — \"The mount\npolicy\" — has the details.\n", DefaultDir)
	fmt.Fprintf(w, "\nA grant also requires every container's env pinned: deny, exact, or match with\nonly exact matchers.\n")
}

// grantMounts is the exact mounts policy admitting what the webhook injects
// into a workload container consuming volume name from DefaultDir. The
// credential volume reaches the platform containers alone, so no rule names it.
func grantMounts(name string) string {
	raw, err := json.Marshal(pkgallowlist.MountPolicy{
		Policy: pkgallowlist.PolicyExact,
		Rules: []pkgallowlist.MountRule{
			{Destination: path.Join(DefaultDir, name), Kind: pkgallowlist.MountData},
		},
	})
	if err != nil {
		panic(err) // a fixed struct of strings always marshals
	}
	return string(raw)
}

func base64Std(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
