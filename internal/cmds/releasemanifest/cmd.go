// Package releasemanifest implements `c8s release-manifest`, which writes the
// c8s.release-manifest/v1 document of one C8s release.
package releasemanifest

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"strings"

	"github.com/spf13/cobra"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/cmdsutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/jcs"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/verify/release"
)

// inputFiles are the local files the manifest holds digests and root hashes of.
type inputFiles struct {
	taBootManifest     string
	workerBootManifest string
	componentSet       string
	taRoothash         string
	workerRoothash     string
}

type options struct {
	manifest release.ReleaseManifest
	files    inputFiles
	out      string
}

var plainReleaseTag = regexp.MustCompile(`^v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$`)

// NewCmd returns the `c8s release-manifest` command.
func NewCmd() *cobra.Command {
	o := &options{manifest: release.ReleaseManifest{Schema: release.ReleaseManifestSchema}}
	cmd := &cobra.Command{
		Use:   "release-manifest",
		Short: "Write the release manifest of one C8s release",
		Long: "Writes the canonical c8s.release-manifest/v1 JSON of one release, with no trailing\n" +
			"newline. Digests are SHA-256 of the local copies of the referenced files.\n" +
			"A root hash file holds 64 lowercase hex digits and at most one trailing LF.",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return o.run(cmd.OutOrStdout())
		},
	}
	o.bindFlags(cmd)
	return cmd
}

func (o *options) bindFlags(cmd *cobra.Command) {
	fl := cmd.Flags()
	fl.StringVar(&o.manifest.Version, "version", "", "release tag, a plain vX.Y.Z")
	fl.StringVar(&o.manifest.Source.Repo, "source-repo", "", "repository the release was built from, such as github.com/owner/repo")
	fl.StringVar(&o.manifest.Source.Commit, "source-commit", "", "40-digit lowercase hex commit hash the release was built from")
	fl.StringVar(&o.files.taBootManifest, "ta-boot-manifest", "", "local copy of the Trust Authority boot manifest")
	fl.StringVar(&o.manifest.BootRefs.TA.URL, "ta-boot-manifest-url", "", "https URL of the Trust Authority boot manifest")
	fl.StringVar(&o.files.workerBootManifest, "worker-boot-manifest", "", "local copy of the worker boot manifest")
	fl.StringVar(&o.manifest.BootRefs.Worker.URL, "worker-boot-manifest-url", "", "https URL of the worker boot manifest")
	fl.StringVar(&o.files.componentSet, "component-set", "", "local copy of the component set")
	fl.StringVar(&o.manifest.ComponentSet.URL, "component-set-url", "", "https URL of the component set")
	fl.StringVar(&o.files.taRoothash, "ta-roothash", "", "file holding the Trust Authority root disk's dm-verity root hash")
	fl.StringVar(&o.files.workerRoothash, "worker-roothash", "", "file holding the worker root disk's dm-verity root hash")
	fl.StringVar(&o.out, "out", "", "file to write the manifest to; empty writes to stdout")
	cmdsutil.RequireFlags(cmd, "version", "source-repo", "source-commit",
		"ta-boot-manifest", "ta-boot-manifest-url", "worker-boot-manifest", "worker-boot-manifest-url",
		"component-set", "component-set-url", "ta-roothash", "worker-roothash")
}

func (o *options) run(stdout io.Writer) error {
	if !plainReleaseTag.MatchString(o.manifest.Version) {
		return errors.New("--version must be a plain release tag vX.Y.Z")
	}
	m, err := o.files.withDigests(o.manifest)
	if err != nil {
		return err
	}
	out, err := render(m)
	if err != nil {
		return err
	}
	return write(o.out, stdout, out)
}

// withDigests returns m with the digests and root hashes read from the files.
func (f inputFiles) withDigests(m release.ReleaseManifest) (release.ReleaseManifest, error) {
	var err error
	if m.BootRefs.TA.SHA256, err = fileDigest("ta-boot-manifest", f.taBootManifest); err != nil {
		return release.ReleaseManifest{}, err
	}
	if m.BootRefs.Worker.SHA256, err = fileDigest("worker-boot-manifest", f.workerBootManifest); err != nil {
		return release.ReleaseManifest{}, err
	}
	if m.ComponentSet.SHA256, err = fileDigest("component-set", f.componentSet); err != nil {
		return release.ReleaseManifest{}, err
	}
	if m.RootFS.TA.VerityRoothash, err = readRoothash("ta-roothash", f.taRoothash); err != nil {
		return release.ReleaseManifest{}, err
	}
	if m.RootFS.Worker.VerityRoothash, err = readRoothash("worker-roothash", f.workerRoothash); err != nil {
		return release.ReleaseManifest{}, err
	}
	return m, nil
}

// fileDigest returns the tagged SHA-256 of the file at path.
func fileDigest(flag, path string) (string, error) {
	data, err := readFlagFile(flag, path)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

// readRoothash tags the text of the file at path, less one trailing LF; render checks its digits.
func readRoothash(flag, path string) (string, error) {
	text, err := readFlagFile(flag, path)
	if err != nil {
		return "", err
	}
	return "sha256:" + strings.TrimSuffix(string(text), "\n"), nil
}

// render returns the canonical bytes of m once release.ParseReleaseManifest accepts them.
func render(m release.ReleaseManifest) ([]byte, error) {
	out, err := jcs.Marshal(m)
	if err != nil {
		return nil, err
	}
	if _, err := release.ParseReleaseManifest(out); err != nil {
		return nil, err
	}
	return out, nil
}

func readFlagFile(flag, path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	return data, flagError(flag, err)
}

func write(path string, stdout io.Writer, manifest []byte) error {
	if path == "" {
		_, err := stdout.Write(manifest)
		return err
	}
	return flagError("out", os.WriteFile(path, manifest, 0o644))
}

// flagError names the flag in a file error, and drops the path.
func flagError(flag string, err error) error {
	if err == nil {
		return nil
	}
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		err = pathErr.Err
	}
	return fmt.Errorf("--%s: %w", flag, err)
}
