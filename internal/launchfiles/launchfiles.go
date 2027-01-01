// Package launchfiles checks and writes the files a Trust Authority (TA) or
// worker VM is launched with. The file table is section 2, "Launch and
// bootstrap", of PROTOCOL.md in github.com/confidential-dot-ai/attestation-spec.
package launchfiles

import (
	"fmt"
	"maps"
	"slices"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/fileutil"
)

const (
	TA     = "ta"
	Worker = "worker"
)

const (
	kibibyte = 1 << 10
	mebibyte = 1 << 20

	ownerOnlyDirMode  = 0o700
	ownerOnlyFileMode = 0o600
)

type launchFile struct {
	name     string
	maxBytes int
}

var requiredFiles = []launchFile{
	{name: "trust-anchor.json", maxBytes: 64 * kibibyte},
	{name: "bootstrap.yaml", maxBytes: 1 * mebibyte},
	{name: "bootstrap.yaml.sig", maxBytes: 4 * kibibyte},
}

var optionalFileByRole = map[string]launchFile{
	TA:     {name: "etcd.yaml", maxBytes: 64 * kibibyte},
	Worker: {name: "bootstrap-token", maxBytes: 16 * kibibyte},
}

// Check returns an error unless files, keyed by file name, is a set the
// role's VM accepts: every required file, optionally the role's optional
// file, each within its maximum size, and nothing else.
func Check(role string, files map[string][]byte) error {
	accepted, known := acceptedFiles(role)
	if !known {
		return fmt.Errorf("unknown launch role %q", role)
	}
	for _, name := range namesInFixedOrder(files) {
		if err := checkFile(role, accepted, name, files[name]); err != nil {
			return err
		}
	}
	return checkRequiredPresent(role, files)
}

func acceptedFiles(role string) ([]launchFile, bool) {
	optional, known := optionalFileByRole[role]
	if !known {
		return nil, false
	}
	return append(slices.Clone(requiredFiles), optional), true
}

func checkFile(role string, accepted []launchFile, name string, data []byte) error {
	i := slices.IndexFunc(accepted, func(f launchFile) bool { return f.name == name })
	if i < 0 {
		return fmt.Errorf("a %s VM does not accept a launch file named %q", role, name)
	}
	if len(data) > accepted[i].maxBytes {
		return fmt.Errorf("%s launch file %s is %d bytes, over its %d-byte maximum", role, name, len(data), accepted[i].maxBytes)
	}
	return nil
}

func checkRequiredPresent(role string, files map[string][]byte) error {
	for _, required := range requiredFiles {
		if _, present := files[required.name]; !present {
			return fmt.Errorf("%s launch files are missing %s", role, required.name)
		}
	}
	return nil
}

// namesInFixedOrder sorts so that the same set always fails on the same file.
func namesInFixedOrder(files map[string][]byte) []string {
	return slices.Sorted(maps.Keys(files))
}

// Write creates dir, which must not exist, holding files if Check accepts
// them. The directory and files are readable by their owner only, and a
// failed write leaves no directory behind.
func Write(dir string, role string, files map[string][]byte) error {
	if err := Check(role, files); err != nil {
		return err
	}
	return fileutil.WriteNewDir(dir, ownerOnlyDirMode, ownerOnlyFilesFromTable(role, files))
}

// INVARIANT: only names from the role's table reach the filesystem.
func ownerOnlyFilesFromTable(role string, files map[string][]byte) []fileutil.NewFile {
	accepted, _ := acceptedFiles(role)
	var newFiles []fileutil.NewFile
	for _, file := range accepted {
		if data, present := files[file.name]; present {
			newFiles = append(newFiles, fileutil.NewFile{
				Name: file.name,
				Data: data,
				Mode: ownerOnlyFileMode,
			})
		}
	}
	return newFiles
}
