package talaunch

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/refvalues"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/cmdsutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/kataguest"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/taconfig"
)

const kataImage = "ghcr.io/confidential-dot-ai/trust-authority-kata@sha256:" +
	"3333333333333333333333333333333333333333333333333333333333333333"

// genpolicyOutput has the lines of genpolicy 3.30 output the command rewrites.
const genpolicyOutput = `package agent_policy

default ReadStreamRequest := false

ReadStreamRequest if {
    policy_data.request_defaults.ReadStreamRequest == true
}

policy_data := {
  "request_defaults": {
    "ReadStreamRequest": false,
  }
}

allow_create_container_input if {
    true
}

allow_storage(p_storage, i_storage) if {
    i_storage == p_storage
}
`

// fakeGenpolicy stands in for the Kata tool: it keeps the files it was
// pointed at under record and prints output, or fails when output is empty.
func fakeGenpolicy(t *testing.T, record, output string) (binary, defaults string) {
	t.Helper()
	defaults = t.TempDir()
	settings := `{"request_defaults":{"ReadStreamRequest":false},"cluster_config":{"guest_pull":false},"kata_config":{"oci_version":"1.1.0","confidential_guest":false},` +
		`"common":{"cpath":"/run/kata-containers/shared/containers","sfprefix":"^$(cpath)/x"},"bundle":"` + kataguest.DefaultTaskDir + `/k8s.io"}`
	for name, content := range map[string]string{"genpolicy-settings.json": settings, "rules.rego": "package agent_policy\n"} {
		if err := os.WriteFile(filepath.Join(defaults, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	script := fmt.Sprintf(`#!/bin/sh
set -eu
[ "$1 $2 $4 $6 $8" = "--raw-out --yaml-file --config-file --rego-rules-path --json-settings-path" ] || exit 2
[ "$7" = %q ] || exit 2
cp "$3" %q/pod.yaml; cp "$5" %q/configmap.yaml; cp "$9" %q/settings.json
[ -s %q ] || { echo "no such image" >&2; exit 3; }
cat %q
`, filepath.Join(defaults, "rules.rego"), record, record, record, output, output)
	binary = filepath.Join(t.TempDir(), "genpolicy")
	if err := os.WriteFile(binary, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return binary, defaults
}

func kataArgs(t *testing.T, out, platform, manifest, output string) (args []string, record string) {
	t.Helper()
	configDir := filepath.Join(t.TempDir(), "config")
	if err := run(t, inputs(t, configDir)...); err != nil {
		t.Fatal(err)
	}
	record = t.TempDir()
	binary, defaults := fakeGenpolicy(t, record, writeInput(t, "raw.rego", output))
	return []string{"kata", "--out", out,
		"--config", filepath.Join(configDir, taconfig.ConfigFile),
		"--image", kataImage, "--namespace", "trust", "--platform", platform,
		"--image-manifest", writeInput(t, "kata-manifest.json", manifest),
		"--genpolicy", binary, "--genpolicy-defaults", defaults,
		"--containerd-task-dir", "/run/k3s/containerd/io.containerd.runtime.v2.task",
	}, record
}

func tdxKataManifest() string {
	register := strings.Repeat("cd", refvalues.DigestSize)
	return fmt.Sprintf(`{"version":3,"build":{"platform":"tdx"},"tdx":{"mrtd":%q,"rtmr1":%q,"rtmr2":%q}}`, register, register, register)
}

// What the command writes is one launch: the pod carries the document the
// ConfigMap mounts, the document carries the policy generated for that pod,
// and the pin binds the document as its family's launch binding reads it.
func TestKataWritesOneLaunch(t *testing.T) {
	for _, tc := range []struct {
		platform, runtimeClass string
		manifest               string
		extra                  []string
	}{
		{"tdx", "kata-qemu-tdx", tdxKataManifest(), nil},
		{"sev-snp", "kata-qemu-snp", imageManifest(t), []string{"--vcpus", "4"}},
	} {
		t.Run(tc.platform, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "kata")
			args, record := kataArgs(t, out, tc.platform, tc.manifest, genpolicyOutput)
			if err := run(t, append(args, tc.extra...)...); err != nil {
				t.Fatal(err)
			}
			read := func(dir, name string) []byte {
				data, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil {
					t.Fatal(err)
				}
				return data
			}
			document := read(out, kataDocumentFile)
			policy := string(read(out, kataPolicyFile))
			if !bytes.Contains(document, []byte(policy)) || !strings.Contains(policy, `"`+kataImage+`"`) ||
				!strings.Contains(policy, "default ReadStreamRequest := false") {
				t.Fatal("the document does not carry a policy naming the image and denying logs")
			}
			// genpolicy read the pod that is launched, less its annotation.
			seen := string(read(record, "pod.yaml"))
			launched := string(read(out, kataPodFile))
			if !strings.Contains(seen, `runtimeClassName: "`+tc.runtimeClass+`"`) || !strings.Contains(seen, `name: "ta-0-launch"`) || strings.Contains(seen, "annotations") {
				t.Fatalf("genpolicy read:\n%s", seen)
			}
			head, tail, _ := strings.Cut(seen, "spec:\n")
			if !strings.HasPrefix(launched, head+"  annotations:\n    "+kataguest.InitdataAnnotation+": ") || !strings.HasSuffix(launched, "spec:\n"+tail) {
				t.Fatal("the launched pod is not the pod genpolicy read plus the annotation")
			}
			if s := string(read(record, "settings.json")); !strings.Contains(s, `"guest_pull": true`) || !strings.Contains(s, "/run/k3s/containerd/") {
				t.Fatalf("genpolicy read untuned settings: %s", s)
			}
			encoded := base64.StdEncoding.EncodeToString(document)
			if !bytes.Contains(read(out, kataConfigMapFile), []byte(kataguest.LaunchKey+": "+encoded+"\n")) {
				t.Fatal("the ConfigMap does not hold the document")
			}
			// The pin is one every reader of a Trust Authority pin accepts.
			pin, err := refvalues.Parse(read(out, taconfig.PinFile))
			if err != nil {
				t.Fatal(err)
			}
			if err := cmdsutil.CheckCDSPins(pin); err != nil {
				t.Fatal(err)
			}
			image := pin.Images[0]
			tdx := pin.Family == teetypes.FamilyTDX
			if !bytes.Equal(image.LaunchFile, document) || image.LaunchFileInInitData != tdx {
				t.Fatalf("pin binds %d bytes, in initdata %v", len(image.LaunchFile), image.LaunchFileInInitData)
			}
			if tdx && !bytes.Equal(image.Registers[3], make([]byte, refvalues.DigestSize)) {
				t.Fatalf("RTMR[3] pin = %x", image.Registers[3])
			}
		})
	}
}

func TestKataWritesNothingItCannotStandBehind(t *testing.T) {
	for name, tc := range map[string]struct {
		output string
		extra  []string
	}{
		"genpolicy fails":                                {"", nil},
		"output of another release":                      {"package agent_policy\n", nil},
		"an image named by tag":                          {genpolicyOutput, []string{"--image", "ghcr.io/x/y:v1"}},
		"a namespace that is no label":                   {genpolicyOutput, []string{"--namespace", "a\nb"}},
		"a configuration no Trust Authority starts from": {genpolicyOutput, []string{"--config", writeInput(t, "c.yaml", "schemaVersion: c8s-ta/v1\nunknown: 1\n")}},
	} {
		t.Run(name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "kata")
			args, _ := kataArgs(t, out, "tdx", tdxKataManifest(), tc.output)
			if err := run(t, append(args, tc.extra...)...); err == nil {
				t.Fatal("accepted")
			}
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Fatal("a refused run left an output directory")
			}
		})
	}
	// --allow-logs reaches genpolicy as its own setting, and the policy it
	// then writes must carry what was asked.
	allowed := strings.Replace(genpolicyOutput, `"ReadStreamRequest": false,`, `"ReadStreamRequest": true,`, 1)
	for output, wantErr := range map[string]bool{allowed: false, genpolicyOutput: true} {
		out := filepath.Join(t.TempDir(), "kata")
		args, record := kataArgs(t, out, "tdx", tdxKataManifest(), output)
		if err := run(t, append(args, "--allow-logs")...); (err != nil) != wantErr {
			t.Fatalf("--allow-logs, policy allows logs %v: %v", !wantErr, err)
		}
		if settings, _ := os.ReadFile(filepath.Join(record, "settings.json")); !bytes.Contains(settings, []byte(`"ReadStreamRequest": true`)) {
			t.Fatal("--allow-logs did not reach genpolicy's settings")
		}
	}
}

// A seed with component sets parses, and a Trust Authority still refuses to
// start from it.
func TestKataRefusesASeedWithComponentSets(t *testing.T) {
	out := filepath.Join(t.TempDir(), "kata")
	args, _ := kataArgs(t, out, "tdx", tdxKataManifest(), genpolicyOutput)
	config, err := os.ReadFile(args[4])
	if err != nil {
		t.Fatal(err)
	}
	seeded := bytes.Replace(config, []byte(`"workloads":{`), []byte(`"components":{"0.1.0":{"entries":{}}},"workloads":{`), 1)
	if bytes.Equal(seeded, config) {
		t.Fatalf("the configuration's seed has another form:\n%s", config)
	}
	err = run(t, append(args, "--config", writeInput(t, "seeded.yaml", string(seeded)))...)
	if err == nil || !strings.Contains(err.Error(), "components section") {
		t.Fatalf("err = %v", err)
	}
}
