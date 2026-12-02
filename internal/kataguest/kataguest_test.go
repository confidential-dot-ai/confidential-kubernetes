package kataguest

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/rand"
	"strings"
	"testing"
)

const testImage = "ghcr.io/confidential-dot-ai/trust-authority-kata@sha256:" +
	"1111111111111111111111111111111111111111111111111111111111111111"

var testPod = Pod{Name: "ta-0", Namespace: "123", RuntimeClass: "kata-qemu-tdx", Image: testImage}

// rawPolicy has the lines of genpolicy 3.30 output that TunePolicy rewrites.
const rawPolicy = `package agent_policy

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
    count(input.shared_mounts) == 0
}

allow_storage(p_storages, i_storage) if {
    i_storage == p_storage
}

bundle(p) := replace(p, "/run/containerd/io.containerd.runtime.v2.task/k8s.io/", "")
`

func TestManifestDiffersFromTheGeneratorsPodOnlyByTheAnnotation(t *testing.T) {
	bare, err := testPod.Manifest(nil)
	if err != nil {
		t.Fatal(err)
	}
	document := []byte("version = \"0.1.0\"\n")
	launched, err := testPod.Manifest(document)
	if err != nil {
		t.Fatal(err)
	}
	var kept []string
	var encoded string
	for _, line := range strings.Split(string(launched), "\n") {
		switch {
		case line == "  annotations:":
		case strings.HasPrefix(line, "    "+InitdataAnnotation+": "):
			encoded = strings.TrimPrefix(line, "    "+InitdataAnnotation+": ")
		default:
			kept = append(kept, line)
		}
	}
	if got := strings.Join(kept, "\n"); got != string(bare) {
		t.Fatalf("the launched pod drifts from the pod the policy was generated for:\n%s", got)
	}
	packed, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	unzip, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := io.ReadAll(unzip); !bytes.Equal(got, document) {
		t.Fatalf("the annotation carries %q, want the document", got)
	}
	if strings.Count(string(bare), `image: "`+testImage+`"`) != 2 {
		t.Fatal("both containers must run from the one image")
	}
	configMap, _ := testPod.ConfigMap(document)
	for _, manifest := range [][]byte{bare, configMap} {
		if !bytes.Contains(manifest, []byte(`namespace: "123"`)) || !bytes.Contains(manifest, []byte(`name: "ta-0-launch"`)) {
			t.Fatalf("manifest does not quote its names or name the pod's own ConfigMap:\n%s", manifest)
		}
	}
}

func TestPodRefusesWhatThePolicyCouldNotName(t *testing.T) {
	for name, pod := range map[string]Pod{
		"image by tag":   {Name: "ta-0", Namespace: "ta", RuntimeClass: "kata-qemu-tdx", Image: "ghcr.io/x/y:v1"},
		"empty path":     {Name: "ta-0", Namespace: "ta", RuntimeClass: "kata-qemu-tdx", Image: strings.Replace(testImage, "/trust", "//trust", 1)},
		"empty label":    {Name: "ta-0", Namespace: "ta", RuntimeClass: "kata..tdx", Image: testImage},
		"doubled dot":    {Name: "ta-0", Namespace: "ta", RuntimeClass: "kata-qemu-tdx", Image: strings.Replace(testImage, "trust-", "trust..", 1)},
		"long pod name":  {Name: strings.Repeat("a", 57), Namespace: "ta", RuntimeClass: "kata-qemu-tdx", Image: testImage},
		"name ends in -": {Name: "ta-", Namespace: "ta", RuntimeClass: "kata-qemu-tdx", Image: testImage},
		"yaml in a name": {Name: "ta-0\nspec: {}", Namespace: "ta", RuntimeClass: "kata-qemu-tdx", Image: testImage},
		"no namespace":   {Name: "ta-0", RuntimeClass: "kata-qemu-tdx", Image: testImage},
	} {
		if _, err := pod.Manifest(nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	large := make([]byte, 200*1024)
	rand.New(rand.NewSource(1)).Read(large)
	if _, err := testPod.Manifest(large); err == nil {
		t.Error("a document over the annotation cap was accepted")
	}
}

func TestTunePolicy(t *testing.T) {
	policy, err := TunePolicy(rawPolicy, testImage, "/run/k3s/containerd/io.containerd.runtime.v2.task", false)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"allow_create_container_input if {\n    c8s_allow_images\n",
		"object.remove(i_storage, [\"shared\"]) == p_storage\n    i_storage.shared == false\n",
		"default ReadStreamRequest := false\n",
		"\"/run/k3s/containerd/io.containerd.runtime.v2.task/k8s.io/\"",
		"c8s_images := {\n    \"" + testImage + "\",\n}",
	} {
		if !strings.Contains(policy, want) {
			t.Errorf("tuned policy lacks %q", want)
		}
	}
	if strings.Contains(policy, DefaultTaskDir) {
		t.Error("the default task directory survived")
	}
	// One holding the default would be moved twice; one needing escapes is refused.
	for _, dir := range []string{"/mnt" + DefaultTaskDir, DefaultTaskDir + "/custom", `/run/"x`} {
		if _, err := TunePolicy(rawPolicy, testImage, dir, false); err == nil {
			t.Errorf("task directory %s was accepted", dir)
		}
	}
	// The setting genpolicy wrote decides logs, and nothing else may.
	allowed := strings.Replace(rawPolicy, `"ReadStreamRequest": false,`, `"ReadStreamRequest": true,`, 1)
	if _, err := TunePolicy(allowed, testImage, DefaultTaskDir, true); err != nil {
		t.Fatalf("logs were not allowed: %v", err)
	}
	for name, input := range map[string]string{
		"the setting allows logs unasked": allowed,
		"a second rule grants logs":       rawPolicy + "\nReadStreamRequest if { true }\n",
		"the default allows logs":         strings.Replace(rawPolicy, "ReadStreamRequest := false", "ReadStreamRequest := true", 1),
		"the rule's body allows logs":     strings.Replace(rawPolicy, "    policy_data.request_defaults.ReadStreamRequest == true\n", "", 1),
	} {
		if _, err := TunePolicy(input, testImage, DefaultTaskDir, false); err == nil {
			t.Errorf("%s: tuned", name)
		}
	}
	if _, err := TunePolicy(policy, testImage, DefaultTaskDir, false); err == nil {
		t.Error("a tuned policy was tuned again")
	}
	for _, line := range []string{"allow_create_container_input if {\n", "    i_storage == p_storage\n"} {
		if _, err := TunePolicy(strings.Replace(rawPolicy, line, "", 1), testImage, DefaultTaskDir, false); err == nil {
			t.Errorf("output without %q was tuned", line)
		}
		if _, err := TunePolicy(strings.Replace(rawPolicy, line, line+line, 1), testImage, DefaultTaskDir, false); err == nil {
			t.Errorf("output with %q twice was tuned", line)
		}
	}
	if _, err := TunePolicy(rawPolicy, "ghcr.io/x/y:v1", DefaultTaskDir, false); err == nil {
		t.Error("an image named by tag was accepted")
	}
}

func TestTuneSettings(t *testing.T) {
	defaults := `{"cluster_config":{"guest_pull":false,"pause_container_image":"p/run/containerd/io.containerd.runtime.v2.task"},
		"request_defaults":{"ReadStreamRequest":false},
		"kata_config":{"oci_version":"1.1.0","confidential_guest":false},
		"common":{"cpath":"/run/kata-containers/shared/containers","sfprefix":"^$(cpath)/$(bundle-id)-[a-z0-9]{16}-"},
		"other_container":{"bundle_path":"/run/containerd/io.containerd.runtime.v2.task/k8s.io/$(bundle-id)"}}`
	out, err := TuneSettings([]byte(defaults), "/run/k3s/containerd/io.containerd.runtime.v2.task", true)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(out) {
		t.Fatalf("not JSON: %s", out)
	}
	for _, want := range []string{
		`"guest_pull": true`, `"pause_container_image": "p/run/containerd/io.containerd.runtime.v2.task"`,
		`"confidential_guest": true`, `"oci_version": "1.3.0"`, `"ReadStreamRequest": true`,
		`"cpath": "/run/kata-containers"`, `"sfprefix": "^/run/kata-containers/shared/containers/$(bundle-id)-[a-z0-9]{16}-"`,
		`"bundle_path": "/run/k3s/containerd/io.containerd.runtime.v2.task/k8s.io/$(bundle-id)"`,
	} {
		if !strings.Contains(string(out), want) {
			t.Errorf("tuned settings lack %s", want)
		}
	}
	if _, err := TuneSettings([]byte(strings.Replace(defaults, `"guest_pull":false,`, "", 1)), DefaultTaskDir, false); err == nil {
		t.Error("settings without guest_pull were tuned")
	}
}
