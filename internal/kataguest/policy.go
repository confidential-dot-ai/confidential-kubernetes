package kataguest

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

var taskDirForm = regexp.MustCompile(`^(/[A-Za-z0-9._-]+)+$`)

// checkTaskDir holds a task directory to a form written into JSON and Rego
// strings unescaped, and refuses one that holds the default directory in its
// path: moving paths to it would move an already moved path again.
func checkTaskDir(taskDir string) error {
	if !taskDirForm.MatchString(taskDir) || taskDir != DefaultTaskDir && strings.Contains(taskDir, DefaultTaskDir) {
		return fmt.Errorf("containerd task directory %q is not an absolute path of letters, digits, '.', '_' and '-' that does not hold %s", taskDir, DefaultTaskDir)
	}
	return nil
}

// DefaultTaskDir is the containerd task directory genpolicy's defaults name.
const DefaultTaskDir = "/run/containerd/io.containerd.runtime.v2.task"

// guestPullPath is where the agent unpacks an image it pulled itself.
const guestPullPath = "/run/kata-containers"

// TuneSettings matches genpolicy 3.30's default settings to a confidential
// guest that pulls its own images, on a cluster whose containerd keeps its
// tasks under taskDir. logs lets the host read the containers' output, which
// the defaults deny. Every key it sets must already exist: a settings file
// of another shape is refused, not guessed at.
func TuneSettings(settings []byte, taskDir string, logs bool) ([]byte, error) {
	if err := checkTaskDir(taskDir); err != nil {
		return nil, err
	}
	var tree map[string]any
	if err := json.Unmarshal(settings, &tree); err != nil {
		return nil, fmt.Errorf("genpolicy settings: %w", err)
	}
	for _, edit := range []struct {
		section, key string
		value        any
	}{
		{"cluster_config", "guest_pull", true},
		{"kata_config", "confidential_guest", true},
		{"kata_config", "oci_version", "1.3.0"},
		{"common", "cpath", guestPullPath},
		{"common", "sfprefix", "^" + guestPullPath + "/shared/containers/$(bundle-id)-[a-z0-9]{16}-"},
		{"request_defaults", "ReadStreamRequest", logs},
	} {
		section, _ := tree[edit.section].(map[string]any)
		if _, ok := section[edit.key]; !ok {
			return nil, fmt.Errorf("genpolicy settings have no %s.%s: not the settings of genpolicy 3.30", edit.section, edit.key)
		}
		section[edit.key] = edit.value
	}
	if moveTaskDir(tree, taskDir) == 0 {
		return nil, fmt.Errorf("genpolicy settings name no path under %s", DefaultTaskDir)
	}
	return json.MarshalIndent(tree, "", "    ")
}

// moveTaskDir moves every path under the default task directory to taskDir.
func moveTaskDir(node any, taskDir string) (found int) {
	switch node := node.(type) {
	case map[string]any:
		for key, value := range node {
			if path, ok := value.(string); ok && strings.HasPrefix(path, DefaultTaskDir+"/") {
				node[key] = taskDir + strings.TrimPrefix(path, DefaultTaskDir)
				found++
			}
			found += moveTaskDir(value, taskDir)
		}
	case []any:
		for _, value := range node {
			found += moveTaskDir(value, taskDir)
		}
	}
	return found
}

// readStreamRule is how genpolicy 3.30 grants the host the containers'
// output: by the setting alone.
const readStreamRule = "ReadStreamRequest if {\n    policy_data.request_defaults.ReadStreamRequest == true\n}\n"

// imageRule holds every container to one image. genpolicy's rules do not
// check the image a guest pulls a container from. The sandbox container is
// told apart by the field the agent itself reads, and pulls no image.
const imageRule = `
# Annotations the kubelet adds to every container; the agent does not read them.
allow_anno_key(i_key, p_oci) if {
    i_key in {"io.kubernetes.container.terminationMessagePath", "io.kubernetes.container.terminationMessagePolicy"}
}

# The image a container may be pulled from, by digest.
c8s_images := {
    %q,
}
c8s_pull_ok(s) if { s.source in c8s_images }
c8s_pull_ok(s) if {
    some opt in s.driver_options
    startswith(opt, "image_guest_pull=")
    meta := json.unmarshal(trim_prefix(opt, "image_guest_pull=")).metadata
    meta["io.kubernetes.cri.container-type"] == "sandbox"
}
c8s_allow_images if {
    pulls := [s | s := input.storages[_]; s.driver == "image_guest_pull"]
    count(pulls) == 1
    every s in pulls { c8s_pull_ok(s) }
}
`

// TunePolicy turns genpolicy 3.30's raw output for the pod into the policy
// the document carries: it adds the image rule and admits the storage a
// guest pull presents. logs is what [TuneSettings] was given.
//
// INVARIANT: each line it rewrites must occur exactly once, and the output
// must grant the host the containers' output through the one setting logs
// names and no other rule. Output of another genpolicy release is refused,
// because a rewrite that silently missed would leave a policy without the
// image rule, or one that hands the host that output unasked.
func TunePolicy(raw, image, taskDir string, logs bool) (string, error) {
	if !imageByDigest.MatchString(image) {
		return "", fmt.Errorf("image %q is not named by digest", image)
	}
	if err := checkTaskDir(taskDir); err != nil {
		return "", err
	}
	if strings.Contains(raw, "c8s_allow_images") {
		return "", fmt.Errorf("the policy already carries the image rule: pass genpolicy's raw output")
	}
	// The last three are how genpolicy 3.30 decides logs; they stay as they are.
	setting := fmt.Sprintf("    \"ReadStreamRequest\": %t,", logs)
	edits := map[string]string{
		"allow_create_container_input if {":  "allow_create_container_input if {\n    c8s_allow_images",
		"    i_storage == p_storage":         "    object.remove(i_storage, [\"shared\"]) == p_storage\n    i_storage.shared == false",
		"default ReadStreamRequest := false": "default ReadStreamRequest := false",
		"ReadStreamRequest if {":             "ReadStreamRequest if {",
		setting:                              setting,
	}
	// The one rule that grants logs must be the stock one, whole.
	if strings.Count(raw, "\n"+readStreamRule) != 1 {
		return "", fmt.Errorf("genpolicy output does not grant ReadStreamRequest by genpolicy 3.30's rule alone")
	}
	seen := map[string]int{}
	lines := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")
	for i, line := range lines {
		if replacement, ok := edits[line]; ok {
			seen[line]++
			lines[i] = replacement
		} else if strings.Contains(line, "ReadStreamRequest") && !strings.Contains(line, "policy_data.request_defaults.ReadStreamRequest == true") {
			return "", fmt.Errorf("genpolicy output decides ReadStreamRequest in the line %q, which is not genpolicy 3.30's or not what --allow-logs asked", strings.TrimSpace(line))
		}
	}
	for line := range edits {
		if seen[line] != 1 {
			return "", fmt.Errorf("genpolicy output has %d of the line %q, want 1: not the output of genpolicy 3.30", seen[line], strings.TrimSpace(line))
		}
	}
	// The rules file names the default directory whatever the settings say.
	policy := strings.ReplaceAll(strings.Join(lines, "\n"), DefaultTaskDir, taskDir)
	return policy + "\n" + fmt.Sprintf(imageRule, image), nil
}
