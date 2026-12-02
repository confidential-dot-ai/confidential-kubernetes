// Package kataguest builds what a Trust Authority pod under a Kata Containers
// runtime is launched with: the pod, the agent policy that holds the guest to
// it, and the initdata document carrying that policy. docs/cloud-ta.md, "Under
// a Kata Containers runtime", is the contract.
package kataguest

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"regexp"
)

// InitdataAnnotation is the pod annotation the runtime reads the document from.
const InitdataAnnotation = "io.katacontainers.config.hypervisor.cc_init_data"

// LaunchKey is the key of the ConfigMap the Trust Authority reads the same
// document from; [Pod.LaunchConfigMap] names the ConfigMap.
const LaunchKey = "launch.toml"

// maxAnnotation is the size Kubernetes allows a pod's annotations in total,
// keys included.
const maxAnnotation = 256 * 1024

const (
	label     = `[a-z0-9]([-a-z0-9]*[a-z0-9])?`
	component = `[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*`
)

var (
	imageByDigest = regexp.MustCompile(`^` + component + `(:[0-9]+)?(/` + component + `)+@sha256:[0-9a-f]{64}$`)
	dnsLabel      = regexp.MustCompile(`^` + label + `$`)
	dnsSubdomain  = regexp.MustCompile(`^` + label + `(\.` + label + `)*$`)
)

// Pod names one Trust Authority pod. Both containers run from Image, the
// trust-authority-kata image, whose digest the policy then names once.
type Pod struct {
	Name, Namespace, RuntimeClass, Image string
}

func (p Pod) check() error {
	for field, value := range map[string]string{"name": p.Name, "namespace": p.Namespace} {
		if len(value) > 63 || !dnsLabel.MatchString(value) {
			return fmt.Errorf("pod %s %q is not an RFC 1123 label", field, value)
		}
	}
	if len(p.LaunchConfigMap()) > 63 {
		return fmt.Errorf("pod name %q leaves no room for its ConfigMap's name, %q: at most 56 characters", p.Name, p.LaunchConfigMap())
	}
	if len(p.RuntimeClass) > 253 || !dnsSubdomain.MatchString(p.RuntimeClass) {
		return fmt.Errorf("runtime class %q is not a DNS subdomain", p.RuntimeClass)
	}
	if !imageByDigest.MatchString(p.Image) {
		return fmt.Errorf("image %q is not named by digest (<repository>@sha256:<64 hex>)", p.Image)
	}
	return nil
}

// LaunchConfigMap names the pod's own ConfigMap, so two Trust Authorities in
// one namespace do not overwrite each other's document.
func (p Pod) LaunchConfigMap() string { return p.Name + "-launch" }

// podTemplate is the only pod the generated policy admits.
//
// INVARIANT: the pod launched is the pod genpolicy read plus the annotation,
// and nothing else: the policy fixes every other field, so any drift between
// the two is a refusal at launch. [Pod.Manifest] renders both. Every value
// is quoted, so a name such as "123" stays a string.
const podTemplate = `apiVersion: v1
kind: Pod
metadata:
  name: %[1]q
  namespace: %[2]q
%[5]sspec:
  runtimeClassName: %[3]q
  containers:
    - name: attestation-api
      image: %[4]q
      command: ["/attestation-api"]
      args: ["--config", "/etc/attestation-api/config.toml"]
      securityContext:
        capabilities:
          add: ["SYS_ADMIN"]
    - name: ta
      image: %[4]q
      args:
        - --config=/launch/` + LaunchKey + `
        - --attestation-api-url=http://127.0.0.1:8400
        - --allowlist-db=/tmp/allowlist.db
      volumeMounts:
        - name: launch
          mountPath: /launch
  volumes:
    - name: launch
      configMap:
        name: %[6]q
`

// Manifest renders the pod. With no document it is the pod genpolicy reads;
// with one it carries the document in the annotation the runtime binds.
func (p Pod) Manifest(document []byte) ([]byte, error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	annotations := ""
	if document != nil {
		encoded, err := annotation(document)
		if err != nil {
			return nil, err
		}
		annotations = "  annotations:\n    " + InitdataAnnotation + ": " + encoded + "\n"
	}
	return fmt.Appendf(nil, podTemplate, p.Name, p.Namespace, p.RuntimeClass, p.Image, annotations, p.LaunchConfigMap()), nil
}

// ConfigMap renders the ConfigMap the Trust Authority mounts the document from.
func (p Pod) ConfigMap(document []byte) ([]byte, error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	return fmt.Appendf(nil, "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: %q\n  namespace: %q\nbinaryData:\n  %s: %s\n",
		p.LaunchConfigMap(), p.Namespace, LaunchKey, base64.StdEncoding.EncodeToString(document)), nil
}

// annotation encodes a document as the runtime reads it: gzip, then base64.
func annotation(document []byte) (string, error) {
	var packed bytes.Buffer
	zip := gzip.NewWriter(&packed)
	// Writes to a buffer do not fail.
	_, _ = zip.Write(document)
	_ = zip.Close()
	encoded := base64.StdEncoding.EncodeToString(packed.Bytes())
	if size := len(InitdataAnnotation) + len(encoded); size > maxAnnotation {
		return "", fmt.Errorf("the encoded document and its key are %d bytes, over the %d a pod's annotations may hold", size, maxAnnotation)
	}
	return encoded, nil
}
