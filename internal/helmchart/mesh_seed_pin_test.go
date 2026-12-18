// The mesh endpoint's seeded launch. Trust Authority serves the chart's seed and the node
// image bakes it, and the enforcer admits a container that either the measured
// base or the served document admits — so a seed entry wider than the measured
// base (images/node-guest/worker/image-policy.yaml.in) is what the mesh image may
// actually run as, in any pod.
package helmchart

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/podmesh"
	pkgallowlist "github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/workloadclaims"
)

const (
	meshSeedDigest         = "sha256:00000000000000000000000000000000000000000000000000000000000000f1"
	meshSeedOperatorDigest = "sha256:00000000000000000000000000000000000000000000000000000000000000f2"
)

// meshCertMount is the injected credential volume as the node classifies it: a
// memory-backed emptyDir the pod's fsGroup owns, under the name the injector
// gives it (internal/webhook/pod_mutator.go).
func meshCertMount(destination, volume string) pkgallowlist.ObservedMount {
	return pkgallowlist.ObservedMount{
		Destination: destination,
		Source:      podVolumeSource(volume),
		Volume:      volume,
		Class:       pkgallowlist.MountEmptyDir,
		Storage:     pkgallowlist.MountMemory,
	}
}

// injectedMeshLaunch is the endpoint injected beside app, as the enforcer
// observes it: the image's entrypoint, the three credential paths, the one
// credential volume and the environment injection gives it (internal/podmesh).
func injectedMeshLaunch(t *testing.T, app corev1.Container, extraEnv ...string) pkgallowlist.RunningContainer {
	t.Helper()
	pod := &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{app}}}
	if err := podmesh.InjectEndpoint(pod, "mesh"); err != nil {
		t.Fatalf("inject the mesh endpoint: %v", err)
	}
	return pkgallowlist.RunningContainer{
		Digest: meshSeedDigest,
		Argv: []string{
			"/app/c8s",
			"armtls-mesh",
			"--cert-path=/etc/c8s/certs/tls.crt",
			"--key-path=/etc/c8s/certs/tls.key",
			"--ca-path=/etc/c8s/certs/ca.crt",
		},
		Mounts: []pkgallowlist.ObservedMount{meshCertMount("/etc/c8s/certs", "c8s-certs")},
		Env:    launchEnv(t, pod.Spec, pod.Spec.InitContainers[0], componentImageEnvValues(t)["armtlsMesh.image"], extraEnv...),
	}
}

// meshApps are the workload containers that each give the injected endpoint
// a distinct environment: none, forwarded probes, a peer policy, or both.
func meshApps() map[string]corev1.Container {
	// Injection rewrites the probe in place, so each container gets its own.
	probe := func() *corev1.Probe {
		return &corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/health", Port: intstr.FromInt32(8080)}}}
	}
	peers := []corev1.EnvVar{{Name: workloadclaims.MeshPeerWorkloadsEnv, Value: "worker,router"}}
	return map[string]corev1.Container{
		"no probes or peer policy": {Name: "app"},
		"forwarded probes":         {Name: "app", ReadinessProbe: probe()},
		"a peer policy":            {Name: "app", Env: peers},
		"probes and a peer policy": {Name: "app", ReadinessProbe: probe(), Env: peers},
	}
}

// meshLaunchWith is the injected endpoint with its argv or its mounts replaced.
func meshLaunchWith(t *testing.T, argv []string, mounts []pkgallowlist.ObservedMount) pkgallowlist.RunningContainer {
	launch := injectedMeshLaunch(t, corev1.Container{Name: "app"})
	if argv != nil {
		launch.Argv = argv
	}
	launch.Mounts = mounts
	return launch
}

// TestChartSeedPinsTheMeshEndpointLaunch proves the rendered seed admits the
// mesh image for the injected launch alone, and that it reaches the same
// verdict as the measured base on every launch tried: a seed that admits more
// hands the mesh digest a command line and a mount set the measured base
// refuses.
func TestChartSeedPinsTheMeshEndpointLaunch(t *testing.T) {
	out, err := helmTemplate(t,
		"--set-string", "armtlsMesh.image.digest="+meshSeedDigest,
		"--set-string", "image.digest="+meshSeedOperatorDigest,
	)
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	seed := renderedSeed(t, out).BuildIndex()
	measured := measuredBaseAllowlist(t, map[string]string{
		"@MESH_DIGEST@":     meshSeedDigest,
		"@OPERATOR_DIGEST@": meshSeedOperatorDigest,
		"@ROUTER_DIGEST@":   chartImageDigest(t, componentsFile, "routerNginx", "image", "digest"),
	}).BuildIndex()

	// Trust Authority refuses to issue a certificate to a pod running a digest its
	// allowlist does not list, so the entry stays, pinned rather than absent.
	if !seed.AdmitsDigest(meshSeedDigest) {
		t.Fatal("the seed lists no mesh digest, so no member pod is issued a certificate")
	}

	type launchCase struct {
		name     string
		launch   pkgallowlist.RunningContainer
		admitted bool
	}
	// The seed's four shapes declare exactly the variables injection adds.
	if seed.AdmitsContainer(injectedMeshLaunch(t, meshApps()["a peer policy"], "C8S_UNDECLARED=1")) {
		t.Error("the seed admits the mesh image with a variable injection never adds")
	}
	var cases []launchCase
	for name, app := range meshApps() {
		cases = append(cases, launchCase{"the endpoint injected with " + name, injectedMeshLaunch(t, app), true})
	}
	for _, tc := range append(cases, []launchCase{
		{
			name:     "another command line",
			launch:   meshLaunchWith(t, []string{"/bin/sh", "-c", "cat /etc/c8s/certs/tls.key"}, []pkgallowlist.ObservedMount{meshCertMount("/etc/c8s/certs", "c8s-certs")}),
			admitted: false,
		},
		{
			name:     "another credential path",
			launch:   meshLaunchWith(t, []string{"/app/c8s", "armtls-mesh", "--cert-path=/etc/c8s/certs/tls.crt"}, []pkgallowlist.ObservedMount{meshCertMount("/etc/c8s/certs", "c8s-certs")}),
			admitted: false,
		},
		{
			name:     "an extra mount",
			launch:   meshLaunchWith(t, nil, []pkgallowlist.ObservedMount{meshCertMount("/etc/c8s/certs", "c8s-certs"), meshCertMount("/etc/c8s/elsewhere", "elsewhere")}),
			admitted: false,
		},
		{
			name:     "no credential mount",
			launch:   meshLaunchWith(t, nil, []pkgallowlist.ObservedMount{}),
			admitted: false,
		},
	}...) {
		t.Run(tc.name, func(t *testing.T) {
			if got := seed.AdmitsContainer(tc.launch); got != tc.admitted {
				t.Errorf("the seed admits the mesh image for %s: %t, want %t", tc.name, got, tc.admitted)
			}
			if got := measured.AdmitsContainer(tc.launch); got != tc.admitted {
				t.Errorf("the measured base admits the mesh image for %s: %t, want %t", tc.name, got, tc.admitted)
			}
		})
	}

	// A peer requirement needs an endpoint a declaration naming the variable
	// admits: this release's seed names it, the component set built from the
	// measured template does not.
	for _, name := range []string{"a peer policy", "probes and a peer policy"} {
		launch := injectedMeshLaunch(t, meshApps()[name])
		if !seed.NamesEnv(launch, workloadclaims.MeshPeerWorkloadsEnv) {
			t.Errorf("the seed admits the endpoint injected with %s without naming %s", name, workloadclaims.MeshPeerWorkloadsEnv)
		}
		if measured.NamesEnv(launch, workloadclaims.MeshPeerWorkloadsEnv) {
			t.Errorf("the measured template names %s, so it no longer tells an earlier release's endpoint apart", workloadclaims.MeshPeerWorkloadsEnv)
		}
	}

	// The node grants the mesh role from the rendered base alone, so every
	// environment injection gives the endpoint must resolve to it.
	base := bootConfigFromInstaller(t, out, "c8s-nri-image-policy-worker").Allowlist.Base
	index := base.BuildIndex()
	for name, app := range meshApps() {
		if got := index.RoleOf(injectedMeshLaunch(t, app)); got != "mesh" {
			t.Errorf("the base grants the endpoint injected with %s the role %q, want mesh", name, got)
		}
	}
}
