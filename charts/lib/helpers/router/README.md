# Router helpers

Source: [templates/_router.tpl](../../templates/_router.tpl).
[All helpers](../README.md).

`c8s.routerNginxWorkerFiles` reads the library's `files/router-nginx` set,
whose files name the worker image's config and settings directories.
`c8s.routerNginxFiles` returns the same files with both of those directories
replaced by the one directory its caller mounts, and fails when a file still
names a worker directory.

The ports and paths those files use are constants here: nginx's HTTPS port
and its PROXY protocol twin, ta-attest's in-pod attest, allowlist-proxy and
routing ports, the ACME HTTP-01 port, its PROXY protocol twin and the
challenge port, and the paths nginx answers itself.
`router.reservedPaths` joins the latter for ta-attest's `--reserved-paths`,
so no manifest route is selected under them.

`c8s.routerContainers` renders the pod's nginx, ta-attest and allowlist-proxy
containers from the lane's parameters, which the template's own header lists.
It mounts `c8s.attestationApiSocketMount` on `ta-attest` and
`router.inventoryMount` on `allowlist-proxy`, and wires `allowlist-proxy` to
`c8s.inventoryAttestationApiURL`.
Each chart renders `router.podSpec` around them and names the directory its
nginx reads the files from.

`router.memoryVolumes` renders the four memory-backed `emptyDir` volumes shared
by both charts (`discovery` `1Mi`, `nginx-cache` `16Mi`, `nginx-tmp` `16Mi`,
`nginx-tunnel-body` `8Gi`), `router.workloadClaimsVolume` renders the
`workload-claims` `Directory` hostPath volume for `c8s.nodeRuntimeDir`, and
`router.podSecurityContext` renders the pod-level non-root `securityContext`
with `c8s.certFsGroup` and `c8s.nodeSocketGID`.

`router.podReader` is the router's ServiceAccount, in the router namespace,
with a ClusterRole that lists and watches pods. ta-attest resolves the agent a
pattern route names from those pods; the dial still checks the agent's leaf, so
what it reads only decides where a dial goes. Both charts render it and run the
router pod under that ServiceAccount.

`router.namespace`, `router.service` and `router.ingressPolicy` render the
router namespace (PSA `privileged`), ClusterIP Service and ingress
NetworkPolicy shared by both charts. The Service and NetworkPolicy read the
consuming chart's non-empty `router.publicPorts` JSON list; the NetworkPolicy
allows TCP ingress only on those public ports, leaving loopback sidecars
unreachable. `router.inventoryMount` mounts the `workload-claims` volume
read-only at `c8s.inventoryDir`.
