# Common helpers

Sources: [_names.tpl](../../templates/_names.tpl),
[_identities.tpl](../../templates/_identities.tpl),
[_node.tpl](../../templates/_node.tpl),
[_podcvm.tpl](../../templates/_podcvm.tpl).
[All helpers](../README.md).

Resource names derive from `.Release.Name`, truncate to 63 characters, and trim
trailing hyphens. `c8s.commonLabels` provides the shared chart labels.

`c8s.webhookServicePort` is the operator Service port the API server dials the
admission webhooks on; the Service and both webhook configurations include it.

`c8s.routerMeshNamespace` is the namespace whose pods serve the router's own
ports (`c8s-router`), the fixed name the enforcer compiles in
(`pkg/workloadclaims.RouterNamespace`).

`c8s.hardenedSecurityContext` takes positive `runAsUser` and `runAsGroup`,
drops all capabilities, sets `allowPrivilegeEscalation: false`,
`readOnlyRootFilesystem: true`, `runAsNonRoot: true`, and selects the
`RuntimeDefault` seccomp profile.

`_node.tpl` defines the shared host runtime directory (`c8s.nodeRuntimeDir`,
`/run/nri-image-policy`) where both the admission inventory and the
attestation-api serve their Unix sockets under group `c8s.nodeSocketGID`
(`pkg/workloadclaims.InventorySocketGID`, `65532`). Pods reach that host
directory by role:

- `attestation-api` mounts `socket-dir` read-write to bind
  `c8s.attestationApiURL` (`unix://<c8s.attestationApiSocket>`), while its
  `probes` sidecar mounts `socket-dir` read-only.
- The `operator` has no socket mount; it passes `c8s.attestationApiURL` to its
  webhook for sidecar rebasing.
- `ta-attest` mounts the `attestation-api-socket` volume read-only via
  `c8s.attestationApiSocketMount` and dials `c8s.attestationApiURL`.
- Credentials-role containers (`get-cert`, `allowlist-proxy`) mount the host
  directory read-only at `c8s.inventoryDir`
  (`pkg/workloadclaims.SidecarSocketDir`, `/run/c8s/workload-claims`) and dial
  `c8s.inventoryAttestationApiURL` (`cmdsutil.RequireNodeVerifier`).

`c8s.podCVMProviderGrants` takes a dict with `root` and `subject` and renders
what the operator's Pod CVM provider needs, bound to that subject: a ClusterRole
for pods, pods/status, nodes and events.k8s.io Events, and a Role for Secrets
in the release namespace alone, where the provider keeps its records. The c8s
chart binds it to the operator's ServiceAccount, the c8s-worker chart to the
user `c8s-operator`.
