# Shared chart template helpers

Named templates are grouped by responsibility. Callers use their existing
`include` names; Helm loads every underscore-prefixed template file of this
library chart into the chart that depends on it. Each reference below documents
one template file and links back to it.

| Reference | Template file | Responsibility |
| --- | --- | --- |
| [Allowlist](allowlist/README.md) | [_allowlist.tpl](../templates/_allowlist.tpl) | Component inventory, local admission list, Trust Authority seed |
| [Certificates](certificates/README.md) | [_certificates.tpl](../templates/_certificates.tpl) | Certificate sidecars, DNS SAN pattern |
| [Common](common/README.md) | [_names.tpl](../templates/_names.tpl), [_identities.tpl](../templates/_identities.tpl), [_node.tpl](../templates/_node.tpl), [_podcvm.tpl](../templates/_podcvm.tpl) | Resource names, labels, reserved identities, hardened securityContext, node sockets, Pod CVM provider grants |
| [Component table](components/README.md) | [_components.tpl](../templates/_components.tpl) | The component images and the router's nginx pin |
| [Images](images/README.md) | [_images.tpl](../templates/_images.tpl) | Image references and pull secrets |
| [Mesh endpoint](mesh/README.md) | [_mesh.tpl](../templates/_mesh.tpl) | The member pod's mesh endpoint and its probes |
| [Router](router/README.md) | [_router.tpl](../templates/_router.tpl) | The router's nginx files, ports, containers, pod volumes, security context and shared manifests |
| [Volumed](volumed/README.md) | [_volumed.tpl](../templates/_volumed.tpl) | Shared volumed container, host paths and hostPath volumes |

Keep purpose and invariant comments beside the template; keep longer contracts
and cross-template coordination notes in these references. Documentation lives
outside `templates/` so Helm does not render it as a Kubernetes resource.
