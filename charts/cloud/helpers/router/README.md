# Cloud router helpers

Source: [templates/router-helpers.tpl](../../templates/router-helpers.tpl).
[All helpers](../README.md).

The cloud lane's side of c8s-lib's
[router helpers](../../../lib/helpers/router/README.md).

The Trust Authority (TA) issues the router's mesh certificate with one DNS
identity. Its leaf DNS rules must admit the first `router.san` entry, or the
chart-managed Service DNS name when the list is empty. `router.validateSan` holds the hostname rule both go through.

`router.configDir` names the directory nginx reads the files from, and
`router.cloudNginxFiles` the file set the chart renders into one ConfigMap:
c8s-lib's, with the request-body, TLS and PROXY protocol settings this lane
fixes and the tunnel connection cap `router.tunnel.maxConnectionsPerClient`
sets. The PROXY protocol file trusts no peer, so nginx refuses every
connection on its PROXY ports, and `router.publicPorts` publishes only
nginx's HTTPS port, on the node's port 443.

`router.pluginReadyGate` mounts the node's inventory socket, which the plugin
serves: the kubelet creates the router's sandbox only once that socket exists,
so the router never starts on a node whose enforcer is absent.

The remaining helpers build the pod's ta-attest and get-cert argv and mounts,
which pin this lane's front-door mode `ta` and pass the `router.tunnel` rates.
