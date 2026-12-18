{{/* The cloud front door: c8s-lib's nginx files from one ConfigMap mounted at
     router.configDir, the Trust Authority pin and operator keys from values. */}}

{{/* The single identity baked into the Trust Authority-issued mesh cert (get-cert), which
     the Trust Authority's own leaf DNS rules must admit: the first router.san entry, or
     the chart-managed Service DNS name. */}}
{{- define "router.san" -}}
{{- if .Values.router.san -}}
{{- first .Values.router.san -}}
{{- else -}}
{{- printf "%s.%s.svc" (include "router.fullname" .) (include "c8s.routerMeshNamespace" .) -}}
{{- end -}}
{{- end -}}

{{/* The directory nginx reads the c8s.routerNginxFiles from. */}}
{{- define "router.configDir" -}}/mnt/c8s-data/nginx{{- end -}}

{{/* The files the cloud's nginx ConfigMap holds: c8s-lib's, read from one
     mount, with the settings a worker's node stages from its launch file
     beside them, less front-door-mode (ta-attest takes the mode as pinned
     argv). proxy-protocol.conf trusts no peer, and the chart publishes no
     PROXY listener. */}}
{{- define "router.cloudNginxFiles" -}}
{{- $dir := include "router.configDir" . -}}
{{- $files := include "c8s.routerNginxFiles" (dict "root" . "dir" $dir) | fromJson -}}
{{- $_ := set $files "request-body.conf" "client_max_body_size 1048576;\n" -}}
{{- $_ := set $files "tunnel-connections.conf" (printf "limit_conn c8s_tunnel_per_client %d;\n" (int .Values.router.tunnel.maxConnectionsPerClient)) -}}
{{- $_ := set $files "tls.conf" (printf "include %s/tls-ta.conf;\n" $dir) -}}
{{- $_ := set $files "proxy-protocol.conf" "geo $realip_remote_addr $trusted_proxy_peer {\n    default 0;\n}\n" -}}
{{- $files | toJson -}}
{{- end -}}

{{/* nginx's ports: name, containerPort, and publicPort, the host port the
     node publishes it on and the Service port that targets it. */}}
{{- define "router.publicPorts" -}}
{{- list (dict "name" "https" "containerPort" (include "router.nginxHTTPSPort" . | int) "publicPort" 443) | toJson -}}
{{- end -}}

{{/* The front door's mounts of the Trust Authority pin and, where set, the operator
     keys; ta-attest reads both. */}}
{{- define "router.taAttestMounts" -}}
{{- $ta := .Values.ta | default dict -}}
- name: measurements-config
  mountPath: /mnt/c8s-data/measurements
  readOnly: true
{{- if $ta.operatorKeys }}
- name: operator-keys
  mountPath: /mnt/c8s-data/operator-keys
  readOnly: true
{{- end }}
{{- end -}}

{{/* ta-attest pins the front-door mode and reads the Trust Authority pin and operator
     keys from values. Loopback only: nginx proxies /readyz, the attest routes
     and /tunnel to it. */}}
{{- define "router.taAttestArgs" -}}
{{- $ta := .Values.ta | default dict -}}
{{- /* ta-attest exits at start over these bounds: one client must not fill the router key's replay window alone, and one session's window must fit its share of the pool. */ -}}
{{- $keyIDs := addf (ceil (mulf .Values.router.tunnel.clientRate 300)) .Values.router.tunnel.clientBurst -}}
{{- if gt $keyIDs 2097152.0 -}}
{{- fail (printf "router.tunnel: clientRate * 300 + clientBurst is %.0f, over the 2097152 ta-attest accepts" $keyIDs) -}}
{{- end -}}
{{- $sessionIDs := addf (mulf .Values.router.tunnel.sessionRate 120) .Values.router.tunnel.sessionBurst -}}
{{- if gt $sessionIDs 524288.0 -}}
{{- fail (printf "router.tunnel: sessionRate * 120 + sessionBurst is %.0f, over the 524288 ta-attest accepts" $sessionIDs) -}}
{{- end -}}
{{- $args := list
  "ta-attest"
  "--host=127.0.0.1"
  (printf "--port=%s" (include "router.attestPort" .))
  (printf "--platform=%s" .Values.router.attest.platform)
  (printf "--generation=%s" .Values.router.attest.generation)
  (printf "--attestation-api-url=%s" (include "c8s.attestationApiURL" .))
  "--front-door-mode=ta"
  (printf "--serving-cert-file=%s" (include "c8s.certFile" .))
  (printf "--measured-policies-file=%s/measured-policies" (include "c8s.nodeRuntimeDir" .))
  "--image-policy-file=/mnt/c8s-data/measurements/ta.json" -}}
{{- $nginxDigest := (include "c8s.routerNginxPin" . | fromJson).image.digest -}}
{{- if and (not (empty $nginxDigest)) (not (empty .Values.image.digest)) -}}
{{- $args = append $args (printf "--expected-workload=%s" (include "c8s.routerWorkloadName" .)) -}}
{{- end -}}
{{- if $ta.operatorKeys -}}
{{- $args = append $args "--operator-keys-file=/mnt/c8s-data/operator-keys/keys.pem" -}}
{{- end -}}
{{- $args = concat $args (list
  (printf "--routes-poll-interval=%s" .Values.router.routing.pollInterval)
  "--routing-host=127.0.0.1"
  (printf "--routing-port=%s" (include "router.routingPort" .))
  (printf "--backend-timeout=%s" (include "router.backendTimeout" .))
  (printf "--reserved-paths=%s" (include "router.reservedPaths" .))
  (printf "--client-rate=%v" .Values.router.tunnel.clientRate)
  (printf "--client-burst=%d" (int .Values.router.tunnel.clientBurst))
  (printf "--session-rate=%v" .Values.router.tunnel.sessionRate)
  (printf "--session-burst=%d" (int .Values.router.tunnel.sessionBurst))) -}}
{{- $args = concat $args (include "router.relayArgs" . | fromJsonArray) -}}
{{- if .Values.router.routePublication.enabled -}}
{{- $args = append $args "--publish-routes" -}}
{{- end -}}
{{- $args | toJson -}}
{{- end -}}

{{/* The kubelet creates no sandbox while a hostPath of type Socket is missing. */}}
{{- define "router.pluginReadyGate" -}}
- name: plugin-ready-gate
  mountPath: /run/c8s/plugin-ready-gate
{{- end -}}

{{- define "router.getCertArgs" -}}
{{- list
  (printf "--discovery-out=%s" (include "router.discoveryFilePath" .))
  (printf "--discovery-ta-cert-url=%s" (include "router.taCertPath" .))
  "--discovery-public-tls-mode=ta"
  (printf "--discovery-mesh-ca-url=%s" (include "router.meshCAPath" .))
  "--ca-watch-interval=10s"
  | toJson -}}
{{- end -}}

{{- define "router.getCertMounts" -}}
- name: discovery
  mountPath: /discovery
{{ include "router.inventoryMount" . }}
{{- end -}}
