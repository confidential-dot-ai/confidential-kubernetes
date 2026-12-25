{{/* The measured worker image's front door: nginx files from its /usr, their
     settings and the Trust Authority pin from the node's verified launch staging under
     /run/c8s-node, and the acme sidecar for the launch file's hostnames. */}}

{{- define "router.configDir" -}}{{ include "c8s.routerWorkerConfigDir" . }}{{- end -}}

{{/* nginx's ports: name, containerPort, and publicPort, the host port the
     node publishes it on and the Service port that targets it. The PROXY
     protocol twins of :443 and :80 keep their port number, so nginx's
     $server_port names the listener a connection arrived on. */}}
{{- define "router.publicPorts" -}}
{{- $httpsProxy := include "router.nginxHTTPSProxyPort" . | int -}}
{{- $httpProxy := include "router.acmeHTTPProxyPort" . | int -}}
{{- list
  (dict "name" "https" "containerPort" (include "router.nginxHTTPSPort" . | int) "publicPort" 443)
  (dict "name" "http" "containerPort" (include "router.acmeHTTPPort" . | int) "publicPort" 80)
  (dict "name" "https-proxy" "containerPort" $httpsProxy "publicPort" $httpsProxy)
  (dict "name" "http-proxy" "containerPort" $httpProxy "publicPort" $httpProxy)
  | toJson -}}
{{- end -}}

{{- define "router.acmeReadyPort" -}}8403{{- end -}}

{{/* "true" when the router rolls with a surge pod: router.rollingUpdate, or
     router.nodePorts, whose pods map no host ports. */}}
{{- define "router.rollingUpdate" -}}
{{- if or .Values.router.rollingUpdate .Values.router.nodePorts }}true{{ end -}}
{{- end -}}

{{/* router.replicas; each of several holds a worker's host ports, so neither a
     surge pod nor the pods of router.nodePorts fit beside them. */}}
{{- define "router.replicas" -}}
{{- $replicas := int .Values.router.replicas -}}
{{- if and (gt $replicas 1) (include "router.rollingUpdate" .) -}}
{{- fail "router.replicas above 1 excludes router.rollingUpdate and router.nodePorts: its roll replaces one pod at a time" -}}
{{- end -}}
{{- $replicas -}}
{{- end -}}

{{/* "true" when several routers run. */}}
{{- define "router.replicated" -}}
{{- if gt (include "router.replicas" . | int) 1 }}true{{ end -}}
{{- end -}}

{{/* "true" when a roll starts a new router while an old one serves. */}}
{{- define "router.handsOver" -}}
{{- if or (include "router.rollingUpdate" .) (include "router.replicated" .) }}true{{ end -}}
{{- end -}}

{{/* The router.nodePorts revision label, which the revision's Services select. */}}
{{- define "router.revisionLabel" -}}
confidential.ai/router-revision: {{ .Values.router.nodePorts.revision | quote }}
{{- end -}}

{{/* Below the pod's terminationGracePeriodSeconds. */}}
{{- define "router.preStopSleepSeconds" -}}5{{- end -}}

{{- define "router.podSpec" -}}
# Keeps the env names fixed for the allowlist's env match (c8s.componentEnv).
enableServiceLinks: false
serviceAccountName: {{ include "router.fullname" . }}
automountServiceAccountToken: false
nodeSelector:
  confidential.ai/router-eligible: "true"
terminationGracePeriodSeconds: {{ include "router.terminationGracePeriodSeconds" . }}
{{- /* Every container holds a platform role the measured base grants it and
       runs as that role's reserved identity (c8s-lib's _identities.tpl). */}}
initContainers:
  {{- include "c8s.meshEndpointContainer" . | nindent 2 }}
  {{- include "c8s.getCertContainers" (dict
    "root" .
    "attestationApiURL" (include "c8s.inventoryAttestationApiURL" .)
    "extraArgs" (include "router.getCertArgs" . | fromJsonArray)
    "extraMounts" (include "router.getCertMounts" .)
    "renewInterval" "1h"
    "sanFile" (printf "%s/tls-san" (include "c8s.nodeConfigDir" .))
  ) | nindent 2 }}
  {{- include "router.acmeContainer" . | nindent 2 }}
{{- $containers := include "c8s.routerContainers" (dict
    "root" .
    "certificateMounts" (include "router.acmeCertificateMounts" . | fromYamlArray)
    "taAttestArgs" (include "router.taAttestArgs" . | fromJsonArray)
    "taAttestMounts" (include "router.taAttestMounts" . | fromYamlArray)
    "config" (include "router.configDir" .)
    "ports" (include "router.publicPorts" . | fromJsonArray)
    "settingsMounts" (include "router.nodeConfigMount" . | fromYamlArray)
  ) }}
containers:
{{- if include "router.handsOver" . }}
  {{- /* Keep every request handler running while Service endpoints converge. */}}
  {{- $containers = $containers | fromYamlArray }}
  {{- range $containers }}
  {{- /* A roll stops an old router once the new one is Ready, so it must hold
         the routes by then (and their hosts' names, router.acmeContainer). */}}
  {{- if eq .name "nginx" }}
  {{- $_ := set .readinessProbe.httpGet "path" "/readyz" }}
  {{- $_ := set .readinessProbe "timeoutSeconds" 5 }}
  {{- end }}
  {{- $_ := set . "lifecycle" (dict "preStop" (dict "sleep" (dict "seconds" (include "router.preStopSleepSeconds" $ | int)))) }}
  {{- end }}
  {{- toYaml $containers | nindent 2 }}
{{- else }}
  {{- $containers | nindent 2 }}
{{- end }}
volumes:
  {{- /* Public launch policy only; Directory requires verified staging to
         have completed. */}}
  - name: node-config
    hostPath:
      path: {{ include "c8s.nodeConfigDir" . }}
      type: Directory
  {{- include "c8s.certVolume" . | nindent 2 }}
  {{- /* Memory-medium and lost with the pod, so the sidecar re-issues. */}}
  - name: acme-tls
    emptyDir:
      medium: Memory
      sizeLimit: 1Mi
  - name: acme-key
    emptyDir:
      medium: Memory
      sizeLimit: 1Mi
  {{- include "router.memoryVolumes" . | nindent 2 }}
  - name: nginx-config
    hostPath:
      path: {{ include "router.configDir" . }}
      type: Directory
  {{- /* The inventory and the attestation-api serve their sockets in one
         host directory, which get-cert and the allowlist proxy read at the
         path they compile and ta-attest at the node's own. */}}
  {{- include "router.workloadClaimsVolume" . | nindent 2 }}
  - name: attestation-api-socket
    hostPath:
      path: {{ include "c8s.nodeRuntimeDir" . }}
      type: Directory
  {{- include "router.serviceAccountVolume" . | nindent 2 }}
securityContext:
  {{- include "router.podSecurityContext" . | nindent 2 }}
{{- end -}}

{{- define "router.nodeConfigMount" -}}
- name: node-config
  mountPath: {{ include "c8s.nodeConfigDir" . }}
  readOnly: true
{{- end -}}

{{- define "router.acmeCertificateMounts" -}}
- name: acme-tls
  mountPath: {{ include "router.acmeCertDir" . }}
  readOnly: true
- name: acme-key
  mountPath: {{ include "router.acmeKeyDir" . }}
  readOnly: true
{{- end -}}

{{- define "router.getCertMounts" -}}
- name: discovery
  mountPath: /discovery
{{ include "router.nodeConfigMount" . }}
{{ include "router.inventoryMount" . }}
{{- end -}}

{{/* Discovery for the front door's public TLS, and a renewal pinned to the
     router entry: clients pin the workload stamp. */}}
{{- define "router.getCertArgs" -}}
{{- $settings := include "c8s.routerWorkerSettingsDir" . -}}
{{- list
  (printf "--discovery-out=%s" (include "router.discoveryFilePath" .))
  (printf "--discovery-ta-cert-url=%s" (include "router.taCertPath" .))
  (printf "--discovery-public-tls-mode-file=%s/front-door-mode" $settings)
  (printf "--discovery-public-tls-hostnames-file=%s/hostnames" $settings)
  (printf "--discovery-mesh-ca-url=%s" (include "router.meshCAPath" .))
  "--ca-watch-interval=10s"
  (printf "--expected-workload=%s" (include "c8s.routerWorkloadName" .))
  | toJson -}}
{{- end -}}

{{/* ta-attest takes the front-door mode, the Trust Authority pin and the operator keys
     from the launch staging, naming each so a missing file is fatal. */}}
{{- define "router.taAttestArgs" -}}
{{- $node := include "c8s.nodeConfigDir" . -}}
{{- concat (list
  "ta-attest"
  "--host=127.0.0.1"
  (printf "--port=%s" (include "router.attestPort" .))
  (printf "--platform=%s" .Values.router.attest.platform)
  (printf "--generation=%s" .Values.router.attest.generation)
  (printf "--attestation-api-url=%s" (include "c8s.attestationApiURL" .))
  (printf "--front-door-mode-file=%s/front-door-mode" (include "c8s.routerWorkerSettingsDir" .))
  (printf "--long-keep-alive-workloads-file=%s/long-keep-alive-workloads" (include "c8s.routerWorkerSettingsDir" .))
  (printf "--serving-cert-file=%s" (include "c8s.certFile" .))
  (printf "--acme-serving-cert-file=%s/cert.pem" (include "router.acmeCertDir" .))
  (printf "--expected-workload=%s" (include "c8s.routerWorkloadName" .))
  (printf "--measured-policies-file=%s/measured-policies" (include "c8s.nodeRuntimeDir" .))
  (printf "--image-policy-file=%s/ta.json" $node)
  (printf "--operator-keys-file=%s/operator-pubkey" $node)
  "--routes-poll-interval=30s"
  "--routing-host=127.0.0.1"
  (printf "--routing-port=%s" (include "router.routingPort" .))
  (printf "--backend-timeout=%s" (include "router.backendTimeout" .))
  (printf "--reserved-paths=%s" (include "router.reservedPaths" .))
  "--publish-routes")
  (include "router.relayArgs" . | fromJsonArray)
  (list (printf "--acme-challenge-port=%s" (include "router.acmeChallengePort" .)))
  | toJson -}}
{{- end -}}

{{- define "router.taAttestMounts" -}}
{{ include "router.nodeConfigMount" . }}
- name: acme-tls
  mountPath: {{ include "router.acmeCertDir" . }}
  readOnly: true
{{- end -}}

{{/* Issues one ACME leaf for the launch file's hostnames, answers HTTP-01
     behind nginx's :80 server, and stands by when it names none. An HTTP
     startup probe holds nginx until the leaf exists: the node denies every
     runc exec it was not granted. The readiness probe keeps the pod out
     of Ready while nginx serves the self-signed placeholder, until the CA
     has issued the leaf. The leaf also covers the hosts of the route
     manifest ta-attest publishes, and a router that takes over from another is
     Ready only once it does. */}}
{{- define "router.acmeContainer" -}}
- name: acme
  image: {{ include "c8s.image" . }}
  imagePullPolicy: IfNotPresent
  restartPolicy: Always
  command: {{ include "c8s.entrypoint" (dict "root" . "valuePath" "image") }}
  args: {{ include "router.acmeArgs" . }}
  startupProbe:
    httpGet:
      path: /readyz
      port: acme-ready
    periodSeconds: 1
    failureThreshold: 60
  readinessProbe:
    httpGet:
      path: {{ if include "router.handsOver" . }}/handoverz{{ else }}/servingz{{ end }}
      port: acme-ready
    periodSeconds: 2
  ports:
    - name: acme-ready
      containerPort: {{ include "router.acmeReadyPort" . }}
  volumeMounts:
    - name: acme-tls
      mountPath: {{ include "router.acmeCertDir" . }}
    {{- /* The key apart from the chain, so a reader of the chain never holds
           the key. */}}
    - name: acme-key
      mountPath: {{ include "router.acmeKeyDir" . }}
    - name: c8s-certs
      mountPath: {{ include "c8s.certDir" . }}
      readOnly: true
    {{- include "router.nodeConfigMount" . | nindent 4 }}
  securityContext:
    {{- include "c8s.hardenedSecurityContext" (dict
      "runAsUser" (include "c8s.acmeUID" .)
      "runAsGroup" (include "c8s.acmeUID" .)
    ) | nindent 4 }}
{{- end -}}

{{/* With no hostnames in the launch file, the sidecar stands by until the
     mesh leaf exists. */}}
{{- define "router.acmeArgs" -}}
{{- $dir := include "c8s.routerWorkerSettingsDir" . -}}
{{- list
  "acme"
  (printf "--domains-file=%s/hostnames" $dir)
  (printf "--acme-email-file=%s/acme-email" $dir)
  (printf "--acme-directory-url-file=%s/acme-directory-url" $dir)
  (printf "--standby-cert-dir=%s" (include "c8s.certDir" .))
  (printf "--challenge-port=%s" (include "router.acmeChallengePort" .))
  (printf "--http-port=%s" (include "router.acmeHTTPPort" .))
  (printf "--route-publication-port=%s" (include "router.attestPort" .))
  (printf "--ready-port=%s" (include "router.acmeReadyPort" .))
  | toJson -}}
{{- end -}}
