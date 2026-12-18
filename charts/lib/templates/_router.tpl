{{/* The router pod's nginx files and the containers that serve them. Each
     chart defines router.podSpec and router.configDir, the directory its
     nginx reads the files from. */}}

{{/* The router's names and labels. */}}
{{- define "router.fullname" -}}
{{- printf "%s-router" .Release.Name -}}
{{- end }}

{{- define "router.selectorLabels" -}}
app.kubernetes.io/name: router
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "router.labels" -}}
{{ include "router.selectorLabels" . }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/* The node's verified launch staging, and the directories the nginx files
     name: where the worker image installs them
     (nodeservices.RouterTLSSnippetDir) and where its node stages the
     settings they include. */}}
{{- define "c8s.nodeConfigDir" -}}/run/c8s-node{{- end -}}
{{- define "c8s.routerWorkerConfigDir" -}}/usr/lib/c8s/router-nginx{{- end -}}
{{- define "c8s.routerWorkerSettingsDir" -}}{{ include "c8s.nodeConfigDir" . }}/router{{- end -}}

{{/* The files under files/router-nginx as a JSON object, with dir in place of
     both of the worker's directories: one mount holds the files and the
     settings they include. Takes root and dir. */}}
{{- define "c8s.routerNginxFiles" -}}
{{- $dir := .dir -}}
{{- $files := include "c8s.routerNginxWorkerFiles" .root | fromJson -}}
{{- $moved := dict -}}
{{- range $name, $body := $files -}}
{{- $_ := set $moved $name (replace (include "c8s.routerWorkerConfigDir" "") $dir $body | replace (include "c8s.routerWorkerSettingsDir" "") $dir) -}}
{{- end -}}
{{- range $name, $body := $moved -}}
{{- range $worker := list (include "c8s.routerWorkerConfigDir" "") (include "c8s.routerWorkerSettingsDir" "") -}}
{{- if contains $worker $body -}}
{{- fail (printf "router nginx file %s still names the worker's %s after moving its directories to %s" $name $worker $dir) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- $moved | toJson -}}
{{- end -}}

{{/* The worker image's nginx files as a JSON object; fails unless they name
     both of the worker's directories. Takes root. */}}
{{- define "c8s.routerNginxWorkerFiles" -}}
{{- $lib := index .Subcharts "c8s-lib" -}}
{{- $files := dict -}}
{{- range $path, $_ := $lib.Files.Glob "files/router-nginx/*" -}}
{{- $_ := set $files (base $path) ($lib.Files.Get $path) -}}
{{- end -}}
{{- $bodies := values $files | join "\n" -}}
{{- range $worker := list (include "c8s.routerWorkerConfigDir" "") (include "c8s.routerWorkerSettingsDir" "") -}}
{{- if not (contains $worker $bodies) -}}
{{- fail (printf "c8s-lib's router nginx files name no %s, so moving the directory would move nothing" $worker) -}}
{{- end -}}
{{- end -}}
{{- $files | toJson -}}
{{- end -}}

{{/* Ports and paths the files name; c8s.routerContainers and each chart's
     ta-attest argv must match them. */}}
{{- define "router.nginxHTTPSPort" -}}8443{{- end -}}
{{- define "router.nginxHTTPSProxyPort" -}}8444{{- end -}}
{{- define "router.attestPort" -}}8800{{- end -}}
{{- define "router.allowlistProxyPort" -}}8801{{- end -}}
{{- define "router.routingPort" -}}8802{{- end -}}
{{- define "router.relayPort" -}}8803{{- end -}}
{{- define "router.acmeHTTPPort" -}}8080{{- end -}}
{{- define "router.acmeHTTPProxyPort" -}}8081{{- end -}}
{{- define "router.acmeChallengePort" -}}8402{{- end -}}
{{- define "router.backendTimeout" -}}1h{{- end -}}
{{- define "router.tunnelBodyDir" -}}/var/lib/c8s-tunnel-body{{- end -}}
{{- define "router.acmeCertDir" -}}/etc/c8s-acme-tls{{- end -}}
{{- define "router.acmeKeyDir" -}}/etc/c8s-acme-key{{- end -}}
{{- define "router.discoveryFilePath" -}}/discovery/discovery.json{{- end -}}
{{- define "router.discoveryPath" -}}/v1/discovery{{- end -}}
{{- define "router.taCertPath" -}}/.well-known/ta-cert.pem{{- end -}}
{{- define "router.meshCAPath" -}}/.well-known/mesh-ca.pem{{- end -}}

{{- define "router.terminationGracePeriodSeconds" -}}10{{- end -}}

{{/* The paths nginx serves itself, for ta-attest --reserved-paths: no
     manifest route under them is selected (route policy M6). */}}
{{- define "router.reservedPaths" -}}
{{- list
  "/allowlist"
  "/.well-known/c8s/"
  "/.well-known/acme-challenge/"
  (include "router.discoveryPath" .)
  (include "router.taCertPath" .)
  (include "router.meshCAPath" .)
  "/readyz"
  "/healthz"
  | join "," -}}
{{- end -}}

{{/*
The router pod's nginx, ta-attest and allowlist-proxy containers. Expects pod
volumes c8s-certs, discovery, nginx-config, nginx-cache, nginx-tmp,
nginx-tunnel-body, kube-api-access-router, attestation-api-socket and
workload-claims. Takes:
  root
  certificateMounts     nginx's mounts of the certificates it serves beside the mesh leaf
  taAttestArgs          ta-attest's argv after the entrypoint
  taAttestMounts        the mounts taAttestArgs names beside the mesh leaf and attestation-api
  config                the directory nginx reads the files from
  ports                 nginx's ports: name, containerPort, publicPort
  sandboxGateMounts     the mounts the pod's sandbox waits on, as YAML
  settingsMounts        nginx's mounts of the settings its files include
*/}}
{{- define "c8s.routerContainers" -}}
{{- $root := .root -}}
- name: nginx
  image: {{ include "c8s-common.image" (include "c8s.routerNginxPin" $root | fromJson).image }}
  imagePullPolicy: IfNotPresent
  {{- /* serve.sh stops nginx, its child, when the served certificate is
         withdrawn. The allowlist pins this argv and admits no argument
         beside it. */}}
  command:
    - /bin/sh
    - {{ .config }}/serve.sh
  ports:
    {{- range .ports }}
    - name: {{ .name }}
      containerPort: {{ .containerPort }}
      hostPort: {{ .publicPort }}
      protocol: TCP
    {{- end }}
  securityContext:
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    runAsNonRoot: true
    runAsUser: {{ include "c8s.routerUID" $root }}
    runAsGroup: {{ include "c8s.routerUID" $root }}
    capabilities:
      drop:
        - ALL
  {{- /* The pod receives Service traffic only once Ready, so a replacement
         pod's outage lasts until the first probe that passes. */}}
  readinessProbe:
    httpGet:
      path: /healthz
      port: https
      scheme: HTTPS
    periodSeconds: 2
  volumeMounts:
    - name: c8s-certs
      mountPath: {{ include "c8s.certDir" $root }}
      readOnly: true
    {{- with .certificateMounts }}
    {{- toYaml . | nindent 4 }}
    {{- end }}
    - name: discovery
      mountPath: /discovery
      readOnly: true
    - name: nginx-config
      mountPath: {{ .config }}
      readOnly: true
    {{- with .settingsMounts }}
    {{- toYaml . | nindent 4 }}
    {{- end }}
    - name: nginx-cache
      mountPath: /var/cache/nginx
    - name: nginx-tmp
      mountPath: /tmp
    - name: nginx-tunnel-body
      mountPath: {{ include "router.tunnelBodyDir" $root }}
{{- /* It carries every application request nginx's location / sends it
       (route policy A7). */}}
- name: ta-attest
  image: {{ include "c8s.image" $root }}
  imagePullPolicy: IfNotPresent
  command: {{ include "c8s.entrypoint" (dict "root" $root "valuePath" "image") }}
  args:
    {{- toYaml .taAttestArgs | nindent 4 }}
  {{- /* No host port: only other router pods reach it, through their mesh
         endpoints (router.relayPolicy). */}}
  ports:
    - name: relay
      containerPort: {{ include "router.relayPort" $root }}
      protocol: TCP
  volumeMounts:
    - name: c8s-certs
      mountPath: {{ include "c8s.certDir" $root }}
      readOnly: true
    - name: kube-api-access-router
      mountPath: /var/run/secrets/kubernetes.io/serviceaccount
      readOnly: true
    {{- include "c8s.attestationApiSocketMount" $root | nindent 4 }}
    {{- with .taAttestMounts }}
    {{- toYaml . | nindent 4 }}
    {{- end }}
  securityContext:
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    runAsNonRoot: true
    {{- /* It dials each route's backend itself: the upstream role's identity
           is the one the node leaves uncaptured into the cluster. */}}
    runAsUser: {{ include "c8s.upstreamUID" $root }}
    runAsGroup: {{ include "c8s.upstreamUID" $root }}
    capabilities:
      drop:
        - ALL
{{- /* It verifies the Trust Authority's armTLS evidence before proxying /allowlist, the
       second trust hop behind nginx. Holds the credentials role, so the node
       hands it the Trust Authority endpoint and pins (cmdsutil.ResolveTAURL,
       cmdsutil.ResolveTAPins). */}}
- name: allowlist-proxy
  image: {{ include "c8s.image" $root }}
  imagePullPolicy: IfNotPresent
  command: {{ include "c8s.entrypoint" (dict "root" $root "valuePath" "image") }}
  args:
    - allowlist-proxy
    - --host=127.0.0.1
    - --port={{ include "router.allowlistProxyPort" $root }}
    - --attestation-api-url={{ include "c8s.inventoryAttestationApiURL" $root }}
  volumeMounts:
    {{- include "router.inventoryMount" $root | nindent 4 }}
    {{- with .sandboxGateMounts }}
    {{- . | nindent 4 }}
    {{- end }}
  securityContext:
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    runAsNonRoot: true
    {{- /* It dials Trust Authority, so it holds the credentials role. */}}
    runAsUser: {{ include "c8s.credentialsUID" $root }}
    runAsGroup: {{ include "c8s.credentialsUID" $root }}
    capabilities:
      drop:
        - ALL
{{- end -}}

{{/* The router's ServiceAccount volume, with the sources the ServiceAccount
     admission projects: keep it in step with that projection. The pod turns
     automount off, so only ta-attest mounts it, for the agent discovery that
     resolves pattern routes (internal/cmds/taattest kubeClient). Without the
     token file ta-attest exits at start; with a token the API refuses, a
     pattern route finds no agent and answers 404 while other routes serve. */}}
{{- define "router.serviceAccountVolume" -}}
- name: kube-api-access-router
  projected:
    sources:
      - serviceAccountToken:
          path: token
      - configMap:
          name: kube-root-ca.crt
          items:
            - key: ca.crt
              path: ca.crt
      - downwardAPI:
          items:
            - path: namespace
              fieldRef:
                fieldPath: metadata.namespace
{{- end -}}

{{/* The router's ServiceAccount and its pod reader. The router resolves the
     agent a pattern route names from the pods the API reports
     (internal/routing.WatchAgents). It reads pods only: what it reads decides
     where a dial goes, and the dial checks the agent's leaf. */}}
{{- define "router.podReader" -}}
apiVersion: v1
kind: ServiceAccount
metadata:
  name: {{ include "router.fullname" . }}
  namespace: {{ include "c8s.routerMeshNamespace" . }}
  labels:
    {{- include "router.labels" . | nindent 4 }}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: {{ include "router.fullname" . }}
  labels:
    {{- include "router.labels" . | nindent 4 }}
rules:
  - apiGroups: [""]
    resources: [pods]
    verbs: [list, watch]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: {{ include "router.fullname" . }}
  labels:
    {{- include "router.labels" . | nindent 4 }}
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: {{ include "router.fullname" . }}
subjects:
  - kind: ServiceAccount
    name: {{ include "router.fullname" . }}
    namespace: {{ include "c8s.routerMeshNamespace" . }}
{{- end -}}

{{- define "router.inventoryMount" -}}
- name: workload-claims
  mountPath: {{ include "c8s.inventoryDir" . }}
  readOnly: true
{{- end -}}

{{- define "router.memoryVolumes" -}}
- name: discovery
  emptyDir:
    medium: Memory
    sizeLimit: 1Mi
- name: nginx-cache
  emptyDir:
    medium: Memory
    sizeLimit: 16Mi
- name: nginx-tmp
  emptyDir:
    medium: Memory
    sizeLimit: 16Mi
- name: nginx-tunnel-body
  emptyDir:
    medium: Memory
    sizeLimit: 8Gi
{{- end -}}

{{- define "router.workloadClaimsVolume" -}}
- name: workload-claims
  hostPath:
    path: {{ include "c8s.nodeRuntimeDir" . }}
    type: Directory
{{- end -}}

{{- define "router.podSecurityContext" -}}
runAsNonRoot: true
fsGroup: {{ include "c8s.certFsGroup" "" }}
supplementalGroups: [{{ include "c8s.nodeSocketGID" . }}]
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{/* Privileged PSA: the router mounts the node's inventory and attestation-api sockets. */}}
{{- define "router.namespace" -}}
apiVersion: v1
kind: Namespace
metadata:
  name: {{ include "c8s.routerMeshNamespace" . }}
  labels:
    {{- include "router.labels" . | nindent 4 }}
    pod-security.kubernetes.io/enforce: privileged
    pod-security.kubernetes.io/warn: privileged
    pod-security.kubernetes.io/audit: privileged
{{- end -}}

{{- define "router.service" -}}
{{- $ports := include "router.publicPorts" . | fromJsonArray -}}
{{- if empty $ports -}}
{{- fail "router.service requires at least one entry in router.publicPorts" -}}
{{- end -}}
apiVersion: v1
kind: Service
metadata:
  name: {{ include "router.fullname" . }}
  namespace: {{ include "c8s.routerMeshNamespace" . }}
  labels:
    {{- include "router.labels" . | nindent 4 }}
spec:
  type: ClusterIP
  ports:
    {{- range $ports }}
    - port: {{ .publicPort }}
      targetPort: {{ .name }}
      protocol: TCP
      name: {{ .name }}
    {{- end }}
  selector:
    {{- include "router.selectorLabels" . | nindent 4 }}
{{- end -}}

{{/* Allows ingress on nginx's public ports only; loopback sidecars stay unreachable. */}}
{{- define "router.ingressPolicy" -}}
{{- $ports := include "router.publicPorts" . | fromJsonArray -}}
{{- if empty $ports -}}
{{- fail "router.ingressPolicy requires at least one entry in router.publicPorts" -}}
{{- end -}}
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: {{ include "router.fullname" . }}-ingress
  namespace: {{ include "c8s.routerMeshNamespace" . }}
  labels:
    {{- include "router.labels" . | nindent 4 }}
    app.kubernetes.io/component: ingress-policy
spec:
  podSelector:
    matchLabels:
      {{- include "router.selectorLabels" . | nindent 6 }}
  policyTypes:
    - Ingress
  ingress:
    - ports:
        {{- range $ports }}
        - protocol: TCP
          port: {{ .containerPort }}
        {{- end }}
{{- end -}}

{{/* The headless Service every router pod's address resolves under, and
     ta-attest's relay arguments, which name it. Not-ready pods are included:
     a pod owns its sessions whether or not it takes new clients. */}}
{{- define "router.relayServiceName" -}}
{{- printf "%s-relay" (include "router.fullname" .) -}}
{{- end -}}

{{- define "router.relayArgs" -}}
{{- list
  (printf "--relay-port=%s" (include "router.relayPort" .))
  (printf "--relay-peers=%s.%s.svc:%s" (include "router.relayServiceName" .) (include "c8s.routerMeshNamespace" .) (include "router.relayPort" .))
  | toJson -}}
{{- end -}}

{{- define "router.relayService" -}}
apiVersion: v1
kind: Service
metadata:
  name: {{ include "router.relayServiceName" . }}
  namespace: {{ include "c8s.routerMeshNamespace" . }}
  labels:
    {{- include "router.labels" . | nindent 4 }}
spec:
  clusterIP: None
  publishNotReadyAddresses: true
  ports:
    - port: {{ include "router.relayPort" . }}
      targetPort: relay
      protocol: TCP
      name: relay
  selector:
    {{- include "router.selectorLabels" . | nindent 4 }}
{{- end -}}

{{/* Lets router pods reach each other's relay port; the mesh endpoint of the
     receiving pod authenticates the peer. */}}
{{- define "router.relayPolicy" -}}
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: {{ include "router.relayServiceName" . }}
  namespace: {{ include "c8s.routerMeshNamespace" . }}
  labels:
    {{- include "router.labels" . | nindent 4 }}
    app.kubernetes.io/component: relay-policy
spec:
  podSelector:
    matchLabels:
      {{- include "router.selectorLabels" . | nindent 6 }}
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              {{- include "router.selectorLabels" . | nindent 14 }}
      ports:
        - protocol: TCP
          port: {{ include "router.relayPort" . }}
{{- end -}}
