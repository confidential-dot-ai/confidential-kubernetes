{{/* Shared volumed container and hostPath helpers. See ../helpers/volumed/README.md. */}}

{{- define "c8s.volumedStateDir" -}}/var/lib/c8s/volumed{{- end -}}
{{- define "c8s.volumedKubeletRoot" -}}/var/lib/kubelet{{- end -}}
{{- define "c8s.volumedCgroupRoot" -}}/sys/fs/cgroup{{- end -}}

{{- define "c8s.volumedContainer" -}}
{{- $root := required "c8s.volumedContainer requires root" .root -}}
{{- $args := get . "args" -}}
{{- if or (not (kindIs "slice" $args)) (empty $args) -}}
{{- fail "c8s.volumedContainer requires a non-empty string list in args" -}}
{{- end -}}
{{- range $arg := $args -}}
{{- if not (kindIs "string" $arg) -}}
{{- fail (printf "c8s.volumedContainer args must be strings, got %T (%v)" $arg $arg) -}}
{{- end -}}
{{- end -}}
{{- $resources := "" -}}
{{- if hasKey . "resources" -}}
{{- $rawResources := get . "resources" -}}
{{- if or (not (kindIs "string" $rawResources)) (empty (trim $rawResources)) -}}
{{- fail (printf "c8s.volumedContainer resources must be a non-empty YAML string, got %T (%v)" $rawResources $rawResources) -}}
{{- end -}}
{{- $resources = $rawResources -}}
{{- end -}}
- name: volumed
  image: {{ include "volumed.image" $root }}
  imagePullPolicy: IfNotPresent
  securityContext:
    privileged: true
    {{- /* Non-root privileged containers get no effective capabilities. */}}
    runAsUser: 0
    runAsGroup: 0
  command: {{ include "c8s.entrypoint" (dict "root" $root "valuePath" "volumed.image") }}
  args:
    {{- toYaml $args | nindent 4 }}
  volumeMounts:
    {{- /* Bidirectional propagates pod mounts back to the node's kubelet tree. */}}
    - name: kubelet-root
      mountPath: {{ include "c8s.volumedKubeletRoot" $root }}
      mountPropagation: Bidirectional
    - name: state
      mountPath: {{ include "c8s.volumedStateDir" $root }}
    - name: dev
      mountPath: /dev
    {{- /* Whole /sys so /sys/block symlinks into /sys/devices resolve. */}}
    - name: sys
      mountPath: /sys
      readOnly: true
    - name: cgroup
      mountPath: {{ include "c8s.volumedCgroupRoot" $root }}
      readOnly: true
    {{- /* Serves in the inventory directory NRI-mounted into workload sidecars. */}}
    - name: inventory-socket-dir
      mountPath: {{ include "c8s.nodeRuntimeDir" $root }}
  {{- if $resources }}
  resources:
    {{- $resources | nindent 4 }}
  {{- end }}
{{- end -}}

{{- define "c8s.volumedVolumes" -}}
{{- $root := required "c8s.volumedVolumes requires root" .root -}}
{{- $socketDirType := get . "socketDirType" -}}
{{- if or (not (kindIs "string" $socketDirType)) (not (has $socketDirType (list "Directory" "DirectoryOrCreate"))) -}}
{{- fail (printf "c8s.volumedVolumes socketDirType must be Directory or DirectoryOrCreate, got %T (%v)" $socketDirType $socketDirType) -}}
{{- end -}}
- name: kubelet-root
  hostPath:
    path: {{ include "c8s.volumedKubeletRoot" $root }}
    type: Directory
- name: state
  hostPath:
    path: {{ include "c8s.volumedStateDir" $root }}
    type: DirectoryOrCreate
- name: dev
  hostPath:
    path: /dev
    type: Directory
- name: sys
  hostPath:
    path: /sys
    type: Directory
- name: cgroup
  hostPath:
    path: {{ include "c8s.volumedCgroupRoot" $root }}
    type: Directory
- name: inventory-socket-dir
  hostPath:
    path: {{ include "c8s.nodeRuntimeDir" $root }}
    type: {{ $socketDirType }}
{{- end -}}
