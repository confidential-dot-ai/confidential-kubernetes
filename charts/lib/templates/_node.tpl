{{/* Node-local socket paths, group and mounts. See ../helpers/common/README.md. */}}

{{- define "c8s.nodeRuntimeDir" -}}/run/nri-image-policy{{- end -}}

{{/* workloadclaims.SidecarSocketDir */}}
{{- define "c8s.inventoryDir" -}}/run/c8s/workload-claims{{- end -}}

{{/* workloadclaims.InventorySocketGID */}}
{{- define "c8s.nodeSocketGID" -}}65532{{- end -}}

{{/* Served in c8s.nodeRuntimeDir beside the admission inventory socket. */}}
{{- define "c8s.attestationApiSocket" -}}
{{ include "c8s.nodeRuntimeDir" . }}/attestation-api.sock
{{- end -}}

{{- define "c8s.attestationApiURL" -}}
unix://{{ include "c8s.attestationApiSocket" . }}
{{- end -}}

{{/* cmdsutil.RequireNodeVerifier */}}
{{- define "c8s.inventoryAttestationApiURL" -}}
unix://{{ include "c8s.inventoryDir" . }}/attestation-api.sock
{{- end -}}

{{- define "c8s.attestationApiSocketMount" -}}
- name: attestation-api-socket
  mountPath: {{ include "c8s.nodeRuntimeDir" . }}
  readOnly: true
{{- end -}}
