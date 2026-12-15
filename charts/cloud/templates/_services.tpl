{{/* Services helpers. See ../helpers/services/README.md. */}}

{{/* The probe sidecar's listener, which kubelet probes. */}}
{{- define "c8s.attestationApiProbePort" -}}8401{{- end -}}

{{- define "c8s.attestationApiSocketVolume" -}}
- name: attestation-api-socket
  hostPath:
    path: {{ include "c8s.nodeRuntimeDir" . }}
    type: DirectoryOrCreate
{{- end -}}

{{- define "c8s.attestationApiConfig" -}}
[server]
# The node-local socket is the only listener: nothing routable can reach
# /attest.
bind = "{{ include "c8s.attestationApiURL" . }}"
socket_mode = "0660"
socket_group = {{ include "c8s.nodeSocketGID" . }}

[attestation]
enabled = true
{{- end -}}
