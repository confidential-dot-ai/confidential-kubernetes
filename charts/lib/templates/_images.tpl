{{/* Images helpers. See ../helpers/images/README.md. */}}

{{- define "c8s.image" -}}
{{ include "c8s-common.image" (merge (dict "valuePath" "image") .Values.image) }}
{{- end -}}

{{- define "c8s.attestationApiImage" -}}
{{ include "c8s-common.image" (merge (dict "valuePath" "attestationApi.image") .Values.attestationApi.image) }}
{{- end -}}

{{/* The chart-wide pull secrets, with imagePullSecret appended. Takes the
     root context. */}}
{{- define "c8s.imagePullSecrets" -}}
{{- $secrets := .Values.imagePullSecrets -}}
{{- with .Values.imagePullSecret -}}
{{- $secrets = uniq (append $secrets (dict "name" .)) -}}
{{- end -}}
{{- with $secrets }}
imagePullSecrets:
{{ toYaml . }}
{{- end -}}
{{- end -}}

{{- define "volumed.image" -}}
{{ include "c8s-common.image" (merge (dict "valuePath" "volumed.image") .Values.volumed.image) }}
{{- end -}}

{{- define "c8s-common.image" -}}
{{- $img := . -}}
{{- $path := $img.valuePath | default "image" -}}
{{- if $img.digest -}}
{{ $img.repository }}@{{ $img.digest }}
{{- else -}}
{{ $img.repository }}:{{ required (printf "%s.tag or %s.digest is required for %s" $path $path $img.repository) $img.tag }}
{{- end -}}
{{- end }}
