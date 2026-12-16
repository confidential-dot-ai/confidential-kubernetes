{{/* The node agent that opens encrypted volumes for the pods on its worker
     (docs/volumes.md). The component set admits it as a node service, so the
     launch this renders is the launch the entry pins. It runs its own image,
     which carries cryptsetup. */}}

{{- define "volumed.podSpec" -}}
# Keeps the env names fixed for the allowlist's env match (c8s.componentEnv).
enableServiceLinks: false
# SO_PEERCRED reports a peer's PID in the reader's PID namespace, so a caller
# in another pod resolves to 0 without this.
hostPID: true
# A pod on the pod network waits for a mesh endpoint; this daemon serves a unix socket.
hostNetwork: true
serviceAccountName: {{ include "c8s.volumedName" . }}
automountServiceAccountToken: false
nodeSelector:
  confidential.ai/worker: "true"
tolerations:
  - operator: Exists
    effect: NoExecute
  - operator: Exists
    effect: NoSchedule
containers:
  {{- include "c8s.volumedContainer" (dict
    "root" .
    "args" (list
      (printf "--socket-dir=%s" (include "c8s.nodeRuntimeDir" .))
      (printf "--state-dir=%s" (include "c8s.volumedStateDir" .))
      (printf "--kubelet-root=%s" (include "c8s.volumedKubeletRoot" .))
    )
  ) | nindent 2 }}
volumes:
  {{- include "c8s.volumedVolumes" (dict
    "root" .
    "socketDirType" "Directory"
  ) | nindent 2 }}
{{- end -}}
