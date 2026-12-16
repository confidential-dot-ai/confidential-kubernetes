# Volumed helpers

Source: [templates/_volumed.tpl](../../templates/_volumed.tpl).
[All helpers](../README.md).

`c8s.volumedStateDir` (`/var/lib/c8s/volumed`), `c8s.volumedKubeletRoot`
(`/var/lib/kubelet`) and `c8s.volumedCgroupRoot` (`/sys/fs/cgroup`) are the
host directories `volumed` mounts. Both charts pass the state and kubelet paths
as flags; only the cloud chart passes `--cgroup-root` explicitly, while the
worker daemon relies on `DefaultCgroupRoot` in `internal/cmds/volumed/reaper.go`
(keep `c8s.volumedCgroupRoot` aligned with that default).

`c8s.volumedContainer` renders the privileged root `volumed` container with its
shared volume mounts (`kubelet-root` with `Bidirectional` mount propagation,
`state`, `/dev`, read-only `/sys`, read-only `/sys/fs/cgroup`, and
`inventory-socket-dir` at `c8s.nodeRuntimeDir`). It takes a dict with:

| Field | Purpose |
| --- | --- |
| `root` | Chart root providing `volumed.image`, `.Values.volumed.image` (for `c8s.entrypoint`) and `c8s.nodeRuntimeDir` |
| `args` | Required non-empty list of string CLI arguments |
| `resources` | Optional non-empty column-0 YAML string for the `resources` block |

`c8s.volumedVolumes` renders the six matching `hostPath` volumes. It takes
`root` and `socketDirType` (`Directory` or `DirectoryOrCreate`) for
`inventory-socket-dir`.
