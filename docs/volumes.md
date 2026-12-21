# Encrypted volumes

On a confidential node, a volume's plaintext exists only inside that node's CVM,
and the Trust Authority (TA) releases its key only to a pod whose containers match an entitled
allowlist entry; every pod on the node shares that boundary. An unencrypted
volume, built for public data, is the exception: the host can read it, and the
TEE still checks every read against its root hash.

Guarantee: [Data stays in the TEE](guarantees.md#data-stays-in-the-tee),
[Only allowlisted code runs](guarantees.md#only-allowlisted-code-runs).

An encrypted volume is data too large to be a secret — model weights above all —
encrypted at rest on storage the host can read and write. Its key is a secret in
the TA's secret store, released as described in [secrets.md](secrets.md). Steps are in
[workloads.md](workloads.md), names in [glossary.md](glossary.md).

## Why a volume is different from a secret

Every other value C8s protects is RAM-resident and dies with the pod. A volume
does not: its ciphertext sits on storage the host keeps, so a leaked volume key
is retroactive and permanent — it decrypts a copy the adversary already has. The
key must also be in the store first: the fetcher only reads.

## The artifact

`c8s volume create` builds an immutable image, writable with `--mutable`, or
immutable and unencrypted with `--unencrypted`.

| | immutable (default) | mutable (`--mutable`) | unencrypted (`--unencrypted`) |
|---|---|---|---|
| filesystem | erofs, read-only by construction | ext4, read-write | erofs, read-only by construction |
| integrity | dm-verity, hash tree inside the encryption | none | dm-verity, hash tree after the filesystem |
| confidentiality | plain dm-crypt, `aes-xts-plain64`, 512-bit key, 512-byte sectors | same | none: the host reads the contents |

The pieces are the standard Linux ones: `dm-crypt` is the kernel's block-layer
encryption and `aes-xts-plain64` its usual full-disk mode; `erofs` is a
read-only filesystem; `dm-verity` is a kernel hash tree checking each block
against a root hash.

A mutable volume trades integrity away: dm-verity cannot cover a writable
device, so the host can flip bits or roll it back undetected. On an immutable
volume both are detected, but lazily: a modified block surfaces as an I/O error.

An unencrypted volume trades confidentiality away, for data that is public
anyway, such as open model weights. Its integrity is the immutable volume's:
the root hash comes from the TA, so the host cannot swap the contents. The host
also sees which blocks are read, and with a public layout, which files: do not
put data there whose access pattern is private. It is built in place at
`--out` with no encryption pass, so `--jobs` and `--work-dir` are refused, as
is `--mutable`. Its mount reports `verified` storage, which only a `data` rule
admits ([The mount policy](#the-mount-policy)), and it needs this release on
the TA, the node image and volumed
([upgrade.md](upgrade.md#unencrypted-volumes-need-the-whole-release)).

Each build draws a fresh verity salt, so two builds of one directory get
different root hashes. `--verity-salt <64 hex>` fixes the salt of an
unencrypted build: the same source, salt and erofs-utils version then give the
same image and the same root hash, so a rebuild keeps its digest and anyone
can rebuild it to check the hash. Ownership and mode are part of the image, so
normalize them in the source first.

There is no LUKS header. Its on-disk metadata is protected only by a checksum
the host can recompute, and the TEE would parse it with root privilege on every
open. Every parameter comes from the key blob instead, and the hash tree sits
inside the encryption because a tree in the clear fingerprints the plaintext.

### The key blob

The key blob stored at the secret path holds all that opening the volume needs,
and nothing else.

```json
{ "type": "c8s.volume/v1", "name": "weights", "key": "<base64, 64 bytes>",
  "verity": { "root_hash": "<hex>", "salt": "<hex>",
              "data_blocks": 26214400, "hash_offset": 107374182400 } }
```

The root hash rides here rather than in an annotation or the entry because it is
the integrity anchor, and an anchor the host can edit anchors nothing. A mutable
blob carries `"mutable": true` and no tree; one with both or neither is refused.
An unencrypted blob carries `"unencrypted": true`, the tree and no key; one with
a key, without a tree or marked mutable is refused.

The required `name` is the name passed to `volume create --name`.
`get-volume` and `volumed` require it to match the requested volume name before
opening the volume. Names must be DNS-1123 labels of at most 12 characters.
Blobs without a name are rejected. The name check does not provide freshness
for blobs sharing a name.

### Keep the escrow file

`--escrow-out` is required, written `0600`, and refuses to overwrite. It is the
only copy of the key outside the TA. An unencrypted volume's escrow file holds
no secret, but its root hash decides what pods read: keep it where nobody can
edit it, and write it back the same way. A TA replica set keeps it sealed in its
store ([ta-ha.md](ta-ha.md#secrets)): there, store it with `c8s secrets put`
after `volume create`. The set loses it with the store's copy or with every
replica, and the escrow file writes it back. A single TA holds secrets in
process memory, so a
TA restart makes every volume unopenable until its key is written back with
`c8s secrets put <PATH> --from-file <ESCROW>` and that command's write flags —
`--url`, a measurement pin, `--operator-key`, and the `--mesh-ca` bundle the TA
must serve. The restart drops the consumer's workload entry too, so the volume
opens again only once that entry's `secrets` grant and `data` mount rule are
back as well. Lose the escrow file and the ciphertext is gone for good. The
whole recovery, and what else a restart drops, is in
[operator.md](operator.md#the-ta-runs-as-one-vm).

### The device

The image is ciphertext, or public when unencrypted, so it travels by any
means, including through the host.
The node finds it as a raw block device whose disk serial is `c8s-vol-<name>`.
That serial is a selector, not a trust input: the host chooses it, so the wrong
device fails closed on the key or the root hash. A volume has to be a device
rather than a file on the node's filesystem, because a node running the C8s node
image — the measured guest image — keeps its writable state on an ephemeral disk
that no reboot survives. The device is attached to one node, so the pod must be
pinned there, with the `nodeSelector` that `c8s volume create --node` prints.
A worker's node name follows its primary IPv4 address, so the pin survives a
reboot at the same address. Keep the device attached to that worker slot; a
worker at a different address needs a new pin.

### Attaching the image

Three ways present the image to a node, and which ones are open is fixed at VM
launch. The commands are in [workloads.md](workloads.md).

- **Cold-plug virtio-blk**: attaches the disk when the VM starts, and is the
  only way to add a virtio-blk device at all, since PCI hotplug is compiled out
  of the C8s node image's kernel.
- **Hot-attach `scsi-hd`**: adds a disk to a running VM, on the node image too,
  but only onto a virtio-scsi controller provisioned at launch.
- **`c8s volume attach`**: builds a local disk through the kernel's SCSI target
  subsystem (LIO), which the C8s node image leaves out, where no hypervisor can
  set the serial.

## The mount policy

A volume consumer's workload entry — the allowlist entry naming the images the
pod may run — needs a `secrets` grant for the key's path and a mount rule for
the opened volume. A grant requires every container's mount policy to be `exact`
or `deny`: `exact` lists each mount the container may have, by destination and
kind, and `deny` admits none. So a consumer carries one `data` rule per volume
at `<volume-dir>/<NAME>`, by default `/mnt/c8s-data/c8s-volumes/<NAME>` and
otherwise where `confidential.ai/c8s-volume-dir` points inside `/mnt/c8s-data/`,
while a container that mounts nothing carries `deny`. The grant also requires
every container's `env` pinned ([allowlist-entries.md](allowlist-entries.md#secrets)).
Grant the exact path, not
a subtree: the annotation naming which volume to open is host-written.

The node reports an encrypted volume's mount as `encrypted` storage, and an
unencrypted one's as `verified`: the mounted device is volumed's read-only
dm-verity mapping, with nothing stacked above it. A `data` rule admits both, so
the same entry serves either kind of volume; an `emptyDir` rule admits neither
`verified` nor anything else the host can read.

## Opening a volume

A pod names its volumes in `confidential.ai/c8s-volumes`, as `NAME=/store/path`
pairs. The webhook injects the `c8s-volume` sidecar and a per-volume `emptyDir`
the node's mount propagates into. The sidecar fetches the key over the attested
secrets flow and posts it to volumed, the node agent, which opens the device and
mounts it into that pod: read-only erofs under dm-verity, or read-write ext4.

Three things decide whether a mount happens. The TA releases the blob to the pod's
sandbox, on the checks in [secrets.md](secrets.md). volumed mounts into the
calling pod's directory and no other: it takes the caller's identity from the
kernel, by resolving the connecting process's cgroup, so a caller cannot name
another pod and have the plaintext mounted there. And the device opens only if
the key fits and, for an immutable volume, the root hash matches.

So the volume appears after the workload starts, on the same gate as a secret.
A readiness-only probe keeps `c8s-volume` `NotReady` until every requested
volume is opened, so a pod with a refused grant stays out of Service readiness.
It does not restart the sidecar or block application containers from starting;
operators see `Unhealthy` probe events on `c8s-volume`, and the pod recovers in
place once granted.
If one is already open under the pod, a second request must present the same
key, mode, and root hash. Without that check the volume's name alone would open
it, and the name is a label in an annotation the host writes.

One writer per device: two read-write mounts of one device corrupt the
filesystem, so volumed refuses a device carrying a mutable mount, or a mutable
open on one carrying any mount. Give a mutable consumer one replica or a
`Recreate` strategy; immutable volumes share freely.

Each immutable pod uses its own read-only dm-crypt mapping. The open uses
`--readonly --shared`, so a replacement pod can open the same ciphertext device
while another reader remains mounted. Each reader still has its own dm-verity
mapping and its authorized key and root hash. Mutable opens omit `--shared`.
The existing checks refuse any open that conflicts with a mutable holder.

An unencrypted volume has no key, so each pod's dm-verity mapping sits
straight on the device. volumed loads the verity table with `dmsetup`, and the
kernel lets several mappings read one device, so readers share it. With no
key, a second request under the same pod must match the root hash alone.

Every verity mapping is created read-only with the device-mapper UUID
`C8S-VERITY-<root hash>-<pod UID>-<volume name>`, the root hash as 64 lowercase
hex, and a read-ahead of 4 MiB. The kernel fixes the UUID when it creates the
mapping. A process in the pod can find the device under its mount in
`/proc/self/mountinfo` and read `/sys/dev/block/<major:minor>/dm/name` and
`dm/uuid`: a name starting `c8s-verity-` and a UUID starting
`C8S-VERITY-<pinned hash>-` show that every read of the mount is checked
against that hash.

### Sharing one stack between pods

With `--share-immutable`, volumed opens each immutable volume once on the node
for every pod that presents the same key and root hash, instead of once per
pod. The stack is named for the volume and the first 32 hex characters of that
commitment, not for a pod: `c8s-crypt-shared-<name>-<tag>` (encrypted only)
and `c8s-verity-shared-<name>-<tag>`, the verity UUID ending
`-shared-<name>-<tag>`. Each pod gets its own read-only erofs mount of the
shared verity device, and the kernel gives all of them one filesystem and one
page cache. A pod's close unmounts its own mount; the last one closes the
stack. Another key or root hash is another commitment, so it gets a stack of
its own and never reads through this one. The checks of a pod's repeated open
are unchanged.

`--shared-linger <duration>` keeps an unencrypted stack open that long after
its last pod closes it, mounted by volumed under `<state-dir>/shared`, so a
pod restarted in the same VM reads the volume from memory instead of the disk.
The reaper closes it once the linger has passed with no pod. An encrypted stack
closes with its last pod whatever the linger: its plaintext is not kept mapped
for a pod that may never come.

After a restart volumed holds the shared stacks its records name, with their
pods' mounts. A lingering stack no pod's record names has no commitment to
check a later open against, so it is closed. A volumed without
`--share-immutable` treats shared mappings the same way: it holds the ones its
records name and closes the rest. Both flags are off by default.

The kernel test in `test/readonly-volume-sharing.py` creates a new 32 MiB loop
device with encrypted EROFS and dm-verity. It checks a second reader, reader
replacement, read-only mappings and rejection of a wrong key. It removes its
own mounts, mappings, loop device and temporary files. Run it as root on a
test host with `cryptsetup`, `veritysetup`, `dmsetup`, `mkfs.erofs` and
loop-device support:

```sh
sudo python3 test/readonly-volume-sharing.py
```

`test/unencrypted-volume-sharing.py` does the same for an unencrypted image
built in place. It checks that two readers share the device, that a
replacement reader opens while the other stays mounted, that each mapping's
UUID carries the root hash and its read-ahead is 4 MiB, that two mounts of one
mapping share one filesystem and outlive each other, as a shared stack's do,
that a fixed salt gives
the same root hash for copies of the source with different mtimes, and that a
wrong root hash fails.
CI runs both, with volumed's arguments and its base image's cryptsetup, when a
pull request into `main` or a `feat/` branch, or a merge-queue entry, changes
them (the `volume-kernel` job of `.github/workflows/ci.yml`).

On the worker lane, volumed is a DaemonSet of the worker chart, applied with
the rest of `c8s worker control-plane render`'s `cluster.yaml`, and admitted as
a node service: the release's component set carries its entry, so the enforcer
excuses that launch the privilege rules and nothing else on the node holds them
([allowlist-and-capabilities.md](allowlist-and-capabilities.md#component-sets)).
Updating volumed is a new component set and a new DaemonSet image: the old pod
stops before the new one starts, open volumes stay mounted across the gap, and
a request to open or close one fails while neither pod runs. Elsewhere volumed
is a DaemonSet of the cloud chart, off by default because it is privileged, with
`hostPID` and a writable kubelet-directory bind; `--volumes` on `c8s install`
turns it on.

### Surviving a volumed restart

The kernel keeps a volume mounted while volumed restarts, so volumed records
what it opened: one file per volume under `--state-dir`, naming the mapping, the
mount path and the pod the volume belongs to. Both lanes point it at
`/var/lib/c8s/volumed` on the node.

The replacement volumed reconciles the records with the mappings on the node
before it serves. It holds every pod's volume the kernel has a mapping of, to
be torn down by the pod's close or by the cgroup reaper, which closes it once it
has twice found the pod gone. A C8s mapping named for no pod's volume is
closed. A record of a volume that has no mapping is removed.

The kernel gives a held volume's layers, its device and whether it is mounted
at its pod's path; the cgroup tree gives its pod. A volume with a layer mounted
there is held as open, and so is one volumed cannot tell about. Any other is
held as stuck (see [Teardown](#teardown)). From a record volumed reads only the
commitment, which a repeated open must reproduce, and only when the record was
written for the layers the kernel shows. Without it, the pod's repeated open is
refused, so an open that cannot be recorded fails. An open first removes any
record of a volume the pod has no mount of.

volumed does not serve when it cannot read the node's mappings or its records:
it exits, and the DaemonSet restarts it.

On a worker running the C8s node image, both lanes land in `/var`, a writable
overlay the measured initrd backs with the dm-crypt `scratch` mapping over the
`confai-scratch` disk, keyed inside the CVM at boot
([images/node-guest/README.md](../images/node-guest/README.md)). So the records
are empty at boot, encrypted at rest, neither readable nor writable by the host,
and gone with the CVM. A record is not a trust input either: it carries no key
material, only a hash of the key and mode its open was bound to, and nothing
is kept, closed or unmounted on its word. The worst a tampered record can do is
decide how the pod's repeated open of its volume is answered.

### Teardown

Releasing the volumes is the sidecar's last act: the kubelet stops sidecars only
after the workload's containers exit, so the close lands while nothing holds the
mount and before the kubelet's `emptyDir` cleanup could delete files through a
live read-write mount. A cgroup reaper collects after pods that die without it.
A close that arrives while a volume is still being opened stops that open: the
open tears down what it built and fails, and the close is answered after that.

A mapping that refuses to close stays with volumed as stuck, and so does one
an open made and could not undo. It keeps its device, and the next close or
open of the volume retries the close. An open is answered only once the volume
is mounted again; while the mapping still refuses, the open fails and the
sidecar retries.

A pod has one mount of a volume at a time. An open that arrives while the same
volume is still being opened or closed is refused with 409, and the sidecar
retries it.

### Possession of the blob is the authorization

volumed does not repeat the TA's release decision. It resolves who is calling only
to decide where to mount: any pod reaching its socket with a well-formed blob
has that volume opened into its own directory. That holds only while the
daemon's reach is one tenant's — the node is the confidential VM, and every pod
on it shares that boundary, so a blob one of them can obtain is one they are all
entitled to. Run volume workloads on single-tenant nodes.

An unencrypted volume's blob holds no key, so any pod reaching the socket can
open a volume disk with a root hash it supplies. `verified` mount storage says
the mount reads through a read-only C8s verity mapping, not which root hash
that mapping checks. A workload that must know the hash reads it from the
mapping's UUID and compares it with a hash it pins itself
([Opening a volume](#opening-a-volume)).

## Uninstalling, and what is left behind

`c8s uninstall` refuses while a pod holds a volume, because volumed is the only
thing that unmaps one. Scale those workloads to zero first. `--force` proceeds
and names the pods it passed: their mappings stay open, holding the volumes
decrypted on nodes the uninstall stops enforcing, and an open mapping holds its
backing disk open against the next install. Reboot those nodes.

After a reinstall, volumed holds the C8s mappings it finds for each pod's
volume, and closes them when that pod closes them or goes. So reinstalling
reaps a mapping whose pod has gone.

A disk built by `c8s volume attach` is separate state. The host sweep, on by
default, removes the idle ones and names any still held; a release whose pinned
sweep predates that step leaves them and the uninstall says so, and
`c8s volume detach <name>` then removes one by hand.
