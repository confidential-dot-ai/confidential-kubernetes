# GPU attestation

A worker or pod CVM booted from the C8s measured node image attests its own
NVIDIA GPUs at boot and powers off if any of them fails. A node that
`c8s install` adds on a stock provider VM has no such gate. A client does not receive GPU evidence. It trusts the check through the
node image measurement, the same way it trusts the node kernel and the
container runtime. This page describes the check, why a client can rely on it, why GPU
evidence stays in the node, and where the check stops.

## What a node checks

The worker and pod node images carry `gpu-cc-enforce.service`. It runs once
per boot, before containerd starts and before the GPU confidential-computing
(CC) Ready state is set, so no workload can use a GPU the check has not
accepted. For each boot it does the following:

1. Requires every GPU the NVIDIA driver lists to be in CC mode.
2. Collects GPU SPDM evidence together with the CPU TEE evidence of the
   node, under one fresh nonce, through the attestation service baked into
   the image
   ([attestation-rs](https://github.com/confidential-dot-ai/attestation-rs)).
3. Verifies that evidence. The attestation service calls the NVIDIA Remote
   Attestation Service (NRAS) for the GPU signatures and measurements, then
   applies its device policy: secure boot on, debug off, measurements matched,
   nonce bound.
4. Requires at least as many verified GPU devices as the driver lists. This
   is a count, not a match of each device.
5. On a worker whose document lists `nvidiaGPUModels`, also requires one
   evidence record per PCI GPU, a distinct identity for each, and a listed
   model ([launch-configuration.md](launch-configuration.md#gpu-models)). An
   empty list refuses any NVIDIA PCI function instead.

Any failure powers the node off. A node without an NVIDIA device skips the
check, unless its worker document requires a GPU. A GPU that fails on a worker
after this check shows in its node's
[`GPUReady` condition](launch-configuration.md#a-workers-gpu-condition).

The gate is
[`gpu-cc-enforce.sh`](../images/node-guest/worker/mkosi.extra/usr/local/bin/gpu-cc-enforce.sh)
and its
[unit](../images/node-guest/worker/mkosi.extra/etc/systemd/system/gpu-cc-enforce.service).

## Why a client can rely on it

A client does not attest each worker. It reaches the gate through three facts:

1. **The gate is measured.** It ships in the worker profile, so every worker
   image carries it in its verified root filesystem. Changing or removing it
   changes the image's measurements. On TDX those are RTMR[1] and RTMR[2]:
   an MRTD-only pin does not cover the gate
   ([measurements.md](measurements.md)).
2. **No pod runs before the gate passes.** The unit is required by containerd,
   and a pod gets its C8s certificate only once it runs.
3. **The Trust Authority certifies only its current node set.** That set is
   the newest operator-signed `nodes` entry of its chain, or the `nodes` of
   its launch file until such an entry exists and on a standalone Trust
   Authority ([ta-ha.md](ta-ha.md)). Pod CVM images are admitted under the
   launch file's `podImagePolicy` instead.

```
client ──verifies──▶ Trust Authority ──certifies only──▶ its current node set
                                                              │ each carries
                                                              ▼
                                                  gpu-cc-enforce, before containerd
                                                              │ powers off on failure
                                                              ▼
                                                  every GPU in CC mode and attested
```

So a pod that holds a C8s certificate runs on a node where the gate passed,
provided every image in the node set and in `podImagePolicy` carries the gate.
Any operator key can replace the node set.
What a client knows about that set depends on how it verifies the cluster:

- **Published chain** (`c8s verify --ta-images --operator-keys`): the `nodes`
  entries are on the chain the client reads. Compare them with the
  measurements derived from the release you accept
  ([measurements.md](measurements.md), [verify.md](verify.md)), and read the
  gate and its unit at that release's commit.
- **Mesh CA or allowlist pin only:** the client's verification does not cover
  the node set. It relies on the operator to admit only images that carry the
  gate.

A route whose backend is an address, not a C8s workload, is outside this
chain: nothing on this page covers the machine behind it
([routes-evidence.md](routes-evidence.md)).

## Why GPU evidence stays in the node

C8s does not send GPU evidence to the client, and the Trust Authority does not
ask for it when it issues a certificate. This is a design choice, made so that
verifying a cluster costs the same whether it has one GPU or hundreds:

- **Verification must not grow with the cluster.** A cluster has several
  GPUs per node and many nodes, and nodes come and go. A client that verified
  GPU evidence itself would need a bundle for every GPU, fresh for every
  session, and a way to know the list is complete and names the GPU that
  serves its request. A client talks to one endpoint, and a node image
  measurement answers the question once for every node built from that
  image.
- **GPU evidence means little without the node that drives the GPU.** The
  evidence is useful only when bound to the confidential VM that holds the
  GPU session. The node makes that binding locally, under one nonce, inside
  the confidential VM.
- **It is how the rest of the node is trusted.** A client does not verify the
  kernel, the driver or the runtime one by one. It verifies the measurement
  of the image that contains them. The GPU gate is one more measured
  component.

What a client gives up: it cannot check NVIDIA's evidence with its own
verifier. It relies on the measured gate, and on NRAS as called from inside
the node.

## Limits

- **Once per boot.** The guest kernel has PCI hotplug compiled out, so the
  host cannot add a GPU later. A `/sys/bus/pci/rescan` by guest root or by a
  privileged platform pod is not covered
  ([#669](https://github.com/confidential-dot-ai/confidential-kubernetes/issues/669)).
  A pod without host privilege on the measured image cannot trigger one.
- **NRAS is an online dependency.** A GPU node needs egress to NRAS at boot,
  and the verdict on the GPU's signatures and measurements is NVIDIA's.
- **No GPU claim on certificates.** A certificate does not say whether a node
  has a GPU, or which model. The `nvidiaGPUModels` check gates the node
  locally and publishes nothing to the cluster.
