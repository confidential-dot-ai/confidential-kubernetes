# GPU attestation

A C8s node attests its own NVIDIA GPUs at boot and powers off if any of them
fails. A client does not receive GPU evidence. It trusts the check through the
node measurement, the same way it trusts the node kernel and the container
runtime. This page describes the check, why a client can rely on it, why GPU
evidence stays in the node, and where the check stops.

## What a node checks

The worker and pod node images carry `gpu-cc-enforce.service`. It runs once
per boot, before containerd starts and before the GPU confidential-computing
(CC) Ready state is set, so no workload can use a GPU the check has not
accepted. For each boot it does the following:

1. Requires every GPU the NVIDIA driver lists to be in CC mode.
2. Collects the SPDM evidence of each GPU together with the CPU TEE evidence
   of the node, under one fresh nonce, through the attestation service baked
   into the image
   ([attestation-rs](https://github.com/confidential-dot-ai/attestation-rs)).
3. Verifies that evidence. The NVIDIA Remote Attestation Service (NRAS) checks
   the GPU signatures and measurements. The attestation service then applies
   its device policy: secure boot on, debug off, measurements matched, nonce
   bound.
4. Requires at least one verified GPU for each GPU the driver lists, so a GPU
   whose evidence was not collected cannot pass unnoticed.
5. With `nvidiaGPUModels` in the worker document, also requires one evidence
   record per PCI GPU and a listed model for each
   ([launch-configuration.md](launch-configuration.md#gpu-models)).

Any failure powers the node off. A node without an NVIDIA device skips the
check, unless its worker document requires a GPU.

The gate is
[`gpu-cc-enforce.sh`](../images/node-guest/worker/mkosi.extra/usr/local/bin/gpu-cc-enforce.sh)
and its
[unit](../images/node-guest/worker/mkosi.extra/etc/systemd/system/gpu-cc-enforce.service).

## Why a client can rely on it

The gate is a file in the node image's verified root filesystem, so the node's
launch measurement covers it and its place in the boot order. Changing or
removing the gate changes the measurement.

```
client ──pins──▶ Trust Authority and node measurements
                        │ issues certificates only to admitted nodes
                        ▼
                 node measurement ──covers──▶ gpu-cc-enforce in the image
                                                    │ powers off on failure
                                                    ▼
                                         every GPU in CC mode and attested
```

A node that holds a C8s certificate therefore booted an image that contains
the gate, and the gate let the boot continue. To check this yourself:

1. Pin the node measurements of the release you accept
   ([measurements.md](measurements.md), [verify.md](verify.md)).
2. Read the gate and its unit at that release's commit.

## Why GPU evidence stays in the node

C8s does not send GPU evidence to the client, and the Trust Authority does not
ask for it when it issues a certificate. This is a design choice, made so that
verifying a cluster costs the same whether it has one GPU or hundreds:

- **Verification must not grow with the cluster.** A cluster has several
  GPUs per node and many nodes, and nodes come and go. A client that verified
  GPU evidence itself would need a bundle for every GPU, fresh for every
  session, and a way to know the list is complete and names the GPU that
  serves its request. A client talks to one endpoint, and the node
  measurement answers the question once for every node built from that
  image.
- **GPU evidence means little without the node that drives the GPU.** The
  evidence is useful only when bound to the confidential VM that holds the
  GPU session. The node makes that binding locally, under one nonce, at the
  only point where both sides are present.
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
  Tenant pods cannot trigger one.
- **NRAS is an online dependency.** A GPU node needs egress to NRAS at boot,
  and the verdict on the GPU's signatures and measurements is NVIDIA's.
- **No GPU claim on certificates.** A certificate does not say whether a node
  has a GPU, or which model. The `nvidiaGPUModels` check gates the node
  locally and publishes nothing to the cluster.
