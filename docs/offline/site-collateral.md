# Collateral for an offline cluster on Intel TDX

An offline cluster verifies TDX evidence without reaching Intel's services.
Its [Trust Authority](../ta-ha.md), its workers and the operator's commands
verify from one generation file: Intel's answers for the site's CPU model and
the time they were fetched. The operator prepares the file on a connected
workstation and creates the cluster with it.

## Prepare a generation

Take a raw DCAP quote on one of the site's TDX hosts: the enrolled quote. On
a connected workstation with a synchronized clock, write the generation for
it to a new file:

```sh
c8s collateral prepare enrolled-quote.bin generation.json
```

The command authenticates the quote against the built-in Intel root. It
fetches the four objects that verify the quote from
`api.trustedservices.intel.com` and `certificates.trustedservices.intel.com`:
the TCB Info, the TD QE identity, the PCK CRL and the root CRL. It checks
revocation and requires an `UpToDate` verdict. It writes the file only if the
file's objects alone give that verdict, and prints the file's SHA-256 and the
time it stamped the generation with:

```
generation 3f8a1c5e9b2d47a60c1e8f3b5d7a9c2e4f6081a3b5c7d9e1f20416283a4c5e6f prepared at 2026-12-01T10:00:00Z
```

The quote generator also needs the platform's PCK certificates in its
provisioning cache. For a deployment using PCCS in offline mode, register the
platform, export the pending registration, fetch its platform collateral on
the connected machine and use the PCCS admin tool's `put` operation at the
site. Use Intel's procedure for the installed DCAP tool version.
[Intel PCCS cache management flows](https://cc-enabling.trustedservices.intel.com/intel-sgx-tdx-pccs/08/cache_management_flows/)

## The generation file

```json
{
  "prepared_at": "2026-12-01T10:00:00Z",
  "objects": [
    { "url": "https://api.trustedservices.intel.com/...", "body": "<base64>", "issuer_chain": "<PEM>" }
  ]
}
```

- `prepared_at` is the time every verdict is judged at.
- `objects` holds each answer byte for byte, under the URL it was fetched
  from. `issuer_chain` is the percent-decoded chain Intel sent with a signed
  object; the root CRL and NVIDIA's objects have none.
- The SHA-256 of the file's bytes names the generation.

A generation holds exactly one of each of Intel's four objects, so the
cluster's TDX hosts share one FMSPC and one PCK CA. Beside them it may hold
NVIDIA's RIMs and certificate statuses, and nothing else: `c8s` and a guest's
attestation API refuse a file with a second TCB Info, both PCK CRLs, or any
other object.

## Check a generation at the site

Carry the file to the site and check it there against the same quote:

```sh
c8s collateral check enrolled-quote.bin generation.json
```

The command uses no network. It requires an `UpToDate` verdict on the quote
from the file's objects alone and prints the line `prepare` printed. Compare
the digest with the one the workstation printed.

## Create the cluster

Build the Trust Authority and worker images with `C8S_OFFLINE=1` (or dispatch
`c8s-image-manual.yml` with `offline=true`) so `images/offline/mkosi.finalize`
adds `[verify.site]` to `/etc/attestation-api/config.toml`. In the worker image:

```toml
[verify.site]
generation = "/run/attestation-api/generation.json"
local_gpu_verification = true
```

The Trust Authority image sets `local_gpu_verification = false`. A guest whose
attestation API runs in another mode stops at boot.

Pass the file to the command that writes the Trust Authority's launch file,
beside its other flags ([operator.md](../operator.md)):

```sh
c8s ta config new --platform tdx --collateral generation.json ...
```

The command requires a Trust Authority and a node set (`--node-pins`) on TDX.
The launch file carries the generation and holds at most 1 MiB.

The choice holds for the cluster's life ([ta-ha.md](../ta-ha.md)). A cluster
takes a later generation by being created again, with a new launch file, a
new genesis and new worker documents.

## What verifies with the generation

- A Trust Authority and a worker give the generation in the launch file they
  boot with to their attestation API, which verifies from it alone. Before
  serving, each requires `GET /health` on its attestation API to report
  `"mode": "site"` and the generation's SHA-256, and stops otherwise. In a
  connected cluster each requires `"mode": "stock"`.
- Operator commands take the generation from the Trust Authority pin, or from
  `--collateral` beside pins that name no Trust Authority
  ([verify.md](../verify.md)).

A host of another CPU model than the enrolled quote's is refused: the
generation holds the TCB Info of one model. A change Intel makes after
`prepared_at`, a TCB recovery or a revocation, reaches a cluster only when it
is created again with a later generation.
