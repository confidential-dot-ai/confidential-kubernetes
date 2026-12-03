# Collateral for an offline cluster

An offline cluster's [Trust Authority](../ta-ha.md), workers and operator
verify evidence using vendor responses in a generation file. Prepare the file
on a connected workstation and bind its exact bytes into the launch file.

## Prepare an Intel TDX generation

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

### GPU clusters (`--gpu-evidence`)

For a cluster with NVIDIA GPUs, capture one bare `/attest` response from a
TDX guest on the site's hardware with its GPUs attached, using a fresh 32-byte
random `report_data` challenge:

```sh
nonce=$(openssl rand -base64 32)
curl -sf http://127.0.0.1:8400/attest \
  -H 'content-type: application/json' \
  -d "{\"platform\":\"tdx\",\"report_data\":\"$nonce\",\"nvidia_gpu\":true}" \
  > enrolled-attest.json
jq -er .evidence.quote enrolled-attest.json | base64 -d > enrolled-quote.bin
```

Pass the enrolled response to `prepare` on the connected workstation:

```sh
c8s collateral prepare enrolled-quote.bin generation.json \
  --gpu-evidence enrolled-attest.json
```

`c8s` verifies that `enrolled-attest.json` carries the exact quote in
`enrolled-quote.bin`, fetches Intel's four objects, runs
`attestation-site-collateral record` to capture every RIM and certificate
status NVIDIA's SDK asks for, stamps `prepared_at` after the last fetch, and
runs `attestation-site-collateral check` offline on the encoded generation
bytes before writing the file. It prints each enrolled GPU's UEID (for the
worker enrollment document) followed by the generation digest:

```
enrolled GPU 100000000000000000000000000000000000000000000001
generation 3f8a1c5e9b2d47a60c1e8f3b5d7a9c2e4f6081a3b5c7d9e1f20416283a4c5e6f prepared at 2026-12-01T10:00:00Z
```

#### Getting `attestation-site-collateral`

`c8s` locates `attestation-site-collateral` from `--gpu-tool`, then
`$C8S_GPU_TOOL`, then `PATH`. The binary links NVIDIA's `libnvat` library
(Linux x86\_64, Ubuntu 24.04 `libicu74` and `libxml2`). Build it from
`attestation-rs` at the pinned release on Ubuntu 24.04 with `libnvat`
installed on the system:

```sh
NVAT_USE_SYSTEM_LIB=1 cargo build --locked --release -p attestation-api \
  --features nvidia-gpu-attest --bin attestation-site-collateral
```

On another host OS or distribution, wrap the Ubuntu 24.04 container image
containing `attestation-site-collateral` and `libnvat` in an executable
script and point `--gpu-tool` or `C8S_GPU_TOOL` at it (using `--network=none`
for every subcommand except `record`):

```sh
#!/usr/bin/env bash
set -euo pipefail
subcmd="${1:-}"
docker_args=(run --rm)
[[ "$subcmd" != "record" ]] && docker_args+=(--network=none)
tool_args=("$subcmd")
for arg in "${@:2}"; do
  if [[ "$arg" != "--" && -e "$arg" ]]; then
    abs=$(readlink -f "$arg")
    docker_args+=(-v "$abs:$abs:ro")
    tool_args+=("$abs")
  else
    tool_args+=("$arg")
  fi
done
exec docker "${docker_args[@]}" "$ATTESTATION_SITE_COLLATERAL_IMAGE" \
  attestation-site-collateral "${tool_args[@]}"
```

The quote generator also needs the platform's PCK certificates in its
provisioning cache. For a deployment using PCCS in offline mode, register the
platform, export the pending registration, fetch its platform collateral on
the connected machine and use the PCCS admin tool's `put` operation at the
site. Use Intel's procedure for the installed DCAP tool version.
[Intel PCCS cache management flows](https://cc-enabling.trustedservices.intel.com/intel-sgx-tdx-pccs/08/cache_management_flows/)

## Prepare an AMD SEV-SNP generation

Inventory each Milan or Genoa chip independently of the report you enroll.
Write one 128-character lowercase hex chip ID per line to `chip-ids.txt`.
On each chip, launch a trusted reference guest, supply a fresh 64-byte
challenge from the workstation and collect a raw SNP report with those exact
bytes in REPORT_DATA. Keep the reference image measurement and launch binding
and check them independently. Treat reports, inventory and generation files
as sensitive: their VCEK identities identify the site's hardware.

Set a minimum approved firmware version for each enrolled family in
`floors.json`. For each family supply all four integer fields (`bootloader`,
`tee`, `snp`, `microcode`); choose these versions from site policy, not from
the report. With a synchronized clock on the connected workstation, run:

```sh
c8s collateral prepare --amd-collateral --min-tcb floors.json --chips chip-ids.txt \
  --enroll report.bin=challenge.bin generation.json
```

Repeat `--enroll` for other chips or approved reported TCBs. The command
fetches each VCEK and the enrolled families' CRLs from AMD's KDS. It writes
only a generation that verifies the enrollment evidence. Carry the file to
the site, check it without a network connection, and compare the SHA-256
with the one from `prepare`:

```sh
c8s collateral check --amd-collateral --min-tcb floors.json --chips chip-ids.txt \
  --enroll report.bin=challenge.bin generation.json
```

The generation authorizes specific chip and reported-TCB pairs. Attaching
a different VCEK to a report does not extend that set. The reported,
committed and launch TCBs must each meet the site's component-wise floor
and any stronger request floor. A fresh challenge and the independently
chosen worker and Trust Authority launch pins are still required at join.

## The generation file

An Intel generation has this shape:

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
  object. AMD objects, the Intel root CRL and NVIDIA objects have none.
- The SHA-256 of the file's bytes names the generation.

For TDX, include exactly one set of the four Intel objects for the site's
FMSPC and PCK CA. For SNP, include each enrolled VCEK and each enrolled
family's VCEK CRL. The `snp_min_tcb` field contains the per-family floors
from `floors.json`. A generation can also hold NVIDIA RIMs and certificate
statuses. GPU verification requires an SDK-enabled verifier and GPU evidence;
the Trust Authority and the operator CLI verify CPU evidence.

## Check an Intel generation at the site

Carry the file to the site and check it there against the same quote:

```sh
c8s collateral check enrolled-quote.bin generation.json
```

The command uses no network. It requires an `UpToDate` verdict on the quote
from the file's objects alone and prints the line `prepare` printed. Compare
the digest with the one the workstation printed.

To also verify the NVIDIA objects and enrolled GPU evidence offline, pass
`--gpu-evidence` (and `--gpu-tool` or `C8S_GPU_TOOL` if the tool is not on
`PATH`):

```sh
c8s collateral check enrolled-quote.bin generation.json \
  --gpu-evidence enrolled-attest.json
```

Without `--gpu-evidence`, `check` verifies only Intel's half of the file.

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

For an SNP Trust Authority, use `--platform sev-snp`. Supply an AMD generation
that covers both the Trust Authority and the workers (`--node-pins`). An offline
cluster uses one TEE family throughout.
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

Refreshing collateral means creating a new cluster with a new launch file and
worker documents. Decisions at `prepared_at` do not include later revocations.
