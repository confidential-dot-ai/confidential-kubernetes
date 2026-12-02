# Stage site network settings for measured guests

An offline TA and worker need the site's DNS, time server and registry trust
before the first request. Build these settings
in the profile that both images will measure. This
profile also selects the guest's configfs quote path to the host QEMU's Unix
QGS socket. [QEMU Intel TDX](https://www.qemu.org/docs/master/system/i386/tdx.html)

The currently released verifier uses online GPU verification. The site can
build private qualification images with independently approved candidate binaries.
Production guest pins require an
offline-capable service release and a successful B200 qualification.

## Inputs

On the trusted builder, prepare `site/target.json` with `registry` (the
private registry's host and port), `dnsIPv4` (the resolver before cluster
DNS exists) and `ntpIPv4` (a private time server for the service clock).
List eight independently enrolled evidence UEIDs in `gpuUEIDs`. The profile selects this inventory in a measured
service drop-in. The worker requires this exact set in its nonce-bound, verified GPU claims before starting
containerd. Missing or additional GPUs, substituted identities and duplicate
evidence fail the boot. Obtain each UEID during enrollment as the exact `ueid`
string of one device in `result.claims.nvidia_gpu.devices` of the worker's
nonce-bound `/verify` verdict. A `ueid` is not the GPU UUID the driver reports.
To change the enrolled set, regenerate the
profile with the new `gpuUEIDs` and rebuild the worker image.
Include `site/registry-ca.pem`. Write `site/attestation-api.toml` from the
candidate release's reviewed configuration. `guest-profile` accepts only its
`server`, `auth`, `nras`, `token`, `attestation` and `verify` sections, and
requires the `bind`, `platforms`, `tdx_quote_method` and `verify.site`
values shown below. That table holds nothing else. The worker's verifier
checks the worker's GPUs inside the guest, and the Trust Authority image runs
the same configuration with `local_gpu_verification = false`.

At boot the guest writes the cluster's generation file to that path, from
the launch file it was started with ([site-collateral.md](site-collateral.md)).
The service loads the file once, when it starts, and verifies from it alone.

```toml
[server]
bind = "0.0.0.0:8400"

[attestation]
platforms = ["tdx"]
tdx_quote_method = "configfs"

[verify.site]
generation = "/run/attestation-api/generation.json"
local_gpu_verification = true
```

Use the literal `bind` and `local_gpu_verification` lines shown above so the
image finalizers change only the service listener and the Trust Authority's
GPU verification. The site time
server supports the system clock.

## Stage the profile

On the connected builder, put the reviewed amd64 TA and GPU services at
`candidates/ta` and `candidates/worker`. The worker must support the libnvat and
ICU ABI from the pinned Confos `attest-gpu` runtime. Obtain the executable
hashes from the site owner's independently authenticated build inventory.
Store them in `approved-verifiers.json` as a JSON object with keys `ta` and
`worker`, each containing the lowercase SHA-256 of the approved executable.
The site owns this approval for hardware testing.

Using the pinned Confos checkout and the usual worker module-signing inputs, run
the following on the builder with `C8S_REF` set to the reviewed published C8s ref.

```sh
scripts/airgap/guest-profile site site-offline --verifiers candidates --approval approved-verifiers.json
export C8S_SITE_PROFILE="$PWD/site-offline"
images/ta-guest/build
C8S_PLATFORM=tdx images/node-guest/build
```

The last mkosi hook verifies the deployed loopback configuration, rejects a
candidate identical to the role's connected verifier and checks the installed
executable digest.
The site TA and worker builds emit TDX measurements. Each role's
service enters only its own disk before dm-verity and launch measurement.

The optional profile replaces the worker's baked public DNS list, drops DHCP
and router-advertised resolver information, clears fallback NTP, and configures
containerd's default registry namespace to use the site TLS server. The guest
resolves a `registry` host name only through `dnsIPv4`. A missing digest then
fails at the site registry. The original image references and
digests still identify the allowed workloads. [Containerd registry configuration](https://github.com/containerd/containerd/blob/v2.3.4/docs/hosts.md#setup-default-mirror-for-all-registries)

Keep the qualification outputs on the workstation. Before approving production
measurements, verify the eight-device fresh challenge on the
target. Authenticate each disk, firmware and
measurement manifest and record their digests in the signed build inventory.
Observe DNS and egress during the first pull and quote.
