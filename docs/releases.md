# Releases

C8s releases as one unit.

A `vX.Y.Z` tag versions the `c8s` CLI, the component images, the Helm chart, and
the measured guest images — the worker image a node boots and the Trust Authority (TA) image a
cluster's clients pin — together, all built from one commit. A maintainer
[cuts each release](#cut-a-release): a merge to `main` releases only when it
adds a released section to the changelog, and nobody pushes a release tag by
hand. Terms are defined in [glossary.md](glossary.md).

## Version rules

Versions follow [SemVer](https://semver.org) on major version zero: a release
that only fixes defects raises the patch version, and any other release raises
the minor version, which may break compatibility. The version cannot say
whether a minor release breaks anything, so the changelog does: an entry for a
change that breaks compatibility starts with `**Breaking:**`. The maintainer
who cuts the release chooses the version. It must be newer than the newest
`vX.Y.Z` release.

Releases stay on major version zero. The tooling refuses a version outside the
`v0` line, so graduating to `v1.0.0` takes a change to `RELEASE_MAJOR` in
[`prepare-release.sh`](../.github/scripts/prepare-release.sh) and to the
checks in `semver-tag.yml` that accept only `v0` tags and chart versions.

## Can workers keep running?

Open **Actions → Compatibility → In-place update (advisory)**. For a PR,
the check compares its head with the branch point against its target branch,
including another branch in a stack. Before a PR opens, it uses the branch
point against `main`, so it includes the whole stack. The check assumes
that branch point is running.

Side branches containing **Compatibility tests** run it on push without a key.
For older branches, bring in `main` or open a PR to start a review. The
live **Compatibility** workflow runs from `main` on PR activity or, if GitHub
reports no PR for the branch, alongside the push tests. Find runs by PR number
or branch name. Tags and merge-queue pushes do not trigger it.

The separate **Confidential Inference (advisory)** check asks whether that
project needs changes to adopt the PR. Neither job blocks merging, even if it fails.

- **Full worker update**: replace the boot image or reboot worker VMs. Workers
  boot with the enforcer and the router's nginx files, for example.
- **Review required**: check the cited prerequisite, migration or missing
  evidence. Rebooting alone might not recover existing data.
- **In-place candidate**: verify the rollout on existing workers. Compatible
  TA, router and volumed pod rolls do not require worker VM reboots. Before
  rolling worker pods, [publish the seed and component set](upgrade.md#3-publish-the-ta-seed-and-the-component-set).

The workflow runs the [review prompt](../.github/scripts/in-place-update.md)
and driver from the same `main` commit. If the PR changes either, the workflow,
or how worker images are built, treat a candidate as **Review required**.
After merge, reassess the same comparison from updated `main`.

Check the target commit, branch point and cited lines in the run summary.
If a stack parent changed, update the child branch for a fresh comparison. A failed run or **Review required**
calls for a human decision, not necessarily a code change. Note missing evidence
or explain disagreements in the PR. Before relying on a new reviewer or model,
replay a known router-only change and an enforcer change. Record the commits
and verdicts in the PR. Expect **In-place candidate** and **Full worker update**,
respectively. A matching citation alone does not establish compatibility.

CI uses `CONFIDENTIAL_INFERENCE_API_KEY` to send the diff, file inventory and
up to six requested paths from both commits to Confidential Inference. Forks,
Dependabot, missing keys, binary changes, over 40 paths or over 320,000 bytes
per request need manual review. Both checks screen input before each request. The filter
can miss secrets or flag harmless text. A flagged request stays local. Inspect
`git diff <branch-point> <head>` using the commits in the summary, check the
cited sources and record your decision in the PR.

For a release, compare the installed and target tags, not just the release PR.
Set `CONFIDENTIAL_INFERENCE_API_KEY` and fetch both tags in a trusted checkout:

```sh
git fetch origin tag "$INSTALLED_TAG" tag "$TARGET_TAG"
timeout 22m python3 -I .github/scripts/in_place_update.py "$INSTALLED_TAG" "$TARGET_TAG"
```

If the reviewer cannot assess the comparison, it prints only a verdict and a
short reason. If `timeout` ends the process (exit 124), review manually.

## Cut a release

[CHANGELOG.md](../CHANGELOG.md) collects the changes since the last release
under `[Unreleased]`. To release them:

1. Run the **prepare release** workflow from `main` with the version, without
   a leading `v`:

   ```sh
   gh workflow run prepare-release.yml -f version=<X.Y.Z>
   ```

   It opens a pull request titled `chore(release): vX.Y.Z` that moves the
   `[Unreleased]` entries into a section `## [X.Y.Z] - <DATE>`. It refuses a
   version that is not newer than the newest release and an empty
   `[Unreleased]` section. While a release pull request is open the run
   succeeds and opens nothing: close that pull request before asking for
   another version. A `release/vX.Y.Z` branch left by an earlier attempt that
   carries more than the changelog makes the run fail: delete the branch and
   run it again.
2. Review the section and merge the pull request.

The release decision reads the changelog's headings, so their form is fixed:
`## [Unreleased]`, then one `## [X.Y.Z] - YYYY-MM-DD` per release, newest
first, and the `[Unreleased]:` compare link at the end. Entries go under
`[Unreleased]` and leave those lines alone;
[`test-prepare-release.sh`](../.github/scripts/tests/test-prepare-release.sh)
checks them on every pull request.

Merging is the release. A push to `main` whose component builds all succeed
runs [`semver-tag.yml`](../.github/workflows/semver-tag.yml), which publishes
`vX.Y.Z` when that push added the section as the newest in the changelog. Any
other push to `main` publishes component images under commit tags and no
release.

Any pull request that adds such a section releases when it merges, whoever
opened it. Approving a pull request that adds a `## [X.Y.Z] - <DATE>` heading
approves that release.

The release names the last commit of the push. When the merge queue lands
other pull requests in the same push after the release pull request, the
release carries them too, and their changelog entries stay under
`[Unreleased]`. Merge a release pull request on its own to avoid that. When it
happens anyway, move those entries into the released section in a follow-up
pull request.

An entry merged from a branch older than the release can land inside the
released section. Move it back under `[Unreleased]` in a follow-up pull
request.

## What a release publishes

| Artifact | Where |
|---|---|
| Component images: `c8s-operator`, `trust-authority`, `trust-authority-kata`, `get-cert`, `armtls-mesh`, `nri-image-policy`, `volumed` | `ghcr.io/confidential-dot-ai/<name>`, tagged `vX.Y.Z`, `X.Y.Z`, and the 7-character commit SHA |
| Helm chart | `ghcr.io/confidential-dot-ai/charts/c8s-cloud`, version `X.Y.Z`, carrying the release's component image digests, packaged byte-reproducibly from the release commit |
| Guest images | `ghcr.io/confidential-dot-ai/guests/worker:vX.Y.Z-{tdx,sev-snp}[-kubevirt]` and `ghcr.io/confidential-dot-ai/guests/trust-authority:vX.Y.Z[-kubevirt]` |
| GitHub release | `release-statement.json`, `release-statement.sigstore.json`, `guest-statement.json`, `guest-statement.sigstore.json`, the guest measurement manifests `ta-manifest.json`, `worker-tdx-manifest.json`, and `worker-sev-snp-manifest.json`, the CLI as `c8s-linux-amd64` and `c8s-darwin-arm64`, and the allowlist seed and component set of each CPU TEE as `allowlist-seed-{tdx,sev-snp}.json` and `component-set-{tdx,sev-snp}.json` |

A release also moves the `X.Y` image alias when it is the newest patch of that
series, and `latest` when it is the newest stable release across all series. It
adds no moving guest-image alias: it only creates the exact tags above, where
the TA tags name no TEE because one TA image serves both. The floating
`guests/worker:{tdx,sev-snp}[-kubevirt]` and
`guests/trust-authority:main[-kubevirt]` tags track `main` builds, so pin the
exact release whose measurement you accept.

A release without `trust-authority` tags carries the same two images as `ta`
and `guests/ta`. The floating tags of those two names stay at the last such
release.

Every component image is rebuilt from the release commit under a commit-scoped
staging tag and promoted by digest; an exact release tag that already exists
must resolve to that same digest. The chart's `values.yaml` names each
component by the digest its image build pushed. The CLI ships inside the
`c8s-operator` image and as a GitHub release asset for each platform above. The
two are separate builds of the release commit: the statement lists the
SHA-256 of the release assets only, and only they are reproducible. A
released binary prints its tag with `c8s --version`. The release workflow
stamps that tag; a plain `go build` of the same commit prints `dev`. A released
`c8s install` reads the image digests from the chart of its own version; any
other build needs `--chart`. An allowlist seed holds the component entries the
TA serves for a cluster of workers booted from this release's worker image,
the input of `c8s ta config new --allowlist-seed`
([allowlist-and-capabilities.md](allowlist-and-capabilities.md#bootstrap)). A
component set holds the entries of this release's own components, the input of
`c8s allowlist components add`
([allowlist-and-capabilities.md](allowlist-and-capabilities.md#component-sets)).
The release's CLI renders both from the release's image digests with the
kubelet and Helm versions of the worker image build.

## Verify a release

Each release from `v0.36.0` on has a GitHub release carrying
`release-statement.json`:

```json
{
  "allowlistSeeds": {
    "sev-snp": {
      "asset": "allowlist-seed-sev-snp.json",
      "sha256": "<HEX>"
    },
    "tdx": {
      "asset": "allowlist-seed-tdx.json",
      "sha256": "<HEX>"
    }
  },
  "chart": "ghcr.io/confidential-dot-ai/charts/c8s-cloud@sha256:<DIGEST>",
  "cli": {
    "darwin-arm64": {
      "asset": "c8s-darwin-arm64",
      "sha256": "<HEX>"
    },
    "linux-amd64": {
      "asset": "c8s-linux-amd64",
      "sha256": "<HEX>"
    }
  },
  "commit": "<SHA>",
  "componentSets": {
    "sev-snp": {
      "asset": "component-set-sev-snp.json",
      "sha256": "<HEX>"
    },
    "tdx": {
      "asset": "component-set-tdx.json",
      "sha256": "<HEX>"
    }
  },
  "images": {
    "ghcr.io/confidential-dot-ai/<NAME>": "sha256:<DIGEST>"
  },
  "repository": "confidential-dot-ai/confidential-kubernetes",
  "tag": "vX.Y.Z"
}
```

The published file is compact, key-sorted JSON (`jq -cnS`) and the signature
covers its bytes, so the formatting above carries no meaning.

`chart` names the published chart by its manifest digest, which a Flux
`OCIRepository` can pin. `cli` names each CLI asset and its SHA-256, keyed by
`<os>-<arch>`; `allowlistSeeds` and `componentSets` name each allowlist seed
and component set asset and its SHA-256, keyed by CPU TEE, `tdx` or `sev-snp`.
`images` names every component image of the release by repository and manifest
digest, including `trust-authority-kata`, which the chart does not deploy.
A statement without `cli`, `allowlistSeeds`, `componentSets` or `images`
belongs to a release older than that field; published statements do not
change, so build that CLI from source, render that seed and set as
[allowlist-and-capabilities.md](allowlist-and-capabilities.md#bootstrap)
describes, and read the digests of the images the chart deploys from the chart.

and `release-statement.sigstore.json`, a Sigstore bundle over those bytes,
signed keyless through GitHub Actions OIDC, so there is no release key. A
statement or bundle that is present but does not verify is a failure, not an
unsigned tag.

The checks below need an authenticated `gh`, cosign 3 or later (CI signs and
verifies with 3.1.3), and `jq`. Run them in one shell and directory, starting
with the tag:

```sh
TAG=<RELEASE_TAG>
```

`<RELEASE_TAG>` is the tag to check, for example `v0.75.1`. Releases are
signed from `main`:

```sh
BRANCH=main
```

Download the statement and its bundle, then verify the signature:

```sh
gh release download "$TAG" \
  --repo confidential-dot-ai/confidential-kubernetes \
  --pattern release-statement.json \
  --pattern release-statement.sigstore.json
cosign verify-blob \
  --bundle release-statement.sigstore.json \
  --certificate-identity https://github.com/confidential-dot-ai/confidential-kubernetes/.github/workflows/semver-tag.yml@refs/heads/$BRANCH \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  release-statement.json
```

```text
Verified OK
```

A download failure means the tag has no release. cosign compares the
identity exactly. Releases published while the repository was named
`confidential-dot-ai/C8s` were signed under that name: download them with the
commands as written, and put `confidential-dot-ai/C8s` in the
`--certificate-identity` and in the `.repository` check below.

The signature proves only that the statement came from `semver-tag.yml` on
that branch. Check its fields against the tag, parsing them rather than
comparing file bytes:

```sh
COMMIT=$(gh api "repos/confidential-dot-ai/confidential-kubernetes/commits/$TAG" --jq .sha)
jq -e \
  --arg tag "$TAG" \
  --arg commit "$COMMIT" \
  '.repository == "confidential-dot-ai/confidential-kubernetes" and .tag == $tag and .commit == $commit' \
  release-statement.json
```

```text
true
```

### Verify a CLI binary

After the two checks above, download the binary for your platform and compare
it with the digest the statement lists. `PLATFORM` is `linux-amd64` or
`darwin-arm64`; on macOS use `shasum -a 256 -c -` in place of `sha256sum -c -`:

```sh
PLATFORM=linux-amd64
gh release download "$TAG" \
  --repo confidential-dot-ai/confidential-kubernetes \
  --pattern "c8s-$PLATFORM"
jq -r --arg p "$PLATFORM" '.cli[$p] | "\(.sha256)  \(.asset)"' release-statement.json \
  | sha256sum -c -
chmod +x "c8s-$PLATFORM"
```

```text
c8s-linux-amd64: OK
```

A platform the statement does not list fails this check.

The build is reproducible for a given toolchain, so you can also rebuild a
binary and compare it. A release builds the CLI with the newest Go patch its
runner has, and the binary records that toolchain. In a checkout of the
release commit, with Go and network access to download that toolchain:

```sh
GO_VERSION=$(go version "c8s-$PLATFORM" | awk '{ print $NF }')
.github/scripts/release-cli.sh "$TAG" "$GO_VERSION" rebuilt "$PLATFORM"
cmp "rebuilt/c8s-$PLATFORM" "c8s-$PLATFORM"
```

`cmp` prints nothing when the files are equal.
[`release-cli.sh`](../.github/scripts/release-cli.sh) fixes every build input,
so the same commit, tag, toolchain and platform give the same bytes on any host.

### Verify a component image

After the two release checks above, compare the digest the registry serves for
the release tag with the one the statement lists, and deploy the image by that
digest. With `crane`:

```sh
IMAGE=ghcr.io/confidential-dot-ai/trust-authority-kata
WANT=$(jq -er --arg i "$IMAGE" '.images[$i]' release-statement.json) &&
  test "$(crane digest "$IMAGE:$TAG")" = "$WANT" && echo OK
```

```text
OK
```

An image the statement does not list fails this check.

### Verify an allowlist seed and component set

After the two release checks above, download the seed and the component set for
the CPU TEE of your worker image and compare them with the digests the
statement lists. `PLATFORM` is `tdx` or `sev-snp`:

```sh
PLATFORM=tdx
gh release download "$TAG" \
  --repo confidential-dot-ai/confidential-kubernetes \
  --pattern "allowlist-seed-$PLATFORM.json" \
  --pattern "component-set-$PLATFORM.json"
jq -r --arg p "$PLATFORM" '.allowlistSeeds[$p], .componentSets[$p] | "\(.sha256)  \(.asset)"' release-statement.json \
  | sha256sum -c -
```

```text
allowlist-seed-tdx.json: OK
component-set-tdx.json: OK
```

A platform the statement does not list fails this check.

Both are a render of the release commit, so you can also render them again and
compare. In a checkout of the release commit, with the verified
`c8s-linux-amd64`, `crane`, and Helm at the version
[`mkosi.sync`](../images/node-guest/worker/mkosi.sync) pins as `HELM_VERSION`
first on `PATH`:

```sh
OPERATOR=$(crane digest "ghcr.io/confidential-dot-ai/c8s-operator:$TAG")
MESH=$(crane digest "ghcr.io/confidential-dot-ai/armtls-mesh:$TAG")
VOLUMED=$(crane digest "ghcr.io/confidential-dot-ai/volumed:$TAG")
.github/scripts/release-seeds.sh ./c8s-linux-amd64 rendered "$OPERATOR" "$MESH" "$VOLUMED" "$PLATFORM"
cmp "rendered/allowlist-seed-$PLATFORM.json" "allowlist-seed-$PLATFORM.json"
cmp "rendered/component-set-$PLATFORM.json" "component-set-$PLATFORM.json"
```

[`release-seeds.sh`](../.github/scripts/release-seeds.sh) renders with the
kubelet version `mkosi.sync` pins, so the same commit, CLI, digests and Helm
give the same bytes on any host.

### Verify the guest images

`guest-statement.json` names the guest images the release build pushed, by
manifest digest:

```json
{
  "commit": "<SHA>",
  "guests": {
    "ta": {
      "diskRaw": "sha256:<DIGEST>",
      "kubevirt": "ghcr.io/confidential-dot-ai/guests/trust-authority@sha256:<DIGEST>",
      "manifestJson": "sha256:<DIGEST>",
      "raw": "ghcr.io/confidential-dot-ai/guests/trust-authority@sha256:<DIGEST>"
    },
    "worker": {
      "sev-snp": {
        "diskRaw": "sha256:<DIGEST>",
        "kubevirt": "ghcr.io/confidential-dot-ai/guests/worker@sha256:<DIGEST>",
        "manifestJson": "sha256:<DIGEST>",
        "raw": "ghcr.io/confidential-dot-ai/guests/worker@sha256:<DIGEST>"
      },
      "tdx": {
        "diskRaw": "sha256:<DIGEST>",
        "kubevirt": "ghcr.io/confidential-dot-ai/guests/worker@sha256:<DIGEST>",
        "manifestJson": "sha256:<DIGEST>",
        "raw": "ghcr.io/confidential-dot-ai/guests/worker@sha256:<DIGEST>"
      }
    }
  },
  "repository": "confidential-dot-ai/confidential-kubernetes",
  "tag": "vX.Y.Z"
}
```

`raw` is the oras artifact, `kubevirt` the KubeVirt image of the same build,
and `manifestJson` and `diskRaw` the digests of the artifact's `manifest.json`
and `disk.raw` layers. The file is compact, key-sorted JSON, and
`guest-statement.sigstore.json` is a Sigstore bundle over its bytes, signed
keyless by `c8s-image-publish.yml` on `main`. That workflow publishes it only
when the release statement verifies as signed by `semver-tag.yml` on `main` and names the
same commit, and each guest-image alias names the listed digest.

After the two release checks above, verify it and its fields:

```sh
gh release download "$TAG" \
  --repo confidential-dot-ai/confidential-kubernetes \
  --pattern guest-statement.json \
  --pattern guest-statement.sigstore.json
cosign verify-blob \
  --bundle guest-statement.sigstore.json \
  --certificate-identity https://github.com/confidential-dot-ai/confidential-kubernetes/.github/workflows/c8s-image-publish.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  guest-statement.json
jq -e \
  --arg tag "$TAG" \
  --arg commit "$COMMIT" \
  '.repository == "confidential-dot-ai/confidential-kubernetes" and .tag == $tag and .commit == $commit' \
  guest-statement.json
```

```text
Verified OK
true
```

The release also carries the `manifest.json` measurement manifests of each raw
guest artifact as `ta-manifest.json`, `worker-tdx-manifest.json`, and
`worker-sev-snp-manifest.json`. Download them and verify each against the
`manifestJson` digest in the signed `guest-statement.json`:

```sh
gh release download "$TAG" \
  --repo confidential-dot-ai/confidential-kubernetes \
  --pattern ta-manifest.json \
  --pattern worker-tdx-manifest.json \
  --pattern worker-sev-snp-manifest.json
jq -r '
  [
    [(.guests.ta.manifestJson | ltrimstr("sha256:")), "ta-manifest.json"],
    [(.guests.worker.tdx.manifestJson | ltrimstr("sha256:")), "worker-tdx-manifest.json"],
    [(.guests.worker["sev-snp"].manifestJson | ltrimstr("sha256:")), "worker-sev-snp-manifest.json"]
  ][] | "\(.[0])  \(.[1])"
' guest-statement.json | sha256sum -c -
```

```text
ta-manifest.json: OK
worker-tdx-manifest.json: OK
worker-sev-snp-manifest.json: OK
```

Pull guests by the listed digest, never by tag. A release without
`guest-statement.json` has no signed guest images. Releases published before
the guest measurement manifest assets were added carry only
`guest-statement.json` and its bundle; for those releases, pull each
`manifest.json` blob directly by digest with `oras blob fetch` (see "Derive
the pins yourself" in `docs/verify.md`).

## Beta releases

No new beta is released, and the `beta` branch is retired. The
`vX.Y.Z-beta.N` prereleases up to `v0.92.0-beta.2` were cut from that branch
and signed under its identity,
so a verifier pinning the `main` identity does not accept one: verify it as
above with `BRANCH=beta` in place of `BRANCH=main`.

A beta's guest statement is signed under the same `c8s-image-publish.yml` on
`main` identity as any other, and its `.tag` names the beta. Accept it only
with a release statement that verifies under the `beta` identity for the same
tag and commit.

## Repository setup

A release needs:

- An Actions environment named `release`, limited to selected branches and
  tags, allowing only `main`, with administrator bypass disabled and no
  required reviewer (the merged release pull request is the approval). It
  holds no credential; it gates the publishing jobs.
- An Actions policy permitting the workflow's `contents: write`,
  `packages: write`, and `id-token: write` permissions.
- A `v*` tag ruleset, if any, that lets GitHub Actions create tags while
  rejecting updates and deletions. Release tags are annotated but unsigned, so
  a ruleset requiring signed `v*` tags rejects the workflow.
- No `beta` branch, and no `beta` among the branches the `release` environment
  allows. While both remain, a push to `beta` publishes a beta from that
  branch's own copy of the workflows.
- A branch ruleset that blocks creating `beta`. Earlier betas are verified
  against the identity of `semver-tag.yml` on that branch, so whoever can
  create the branch can sign under it.
- The pin-watch GitHub App, as `PIN_WATCH_APP_CLIENT_ID` and
  `PIN_WATCH_APP_PRIVATE_KEY`, able to write contents and pull requests. The
  **prepare release** workflow opens the release pull request with its token.

## Recovery

Creating `refs/tags/vX.Y.Z` reserves the version before any registry write.
Registry publication is not a transaction, so a failure after that can leave a
release incomplete. Re-run the failed **Docker** workflow to repair component
and chart publication, the CLI assets, the allowlist seeds and the signed
statement. A push rebuilds all images when the preceding Docker runs are
missing, busy, unsuccessful, unreadable or include **any** manual dispatch.
Even a successful dispatch can move the short tag off a staged release.
**Retag unchanged** waits up to two hours for late runs and promotion.
A late failure or dispatch blocks copying. For these or a persistent staged
digest mismatch, repair promotion or dispatch **Docker** at the new HEAD.
Guest builds compare baked component digests at both commits and rebuild
affected guests on changes or read failures. Release calculation waits up to
four hours for older pushes. Queue time is unbounded.

For each missing destination, **Retag unchanged** checks the source and any
staged digest before the first copy. It neither validates nor replaces existing
destinations. A failed destination recheck or copy fails the job after the
other copies have been tried.

Pause merges and pushes to `main` for repair. Include the release commit and
every later commit with a provisional short tag, even on successful runs or
pushes that landed during repair. Repair promotion first if possible. Dispatch
**Docker** for each still-affected commit oldest first using a branch or tag
at that commit and its full `expected_sha`. Let each finish before the next.
Check `oras resolve "$image:$short_sha"` for every affected image against the
repaired `release-<full-sha>` digest or the digest built by that dispatch.
Re-run a failed retag only after repairing the source and verifying it against
the promoted build, or after a dispatch filled all destinations. Verify the
tags again before resuming pushes.

A release re-run
rebuilds the CLI with the toolchain of the published binary and requires each
published binary and seed and the published statement to equal what it built;
it uploads only what is missing. If an interrupted first run left a draft
release, a re-run cannot read its binaries and builds with the current Go
patch: when that differs, the re-run fails on the binary comparison, so delete
the draft release and re-run. Neither workflow moves a Git tag,
overwrites an exact image tag whose digest differs, or rolls `X.Y` or `latest`
backward.

To repair guest-image aliases, the guest statement, and the guest measurement
manifests, re-run the failed jobs
of the **c8s-image** run within 30 days, while the digests its build legs
recorded are kept. Missing aliases and missing guest manifest assets are
created from those digests and matching
ones verified. A new **c8s-image** run, from a full re-run or a Docker re-run,
builds images whose digests differ, so it refuses. A `guest-statement.json`
without its bundle, or the reverse, stops the job until a maintainer deletes
it; any existing guest manifest asset whose bytes differ also stops the job. Anyone who can push a guest-image alias or upload a release asset first can
block a release this way, but cannot make it sign other images. A re-run
keeps the workflow's commit, so a failure that needs a change to the script or
the workflow leaves that release without a guest statement: the next release
carries the fix.

A release pull request that merged without publishing leaves its section in
the changelog and no `vX.Y.Z` tag. Later pushes warn about it and release
nothing: re-run the **Docker** run of the push that added the section, which
`gh run list --workflow docker.yml --commit <SHA>` lists for the merge commit
of the release pull request. When that run cannot succeed without a change to
the repository, or GitHub no longer offers to re-run it, merge a pull
request that moves the section's entries back under `[Unreleased]`, removes
its heading and its link, and points the `[Unreleased]` link back at the
newest published tag. For an unpublished `0.141.0` after `v0.140.0`, the
changelog then reads:

```markdown
## [Unreleased]

### Fixed
- The entry that was under 0.141.0.

## [0.140.0] - <DATE>

[Unreleased]: https://github.com/confidential-dot-ai/confidential-kubernetes/compare/v0.140.0...HEAD
[0.140.0]: https://github.com/confidential-dot-ai/confidential-kubernetes/compare/v0.139.4...v0.140.0
```

Then merge the fix and prepare the release again. Until the section is gone
the **prepare release** workflow refuses any version.

Never move, delete, or reuse a published release tag. Fix a bad release with a
new change and cut the next version to carry the fix.
