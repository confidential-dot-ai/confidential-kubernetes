# Changelog

Notable changes to C8s are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow the
rules in [docs/releases.md](docs/releases.md#version-rules).

Releases older than the oldest section below have no entry here: read their
changes from the commit history between their tags.

## [Unreleased]

### Changed
- **Breaking:** `c8s allowlist` and `c8s routes` reach a `--url` that serves no
  router discovery document only with `--image-policy-file` naming one Trust
  Authority's pin, which binds its launch file. Before, a launch digest from
  `--measurements` or `--measurements-file`, an image-only policy, or an
  `init_data` pin that leaves RTMR[3] unread also connected there, and
  accepted any Trust Authority VM of that build whatever configuration it ran.
  A router front door, which is verified through discovery, is unaffected.

### Removed
- **Breaking:** `pkg/allowlist` removes the unused `Workload.HostIndependent`
  method, which does not have a direct replacement. Use `PinnedForGrant` for
  secrets grants, `PinnedForEgress` for declared egress, or `ArgvPinned` and
  `MountsPinned` for the individual argv and mount checks.
- **Breaking:** `nri-image-policy` removes the unused `policy.label_rules`
  configuration key and rule engine, and daemon startup now rejects unknown
  YAML keys (including `policy.label_rules`). Regenerate node configs with the
  matching chart or worker image, or delete `policy.label_rules` from manually
  managed configurations before upgrading.

### Fixed
- The Trust Authority KMS client now applies the shared 5-minute `NotBefore`
  clock-skew allowance when validating the pinned KMS TLS certificate, while
  continuing to reject expired certificates immediately.
- A Trust Authority replica refuses a genesis, a handoff, and a chain from the
  store or a peer in which the operator keys name a measured Pod launch key.
  Before, it refused only an `operator-keys` entry submitted to it.
  [docs/ta-ha.md](docs/ta-ha.md#failures) describes what a replica does then.

## [0.140.0] - 2026-12-12

### Changed
- A `feat` or `fix` merge to `main` no longer releases a version. A maintainer
  cuts each release by merging the pull request the prepare release workflow
  opens, as
  [docs/releases.md](docs/releases.md#cut-a-release) describes. Release
  artifacts, tags and signer identity are unchanged.

### Removed
- The beta release channel. No `vX.Y.Z-beta.N` prerelease is published any
  more, and the `beta` branch is retired. Published betas stay verifiable as
  [docs/releases.md](docs/releases.md#beta-releases) describes.

[Unreleased]: https://github.com/confidential-dot-ai/confidential-kubernetes/compare/v0.140.0...HEAD
[0.140.0]: https://github.com/confidential-dot-ai/confidential-kubernetes/compare/v0.139.5...v0.140.0
