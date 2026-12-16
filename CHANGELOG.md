# Changelog

Notable changes to C8s are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow the
rules in [docs/releases.md](docs/releases.md#version-rules).

Releases older than the oldest section below have no entry here: read their
changes from the commit history between their tags.

## [Unreleased]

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
- A Trust Authority replica whose last store read failed, or that has no store
  credential yet, says so under `serving` in `c8s ta ha status`. Before,
  `serving` was empty while the replica refused issuance, policy reads and
  writes, so a node could confirm a head with it, `c8s ta ha verify-policy`
  could pass, and a write through `--endpoints` could pick it over a replica
  that serves. A request its client abandons no longer counts as a store
  fault. [docs/ta-ha.md](docs/ta-ha.md#failures) describes what a store fault
  does.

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
