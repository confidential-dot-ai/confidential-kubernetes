# Changelog

Notable changes to C8s are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow the
rules in [docs/releases.md](docs/releases.md#version-rules).

Releases older than the oldest section below have no entry here: read their
changes from the commit history between their tags.

## [Unreleased]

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
