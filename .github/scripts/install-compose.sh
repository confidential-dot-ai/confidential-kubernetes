#!/usr/bin/env bash
# install-compose.sh: install the Docker Compose plugin where a runner's
# docker client loads plugins from, for a runner whose image has none. The
# release binary is pinned here by version and sha256.
set -euo pipefail
version=v5.8.1
sha256=cf2713394ca63900da5d00e0be12045634cea93a504e1ab2f2ae24eed7f2d359
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
"$(dirname "$0")/fetch-release.sh" docker/compose "$version" docker-compose-linux-x86_64 "$tmp"
echo "$sha256  $tmp" | sha256sum -c -
sudo install -D "$tmp" /usr/local/lib/docker/cli-plugins/docker-compose
docker compose version
