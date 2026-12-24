#!/usr/bin/env bash
# install-cluster-tools.sh: install what the cluster integration harness
# needs and a runner's image lacks: kubectl, at the kind node's version and
# pinned here by sha256, and PyYAML from the distribution.
set -euo pipefail
version=v1.34.11
sha256=8efbb9435132a190920eb65a47a8c1ecf755ad85ab57a600c9bedbab460bb7a8
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
curl -fsSL --connect-timeout 20 --max-time 300 --retry 3 --retry-all-errors -o "$tmp" "https://dl.k8s.io/release/$version/bin/linux/amd64/kubectl"
echo "$sha256  $tmp" | sha256sum -c -
sudo install "$tmp" /usr/local/bin/kubectl
kubectl version --client
sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends python3-yaml
python3 -c 'import yaml'
