#!/usr/bin/env bash
# queue-passed.sh against a fake gh: only a successful merge_group run of the
# same workflow vouches for a tree, and a failed lookup runs the jobs.

set -euo pipefail

test_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
script="$test_dir/../queue-passed.sh"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

tests=0
pass() { tests=$((tests + 1)); }
fail() {
  echo "FAIL: $*" >&2
  exit 1
}

T=1111111111111111111111111111111111111111
B=2222222222222222222222222222222222222222
OTHER=3333333333333333333333333333333333333333

# Artifacts by name list the runs that uploaded them; runs give event, path,
# conclusion, branch and commit; commits give their tree.
mkdir -p "$work/bin"
cat >"$work/bin/gh" <<EOF_GH
#!/usr/bin/env bash
[[ \$1 == api ]] || exit 64
url=\$2
shift 2
jq_filter=
[[ \${1:-} == --jq ]] && jq_filter=\$2
artifacts() { printf '{"artifacts":[%s]}' "\$1"; }
entry() { printf '{"expired":%s,"workflow_run":{"id":%s}}' "\$1" "\$2"; }
run() { printf '{"event":"%s","path":"%s","conclusion":"%s","head_branch":"%s","head_sha":"%s"}' "\$@"; }
q=gh-readonly-queue/main/pr-1-abc
case "\$url" in
  *artifacts\?name=queue-$T-$B\&*) body=\$(artifacts "\$(entry false 1)") ;;
  *artifacts\?name=pr-$T-$B\&*) body=\$(artifacts "\$(entry false 2)") ;;
  *artifacts\?name=other-$T-$B\&*) body=\$(artifacts "\$(entry false 3)") ;;
  *artifacts\?name=failed-$T-$B\&*) body=\$(artifacts "\$(entry false 4)") ;;
  *artifacts\?name=branch-$T-$B\&*) body=\$(artifacts "\$(entry false 5)") ;;
  *artifacts\?name=wrongtree-$T-$B\&*) body=\$(artifacts "\$(entry false 6)") ;;
  *artifacts\?name=expired-$T-$B\&*) body=\$(artifacts "\$(entry true 1)") ;;
  *artifacts\?name=mixed-$T-$B\&*) body=\$(artifacts "\$(entry false 2),\$(entry false 1)") ;;
  *artifacts\?name=none-$T-$B\&*) body=\$(artifacts "") ;;
  *artifacts\?name=down-$T-$B\&*) echo "HTTP 502" >&2; exit 1 ;;
  */runs/1) body=\$(run merge_group .github/workflows/ci.yml success \$q aaaa000000000000000000000000000000000000) ;;
  */runs/2) body=\$(run pull_request .github/workflows/ci.yml success \$q aaaa000000000000000000000000000000000000) ;;
  */runs/3) body=\$(run merge_group .github/workflows/docker.yml success \$q aaaa000000000000000000000000000000000000) ;;
  */runs/4) body=\$(run merge_group .github/workflows/ci.yml failure \$q aaaa000000000000000000000000000000000000) ;;
  */runs/5) body=\$(run merge_group .github/workflows/ci.yml success main aaaa000000000000000000000000000000000000) ;;
  */runs/6) body=\$(run merge_group .github/workflows/ci.yml success \$q bbbb000000000000000000000000000000000000) ;;
  */git/commits/aaaa000000000000000000000000000000000000) body='{"tree":{"sha":"$T"}}' ;;
  */git/commits/bbbb000000000000000000000000000000000000) body='{"tree":{"sha":"$OTHER"}}' ;;
  *) exit 65 ;;
esac
if [[ -n \$jq_filter ]]; then jq -r "\$jq_filter" <<<"\$body"; else echo "\$body"; fi
EOF_GH
chmod +x "$work/bin/gh"
export PATH="$work/bin:$PATH"

check() {
  local prefix=$1 want=$2 got
  got=$(bash "$script" acme/widget .github/workflows/ci.yml "$prefix" "$T" "$B" 2>"$work/stderr")
  [[ $got == "$want" ]] || fail "$prefix: want $want, got $got"
  pass
}

check queue true
check pr false
check other false
check failed false
check branch false
check wrongtree false
check expired false
check mixed true
check none false
check down false
grep -q 'running the jobs' "$work/stderr" || fail "a failed lookup was not reported"
pass

if bash "$script" acme/widget .github/workflows/ci.yml queue "$T" 2>/dev/null; then fail "a missing base tree was accepted"; fi
pass
if bash "$script" acme/widget .github/workflows/ci.yml queue "$T" 'x;y' 2>/dev/null; then fail "a malformed tree was accepted"; fi
pass
if bash "$script" acme/widget .github/workflows/ci.yml 'a&b' "$T" "$B" 2>/dev/null; then fail "a malformed prefix was accepted"; fi
pass

echo "queue-passed: $tests tests passed"
