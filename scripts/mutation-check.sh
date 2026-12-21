#!/usr/bin/env bash
# mutation-check.sh - advisory diff-based mutation testing (gremlins).
#
# Usage:
#   scripts/mutation-check.sh run <base-ref> [out]   mutate code changed vs base-ref,
#                                                    write <out>.json and <out>.log
#   scripts/mutation-check.sh full [out]             mutate every covered mutant (slow)
#   scripts/mutation-check.sh summary [out] [root]   print markdown summary from <out>.json,
#                                                    reading mutated lines from under <root>
#   scripts/mutation-check.sh selftest               check summary and exclude-files parsing against fixtures
#   scripts/mutation-check.sh ci <base-ref>          run + summary >> GITHUB_STEP_SUMMARY,
#                                                    always exit 0 (advisory)
#
# gremlins is pinned as a tool dependency in go.mod. Static policy (excluded
# files) lives in .gremlins.yaml; only tests of the mutated package run per
# mutant, and diff-based runs scope the initial coverage pass to changed
# root-module packages rather than running the full suite.
set -euo pipefail
shopt -s inherit_errexit 2>/dev/null || true

cmd="${1:-}"

# Read unleash.exclude-files regexes from .gremlins.yaml so package scoping
# skips packages whose changed files are all excluded, without duplicating
# policy. On parse uncertainty, omit the pattern (fail open to running tests).
gremlins_exclude_patterns() {
  local cfg="${1:-.gremlins.yaml}"
  [[ -f "$cfg" ]] || return 0
  awk '
    /^[[:space:]]*exclude-files:[[:space:]]*$/ { in_list=1; next }
    in_list {
      if ($0 ~ /^[[:space:]]*#/ || $0 ~ /^[[:space:]]*$/) next
      if ($0 ~ /^[[:space:]]*-[[:space:]]+/) {
        sub(/^[[:space:]]*-[[:space:]]+/, "")
        sub(/[[:space:]]+$/, "")
        print
        next
      }
      in_list=0
    }
  ' "$cfg" | while IFS= read -r raw; do
    if [[ "$raw" == \"* ]]; then
      # Extract the leading JSON double-quoted string, ignoring any trailing YAML comment.
      jq -R -r 'capture("^\"(?<s>(?:\\\\.|[^\"\\\\])*)\"(?:[[:space:]]*(?:#.*)?)?$") | "\"\(.s)\"" | fromjson' <<<"$raw" 2>/dev/null || true
    elif [[ "$raw" == \'* ]]; then
      if [[ "$raw" =~ ^\'([^\']*)\'([[:space:]]*(#.*)?)?$ ]]; then
        printf '%s\n' "${BASH_REMATCH[1]}"
      fi
    else
      raw="${raw%%[[:space:]]#*}"
      raw="${raw%"${raw##*[![:space:]]}"}"
      [[ -n "$raw" ]] && printf '%s\n' "$raw"
    fi
  done
}

# Print unique root-module package paths (./dir or .) containing at least one
# non-test, non-excluded Go file modified relative to merge-base(base, HEAD).
changed_packages() {
  local base="$1"
  git merge-base "$base" HEAD >/dev/null || return 1
  local -a excludes=()
  local pat
  while IFS= read -r pat; do
    [[ -n "$pat" ]] && excludes+=("$pat")
  done < <(gremlins_exclude_patterns)

  local diff_file
  diff_file="$(mktemp)"
  if ! git diff --merge-base "$base" --name-only -z --diff-filter=ACMR -- '*.go' >"$diff_file"; then
    rm -f "$diff_file"
    return 1
  fi

  local -a changed_files=()
  local file
  while IFS= read -r -d '' file; do
    [[ "$file" == *_test.go ]] && continue
    [[ -f "$file" ]] || continue
    local excluded=0
    for pat in "${excludes[@]}"; do
      if grep -Eq -- "$pat" <<<"$file" 2>/dev/null; then
        excluded=1
        break
      fi
    done
    [[ "$excluded" -eq 1 ]] && continue
    changed_files+=("$file")
  done <"$diff_file"
  rm -f "$diff_file"

  [[ "${#changed_files[@]}" -gt 0 ]] || return 0

  local root go_dirs
  root="$(pwd -P)"
  go_dirs="$(go list -f '{{.Dir}}' ./...)" || return 1
  declare -A valid_dirs=()
  local pkg_dir rel
  while IFS= read -r pkg_dir; do
    [[ -n "$pkg_dir" ]] || continue
    if [[ "$pkg_dir" == "$root" ]]; then
      valid_dirs["."]=1
    elif [[ "$pkg_dir" == "$root/"* ]]; then
      rel="${pkg_dir#"$root/"}"
      valid_dirs["./$rel"]=1
    fi
  done <<< "$go_dirs"

  declare -A seen=()
  local dir
  for file in "${changed_files[@]}"; do
    dir="$(dirname "$file")"
    [[ "$dir" == "." ]] || dir="./$dir"
    if [[ -n "${valid_dirs[$dir]:-}" && -z "${seen[$dir]:-}" ]]; then
      seen["$dir"]=1
      printf '%s\n' "$dir"
    fi
  done | sort
}

write_empty_report() { # $1=out-prefix $2=reason
  local out="$1" reason="$2" module
  module="$(GOWORK=off go list -m 2>/dev/null || echo "")"
  jq -n --arg mod "$module" '{
    go_module: $mod,
    files: [],
    test_efficacy: 0,
    mutations_coverage: 0,
    mutants_total: 0,
    mutants_killed: 0,
    mutants_lived: 0,
    mutants_not_viable: 0,
    mutants_not_covered: 0
  }' > "${out}.json"
  printf '%s\n' "$reason" | tee "${out}.log"
}

run_mutation() { # $1=base-ref ("" mutates everything) $2=out-prefix
  local base="$1" out="$2"
  if [[ -z "$base" ]]; then
    # A mutant's tests may run as long as the whole-suite coverage pass took.
    go tool gremlins unleash --timeout-coefficient 1 \
      --output "${out}.json" --output-statuses lc 2>&1 | tee "${out}.log"
    return
  fi

  local pkg_list
  if ! pkg_list="$(changed_packages "$base")"; then
    return 1
  fi
  local -a pkgs=()
  local pkg
  while IFS= read -r pkg; do
    [[ -n "$pkg" ]] && pkgs+=("$pkg")
  done <<< "$pkg_list"

  if [[ "${#pkgs[@]}" -eq 0 ]]; then
    write_empty_report "$out" "No mutable Go packages changed vs $base; skipping gremlins."
    return 0
  fi

  # gremlins v0.6.0's `--diff` matches repo-root-relative paths against files
  # walked under its positional `[path]`, so passing a subpackage path silently
  # skips every mutant. Run gremlins at the module root and scope only its
  # initial `go test ... -coverprofile ... ./...` pass via a temporary `go`
  # shim; per-mutant `go test <pkg>` calls pass through untouched. Pass
  # `-count=1` on the coverage pass so a cached test result never collapses
  # gremlins' baseline elapsed time (which sets the per-mutant timeout).
  local real_go status=0
  real_go="$(command -v go)"
  (
    shim_dir="$(mktemp -d)"
    trap 'rm -rf "$shim_dir"' EXIT
    printf '%s\0' "${pkgs[@]}" > "$shim_dir/pkgs.nul"
    cat > "$shim_dir/go" <<'SHIM'
#!/usr/bin/env bash
set -euo pipefail
shopt -s inherit_errexit 2>/dev/null || true
# Restore PATH before exec so child `go test` processes never hit this shim.
if [[ "${1:-}" == "test" && "${!#}" == "./..." ]]; then
  has_coverprofile=0
  for arg in "$@"; do
    if [[ "$arg" == "-coverprofile" || "$arg" == -coverprofile=* ]]; then
      has_coverprofile=1
      break
    fi
  done
  if [[ "$has_coverprofile" -eq 1 ]]; then
    args=("${@:1:$#-1}")
    pkgs=()
    while IFS= read -r -d '' p; do
      pkgs+=("$p")
    done < "$C8S_MUTATION_PKGS_FILE"
    PATH="$C8S_ORIG_PATH" exec "$C8S_REAL_GO" "${args[@]}" -count=1 "${pkgs[@]}"
  fi
fi
PATH="$C8S_ORIG_PATH" exec "$C8S_REAL_GO" "$@"
SHIM
    chmod +x "$shim_dir/go"

    # Resolve the cached tool binary directly because `go tool` prepends
    # GOROOT/bin to PATH, which would shadow our temporary `go` shim.
    gremlins_bin="$("$real_go" tool -n gremlins)"

    # Scoped coverage runs only the changed packages (often a few seconds), so
    # use a 5x multiplier to absorb parallel worker contention without false
    # timeouts while still cutting off infinite-loop mutants promptly.
    orig_path="$PATH"
    C8S_ORIG_PATH="$orig_path" \
      PATH="$shim_dir:$orig_path" \
      C8S_REAL_GO="$real_go" \
      C8S_MUTATION_PKGS_FILE="$shim_dir/pkgs.nul" \
      "$gremlins_bin" unleash --timeout-coefficient 5 --diff "$base" \
        --output "${out}.json" --output-statuses lc 2>&1 | tee "${out}.log"
  ) || status=$?
  return "$status"
}

summary() { # $1=out-prefix $2=source-root (default .)
  local json="$1.json" root="${2:-.}"
  command -v jq >/dev/null || { echo "jq required" >&2; exit 2; }
  echo "## Mutation testing (advisory)"
  echo
  if [[ ! -s "$json" ]]; then
    echo "No report produced (gremlins failed before mutation testing; see job log)."
    return 0
  fi
  if [[ "$(jq '.mutants_total // 0' "$json")" -eq 0 ]]; then
    echo "No mutants generated: the diff touched no mutable Go code."
    return 0
  fi
  jq -r '
    ([.files[]?.mutations[]? | select(.status == "TIMED OUT")] | length) as $timed_out |
    "- Test efficacy: \(.test_efficacy * 10 | round / 10)% (killed / (killed + lived))",
    "- Mutant coverage: \(.mutations_coverage * 10 | round / 10)%",
    "- Mutants: \(.mutants_total) total, \(.mutants_killed // 0) killed, \(.mutants_lived // 0) lived, \(.mutants_not_covered // 0) not covered, \(.mutants_not_viable // 0) not viable, \($timed_out) timed out"
  ' "$json"
  local lived
  lived="$(jq -r '.files[]? | .file_name as $f | .mutations[]?
    | select(.status == "LIVED") | [$f, .line, .column, .type] | @tsv' "$json")"
  [[ -n "$lived" ]] || return 0
  echo
  echo "### Lived mutants"
  echo
  echo "The tests of each line's own package still pass with the operator replaced as shown;"
  echo "tests in other packages were not run against it. Add a test that fails on it, or say"
  echo "in the PR why it stays."
  echo
  local file line col type
  while IFS=$'\t' read -r file line col type; do
    describe "$root" "$file" "$line" "$col" "$type"
  done <<< "$lived"
}

# The operator gremlins puts in place of $2 for mutant type $1; empty when $2
# is not an operator that type mutates. Copied from the mutators .gremlins.yaml
# leaves enabled, as gremlins v0.6.0 (the go.mod pin) defines them in
# internal/engine/mappings.go: check it against that file when the pin moves.
replacement() {
  case "$1 $2" in
  "CONDITIONALS_NEGATION ==") echo "!=" ;;
  "CONDITIONALS_NEGATION !=") echo "==" ;;
  "CONDITIONALS_NEGATION <") echo ">=" ;;
  "CONDITIONALS_NEGATION <=") echo ">" ;;
  "CONDITIONALS_NEGATION >") echo "<=" ;;
  "CONDITIONALS_NEGATION >=") echo "<" ;;
  "CONDITIONALS_BOUNDARY <") echo "<=" ;;
  "CONDITIONALS_BOUNDARY <=") echo "<" ;;
  "CONDITIONALS_BOUNDARY >") echo ">=" ;;
  "CONDITIONALS_BOUNDARY >=") echo ">" ;;
  "ARITHMETIC_BASE +") echo "-" ;;
  "ARITHMETIC_BASE -" | "INVERT_NEGATIVES -") echo "+" ;;
  "ARITHMETIC_BASE *") echo "/" ;;
  "ARITHMETIC_BASE /" | "ARITHMETIC_BASE %") echo "*" ;;
  "INCREMENT_DECREMENT ++") echo "--" ;;
  "INCREMENT_DECREMENT --") echo "++" ;;
  esac
}

# shellcheck disable=SC2016  # the markdown formats hold literal backticks
describe() { # $1=source-root $2=file $3=line $4=column $5=type; one markdown list item
  local text="" op="" new="" width root dir src
  # The report's path and position go into a file read, sed and arithmetic:
  # a readable file that is physically under the root and digits only, or the
  # mutant is listed bare. The x keeps a newline ending a directory's name,
  # which the substitution would strip.
  root="$(CDPATH="" cd -P -- "$1" 2>/dev/null && pwd -P && printf x)" || root=""
  src="$1/$2"
  dir="$(CDPATH="" cd -P -- "${src%/*}" 2>/dev/null && pwd -P && printf x)" || dir=""
  root="${root%$'\n'x}"
  dir="${dir%$'\n'x}"
  src="$dir/${2##*/}"
  if [[ "$3" =~ ^[1-9][0-9]*$ && "$4" =~ ^[1-9][0-9]*$ && -n "$root" && -n "$dir" && "$dir/" == "${root%/}/"* \
    && -f "$src" && ! -L "$src" && -r "$src" ]]; then
    text="$(sed -n "${3}p" "$src" 2>/dev/null)" || text=""
    # Go columns count bytes; try the two-byte operator before the one-byte one.
    for width in 2 1; do
      op="$(LC_ALL=C; printf '%s' "${text:$(($4 - 1)):width}")"
      new="$(replacement "$5" "$op")"
      [[ -n "$new" ]] && break
    done
  fi
  if [[ -z "$new" ]]; then
    printf -- '- `%s:%s:%s` %s\n' "$2" "$3" "$4" "$5"
    return 0
  fi
  # Drop the indent; of a long line keep the 160 characters around the operator.
  # The column counts bytes and the window characters, so count the prefix.
  local indent="${text%%[![:space:]]*}" before from
  before="$(LC_ALL=C; printf '%s' "${text:0:$(($4 - 1))}")"
  text="${text#"$indent"}"
  from=$((${#before} - ${#indent} - 80))
  if [[ "${#text}" -gt 160 ]]; then
    [[ "$from" -gt $((${#text} - 160)) ]] && from=$((${#text} - 160))
    [[ "$from" -lt 0 ]] && from=0
    local tail=""
    [[ $((from + 160)) -lt "${#text}" ]] && tail="..."
    text="${text:from:160}$tail"
    [[ "$from" -gt 0 ]] && text="...$text"
  fi
  # printf, not echo: a backslash in the source line stays as written.
  printf -- '- `%s:%s:%s`: `%s` replaced with `%s`\n\n  ```go\n  %s\n  ```\n' "$2" "$3" "$4" "$op" "$new" "$text"
}

# shellcheck disable=SC2016  # the expected markdown holds literal backticks
selftest() { # summary must handle lived/timed-out/zero/missing reports and package scoping
  local dir out long
  dir="$(mktemp -d)"
  # shellcheck disable=SC2064  # expand now: $dir is local and gone at EXIT
  trap "rm -rf '$dir'" EXIT
  # Gremlins-report-shaped fixtures, generated here so no report dumps are
  # committed to the repo.
  cat > "$dir/summary-sample.json" <<'JSON'
{
  "go_module": "github.com/confidential-dot-ai/confidential-kubernetes",
  "files": [
    {
      "file_name": "calc.go",
      "mutations": [
        {"type": "CONDITIONALS_NEGATION", "status": "LIVED", "line": 6, "column": 7},
        {"type": "ARITHMETIC_BASE", "status": "KILLED", "line": 3, "column": 35},
        {"type": "CONDITIONALS_BOUNDARY", "status": "LIVED", "line": 6, "column": 7},
        {"type": "ARITHMETIC_BASE", "status": "NOT COVERED", "line": 9, "column": 12},
        {"type": "INVERT_NEGATIVES", "status": "LIVED", "line": 1, "column": 1},
        {"type": "ARITHMETIC_BASE", "status": "TIMED OUT", "line": 3, "column": 35}
      ]
    }
  ],
  "test_efficacy": 25,
  "mutations_coverage": 80,
  "mutants_total": 6,
  "mutants_killed": 1,
  "mutants_lived": 3,
  "mutants_not_viable": 0,
  "mutants_not_covered": 1
}
JSON
  printf '%s\n' 'package calc' '' 'func add(a, b int) int { return a + b }' '' 'func positive(a int) bool {' \
    "$(printf '\tif a > 0 {')" "$(printf '\t\treturn true')" "$(printf '\t}')" "$(printf '\treturn a - 1 > 0')" '}' > "$dir/calc.go"
  mkdir "$dir/sub"
  ln -s .. "$dir/sub/link"
  ln -s ../calc.go "$dir/sub/link.go"
  # A sibling named as the root plus a newline, reached through a symlink.
  mkdir "$dir/sub"$'\n'
  command cp -f "$dir/calc.go" "$dir/sub"$'\n'/calc.go
  ln -s "../sub"$'\n' "$dir/sub/nl"
  cat > "$dir/summary-zero.json" <<'JSON'
{
  "go_module": "probe",
  "files": [],
  "test_efficacy": 0,
  "mutations_coverage": 0,
  "mutants_total": 0,
  "mutants_killed": 0,
  "mutants_lived": 0,
  "mutants_not_viable": 0,
  "mutants_not_covered": 0
}
JSON
  out="$(summary "$dir/summary-sample" "$dir")"
  echo "$out" | grep -q -- "- Test efficacy: 25%" || { echo "selftest: efficacy line wrong" >&2; return 1; }
  echo "$out" | grep -qF -- '- `calc.go:6:7`: `>` replaced with `<=`' || { echo "selftest: negation not described" >&2; return 1; }
  echo "$out" | grep -qF -- '- `calc.go:6:7`: `>` replaced with `>=`' || { echo "selftest: boundary not described" >&2; return 1; }
  echo "$out" | grep -qxF '  if a > 0 {' || { echo "selftest: mutated line not shown" >&2; return 1; }
  # A position that is not a number, or a path leaving the root (by name or by symlink), is not read;
  # a file in a package under the root is.
  [[ "$(describe "$dir" calc.go '6p;e true' 7 CONDITIONALS_NEGATION)" == '- `calc.go:6p;e true:7` CONDITIONALS_NEGATION' ]] \
    && [[ "$(describe "$dir" calc.go 6 unknown CONDITIONALS_NEGATION)" == '- `calc.go:6:unknown` CONDITIONALS_NEGATION' ]] \
    && [[ "$(describe "$dir/sub" ../calc.go 6 7 CONDITIONALS_NEGATION)" == '- `../calc.go:6:7` CONDITIONALS_NEGATION' ]] \
    && [[ "$(describe "$dir/sub" link/calc.go 6 7 CONDITIONALS_NEGATION)" == '- `link/calc.go:6:7` CONDITIONALS_NEGATION' ]] \
    && [[ "$(describe "$dir/sub" nl/calc.go 6 7 CONDITIONALS_NEGATION)" == '- `nl/calc.go:6:7` CONDITIONALS_NEGATION' ]] \
    && [[ "$(describe "$dir/sub" link.go 6 7 CONDITIONALS_NEGATION)" == '- `link.go:6:7` CONDITIONALS_NEGATION' ]] \
    || { echo "selftest: an unchecked path or position was used" >&2; return 1; }
  mkdir "$dir/pkg"
  command cp -f "$dir/calc.go" "$dir/pkg/calc.go"
  describe "$dir" pkg/calc.go 6 7 CONDITIONALS_NEGATION | grep -qF 'replaced with `<=`' \
    || { echo "selftest: a file under the root was refused" >&2; return 1; }
  # A position holding no operator of that type still gets a line.
  echo "$out" | grep -qF -- '- `calc.go:1:1` INVERT_NEGATIVES' || { echo "selftest: undescribed mutant dropped" >&2; return 1; }
  # NOT COVERED mutants were never run: counted, not listed. TIMED OUT mutants are counted.
  echo "$out" | grep -q "1 not covered" || { echo "selftest: not-covered count missing" >&2; return 1; }
  echo "$out" | grep -q "1 timed out" || { echo "selftest: timed-out count missing" >&2; return 1; }
  if echo "$out" | grep -q "calc.go:9"; then echo "selftest: not-covered mutant listed" >&2; return 1; fi
  # A long line shows the text around its operator, not its start.
  { printf '\tx := "%0200d"; if a > 0 {}\n' 0; } > "$dir/long.go"
  long="$(describe "$dir" long.go 1 216 CONDITIONALS_BOUNDARY)"
  echo "$long" | grep -qE '^  \.\.\.0+"; if a > 0 \{\}$' || { echo "selftest: long line not windowed on the operator" >&2; return 1; }
  out="$(summary "$dir/summary-zero")"
  echo "$out" | grep -q "No mutants generated" || { echo "selftest: zero-mutant path wrong" >&2; return 1; }
  out="$(summary "$dir/no-such-report")"
  echo "$out" | grep -q "No report produced" || { echo "selftest: missing-report path wrong" >&2; return 1; }
  # Exclude parser extracts double-quoted, single-quoted, and bare regexes (with inline comments).
  cat > "$dir/.gremlins.yaml" <<'YAML'
unleash:
  exclude-files:
    # comment
    - "^internal/helmchart/" # inline comment
    - "^api/v1alpha2/zz_generated\\.deepcopy\\.go$"
    - '^test/' # single-quoted inline comment
    - ^cmd/demo/ # bare inline comment
YAML
  local pats
  pats="$(gremlins_exclude_patterns "$dir/.gremlins.yaml")"
  if ! { grep -qxF '^internal/helmchart/' <<<"$pats" \
    && grep -qxF '^api/v1alpha2/zz_generated\.deepcopy\.go$' <<<"$pats" \
    && grep -qxF '^test/' <<<"$pats" \
    && grep -qxF '^cmd/demo/' <<<"$pats"; }; then
    echo "selftest: exclude-files parser wrong: $pats" >&2
    return 1
  fi
  # An unresolvable base ref must fail package scoping rather than producing a clean 0-mutant run.
  if run_mutation "refs/heads/nonexistent-mutation-base-$$" "$dir/bad-base" >/dev/null 2>&1; then
    echo "selftest: unresolved base ref unexpectedly succeeded" >&2
    return 1
  fi
  if [[ -e "$dir/bad-base.json" ]]; then
    echo "selftest: unresolved base ref wrote an empty report" >&2
    return 1
  fi
  echo "selftest ok"
}

case "$cmd" in
run)
  run_mutation "${2:?base ref required}" "${3:-mutation}"
  ;;
full)
  run_mutation "" "${2:-mutation}"
  ;;
summary)
  summary "${2:-mutation}" "${3:-.}"
  ;;
selftest)
  selftest
  ;;
ci)
  # Advisory end to end: report to the step summary, never fail the job.
  run_mutation "${2:?base ref required}" mutation \
    || echo "gremlins exited non-zero (advisory, continuing)" >&2
  summary mutation >> "${GITHUB_STEP_SUMMARY:-/dev/stdout}"
  ;;
*)
  echo "usage: $0 {run <base-ref> [out]|full [out]|summary [out] [root]|selftest|ci <base-ref>}" >&2
  exit 2
  ;;
esac
