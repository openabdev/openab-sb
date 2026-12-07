#!/usr/bin/env bash
# Runs the publish job's Release step against a stub `gh` for each Release state.
# Usage: tests/ci/release_publish_test.sh   (needs bash, python3 with PyYAML, jq)
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
python3 - "$ROOT/.github/workflows/release.yml" "$T/step.sh" <<'PY'
import sys, yaml
w = yaml.safe_load(open(sys.argv[1]))
step = [s for s in w["jobs"]["publish"]["steps"] if s.get("name") == "Release"][0]
open(sys.argv[2], "w").write(step["run"])
PY
mkdir -p "$T/bin" "$T/dist" "$T/tmp"
cat > "$T/bin/gh" <<'STUB'
#!/usr/bin/env bash
if [ "$1" = api ]; then
  [ -n "${STUB_FAIL:-}" ] && { echo "HTTP 500" >&2; exit 1; }
  cat "$STUB_RELEASES"; exit 0
fi
echo "gh $*" >> "$STUB_LOG"
STUB
chmod +x "$T/bin/gh"
V=0.5.0; TAG=v$V
NAMES=(openab-sb-$V-darwin-arm64.tar.gz openab-sb-$V-linux-amd64.tar.gz openab-sb-$V-linux-arm64.tar.gz SHA256SUMS)
for n in "${NAMES[@]}"; do echo "content of $n" > "$T/dist/$n"; done
dg() { echo "sha256:$(sha256sum "$T/dist/$1" | cut -d' ' -f1)"; }
sz() { wc -c < "$T/dist/$1" | tr -d ' '; }
# asset JSON: name [digest-override|-none] [size-override]
asset() { local n=$1 d=${2:-$(dg "$1")} s=${3:-$(sz "$1")}
  if [ "$d" = -none ]; then jq -nc --arg n "$n" --argjson s "$s" '{name:$n,size:$s}'
  else jq -nc --arg n "$n" --argjson s "$s" --arg d "$d" '{name:$n,size:$s,digest:$d}'; fi; }
rels() { local draft=${1:-false}; shift; local a; a=$(printf '%s\n' "$@" | jq -sc .)
  jq -nc --arg t "$TAG" --argjson d "$draft" --argjson a "$a" '[{tag_name:$t,draft:$d,assets:$a}]'; }
fail=0
run() { # name, expected-exit, expected-message-substring, releases-json
  local name=$1 want=$2 msg=$3
  printf '%s' "$4" > "$T/rel.json"; : > "$T/log"
  out=$(cd "$T" && PATH="$T/bin:$PATH" GITHUB_REF_NAME=$TAG GITHUB_REPOSITORY=o/r RUNNER_TEMP="$T/tmp" \
    STUB_RELEASES="$T/rel.json" STUB_LOG="$T/log" STUB_FAIL="${STUB_FAIL:-}" bash -e "$T/step.sh" 2>&1); code=$?
  cmds=$(sed 's/ dist\/[^ ]*//g' "$T/log" | tr '\n' ';')
  if [ "$code" = "$want" ] && [[ "$out" == *"$msg"* ]]; then r=PASS; else r=FAIL; fail=1; fi
  printf '%s | %s | cmds: %s | exit %s | %s\n' "$r" "$name" "${cmds:-none}" "$code" "$(printf '%s' "$out" | tail -1 | cut -c1-110)"
}
run absent 0 "" '[]'
run draft 1 "draft Release exists" "$(rels true)"
run empty 0 "Uploading missing assets" "$(rels false)"
run partial 0 "Uploading missing assets" "$(rels false "$(asset ${NAMES[0]})" "$(asset ${NAMES[1]})")"
run complete 0 "complete asset set" "$(rels false "$(asset ${NAMES[0]})" "$(asset ${NAMES[1]})" "$(asset ${NAMES[2]})" "$(asset ${NAMES[3]})")"
run "same size, different digest on SHA256SUMS" 1 "has digest" "$(rels false "$(asset ${NAMES[0]})" "$(asset SHA256SUMS "sha256:$(printf 0%.0s {1..64})")")"
run "missing digest" 1 "has no digest" "$(rels false "$(asset ${NAMES[0]} -none)")"
run "size mismatch" 1 "which differs" "$(rels false "$(asset ${NAMES[0]} "$(dg ${NAMES[0]})" 9)")"
run "unexpected asset with spaces and glob" 1 "Unexpected assets" "$(rels false "$(jq -nc '{name:"a b *.zip",size:1,digest:"sha256:x"}')")"
STUB_FAIL=1 run "lookup error" 1 "Could not list Releases" '[]'
run "multiple matches" 1 "More than one Release" "$(jq -c '. + .' <<<"$(rels false)")"
exit $fail
