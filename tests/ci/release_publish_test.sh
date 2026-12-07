#!/usr/bin/env bash
# Runs the real .github/scripts/publish-release.sh (the script the release
# workflow invokes) against a stub `gh` for each Release state.
# Usage: tests/ci/release_publish_test.sh   (needs bash, jq, sha256sum)
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SCRIPT="$ROOT/.github/scripts/publish-release.sh"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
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
NAMES=("openab-sb-$V-darwin-arm64.tar.gz" "openab-sb-$V-linux-amd64.tar.gz" "openab-sb-$V-linux-arm64.tar.gz" SHA256SUMS)
for n in "${NAMES[@]}"; do echo "content of $n" > "$T/dist/$n"; done
dg() { echo "sha256:$(sha256sum "$T/dist/$1" | cut -d' ' -f1)"; }
sz() { wc -c < "$T/dist/$1" | tr -d ' '; }
# asset JSON: name [digest-override|-none] [size-override]
asset() { local n=$1 d=${2:-$(dg "$1")} s=${3:-$(sz "$1")}
  if [ "$d" = -none ]; then jq -nc --arg n "$n" --argjson s "$s" '{name:$n,size:$s}'
  else jq -nc --arg n "$n" --argjson s "$s" --arg d "$d" '{name:$n,size:$s,digest:$d}'; fi; }
rels() { local draft=${1:-false}; shift; local a; a=$(printf '%s\n' "$@" | jq -sc .)
  jq -nc --arg t "$TAG" --argjson d "$draft" --argjson a "$a" '[{tag_name:$t,draft:$d,assets:$a}]'; }
all4() { rels false "$(asset "${NAMES[0]}")" "$(asset "${NAMES[1]}")" "$(asset "${NAMES[2]}")" "$(asset "${NAMES[3]}")"; }
ALL="${NAMES[*]}"
fail=0
# expect (5th arg): "none" = no gh release create/upload; "create <names>" or
# "upload <names>" = exactly one such call, with the tag (and for create, --repo)
# and exactly those dist/ assets. No case may use --clobber.
check_cmds() { local expect=$1 kind names got c u
  c=$(grep -c '^gh release create ' "$T/log"); u=$(grep -c '^gh release upload ' "$T/log")
  if grep -q -- '--clobber' "$T/log"; then echo "uses --clobber"; return; fi
  if [ "$expect" = none ]; then [ "$c$u" = 00 ] || echo "unexpected create/upload"; return; fi
  kind=${expect%% *}; names=$(printf '%s\n' ${expect#* } | LC_ALL=C sort | tr '\n' ' ')
  if [ "$kind" = create ]; then [ "$c$u" = 10 ] || { echo "want 1 create, 0 upload; got $c/$u"; return; }
  else [ "$c$u" = 01 ] || { echo "want 0 create, 1 upload; got $c/$u"; return; }; fi
  grep -q "^gh release $kind $TAG " "$T/log" || { echo "tag missing"; return; }
  got=$(grep -o 'dist/[^ ]*' "$T/log" | sed 's#^dist/##' | LC_ALL=C sort | tr '\n' ' ')
  [ "$got" = "$names" ] || echo "assets: got [$got] want [$names]"
}
run() { # name, expected-exit, expected-message-substring, releases-json, expected-commands
  local name=$1 want=$2 msg=$3 bad
  printf '%s' "$4" > "$T/rel.json"; : > "$T/log"
  out=$(cd "$T" && PATH="$T/bin:$PATH" GITHUB_REF_NAME=$TAG GITHUB_REPOSITORY=o/r RUNNER_TEMP="$T/tmp" \
    STUB_RELEASES="$T/rel.json" STUB_LOG="$T/log" STUB_FAIL="${STUB_FAIL:-}" bash "$SCRIPT" 2>&1); code=$?
  cmds=$(sed 's/ dist\/[^ ]*//g' "$T/log" | tr '\n' ';')
  bad=$(check_cmds "$5"); [ -z "$bad" ] || out="$bad; $out"
  if [ "$code" = "$want" ] && [[ "$out" == *"$msg"* ]] && [ -z "$bad" ]; then r=PASS; else r=FAIL; fail=1; fi
  printf '%s | %s | cmds: %s | exit %s | %s\n' "$r" "$name" "${cmds:-none}" "$code" "$(printf '%s' "$out" | tail -1 | cut -c1-110)"
}
run "absent: create" 0 "" '[]' "create $ALL"
run "draft" 1 "draft Release exists" "$(rels true)" none
run "empty release: upload all" 0 "Uploading missing assets" "$(rels false)" "upload $ALL"
run "partial: some tarballs present" 0 "Uploading missing assets" "$(rels false "$(asset "${NAMES[0]}")" "$(asset "${NAMES[1]}")")" "upload ${NAMES[2]} ${NAMES[3]}"
run "partial rerun: tarballs present, SHA256SUMS missing" 0 "Uploading missing assets: dist/SHA256SUMS" "$(rels false "$(asset "${NAMES[0]}")" "$(asset "${NAMES[1]}")" "$(asset "${NAMES[2]}")")" "upload SHA256SUMS"
run "complete, digests match: skip" 0 "complete asset set" "$(all4)" none
run "SHA256SUMS same name, same size, different digest" 1 "has digest" "$(rels false "$(asset "${NAMES[0]}")" "$(asset SHA256SUMS "sha256:$(printf 0%.0s {1..64})")")" none
run "tarball digest mismatch" 1 "has digest" "$(rels false "$(asset "${NAMES[0]}" "sha256:$(printf 1%.0s {1..64})")")" none
run "asset without digest: fail closed" 1 "has no digest" "$(rels false "$(asset "${NAMES[0]}" -none)")" none
run "unexpected extra asset" 1 "Unexpected assets" "$(rels false "$(asset "${NAMES[0]}")" "$(asset extra.zip sha256:x 1)")" none
run "unexpected asset with spaces and glob" 1 "Unexpected assets" "$(rels false "$(jq -nc '{name:"a b *.zip",size:1,digest:"sha256:x"}')")" none
run "garbage JSON" 1 "Could not parse" 'not json {{{' none
run "empty API output" 1 "" '' none
run "JSON that is not an array" 1 "" '{"message":"Bad credentials"}' none
STUB_FAIL=1 run "lookup error" 1 "Could not list Releases" '[]' none
run "multiple matches" 1 "More than one Release" "$(jq -c '. + .' <<<"$(rels false)")" none
run "two pages, release on page 2: skip" 0 "complete asset set" "$(printf '%s\n%s' '[{"tag_name":"v0.0.1","draft":false,"assets":[]}]' "$(all4)")" none
run "two pages, new tag: create" 0 "" '[{"tag_name":"v0.0.1","draft":false,"assets":[]}]
[{"tag_name":"v0.0.2","draft":false,"assets":[]}]' "create $ALL"
mkdir -p "$T/empty"
DIST_DIR=empty run "empty dist/" 1 "No tarballs" '[]' none
exit $fail
