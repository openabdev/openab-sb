#!/usr/bin/env bash
# Publish the release assets in ./dist to the GitHub Release for $GITHUB_REF_NAME.
#
# Expected assets: every dist/openab-sb-<ver>-*.tar.gz and
# dist/sbcli-<ver>-*.tar.gz (the build matrix is the single source of the
# platform names) plus SHA256SUMS. Reconciles against an
# existing Release: create when absent, upload only missing assets when partial,
# no-op when complete. An existing asset counts as present only when its sha256
# digest equals the local file. Never uses --clobber; any doubt fails closed.
#
# Recovery: "Re-run failed jobs" reuses the original build artifacts, so digests
# match and missing assets get uploaded. A full rerun rebuilds, the digests
# differ, and this script fails closed.
#
# Env: GITHUB_REF_NAME, GITHUB_REPOSITORY, RUNNER_TEMP, GH_TOKEN (for gh).
set -euo pipefail

fail() { echo "::error::$*" >&2; exit 1; }

VER="${GITHUB_REF_NAME#v}"
DIST="${DIST_DIR:-dist}"
TMP="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
NOTE="Container image: ghcr.io/openabdev/openab-sb:$VER is pushed after this release is created. A new GHCR package is private by default. Set it to Public once under Package settings before anonymous docker pull works. Stable tags also move :latest."

# Expected asset names, one per line, derived from the downloaded artifacts.
expected=()
while IFS= read -r p; do
  expected+=("$(basename "$p")")
done < <(find "$DIST" -maxdepth 1 -type f \( -name "openab-sb-$VER-*.tar.gz" -o -name "sbcli-$VER-*.tar.gz" \) | LC_ALL=C sort)
[ "${#expected[@]}" -gt 0 ] || fail "No tarballs named openab-sb-$VER-*.tar.gz or sbcli-$VER-*.tar.gz in $DIST."
expected+=(SHA256SUMS)
for n in "${expected[@]}"; do
  [ -f "$DIST/$n" ] || fail "Local file $DIST/$n is missing."
done
want_json=$(printf '%s\n' "${expected[@]}" | jq -R . | jq -sc .)

# The releases list also returns drafts. A lookup error fails closed.
if ! all=$(gh api --paginate "repos/$GITHUB_REPOSITORY/releases?per_page=100" 2>"$TMP/gh-err"); then
  cat "$TMP/gh-err" >&2
  fail "Could not list Releases; not creating or uploading."
fi
# `gh api --paginate` prints one JSON array per page. Slurp and flatten them;
# empty output, garbage JSON or a non-array makes jq fail the step.
if ! rels=$(printf '%s' "$all" | jq -sce --arg t "$GITHUB_REF_NAME" \
    'if length == 0 then error("empty output") else . end
     | [.[] | if type == "array" then .[] else error("not an array") end | select(.tag_name == $t) | {draft, assets: [.assets[] | {name, size, digest}]}]'); then
  fail "Could not parse the Releases list; not creating or uploading."
fi
count=$(printf '%s' "$rels" | jq -e 'length') || fail "Could not count matching Releases."

if [ "$count" -eq 0 ]; then
  args=()
  for n in "${expected[@]}"; do args+=("$DIST/$n"); done
  gh release create "$GITHUB_REF_NAME" --repo "$GITHUB_REPOSITORY" \
    --title "openab-sb $VER" --generate-notes --notes "$NOTE" "${args[@]}"
  exit 0
fi
[ "$count" -eq 1 ] || fail "More than one Release matches tag $GITHUB_REF_NAME; a human must resolve this."
rel=$(printf '%s' "$rels" | jq -ce '.[0]') || fail "Could not read the matching Release."

draft=$(printf '%s' "$rel" | jq -r '.draft') || fail "Could not read the draft flag."
[ "$draft" != "true" ] || fail "A draft Release exists for $GITHUB_REF_NAME. Publish or delete the draft by hand, then re-run."

# Rejecting assets outside the expected set is intentional: do not touch what we did not make.
if ! extra=$(printf '%s' "$rel" | jq -r --argjson want "$want_json" \
    '[.assets[].name | select(. as $n | $want | index($n) | not)] | join(", ")'); then
  fail "Could not compare asset names."
fi
[ -z "$extra" ] || fail "Unexpected assets on Release $GITHUB_REF_NAME: $extra. Not touching them; a human must decide."

missing=()
for n in "${expected[@]}"; do
  if ! line=$(printf '%s' "$rel" | jq -r --arg n "$n" \
      '[.assets[] | select(.name == $n)] | if length == 0 then "absent" else "present\t\(.[0].digest // "")" end'); then
    fail "Could not read asset $n."
  fi
  if [ "$line" = absent ]; then missing+=("$DIST/$n"); continue; fi
  digest=${line#present}; digest=${digest#$'\t'}
  [ -n "$digest" ] || fail "Asset $n on Release $GITHUB_REF_NAME has no digest, so it cannot be verified. Not overwriting; a human must decide."
  local_digest="sha256:$(sha256sum "$DIST/$n" | cut -d' ' -f1)"
  [ "$digest" = "$local_digest" ] || fail "Asset $n on Release $GITHUB_REF_NAME has digest $digest, but the local build is $local_digest. A full rerun rebuilds; use 'Re-run failed jobs' instead, or have a human decide."
done

if [ "${#missing[@]}" -eq 0 ]; then
  echo "Release $GITHUB_REF_NAME already has the complete asset set; nothing to upload."
else
  echo "Uploading missing assets: ${missing[*]}"
  gh release upload "$GITHUB_REF_NAME" --repo "$GITHUB_REPOSITORY" "${missing[@]}"
fi
