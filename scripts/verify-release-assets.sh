#!/usr/bin/env bash
# Verify that the staging directory contains the exact 7 expected release
# assets (6 tarballs + SHA256SUMS) for <version>, and that SHA256SUMS lists
# every expected tarball with a 64-hex sha256 digest.
#
# Usage: verify-release-assets.sh <version> [dist_dir]
set -euo pipefail

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  echo "Usage: $0 <version> [dist_dir]" >&2
  exit 2
fi

VER="${1#v}"
DIST="${2:-dist}"

[ -d "$DIST" ] || { echo "Error: dist directory not found: $DIST" >&2; exit 1; }

PLATFORMS=(darwin-arm64 linux-amd64 linux-arm64)
PACKAGES=(openab-sb sbcli)

expected_tarballs=()
for pkg in "${PACKAGES[@]}"; do
  for plat in "${PLATFORMS[@]}"; do
    expected_tarballs+=("${pkg}-${VER}-${plat}.tar.gz")
  done
done

# 1. Verify all 6 expected tarballs exist and are non-empty.
for f in "${expected_tarballs[@]}"; do
  if [ ! -s "$DIST/$f" ]; then
    echo "Error: missing or empty expected release tarball: $DIST/$f" >&2
    exit 1
  fi
done

# 2. Verify SHA256SUMS exists and is non-empty.
if [ ! -s "$DIST/SHA256SUMS" ]; then
  echo "Error: missing or empty $DIST/SHA256SUMS" >&2
  exit 1
fi

# 3. Verify every expected tarball appears in SHA256SUMS with a valid sha256 digest.
for f in "${expected_tarballs[@]}"; do
  if ! awk -v target="$f" '
    $1 ~ /^[0-9a-fA-F]{64}$/ && ($2 == target || $2 == "*" target) { found = 1 }
    END { exit !found }
  ' "$DIST/SHA256SUMS"; then
    echo "Error: $f is missing or malformed in $DIST/SHA256SUMS" >&2
    exit 1
  fi
done

# 4. Verify no unexpected *.tar.gz files exist in dist.
while IFS= read -r path; do
  name="$(basename "$path")"
  matched=0
  for f in "${expected_tarballs[@]}"; do
    if [ "$name" = "$f" ]; then
      matched=1
      break
    fi
  done
  if [ "$matched" -eq 0 ]; then
    echo "Error: unexpected tarball in $DIST: $name" >&2
    exit 1
  fi
done < <(find "$DIST" -maxdepth 1 -type f -name '*.tar.gz' | LC_ALL=C sort)

echo "Verified all 7 release assets in $DIST for version $VER."
