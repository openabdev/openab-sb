#!/usr/bin/env bash
# Verify that the staging directory contains the exact 7 expected release
# assets (6 tarballs + SHA256SUMS) for <version>, that SHA256SUMS matches the
# actual SHA-256 digest of every tarball, and that each tarball contains its
# expected binary members.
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

# Independent assertion list matching .github/workflows/release.yml's matrix.
# Adding a platform requires updating both this list and the workflow matrix.
PLATFORMS=(darwin-arm64 linux-amd64 linux-arm64)
PACKAGES=(openab-sb sbcli)

compute_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print tolower($1)}'
  else
    echo "Error: neither sha256sum nor shasum is available" >&2
    exit 1
  fi
}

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

# 3. Verify every expected tarball appears once in SHA256SUMS and its actual
#    SHA-256 digest matches the recorded digest.
for f in "${expected_tarballs[@]}"; do
  recorded=$(awk -v target="$f" '
    $1 ~ /^[0-9a-fA-F]{64}$/ && ($2 == target || $2 == "*" target) {
      count++
      digest = tolower($1)
    }
    END {
      if (count == 1) print digest
      else exit 1
    }
  ' "$DIST/SHA256SUMS") || {
    echo "Error: $f is missing, duplicated, or malformed in $DIST/SHA256SUMS" >&2
    exit 1
  }

  actual=$(compute_sha256 "$DIST/$f")
  if [ "$actual" != "$recorded" ]; then
    echo "Error: SHA-256 digest mismatch for $f (expected $recorded, got $actual)" >&2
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

# 5. Verify tarball contents: every openab-sb-* contains both openab-sb and sbcli;
#    every sbcli-* contains sbcli.
for plat in "${PLATFORMS[@]}"; do
  sb_dir="openab-sb-${VER}-${plat}"
  sb_tar="${sb_dir}.tar.gz"
  sb_members=$(tar -tzf "$DIST/$sb_tar")
  for bin in openab-sb sbcli; do
    member="${sb_dir}/${bin}"
    if ! printf '%s\n' "$sb_members" | grep -Fxq "$member"; then
      echo "Error: $sb_tar is missing expected archive member: $member" >&2
      exit 1
    fi
  done

  cli_dir="sbcli-${VER}-${plat}"
  cli_tar="${cli_dir}.tar.gz"
  cli_members=$(tar -tzf "$DIST/$cli_tar")
  cli_member="${cli_dir}/sbcli"
  if ! printf '%s\n' "$cli_members" | grep -Fxq "$cli_member"; then
    echo "Error: $cli_tar is missing expected archive member: $cli_member" >&2
    exit 1
  fi
done

echo "Verified all 7 release assets, SHA-256 digests, and archive members in $DIST for version $VER."
