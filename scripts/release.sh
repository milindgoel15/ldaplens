#!/usr/bin/env bash
# Builds release assets into dist/.
# Usage: scripts/release.sh v0.2.0 owner/repo
set -euo pipefail

version="${1:?version, for example v0.2.0}"
repo="${2:?repository as owner/repo}"
# Both values are written into scripts, so accept only safe characters.
[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || { echo "bad version: $version" >&2; exit 2; }
[[ "$repo" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]] || { echo "bad repo: $repo" >&2; exit 2; }

cd "$(dirname "$0")/.."
mkdir -p dist

for os in linux windows; do
  for arch in amd64 arm64; do
    ext=""
    [ "$os" = windows ] && ext=".exe"
    CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -buildvcs=false \
      -ldflags "-s -w -X main.version=${version#v}" \
      -o "dist/ldaplens-$os-$arch$ext" ./cmd/ldaplens
  done
done

sum() { sha256sum "dist/$1" | cut -d' ' -f1; }
stamp() {
  sed -e "s|@VERSION@|$version|g" -e "s|@REPO@|$repo|g" \
    -e "s|@SHA_LINUX_AMD64@|$(sum ldaplens-linux-amd64)|g" \
    -e "s|@SHA_LINUX_ARM64@|$(sum ldaplens-linux-arm64)|g" \
    -e "s|@SHA_WINDOWS_AMD64@|$(sum ldaplens-windows-amd64.exe)|g" \
    -e "s|@SHA_WINDOWS_ARM64@|$(sum ldaplens-windows-arm64.exe)|g" \
    "$1" >"$2"
}
stamp scripts/linux/run.sh.tmpl dist/run.sh
stamp scripts/windows/run.ps1.tmpl dist/run.ps1

(cd dist && sha256sum ldaplens-* run.sh run.ps1 >SHA256SUMS)
echo "built dist/ for $repo $version"
