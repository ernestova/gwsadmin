#!/usr/bin/env bash
# Build the release archives for every supported system into ./dist.
#
#   scripts/release.sh 1.2.3
#
# Produces gwsadmin_<version>_<os>_<arch>.tar.gz (.zip for Windows) and checksums.txt.
# Needs only Go, tar and zip; the binaries are cross-compiled.
set -euo pipefail

version="${1:?usage: scripts/release.sh <version>}"
version="${version#v}"
cd "$(dirname "$0")/.."

rm -rf dist
mkdir -p dist
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT

for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  goos="${target%/*}"
  goarch="${target#*/}"
  label="$goos"
  [ "$goos" = "darwin" ] && label="macos"
  name="gwsadmin_${version}_${label}_${goarch}"
  bin="gwsadmin"
  [ "$goos" = "windows" ] && bin="gwsadmin.exe"

  dir="$stage/$name"
  mkdir -p "$dir"
  CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" \
    go build -trimpath -ldflags "-s -w -X main.version=${version}" -o "$dir/$bin" .
  cp README.md "$dir/"
  [ -f LICENSE ] && cp LICENSE "$dir/"

  if [ "$goos" = "windows" ]; then
    (cd "$dir" && zip -q -r "$OLDPWD/dist/$name.zip" .)
  else
    tar -C "$dir" -czf "dist/$name.tar.gz" .
  fi
  echo "built $name"
done

cd dist
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum gwsadmin_* > checksums.txt
else
  shasum -a 256 gwsadmin_* > checksums.txt
fi
