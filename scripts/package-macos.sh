#!/bin/bash
# Build the only files consumed by the macOS self-updater.
set -euo pipefail
cd "$(dirname "$0")/.."
tag="${1:-dev}"
out="${2:-dist-mac}"
if [[ "$tag" != dev && ! "$tag" =~ ^v(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$ ]]; then
  echo 'Expected vMAJOR.MINOR.PATCH' >&2
  exit 1
fi
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
commit=$(git rev-parse HEAD)
if [[ "$tag" == dev ]] && [[ -n "$(git status --porcelain)" ]]; then commit="$commit-dirty"; fi
date=$(date -u +%FT%TZ)
pkg=github.com/Diniboy1123/usque/cmd
for arch in arm64 amd64; do
  CGO_ENABLED=0 GOOS=darwin GOARCH="$arch" go build -trimpath \
    -ldflags="-s -w -X $pkg.version=$tag -X $pkg.commit=$commit -X $pkg.date=$date" \
    -o "$work/usque-$arch" .
done
lipo -create "$work/usque-arm64" "$work/usque-amd64" -output "$work/usque"
codesign --force --sign - -i local.usque.cli "$work/usque"
codesign --verify --strict --all-architectures "$work/usque"
"$work/usque" version | grep -Fx "usque version: $tag"
"$work/usque" update --help >/dev/null
name=usque-macos-universal.zip
# Always create a new archive. Never append to a pre-existing ZIP.
(cd "$work" && zip -q -X "$name" usque)
mv "$work/$name" "$out/$name"
(cd "$out" && shasum -a 256 "$name" > "$name.sha256")
