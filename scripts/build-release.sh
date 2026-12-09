#!/usr/bin/env bash
# Builds the release files: qvault for each platform (zip on Windows,
# tar.gz elsewhere), the offline browser verifier, and SHA256SUMS.
# Usage: scripts/build-release.sh v0.1.0 dist
set -euo pipefail

version=${1:?usage: build-release.sh VERSION OUTDIR}
out=${2:?usage: build-release.sh VERSION OUTDIR}
case $version in v[0-9]*.[0-9]*.[0-9]*) ;; *) echo "version must look like v1.2.3, got $version" >&2; exit 1 ;; esac

targets="windows/amd64 windows/arm64 darwin/amd64 darwin/arm64 linux/amd64 linux/arm64"
rm -rf "$out" && mkdir -p "$out" && out=$(cd "$out" && pwd) # absolute from here on
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# zip if installed (it is on GitHub's runners), else Python's zipfile.
zipdir() { # zipdir PARENT NAME ARCHIVE
  if command -v zip >/dev/null; then (cd "$1" && zip -qr "$3" "$2")
  else (cd "$1" && python -m zipfile -c "$3" "$2"); fi
}

for t in $targets; do
  os=${t%/*} arch=${t#*/}
  name="qvault_${version#v}_${os}_${arch}"
  exe=qvault; [ "$os" = windows ] && exe=qvault.exe
  mkdir -p "$work/$name"
  # Pure Go (no cgo), no local paths in the binary, version stamped in.
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath \
    -ldflags "-s -w -X main.version=$version" -o "$work/$name/$exe" ./cmd/qvault
  cp README.md SECURITY.md "$work/$name/"
  [ -f LICENSE ] && cp LICENSE "$work/$name/"
  if [ "$os" = windows ]; then
    zipdir "$work" "$name" "$out/$name.zip"
  else
    tar -C "$work" -czf "$out/$name.tar.gz" "$name"
  fi
done

go run ./cmd/mkverifier -o "$out/qvault-verifier.html"

(cd "$out" && sha256sum -- * > SHA256SUMS)
echo "built $(ls "$out" | wc -l) files in $out"
