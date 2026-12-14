#!/usr/bin/env bash
# Test, then cross-compile every release binary into dist/ with checksums.
set -euo pipefail
cd "$(dirname "$0")/.."

# The race detector needs cgo (and a C compiler); the release binaries do not.
CGO_ENABLED=1 go test -race ./...

mkdir -p dist
rm -f dist/netpulse-* dist/SHA256SUMS.txt
for target in linux/amd64 linux/arm64 windows/amd64 darwin/arm64 darwin/amd64; do
  os=${target%/*} arch=${target#*/}
  name=netpulse-${os/darwin/macos}-$arch
  [ "$os" = windows ] && name+=.exe
  echo "Building $name"
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags="-s -w" -o "dist/$name" ./cmd/netpulse
done

cd dist
if command -v sha256sum >/dev/null; then
  sha256sum netpulse-* > SHA256SUMS.txt
else
  shasum -a 256 netpulse-* > SHA256SUMS.txt # macOS
fi
cat SHA256SUMS.txt
