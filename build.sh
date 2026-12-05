#!/usr/bin/env bash
# Builds dns-ui for Linux (amd64 and arm64) into dist/, with the newest geo files and the web
# panel built into the binary.
#
#   ./build.sh                 everything
#   ./build.sh --arch amd64    one architecture
#   ./build.sh --skip-geo      keep the geo files already in internal/geo/data
#   VERSION=v0.2.0 ./build.sh  set the version (default: the git tag, else v0.1.0-dev)
set -euo pipefail
cd "$(dirname "$0")"

ARCHS="amd64 arm64"
SKIP_GEO=0
while [ $# -gt 0 ]; do
  case "$1" in
    --arch) ARCHS="$2"; shift 2;;
    --skip-geo) SKIP_GEO=1; shift;;
    *) echo "unknown option $1"; exit 2;;
  esac
done

VERSION=${VERSION:-$(git describe --tags --exact-match 2>/dev/null || echo v0.1.0-dev)}
COMMIT=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILT=$(date -u +%Y-%m-%dT%H:%M:%SZ)

# 1. geo files: the latest Loyalsoldier/v2ray-rules-dat release, checked against its sums
GEO=internal/geo/data
if [ "$SKIP_GEO" = 0 ]; then
  REL=https://github.com/Loyalsoldier/v2ray-rules-dat/releases
  TAG=$(curl -fsSI "$REL/latest" | tr -d '\r' | sed -n 's#^[Ll]ocation: .*/tag/##p')
  [ -n "$TAG" ] || { echo "cannot find the latest geo release"; exit 1; }
  echo "geo files $TAG"
  for f in geosite.dat geoip.dat; do
    curl -fsSL -o "$GEO/$f.tmp" "$REL/download/$TAG/$f"
    want=$(curl -fsSL "$REL/download/$TAG/$f.sha256sum" | cut -d' ' -f1)
    got=$(sha256sum "$GEO/$f.tmp" | cut -d' ' -f1)
    [ "$want" = "$got" ] || { echo "$f: checksum mismatch"; exit 1; }
    mv "$GEO/$f.tmp" "$GEO/$f"
  done
  echo "$TAG" > "$GEO/version.txt"
fi
[ -f "$GEO/geosite.dat" ] && [ -f "$GEO/geoip.dat" ] || { echo "geo files missing: run without --skip-geo"; exit 1; }

# 2. web panel
( cd web && { [ -d node_modules ] || npm ci --no-audit --no-fund; } && npx --no-install tsc --noEmit -p . && node build.mjs )

# 3. binaries
mkdir -p dist
LDFLAGS="-s -w -X github.com/Sir-MmD/dns-ui/internal/version.Version=$VERSION -X github.com/Sir-MmD/dns-ui/internal/version.Commit=$COMMIT -X github.com/Sir-MmD/dns-ui/internal/version.Built=$BUILT"
for arch in $ARCHS; do
  CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags "$LDFLAGS" -o "dist/dns-ui-linux-$arch" ./cmd/dns-ui
  echo "dist/dns-ui-linux-$arch $(du -h "dist/dns-ui-linux-$arch" | cut -f1)"
done
( cd dist && sha256sum dns-ui-linux-* > sha256sums.txt )
echo "built $VERSION ($COMMIT)"
