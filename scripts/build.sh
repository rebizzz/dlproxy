#!/bin/sh
# Build size-optimised dlproxy binaries. Stripped (-trimpath -s -w, ~7.5 MB)
# by default; --upx additionally packs with UPX (--best, ~3 MB). Packed
# binaries can trip antivirus false positives, so release assets stay unpacked
# unless UPX is explicitly requested.
#
# usage: scripts/build.sh [version] [--all] [--upx|--no-upx]
set -eu
cd "$(dirname "$0")/.."

version=dev
all=0
upx=0
for arg in "$@"; do
	case "$arg" in
	--all) all=1 ;;
	--upx) upx=1 ;;
	--no-upx) upx=0 ;;
	--*) echo "unknown flag: $arg" >&2; exit 2 ;;
	*) version=$arg ;;
	esac
done

if [ "$all" -eq 1 ]; then
	targets="linux/amd64 linux/arm64 darwin/arm64 windows/amd64"
else
	targets="$(go env GOOS)/$(go env GOARCH)"
fi

mkdir -p dist
for target in $targets; do
	os=${target%%/*}
	arch=${target##*/}
	out="dist/dlproxy-$os-$arch"
	[ "$os" = windows ] && out="$out.exe"
	echo "building $out (version $version)"
	CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags "-s -w -X main.version=$version" -o "$out" ./cmd/dlproxy
	if [ "$upx" -eq 1 ]; then
		# UPX cannot pack Mach-O or PE; leave those unpacked instead of failing.
		if command -v upx >/dev/null 2>&1; then
			upx --best -q "$out" || echo "warning: upx could not pack $out, left unpacked" >&2
		else
			echo "warning: upx not found, leaving $out unpacked" >&2
		fi
	fi
done