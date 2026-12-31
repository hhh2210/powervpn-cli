#!/bin/sh
# The root helper must stay byte-identical when only the CLI version or the
# build directory changes. `powervpn native status` compares its hash, and a
# difference makes every user reinstall with sudo, which drops their session.
#
# Builds the helper from two copies of this tree, with the flags Homebrew uses.
#
# usage: scripts/verify/helper_reproducible.sh

set -eu

repo_root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd -P)
work=$(mktemp -d "${TMPDIR:-/tmp}/helper-reproducible.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM

build() {
	cd "$1"
	set -- --disable-sandbox --build-system native -c release --arch arm64
	swift build "$@" --product powervpn-native-helper > "$work/$name.log" 2>&1 || {
		cat "$work/$name.log" >&2
		return 1
	}
	cp "$(swift build "$@" --show-bin-path 2>/dev/null)/powervpn-native-helper" "$work/$name.helper"
}

for name in this-version another-version; do
	tree="$work/$name/powervpn-cli"
	mkdir -p "$tree"
	cp -R "$repo_root/Package.swift" "$repo_root/Sources" "$repo_root/Tests" "$tree/"
done
version_file="$work/another-version/powervpn-cli/Sources/PowerVPNCore/NativeBundledPayload.swift"
sed -i '' 's/^\(package let powervpnVersion = \)".*"$/\1"9999.0.0"/' "$version_file"
grep -q '"9999.0.0"' "$version_file" || {
	echo "helper_reproducible: powervpnVersion is no longer in $version_file" >&2
	exit 1
}

pids=
for name in this-version another-version; do
	(build "$work/$name/powervpn-cli") &
	pids="$pids $!"
done
for pid in $pids; do wait "$pid"; done
shasum -a 256 "$work/this-version.helper" "$work/another-version.helper" | sed "s,$work/,,"
cmp "$work/this-version.helper" "$work/another-version.helper" || {
	echo "helper_reproducible: the helper depends on the CLI version or the build directory" >&2
	echo "helper_reproducible: code outside Sources/PowerVPNBackend must not reach it" >&2
	exit 1
}
