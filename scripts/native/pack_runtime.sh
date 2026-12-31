#!/bin/sh
# Pack a runtime tree so that the same tree always gives the same bytes.
#
# `powervpn native status` compares the hash of this archive with the one that
# was installed, and a difference makes the user reinstall with sudo, which
# drops the live session. Names, contents, modes and symlinks count; build
# times, the builder's account and directory order do not.
#
# usage: scripts/native/pack_runtime.sh TREE ARCHIVE

set -eu
export LC_ALL=C TZ=UTC

[ $# -eq 2 ] || { echo "usage: pack_runtime.sh TREE ARCHIVE" >&2; exit 64; }
tree=$(CDPATH='' cd -- "$1" && pwd -P)

find "$tree" -exec touch -h -t 200001010000 {} +
(cd "$tree" && find . | sort) |
	tar -c -f "$2" -C "$tree" --format ustar --no-recursion \
		--uid 0 --gid 0 --uname root --gname wheel \
		--no-acls --no-xattrs --no-mac-metadata -T -
