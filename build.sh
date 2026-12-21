#!/bin/sh
# build.sh — builds LOCKET into the folder given (bin/ beside this file otherwise).
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
out=${1:-$here/bin}
mkdir -p "$out"
moc=$(pkg-config --variable=libexecdir Qt6Core)/moc
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
flags=$(pkg-config --cflags Qt6Widgets Qt6Xml Qt6DBus Qt6Svg libgcrypt zlib)
libs=$(pkg-config --libs Qt6Widgets Qt6Xml Qt6DBus Qt6Svg libgcrypt zlib)
units=""
for h in $(grep -l Q_OBJECT "$here"/src/*.hpp); do
    n=$(basename "$h" .hpp)
    "$moc" "$h" -o "$work/moc_$n.inc"
    units="$units $n"
done
{ echo '#include "locket.cpp"'; for n in $units; do sed "s|#include \"[^\"]*/$n.hpp\"|#include \"$n.hpp\"|" "$work/moc_$n.inc"; done; } > "$work/all.cpp"
# shellcheck disable=SC2086
${CXX:-g++} -std=c++20 -O2 -fPIC -Wall -Wextra ${CXXFLAGS:-} $flags -I"$here/src" "$work/all.cpp" -o "$out/locket" ${LDFLAGS:-} $libs
echo "$out/locket"
