#!/bin/sh
# install.sh — LOCKET for one user, without root: the program in ~/.local/bin, its menu entry and its icon.
#   ./install.sh              build and install
#   ./install.sh --uninstall  take those three files away again (your vault and settings stay)
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
bin="${XDG_BIN_HOME:-$HOME/.local/bin}"
data="${XDG_DATA_HOME:-$HOME/.local/share}"
entry="$data/applications/locket.desktop"
icon="$data/icons/hicolor/scalable/apps/locket.svg"
if [ "${1:-}" = "--uninstall" ]; then
    rm -f "$bin/locket" "$entry" "$icon"
    echo "LOCKET is taken away. Your vault and settings are where they were."
    exit 0
fi
sh "$here/build.sh" "$here/bin"
mkdir -p "$bin" "$(dirname "$entry")" "$(dirname "$icon")"
install -m755 "$here/bin/locket" "$bin/locket"
sed "s|^Exec=.*|Exec=$bin/locket %F|" "$here/packaging/locket.desktop" > "$entry"
install -m644 "$here/packaging/locket.svg" "$icon"
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$data/applications" >/dev/null 2>&1 || true
echo "LOCKET is installed: $bin/locket (in the application menu as LOCKET)."
case ":$PATH:" in *":$bin:"*) ;; *) echo "Note: $bin is not on your PATH; the menu entry starts it all the same." ;; esac
