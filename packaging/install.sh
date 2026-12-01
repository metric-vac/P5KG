#!/bin/sh
# Install P5KG (ps5pkgtool CLI + ps5pkgtool-gui) for the current user into ~/.local.
#
# Works from an extracted release archive (binaries next to this script) or from a source
# checkout (builds with cargo first).
set -e
here="$(cd "$(dirname "$0")" && pwd)"
if [ -x "$here/ps5pkgtool" ] && [ -x "$here/ps5pkgtool-gui" ]; then
    bin="$here"
    assets="$here"
else
    cd "$here/.."
    cargo build --release
    bin="$PWD/target/release"
    assets="$PWD/packaging"
fi
install -Dm755 "$bin/ps5pkgtool"              "$HOME/.local/bin/ps5pkgtool"
install -Dm755 "$bin/ps5pkgtool-gui"          "$HOME/.local/bin/ps5pkgtool-gui"
install -Dm644 "$assets/ps5pkgtool.desktop"   "$HOME/.local/share/applications/ps5pkgtool.desktop"
install -Dm644 "$assets/ps5pkgtool.svg"       "$HOME/.local/share/icons/hicolor/scalable/apps/ps5pkgtool.svg"
update-desktop-database "$HOME/.local/share/applications" 2>/dev/null || true
gtk-update-icon-cache -q "$HOME/.local/share/icons/hicolor" 2>/dev/null || true
echo "Installed to ~/.local/bin. Launch \"P5KG\" from your app menu, or run ps5pkgtool-gui."
case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) echo "Note: ~/.local/bin is not on your PATH; add it to run ps5pkgtool from a terminal." ;; esac
