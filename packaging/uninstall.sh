#!/bin/sh
# Remove a user-local P5KG install made by install.sh.
rm -f "$HOME/.local/bin/ps5pkgtool" "$HOME/.local/bin/ps5pkgtool-gui" \
      "$HOME/.local/share/applications/ps5pkgtool.desktop" \
      "$HOME/.local/share/icons/hicolor/scalable/apps/ps5pkgtool.svg" \
      "$HOME/.local/share/icons/hicolor/scalable/mimetypes/application-x-ps5-pkg.svg" \
      "$HOME/.local/share/mime/packages/ps5pkgtool.xml"
update-mime-database "$HOME/.local/share/mime" 2>/dev/null || true
update-desktop-database "$HOME/.local/share/applications" 2>/dev/null || true
echo "P5KG removed."
