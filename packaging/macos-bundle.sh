#!/usr/bin/env bash
# Lay out Decred Koban.app around a universal binary.
#
# A .app is a directory with a particular shape and a plist that names the
# executable; nothing here needs Xcode. The bundle is signed ad hoc at the end:
# Developer ID signing and notarization are done by packaging/macos-sign.sh on
# the machine holding the key, replacing the ad hoc signature outright.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
app="$root/dist/Decred Koban.app"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"

lipo -create \
    "$root/target/aarch64-apple-darwin/release/dcr-koban" \
    "$root/target/x86_64-apple-darwin/release/dcr-koban" \
    -output "$app/Contents/MacOS/dcr-koban"
chmod +x "$app/Contents/MacOS/dcr-koban"

dcroxide_target="${DCROXIDE_TARGET_DIR:-$root/dcroxide-src/target}"
if [ -f "$dcroxide_target/aarch64-apple-darwin/release/dcroxide" ] \
    && [ -f "$dcroxide_target/x86_64-apple-darwin/release/dcroxide" ]; then
    lipo -create \
        "$dcroxide_target/aarch64-apple-darwin/release/dcroxide" \
        "$dcroxide_target/x86_64-apple-darwin/release/dcroxide" \
        -output "$app/Contents/MacOS/dcroxide"
    chmod +x "$app/Contents/MacOS/dcroxide"
fi

iconset="$root/dist/dcr-koban.iconset"
rm -rf "$iconset"
mkdir -p "$iconset"

cp "$root/packaging/icons/pw.dcr.Koban-16.png"   "$iconset/icon_16x16.png"
cp "$root/packaging/icons/pw.dcr.Koban-32.png"   "$iconset/icon_16x16@2x.png"
cp "$root/packaging/icons/pw.dcr.Koban-32.png"   "$iconset/icon_32x32.png"
cp "$root/packaging/icons/pw.dcr.Koban-64.png"   "$iconset/icon_32x32@2x.png"
cp "$root/packaging/icons/pw.dcr.Koban-128.png"  "$iconset/icon_128x128.png"
cp "$root/packaging/icons/pw.dcr.Koban-256.png"  "$iconset/icon_128x128@2x.png"
cp "$root/packaging/icons/pw.dcr.Koban-256.png"  "$iconset/icon_256x256.png"
cp "$root/packaging/icons/pw.dcr.Koban-512.png"  "$iconset/icon_256x256@2x.png"
cp "$root/packaging/icons/pw.dcr.Koban-512.png"  "$iconset/icon_512x512.png"
cp "$root/packaging/icons/pw.dcr.Koban-1024.png" "$iconset/icon_512x512@2x.png"

iconutil --convert icns "$iconset" --output "$app/Contents/Resources/dcr-koban.icns"
rm -rf "$iconset"

version="$(grep -m1 '^version' "$root/Cargo.toml" | cut -d'"' -f2)"

cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Decred Koban</string>
  <key>CFBundleDisplayName</key><string>Decred Koban</string>
  <key>CFBundleIdentifier</key><string>pw.dcr.Koban</string>
  <key>CFBundleVersion</key><string>${version}</string>
  <key>CFBundleShortVersionString</key><string>${version}</string>
  <key>CFBundleExecutable</key><string>dcr-koban</string>
  <key>CFBundleIconFile</key><string>dcr-koban</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>LSMinimumSystemVersion</key><string>12.0</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>CFBundleURLTypes</key>
  <array>
    <dict>
      <key>CFBundleURLName</key><string>Decred Payment URI</string>
      <key>CFBundleURLSchemes</key>
      <array>
        <string>decred</string>
      </array>
    </dict>
  </array>
</dict>
</plist>
PLIST

if [ -f "$app/Contents/MacOS/dcroxide" ]; then
    codesign --force --sign - "$app/Contents/MacOS/dcroxide"
fi
codesign --force --sign - "$app"

echo "built $app"
