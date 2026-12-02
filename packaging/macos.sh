#!/bin/bash
set -euo pipefail
version=$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -1)
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
app="$stage/root/TFK Manager Native.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" target/release
iconset="$stage/AppIcon.iconset"
mkdir -p "$iconset"
for size in 16 32 128 256 512; do
  sips -z $size $size assets/icon.png --out "$iconset/icon_${size}x${size}.png" >/dev/null
  sips -z $((size * 2)) $((size * 2)) assets/icon.png --out "$iconset/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$iconset" -o "$app/Contents/Resources/AppIcon.icns"
lipo -create target/{aarch64,x86_64}-apple-darwin/release/tfk-manager-native -output "$app/Contents/MacOS/tfk-manager-native"
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>tfk-manager-native</string>
<key>CFBundleIdentifier</key><string>com.soesc.tfk-manager-native</string>
<key>CFBundleIconFile</key><string>AppIcon</string>
<key>CFBundleName</key><string>TFK Manager Native</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleVersion</key><string>$version</string>
<key>CFBundleShortVersionString</key><string>$version</string>
</dict></plist>
PLIST
codesign --force --options runtime --sign "${APPLE_APPLICATION_IDENTITY:--}" "$app"
tar -czf target/release/TFK-Manager.app.tar.gz -C "$stage/root" "TFK Manager Native.app"
pkgargs=(--root "$stage/root")
if [[ -n "${APPLE_INSTALLER_IDENTITY:-}" ]]; then pkgargs+=(--sign "$APPLE_INSTALLER_IDENTITY"); fi
pkgbuild --install-location /Applications --version "$version" --identifier com.soesc.tfk-manager-native "${pkgargs[@]}" target/release/TFK-Manager.pkg
