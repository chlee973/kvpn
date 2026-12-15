#!/bin/zsh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
DIST="$ROOT/dist"
APP="$DIST/KVPN.app"
ZIP="$DIST/KVPN.zip"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

rm -rf "$APP" "$ZIP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

echo "Building KVPN binary..."
if swiftc -O -target arm64-apple-macosx13.0 -framework AppKit -framework LocalAuthentication \
    "$ROOT/src/Profiles.swift" "$ROOT/src/main.swift" -o "$TMP/KVPN-arm64" && \
   swiftc -O -target x86_64-apple-macosx13.0 -framework AppKit -framework LocalAuthentication \
    "$ROOT/src/Profiles.swift" "$ROOT/src/main.swift" -o "$TMP/KVPN-x86_64"; then
    lipo -create "$TMP/KVPN-arm64" "$TMP/KVPN-x86_64" -output "$APP/Contents/MacOS/KVPN"
    echo "Built Universal binary (arm64 + x86_64)."
else
    swiftc -O -framework AppKit -framework LocalAuthentication \
        "$ROOT/src/Profiles.swift" "$ROOT/src/main.swift" -o "$APP/Contents/MacOS/KVPN"
    echo "Built native binary."
fi
chmod 755 "$APP/Contents/MacOS/KVPN"

cp "$ROOT/resources/Info.plist" "$APP/Contents/Info.plist"
cp "$ROOT/resources/KVPNFullBleed.icns" "$APP/Contents/Resources/"
cp "$ROOT/resources/KVPNLogo.png" "$APP/Contents/Resources/"
cp "$ROOT/resources/ca-bundle.pem" "$APP/Contents/Resources/"
cp -R "$ROOT/resources/terminal-auth" "$APP/Contents/Resources/"
find "$APP" -name "__pycache__" -type d -exec rm -rf {} + 2>/dev/null || true
find "$APP" -name ".DS_Store" -delete 2>/dev/null || true

codesign --force --deep --sign - "$APP"
ditto -c -k --sequesterRsrc --keepParent "$APP" "$ZIP"

echo "Done:"
echo "  App: $APP"
echo "  Zip: $ZIP"
