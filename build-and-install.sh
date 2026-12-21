#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
UDID="${IPAD_UDID:-ba386e09a0386d76a77e0951512b12f6582cba89}"
SIGN_ID="${SIGN_ID:-79BAFD8106BB82FED415A544AB3DEB4FAE96973A}"
PYMD3="/Users/matiasvaldivia/.local/share/uv/tools/pymobiledevice3/bin/pymobiledevice3"
APP_DIR="$DIR/build/iPadFotos.app"

# 1. Buscar el provisioning profile más nuevo para ipadfotos que incluya este iPad
find_profile() {
  python3 - "$UDID" <<'PY'
import glob, os, subprocess, sys
udid = sys.argv[1]
best = None
for p in glob.glob(os.path.expanduser("~/Library/MobileDevice/Provisioning Profiles/*.mobileprovision")):
    try:
        xml = subprocess.check_output(["security", "cms", "-D", "-i", p], stderr=subprocess.DEVNULL).decode("utf-8", "ignore")
        if "com.matiasvaldivia.ipadfotos" in xml and udid in xml:
            mtime = os.path.getmtime(p)
            if best is None or mtime > best[0]:
                best = (mtime, p)
    except Exception:
        pass
if best:
    print(best[1])
PY
}

PROFILE="$(find_profile)"
if [[ -z "$PROFILE" || "${1:-}" == "--refresh-profile" ]]; then
  echo "🔄 Renovando perfil de provisión con Xcode para iPad ($UDID)..."
  if [[ -f "$DIR/ddi/9.3/DeveloperDiskImage.dmg" ]]; then
    "$PYMD3" mounter mount-developer --udid "$UDID" "$DIR/ddi/9.3/DeveloperDiskImage.dmg" "$DIR/ddi/9.3/DeveloperDiskImage.dmg.signature" >/dev/null 2>&1 || true
  fi
  xcodebuild -project "$DIR/iPadFotos.xcodeproj" -scheme iPadFotos \
    -destination "id=$UDID" -destination-timeout 5 \
    -allowProvisioningUpdates -allowProvisioningDeviceRegistration build >/dev/null 2>&1 || true
  PROFILE="$(find_profile)"
fi

if [[ -z "$PROFILE" ]]; then
  echo "❌ No se encontró .mobileprovision con el iPad $UDID. Conectalo por USB y reintentá."
  exit 1
fi
echo "🔑 Usando perfil: $(basename "$PROFILE")"

# 2. Extraer entitlements exactos del perfil
security cms -D -i "$PROFILE" 2>/dev/null | plutil -extract Entitlements xml1 -o "$DIR/entitlements.plist" -

# 3. Generar íconos desde ipad-hub/icon.png si existen
mkdir -p "$DIR/Resources/icons"
SRC_ICON="/Users/matiasvaldivia/Documents/ipad-hub/icon.png"
if [[ -f "$SRC_ICON" ]]; then
  sips -z 76 76   "$SRC_ICON" --out "$DIR/Resources/icons/Icon-76.png" >/dev/null
  sips -z 152 152 "$SRC_ICON" --out "$DIR/Resources/icons/Icon-76@2x.png" >/dev/null
  sips -z 120 120 "$SRC_ICON" --out "$DIR/Resources/icons/Icon-60@2x.png" >/dev/null
fi

# 4. Compilar binario nativo 32-bit armv7 compatible con iOS 9.0+
echo "🔨 Compilando iPadFotos (armv7 / iOS 9.0+)..."
rm -rf "$APP_DIR"
mkdir -p "$APP_DIR"

xcrun --sdk iphoneos clang \
  -arch armv7 \
  -miphoneos-version-min=9.0 \
  -fobjc-arc \
  -Os \
  -Wall -Wextra -Wunguarded-availability -Werror=unguarded-availability -Wno-deprecated-declarations \
  -framework UIKit \
  -framework Foundation \
  -framework Photos \
  -framework AVFoundation \
  -framework QuickLook \
  -framework QuartzCore \
  -framework CoreGraphics \
  -framework SystemConfiguration \
  -framework Security \
  "$DIR/Sources/main.m" \
  "$DIR/Sources/AppDelegate.m" \
  "$DIR/Sources/MainViewController.m" \
  "$DIR/Sources/PhotoHTTPServer.m" \
  -o "$APP_DIR/iPadFotos"

# 5. Empaquetar bundle
cp "$DIR/AppInfo.plist" "$APP_DIR/Info.plist"
cp "$DIR/Resources/web_login.html" "$APP_DIR/web_login.html"
cp "$DIR/Resources/web_app.html" "$APP_DIR/web_app.html"
cp "$DIR/Resources/icons/"*.png "$APP_DIR/" 2>/dev/null || true
cp "$PROFILE" "$APP_DIR/embedded.mobileprovision"
printf 'APPL????' > "$APP_DIR/PkgInfo"

# 6. Firmar con SHA-1 + SHA-256 (requerido por iOS 9.3.5)
echo "✍️  Firmando bundle para iOS 9.3.5..."
codesign --force --sign "$SIGN_ID" \
  --entitlements "$DIR/entitlements.plist" \
  --digest-algorithm=sha1,sha256 \
  "$APP_DIR"

# 7. Instalar en el iPad por USB
echo "📲 Instalando iPad Fotos en el iPad mini ($UDID)..."
"$PYMD3" apps install --developer --udid "$UDID" "$APP_DIR"
echo "✅ ¡Instalación completa!"
