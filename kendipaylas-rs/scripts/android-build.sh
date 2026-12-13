#!/bin/sh
# Android APK'sını komut satırından derler (macOS/Linux). Windows için: android-build.ps1
#   scripts/android-build.sh          → debug APK
# Çıktı: android/app/build/outputs/apk/debug/app-debug.apk
set -eu
cd "$(dirname "$0")/.."
ok()  { printf '  ✓ %s\n' "$1"; }
bad() { printf '  ✗ %s\n    → %s\n' "$1" "$2"; FAIL=1; }
FAIL=0
echo "Ön koşullar:"
command -v cargo >/dev/null && ok "Rust/cargo" || bad "cargo yok" "https://rustup.rs"
cargo ndk --version >/dev/null 2>&1 && ok "cargo-ndk" || bad "cargo-ndk yok" "cargo install cargo-ndk"
for t in aarch64-linux-android armv7-linux-androideabi; do
  rustup target list --installed 2>/dev/null | grep -q "^$t\$" && ok "rust hedefi $t" || bad "rust hedefi $t yok" "rustup target add $t"
done
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}"
[ -d "$SDK" ] || SDK="$HOME/Library/Android/sdk"
[ -d "$SDK" ] && ok "Android SDK: $SDK" || bad "Android SDK bulunamadı" "Android Studio kur, ya da ANDROID_HOME'u ayarla"
if [ -n "${ANDROID_NDK_HOME:-}" ] || ls -d "$SDK"/ndk/* >/dev/null 2>&1; then ok "NDK"; else bad "NDK yok" "Android Studio → SDK Manager → SDK Tools → NDK (Side by side)"; fi
[ "$FAIL" = 0 ] || { echo "Eksikleri tamamlayıp tekrar çalıştır."; exit 1; }

[ -f android/local.properties ] || echo "sdk.dir=$SDK" > android/local.properties
cd android && ./gradlew assembleDebug
echo "APK: android/app/build/outputs/apk/debug/app-debug.apk"
echo "Telefona yükle: adb install -r android/app/build/outputs/apk/debug/app-debug.apk"
