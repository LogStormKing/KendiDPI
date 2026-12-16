# Android APK'sını Windows'ta derler (PowerShell):
#   powershell -ExecutionPolicy Bypass -File scripts\android-build.ps1
# Çıktı: android\app\build\outputs\apk\debug\app-debug.apk
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
$fail = $false
function Ok($m)  { Write-Host "  [OK] $m" -ForegroundColor Green }
function Bad($m, $fix) { Write-Host "  [X]  $m`n       -> $fix" -ForegroundColor Red; $script:fail = $true }

Write-Host "On kosullar:"
if (Get-Command cargo -ErrorAction SilentlyContinue) { Ok "Rust/cargo" } else { Bad "cargo yok" "https://rustup.rs" }
cargo ndk --version *> $null; if ($LASTEXITCODE -eq 0) { Ok "cargo-ndk" } else { Bad "cargo-ndk yok" "cargo install cargo-ndk" }
$targets = rustup target list --installed
foreach ($t in "aarch64-linux-android", "armv7-linux-androideabi") {
    if ($targets -contains $t) { Ok "rust hedefi $t" } else { Bad "rust hedefi $t yok" "rustup target add $t" }
}
$sdk = $env:ANDROID_HOME; if (-not $sdk) { $sdk = $env:ANDROID_SDK_ROOT }
if (-not $sdk) { $sdk = Join-Path $env:LOCALAPPDATA "Android\Sdk" }
if (Test-Path $sdk) { Ok "Android SDK: $sdk" } else { Bad "Android SDK bulunamadi" "Android Studio kur ya da ANDROID_HOME ayarla" }
if ($env:ANDROID_NDK_HOME -or (Test-Path (Join-Path $sdk "ndk\*"))) { Ok "NDK" } else { Bad "NDK yok" "Android Studio -> SDK Manager -> SDK Tools -> NDK (Side by side)" }
if ($fail) { Write-Host "Eksikleri tamamlayip tekrar calistir."; exit 1 }

if (-not $env:ANDROID_HOME) { $env:ANDROID_HOME = $sdk }
$lp = "android\local.properties"
if (-not (Test-Path $lp)) { "sdk.dir=" + ($sdk -replace '\\', '\\') | Out-File -Encoding ascii $lp }
Set-Location android
.\gradlew.bat assembleDebug
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host "APK: android\app\build\outputs\apk\debug\app-debug.apk"
Write-Host "Telefona yukle: adb install -r android\app\build\outputs\apk\debug\app-debug.apk"
