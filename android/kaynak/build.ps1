# KendiPaylaş APK derleme (Windows, Gradle'sız).
# Gerekenler: Android SDK (build-tools + bir platform), JDK 11+ (javac, keytool).
# Kullanım:  powershell -ExecutionPolicy Bypass -File build.ps1
# SDK yeri ANDROID_HOME / ANDROID_SDK_ROOT ya da %LOCALAPPDATA%\Android\Sdk.
param(
    [string]$VersionCode = "2",
    [string]$VersionName = "0.2"
)
$ErrorActionPreference = "Stop"
$src = $PSScriptRoot

$sdk = $env:ANDROID_HOME
if (-not $sdk) { $sdk = $env:ANDROID_SDK_ROOT }
if (-not $sdk) { $sdk = Join-Path $env:LOCALAPPDATA "Android\Sdk" }
if (-not (Test-Path $sdk)) { throw "Android SDK bulunamadı: $sdk" }
$bt = Get-ChildItem (Join-Path $sdk "build-tools") -Directory | Sort-Object { [version]($_.Name -replace '[^0-9.].*$', '') } | Select-Object -Last 1
$plat = Get-ChildItem (Join-Path $sdk "platforms") -Directory | Where-Object { Test-Path (Join-Path $_.FullName "android.jar") } |
        Sort-Object { [double](($_.Name -replace '^android-', '') -replace '[^0-9.].*$', '') } | Select-Object -Last 1
if (-not $bt -or -not $plat) { throw "build-tools ya da platform bulunamadı ($sdk)" }
$aapt = Join-Path $bt.FullName "aapt.exe"
$d8 = Join-Path $bt.FullName "d8.bat"
$zipalign = Join-Path $bt.FullName "zipalign.exe"
$apksigner = Join-Path $bt.FullName "apksigner.bat"
$jar = Join-Path $plat.FullName "android.jar"
Write-Host "build-tools $($bt.Name), $($plat.Name)"

# SDK araçları ASCII olmayan yollarda sorun çıkarabiliyor: geçici klasörde derle.
$w = Join-Path $env:TEMP "kendipaylas_build"
if (Test-Path $w) { Remove-Item -Recurse -Force $w }
New-Item -ItemType Directory -Force "$w\gen", "$w\classes" | Out-Null
Copy-Item "$src\AndroidManifest.xml" $w
Copy-Item -Recurse "$src\res" "$w\res"
Copy-Item -Recurse "$src\src" "$w\src"

function Invoke-Step($name, [scriptblock]$cmd) {
    Write-Host "[$name]"
    $old = $ErrorActionPreference
    $ErrorActionPreference = "Continue"     # araçların stderr uyarıları hata sayılmasın
    try { & $cmd 2>&1 | ForEach-Object { Write-Host $_ } } finally { $ErrorActionPreference = $old }
    if ($LASTEXITCODE -ne 0) { throw "$name başarısız (kod $LASTEXITCODE)" }
}

Push-Location $w
try {
    Invoke-Step "1/6 Kaynaklar (aapt)" {
        & $aapt package -f -m -M AndroidManifest.xml -S res -I $jar -J gen -F res.apk `
            --min-sdk-version 26 --target-sdk-version 34 `
            --version-code $VersionCode --version-name $VersionName
    }
    $javaFiles = Get-ChildItem -Recurse src, gen -Filter *.java | ForEach-Object { $_.FullName }
    Invoke-Step "2/6 Java derleme" {
        & javac -nowarn -encoding UTF-8 -source 8 -target 8 -Xlint:-options -bootclasspath $jar -d classes $javaFiles |
            Where-Object { $_ -notmatch '^(warning|uyarı)|^Note:|^1 warning' } | ForEach-Object { Write-Host $_ }
    }
    $classFiles = Get-ChildItem -Recurse classes -Filter *.class | ForEach-Object { $_.FullName }
    Invoke-Step "3/6 DEX (d8)" {
        & $d8 --release --min-api 26 --lib $jar --output . $classFiles
    }
    Copy-Item res.apk unaligned.apk
    Invoke-Step "4/6 Paketleme" { & $aapt add -f unaligned.apk classes.dex | Out-Null }
    Invoke-Step "5/6 Hizalama" { & $zipalign -f -p 4 unaligned.apk aligned.apk }

    # Anahtar deposu şifresi: KENDIPAYLAS_KS_PASS ortam değişkeninden okunur.
    # Ayarlı değilse yerel geliştirme için varsayılan kullanılır. imza\ klasörü .gitignore'da, yayınlanmaz.
    $ksPass = $env:KENDIPAYLAS_KS_PASS
    if (-not $ksPass) { $ksPass = "kendipaylas"; Write-Host "Uyarı: KENDIPAYLAS_KS_PASS ayarlı değil, varsayılan şifre kullanılıyor." }
    $ks = Join-Path $src "imza\kendipaylas.jks"
    if (-not (Test-Path $ks)) {
        New-Item -ItemType Directory -Force (Split-Path $ks) | Out-Null
        & keytool -genkeypair -keystore $ks -storepass $ksPass -keypass $ksPass `
            -alias kendipaylas -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=KendiPaylas, C=TR"
    }
    Copy-Item $ks "$w\imza.jks"
    Invoke-Step "6/6 İmzalama" {
        & $apksigner sign --ks imza.jks --ks-pass "pass:$ksPass" --ks-key-alias kendipaylas `
            --out KendiPaylas.apk aligned.apk
    }
    Invoke-Step "Doğrulama" { & $apksigner verify KendiPaylas.apk }

    $dest = Join-Path (Split-Path $src) "KendiPaylas.apk"
    if (Test-Path $dest) { Copy-Item $dest "$dest.eski" -Force }
    Copy-Item KendiPaylas.apk $dest -Force
    Write-Host ("Hazır: $dest  ({0:N0} KB)" -f ((Get-Item $dest).Length / 1KB))
} finally {
    Pop-Location
}
