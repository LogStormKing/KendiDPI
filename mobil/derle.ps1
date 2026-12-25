# KendiDPI telefon uygulamasini derler (Gradle gerekmez).
#   powershell -ExecutionPolicy Bypass -File mobil\derle.ps1            deneme surumu, telefon (arm64)
#   ... -Emulator          x86_64 de eklenir
#   ... -Yayin             com.burak.kendidpi, kendi anahtarinla imzali: KENDIDPI_KS anahtar dosyasi, parola sorulur (ya da KENDIDPI_KS_PASS)
# Gerekenler: Android SDK (build-tools, platform, NDK), JDK 17+, rustup target add aarch64-linux-android
param([switch]$Emulator, [switch]$Yayin)
$ErrorActionPreference = "Stop"
$kok = $PSScriptRoot
if ($Yayin) {
    if (-not $env:KENDIDPI_KS) { $env:KENDIDPI_KS = Join-Path $kok "..\android-dpi\kaynak\imza\kendidpi.jks" }
    if (-not (Test-Path $env:KENDIDPI_KS)) { throw "Imza anahtari bulunamadi: $env:KENDIDPI_KS" }
    if (-not $env:KENDIDPI_KS_PASS) {
        $gizli = Read-Host "Imza anahtarinin parolasi" -AsSecureString
        $env:KENDIDPI_KS_PASS = (New-Object Net.NetworkCredential("", $gizli)).Password
    }
    $env:KENDIDPI_KS = (Resolve-Path $env:KENDIDPI_KS).Path
}
$surum = [regex]::Match((Get-Content "$kok\Cargo.toml" -Raw), '(?m)^version = "([\d.]+)"').Groups[1].Value
$p = $surum.Split(".")
$kod = [int]$p[0] * 10000 + [int]$p[1] * 100 + [int]$p[2]

$sdk = $env:ANDROID_HOME
if (-not $sdk) { $sdk = Join-Path $env:LOCALAPPDATA "Android\Sdk" }
function Son($yol, $kosul) {
    Get-ChildItem (Join-Path $sdk $yol) -Directory | Where-Object $kosul |
        Sort-Object { [version]((($_.Name -replace '^android-', '') -replace '[^0-9.].*$', '') + ".0") } | Select-Object -Last 1 -ExpandProperty FullName
}
$bt = Son "build-tools" { $true }
$jar = Join-Path (Son "platforms" { Test-Path (Join-Path $_.FullName "android.jar") }) "android.jar"
$clang = Join-Path (Son "ndk" { $true }) "toolchains\llvm\prebuilt\windows-x86_64\bin\clang.exe"
$jdk = $env:JAVA_HOME
if (-not $jdk) { $jdk = Join-Path $env:ProgramFiles "Android\Android Studio\jbr" }
$jdk = Join-Path $jdk "bin"
foreach ($f in $bt, $jar, $clang, "$jdk\javac.exe", "$jdk\jar.exe") { if (-not (Test-Path $f)) { throw "Bulunamadi: $f" } }

function Adim($ad, [scriptblock]$is) {
    $eski = $ErrorActionPreference; $ErrorActionPreference = "Continue"   # araclarin stderr uyarilari hata sayilmasin
    $cikti = & $is 2>&1 | ForEach-Object { "$_" }
    $ErrorActionPreference = $eski
    if ($LASTEXITCODE) { $cikti | Write-Host; throw "$ad basarisiz ($LASTEXITCODE)" }
    Write-Host "[ok] $ad"
}

$abi = [ordered]@{ "arm64-v8a" = "aarch64-linux-android" }
if ($Emulator) { $abi["x86_64"] = "x86_64-linux-android" }
Set-Location $kok
foreach ($h in $abi.Values) {
    $ad = $h.ToUpperInvariant().Replace("-", "_")
    Set-Item "env:CARGO_TARGET_${ad}_LINKER" $clang
    Set-Item "env:CARGO_TARGET_${ad}_RUSTFLAGS" "-Clink-arg=--target=${h}29"
    Adim "Rust $h" { cargo build --locked --release -p kendi-kopru --target $h }
}

# SDK araclari ASCII disi yolda sorun cikarabiliyor: gecici klasorde derlenir.
$w = Join-Path $env:TEMP "kendidpi-mobil-derleme"
if (Test-Path $w) { Remove-Item -Recurse -Force $w }
New-Item -ItemType Directory -Force "$w\gen", "$w\sinif", "$w\dex" | Out-Null
Copy-Item -Recurse "$kok\android\*" $w
Push-Location $w
try {
    $paket = if ($Yayin) { "com.burak.kendidpi" } else { "com.burak.kendidpi.deneme" }
    if (-not $Yayin) {
        $s = "res\values\strings.xml"
        [IO.File]::WriteAllText("$w\$s", [IO.File]::ReadAllText("$w\$s").Replace(">KendiDPI<", ">KendiDPI Deneme<"))
    }
    Adim "Kaynaklar" { & "$bt\aapt2.exe" compile --dir res -o res.zip }
    [string[]]$ek = @(if (-not $Yayin) { "--debug-mode" })
    Adim "Bildirim dosyasi" {
        & "$bt\aapt2.exe" link -o taban.apk -I $jar --manifest AndroidManifest.xml --java gen --min-sdk-version 29 `
            --target-sdk-version 35 --version-code $kod --version-name $surum --rename-manifest-package $paket @ek res.zip
    }
    $java = Get-ChildItem -Recurse src, gen -Filter *.java | ForEach-Object FullName
    Adim "Java" { & "$jdk\javac.exe" -nowarn -encoding UTF-8 -source 17 -target 17 "-Xlint:-options" "-XDstringConcat=inline" -classpath $jar -d sinif $java }
    $sinif = Get-ChildItem -Recurse sinif -Filter *.class | ForEach-Object FullName
    Adim "DEX" { & "$bt\d8.bat" --release --min-api 29 --lib $jar --output dex $sinif }

    # .so sikistirilmaz: Android dosyayi acmadan dogrudan APK'dan yukler
    $ekle = @("classes.dex")
    Move-Item dex\classes.dex classes.dex
    foreach ($a in $abi.Keys) {
        New-Item -ItemType Directory -Force "lib\$a" | Out-Null
        Copy-Item "$kok\target\$($abi[$a])\release\libkendi.so" "lib\$a\"
        $ekle += "lib/$a/libkendi.so"
    }
    Adim "Paket" { & "$jdk\jar.exe" --update --file taban.apk --no-compress --no-manifest $ekle }
    Adim "Hizalama" { & "$bt\zipalign.exe" -f -P 16 4 taban.apk hizali.apk }

    if ($Yayin) {
        $imza = @("--ks", $env:KENDIDPI_KS, "--ks-pass", "env:KENDIDPI_KS_PASS")
    } else {
        # Android'in bu bilgisayardaki hata ayiklama anahtari (parolasi herkeste ayni)
        $imza = @("--ks", "$env:USERPROFILE\.android\debug.keystore", "--ks-pass", "pass:android", "--ks-key-alias", "androiddebugkey")
    }
    Adim "Imza" { & "$bt\apksigner.bat" sign @imza --out son.apk hizali.apk }
    Adim "Dogrulama" { & "$bt\apksigner.bat" verify son.apk }
    New-Item -ItemType Directory -Force "$kok\cikti" | Out-Null
    $hedef = Join-Path "$kok\cikti" ("KendiDPI-$surum" + $(if ($Yayin) { ".apk" } else { "-deneme.apk" }))
    Copy-Item son.apk $hedef -Force
    Write-Host ("Hazir: $hedef ({0:N0} KB)" -f ((Get-Item $hedef).Length / 1KB))
} finally { Pop-Location }
