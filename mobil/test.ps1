# Telefon motorunun bütün testleri: Windows'ta birim + sunucu, WSL'de ayrıca gerçek tünel.
#   powershell -ExecutionPolicy Bypass -File mobil\test.ps1
# Gerekenler: rustup target add x86_64-unknown-linux-musl ve bir WSL dağıtımı (root gerekmez).
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$env:CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER = "rust-lld"
$hedef = "x86_64-unknown-linux-musl"

Write-Host "== Windows"
cargo test --locked -p kendi-motor
if ($LASTEXITCODE) { exit $LASTEXITCODE }

Write-Host "== Linux derlemesi"
$programlar = @{}
cargo test --locked -p kendi-motor --release --target $hedef --no-run --message-format=json | ForEach-Object {
    $m = $_ | ConvertFrom-Json
    if ($m.reason -eq "compiler-artifact" -and $m.executable) {
        $programlar[$m.target.name] = $m.executable.Substring($PSScriptRoot.Length + 1) -replace "\\", "/"
    }
}
if ($LASTEXITCODE) { exit $LASTEXITCODE }

Write-Host "== Linux testleri (WSL, ayni anda)"
$betik = 'timeout 60 "$1" --quiet & a=$!; timeout 60 "$2" --quiet & b=$!; timeout 90 bash ./tunel_testi.sh "$3"; c=$?; wait $a || c=1; wait $b || c=1; exit $c'
wsl.exe --cd $PSScriptRoot -- bash -c $betik.Replace('$', '\$') _ "./$($programlar['kendi_motor'])" "./$($programlar['server'])" "./$($programlar['tunnel'])"
$kod = $LASTEXITCODE
if ($kod) { Write-Host "TEST BASARISIZ" } else { Write-Host "Hepsi gecti" }
exit $kod
