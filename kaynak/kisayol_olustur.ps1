# Kendi DPI - masaüstü ve Başlat menüsü kısayolları oluşturur.
$ErrorActionPreference = 'Stop'
$root = Split-Path ($env:KDIR.TrimEnd('\'))          # kaynak klasörünün bir üstü
$installed = 'C:\KendiDPI\KendiDPI.exe'
$local = Join-Path $root 'KendiDPI\KendiDPI.exe'

if (Test-Path $installed) { $exe = $installed }
elseif (Test-Path $local) { $exe = $local }
else { Write-Host '[HATA] KendiDPI.exe bulunamadı. Önce kaynak\exe_yap.bat çalıştır.'; exit 1 }

$wd = Split-Path $exe
foreach ($f in 'WinDivert.dll', 'WinDivert64.sys', 'domains.txt') {
    if (-not (Test-Path (Join-Path $wd $f))) { Write-Host "[UYARI] $f eksik: KendiDPI açılmaz." }
}

$shell = New-Object -ComObject WScript.Shell
foreach ($place in @([Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('Programs'))) {
    $l = $shell.CreateShortcut((Join-Path $place 'Kendi DPI.lnk'))
    $l.TargetPath = $exe; $l.WorkingDirectory = $wd; $l.IconLocation = "$exe,0"
    $l.Description = 'Kendi DPI - başlat'
    $l.Save()
    $t = $shell.CreateShortcut((Join-Path $place 'Kendi DPI Test.lnk'))
    $t.TargetPath = $exe; $t.Arguments = 'selftest'; $t.WorkingDirectory = $wd; $t.IconLocation = "$exe,0"
    $t.Description = 'Kendi DPI - test'
    $t.Save()
}
Write-Host "[ OK ] Kısayollar güncellendi (Masaüstü + Başlat menüsü) -> $exe"
