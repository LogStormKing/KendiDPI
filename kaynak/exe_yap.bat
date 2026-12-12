@echo off
rem Kaynak koddan KendiDPI.exe ve Ayarlayici.exe derler.
rem   KendiDPI.exe   -> ..\KendiDPI\KendiDPI.exe
rem   Ayarlayici.exe -> ..\Ayarlayici.exe  (KendiDPI + WinDivert + domains.txt icine gomulu)
rem Gecici derleme dosyalari %TEMP% icinde olusur ve sonunda silinir.
chcp 65001 >nul
setlocal
cd /d "%~dp0"
set PYTHONDONTWRITEBYTECODE=1
set "RUN=%~dp0..\KendiDPI"
set "TMPB=%TEMP%\kendidpi_build"
set PY=python
where py >nul 2>&1 && set PY=py -3

if not exist "%RUN%\WinDivert.dll" (echo [HATA] KendiDPI\WinDivert.dll yok. & goto :err)
if not exist "%RUN%\WinDivert64.sys" (echo [HATA] KendiDPI\WinDivert64.sys yok. & goto :err)
if not exist "%RUN%\domains.txt" (echo [HATA] KendiDPI\domains.txt yok. & goto :err)
tasklist /FI "IMAGENAME eq KendiDPI.exe" | find /I "KendiDPI.exe" >nul && (echo [HATA] KendiDPI calisiyor, once kapat. & goto :err)

echo [1/4] PyInstaller kuruluyor...
%PY% -m pip install --quiet --upgrade pyinstaller pystray pillow || goto :err

echo [2/4] Testler...
%PY% -m tests.test_packetlib || goto :err
%PY% -m tests.test_siteler || goto :err
%PY% -m tests.test_ozellikler || goto :err
%PY% -m tests.test_guncelleme || goto :err
%PY% -m tests.test_izleyici || goto :err

echo [3/4] KendiDPI.exe derleniyor...
rem --noconsole: pencereli uygulama. Komut satiri modlari (selftest, ekle, --watch) kendi konsolunu acar.
%PY% -m PyInstaller --noconfirm --onefile --noconsole --uac-admin --name KendiDPI ^
  --icon "%~dp0logo\kendidpi.ico" --version-file "%~dp0surum_kendidpi.txt" ^
  --add-data "%~dp0logo\kendidpi.png;logo" --add-data "%~dp0logo\kendidpi.ico;logo" ^
  --paths "%~dp0." --hidden-import tests.test_packetlib --hidden-import arayuz ^
  --hidden-import ag --hidden-import ayarlar --hidden-import site_testi --hidden-import guncelleme ^
  --hidden-import izleyici ^
  --hidden-import pystray._win32 ^
  --exclude-module numpy --exclude-module gi --exclude-module psutil ^
  --exclude-module charset_normalizer --exclude-module requests ^
  --distpath "%RUN%" --workpath "%TMPB%" --specpath "%TMPB%" ^
  "%~dp0dpi.py" || goto :err

echo [4/4] Ayarlayici.exe derleniyor...
%PY% -m PyInstaller --noconfirm --onefile --noconsole --uac-admin --name Ayarlayici ^
  --icon "%~dp0logo\ayarlayici.ico" --version-file "%~dp0surum_ayarlayici.txt" ^
  --add-data "%~dp0logo\ayarlayici.png;logo" --add-data "%~dp0logo\ayarlayici.ico;logo" ^
  --paths "%~dp0." --hidden-import ayarlayici_arayuz ^
  --add-data "%RUN%\KendiDPI.exe;." ^
  --add-data "%RUN%\WinDivert.dll;." ^
  --add-data "%RUN%\WinDivert64.sys;." ^
  --add-data "%RUN%\domains.txt;." ^
  --distpath "%~dp0.." --workpath "%TMPB%" --specpath "%TMPB%" ^
  "%~dp0ayarlayici.py" || goto :err

rmdir /s /q "%TMPB%" 2>nul
echo.
echo TAMAM:  KendiDPI\KendiDPI.exe  ve  Ayarlayici.exe  guncellendi.
pause
exit /b 0

:err
rmdir /s /q "%TMPB%" 2>nul
echo.
echo Derleme basarisiz. Yukaridaki hatayi kontrol et.
pause
exit /b 1
