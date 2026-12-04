@echo off
rem Masaustu ve Baslat menusune "Kendi DPI" kisayollari ekler.
set "KDIR=%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0kisayol_olustur.ps1"
pause
