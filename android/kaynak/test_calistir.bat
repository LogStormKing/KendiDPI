@echo off
rem KendiPaylas masaustu testleri: tunel (TunRouter) + proxy (ProxyServer), JDK gerekir.
setlocal
cd /d "%~dp0"
set OUT=%TEMP%\kendipaylas_test
if exist "%OUT%" rmdir /s /q "%OUT%"
mkdir "%OUT%"
set S=src\com\burak\kendipaylas
javac -encoding UTF-8 -nowarn -d "%OUT%" %S%\Packet.java %S%\Socks5.java %S%\TunRouter.java %S%\ProxyServer.java test\com\burak\kendipaylas\RouterTest.java || exit /b 1
java -Dstdout.encoding=UTF-8 -cp "%OUT%" com.burak.kendipaylas.RouterTest
exit /b %ERRORLEVEL%
