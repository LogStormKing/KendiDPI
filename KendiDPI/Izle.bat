@echo off
rem Sadece izleme: hicbir paketi degistirmez, TTL'i 65 olmayan giden paketleri raporlar.
"%~dp0KendiDPI.exe" --watch --stats-every 30
