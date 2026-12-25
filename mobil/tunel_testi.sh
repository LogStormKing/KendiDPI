#!/bin/bash
# Gerçek tun ile uçtan uca test (Linux ya da WSL, root gerekmez).
#   Windows'ta:  powershell -File mobil\test.ps1
#   Linux'ta:    cargo test -p kendi-motor --test tunnel --no-run, sonra: tunel_testi.sh <test programı>
set -e
KENDI_TUN_TESTI=1 exec unshare -Urn "$1" --nocapture --test-threads=1
