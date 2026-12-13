#!/bin/sh
# Linux'ta bağlanan taraf (root ile çalıştır):
#   sudo scripts/linux-client.sh 192.168.43.1:8080
# Tüm IPv4 trafiği kendi0 tun'una yönlendirir, paylaşanın IP'si hariç.
# DNS'i 198.18.0.2'ye (fake-DNS) çevirmek senin elinde: /etc/resolv.conf ya da resolvectl.
# Ctrl+C ile kapat; tun ve rotalar otomatik silinir.
set -eu
SERVER="${1:?kullanım: $0 PAYLAŞAN_IP:PORT}"
SERVER_IP="${SERVER%:*}"
BIN="${KENDI_CLIENT:-$(dirname "$0")/../target/release/kendi-client}"
[ -x "$BIN" ] || BIN="$(dirname "$0")/../target/debug/kendi-client"

# Paylaşana giden yol tünele girmesin: şu anki rotasını sabitle.
VIA=$(ip -4 route get "$SERVER_IP" | head -1 | sed 's/ uid.*//; s/ cache.*//; s/^[^ ]* //')
"$BIN" --server "$SERVER" --tun kendi0 &
PID=$!
trap 'kill $PID 2>/dev/null; ip route del "$SERVER_IP/32" 2>/dev/null || true' INT TERM EXIT
for _ in 1 2 3 4 5 6 7 8 9 10; do ip link show kendi0 >/dev/null 2>&1 && break; sleep 0.2; done

ip route replace "$SERVER_IP/32" $VIA
ip addr add 198.18.0.1/15 dev kendi0
ip link set kendi0 up mtu 1500
# 0.0.0.0/0'ı ezmeden her şeyi yakalamak için iki yarım rota (OpenVPN hilesi).
ip route add 0.0.0.0/1 dev kendi0
ip route add 128.0.0.0/1 dev kendi0
echo "kendi0 hazır. DNS sunucusu olarak 198.18.0.2 kullan."
wait $PID
