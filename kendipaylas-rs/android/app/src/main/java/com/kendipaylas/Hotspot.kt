package com.kendipaylas

import android.content.Context
import android.net.ConnectivityManager
import java.net.Inet4Address
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Socket

/** Hotspot algılama + "ağ geçidi KendiPaylaş mı?" yoklaması. */
object Hotspot {
    const val PORT = 8080

    /**
     * Bu telefonun hotspot arayüzünün IPv4 adresi + prefix; hotspot kapalıysa null.
     *
     * Hotspot (tethering) arayüzleri ConnectivityManager'da "ağ" olarak görünmez; Wi-Fi istemci
     * (wlan0), mobil veri ve VPN görünür. O yüzden: kayıtlı ağların arayüzlerini ELE, kalan
     * site-local IPv4'lü arayüz hotspot'tur. (Böylece Wi-Fi'a bağlı telefon yanlışlıkla
     * "paylaşan" sanılmaz.) Arayüz adları üreticiye göre değişir: ap0, swlan0, wlan1...
     */
    @Suppress("DEPRECATION")
    fun address(ctx: Context): Pair<String, Int>? {
        val cm = ctx.getSystemService(ConnectivityManager::class.java)
        val networkIfaces = cm?.allNetworks?.mapNotNull { cm.getLinkProperties(it)?.interfaceName }?.toSet() ?: emptySet()
        return runCatching {
            NetworkInterface.getNetworkInterfaces().toList()
                .filter { it.isUp && !it.isLoopback && it.name !in networkIfaces }
                .filter { n -> listOf("ap", "swlan", "wlan", "softap", "rndis").any { n.name.startsWith(it) } }
                .flatMap { it.interfaceAddresses }
                .firstOrNull { it.address is Inet4Address && it.address.isSiteLocalAddress }
                ?.let { it.address.hostAddress!! to it.networkPrefixLength.toInt() }
        }.getOrNull()
    }

    fun pacUrl(ip: String) = "http://$ip:$PORT/proxy.pac"

    /** Bağlı olduğumuz Wi-Fi'ın ağ geçidi (hotspot'u açan telefon olabilir). */
    fun wifiGateway(ctx: Context): String? {
        val cm = ctx.getSystemService(ConnectivityManager::class.java) ?: return null
        @Suppress("DEPRECATION")
        val wifi = cm.allNetworks.firstOrNull {
            cm.getNetworkCapabilities(it)?.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) == true
        } ?: return null
        val lp = cm.getLinkProperties(wifi) ?: return null
        return lp.routes.firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }?.gateway?.hostAddress
    }

    /**
     * `ip:8080/ping` "kendipaylas <sürüm>" diyor mu? Ham soket kullanıyoruz: Android düz HTTP'yi
     * (cleartext) varsayılan olarak engelliyor, ayrıca ek ayar gerekmesin. BLOKLAR → arka planda çağır.
     */
    fun probe(ip: String, timeoutMs: Int = 1500): String? = runCatching {
        Socket().use { s ->
            s.connect(InetSocketAddress(ip, PORT), timeoutMs)
            s.soTimeout = timeoutMs
            s.getOutputStream().write("GET /ping HTTP/1.1\r\nHost: $ip\r\nConnection: close\r\n\r\n".toByteArray())
            val body = s.getInputStream().readBytes().toString(Charsets.UTF_8).substringAfter("\r\n\r\n").trim()
            body.takeIf { it.startsWith("kendipaylas") }
        }
    }.getOrNull()
}
