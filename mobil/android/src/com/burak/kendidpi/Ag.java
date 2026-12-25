package com.burak.kendidpi;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.RouteInfo;
import android.os.Build;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** VPN'in altındaki gerçek ağ: DNS sunucuları, hotspot adresi, bağlı olunan Wi-Fi. */
final class Ag {
    /** Bu telefonun, internetini paylaştığı bir arayüzdeki adresi. */
    static final class Hotspot {
        final String ip;
        final int onek;
        /** Wi-Fi, USB ya da Bluetooth */
        final String yol;

        Hotspot(String arayuz, String ip, int onek) {
            this.ip = ip;
            this.onek = onek;
            yol = arayuz.matches("(rndis|usb|ncm).*") ? "USB" : arayuz.startsWith("bt") ? "Bluetooth" : "Wi-Fi";
        }

        String pac() {
            return "http://" + ip + ":8080/proxy.pac";
        }
    }

    /** Bağlı olunan Wi-Fi'ın ağ geçidi: hotspot'u açan telefon olabilir. */
    static final class Wifi {
        final Network ag;
        final String gecit;

        Wifi(Network ag, String gecit) {
            this.ag = ag;
            this.gecit = gecit;
        }
    }

    private final ConnectivityManager cm;
    private final Doh doh;
    private final Map<Network, LinkProperties> aglar = new LinkedHashMap<>();
    private ConnectivityManager.NetworkCallback dinleyici;
    private int dinleyen;
    private String sonDns = "";
    /** Kullanıcı belirli bir "Özel DNS" sunucusu ayarladıysa adı, yoksa null. */
    private String ozelDns;

    Ag(Context c, Doh doh) {
        cm = c.getSystemService(ConnectivityManager.class);
        this.doh = doh;
    }

    String ozelDns() {
        return ozelDns;
    }

    /** Servis ya da ekran açıkken ağ değişimini izler. Ana iş parçacığından çağrılır. */
    void dinle() {
        if (dinleyen++ > 0) return;
        aglar.clear();
        dinleyici = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onLinkPropertiesChanged(Network n, LinkProperties lp) {
                if (Build.VERSION.SDK_INT >= 31) aglar.clear();     // yalnız en iyi ağ bildirilir
                aglar.put(n, lp);
                guncelle();
            }

            @Override
            public void onLost(Network n) {
                aglar.remove(n);
                guncelle();
            }
        };
        // İstek varsayılan olarak VPN'leri dışlar: hep alttaki gerçek ağ gelir.
        NetworkRequest istek = new NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).build();
        if (Build.VERSION.SDK_INT >= 31) cm.registerBestMatchingNetworkCallback(istek, dinleyici, Uygulama.ANA);
        else cm.registerNetworkCallback(istek, dinleyici, Uygulama.ANA);
    }

    void birak() {
        if (--dinleyen > 0) return;
        cm.unregisterNetworkCallback(dinleyici);
        dinleyici = null;
    }

    private void guncelle() {
        LinkProperties secilen = null;
        for (Map.Entry<Network, LinkProperties> e : aglar.entrySet()) {
            NetworkCapabilities c = cm.getNetworkCapabilities(e.getKey());
            boolean mobil = c != null && c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR);
            if (secilen == null || !mobil) secilen = e.getValue();
        }
        StringBuilder dns = new StringBuilder();
        ozelDns = null;
        if (secilen != null) {
            ozelDns = secilen.getPrivateDnsServerName();
            for (InetAddress a : secilen.getDnsServers()) dns.append(a.getHostAddress()).append('\n');
        }
        if (!dns.toString().equals(sonDns)) {
            sonDns = dns.toString();
            Motor.dns(sonDns);
            doh.sifirla();
        }
        Uygulama.haber();
    }

    @SuppressWarnings("deprecation")    // getAllNetworks: bir kerelik okuma için hâlâ en basiti
    private Network[] hepsi() {
        return cm.getAllNetworks();
    }

    Wifi wifi() {
        for (Network n : hepsi()) {
            NetworkCapabilities c = cm.getNetworkCapabilities(n);
            LinkProperties lp = cm.getLinkProperties(n);
            if (c == null || lp == null || !c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                    || c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue;
            for (RouteInfo r : lp.getRoutes()) {
                InetAddress g = r.getGateway();
                if (r.isDefaultRoute() && g instanceof Inet4Address && !g.isAnyLocalAddress()) {
                    return new Wifi(n, g.getHostAddress());
                }
            }
        }
        return null;
    }

    /**
     * Açık paylaşımlar (Wi-Fi başta), kapalıysa boş. İnternet veren ağların arayüzleri elenince kalan yerel
     * adresli arayüzlerdir; adları üreticiye göre değişir (ap0, swlan0, wlan1). Yeni Android'ler hotspot'u da
     * "yerel ağ" diye kaydeder, eskilerde hiç ağ olarak görünmez.
     */
    List<Hotspot> hotspotlar() {
        Set<String> kayitli = new HashSet<>();
        for (Network n : hepsi()) {
            LinkProperties lp = cm.getLinkProperties(n);
            NetworkCapabilities c = cm.getNetworkCapabilities(n);
            if (lp == null || c != null && c.hasCapability(NetworkCapabilities.NET_CAPABILITY_LOCAL_NETWORK)) continue;
            kayitli.add(lp.getInterfaceName());
        }
        List<Hotspot> l = new ArrayList<>();
        try {
            for (NetworkInterface a : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (!a.isUp() || kayitli.contains(a.getName())
                        || !a.getName().matches("(ap|swlan|wlan|softap|rndis|usb|ncm|bt-pan).*")) continue;
                for (InterfaceAddress ia : a.getInterfaceAddresses()) {
                    InetAddress ip = ia.getAddress();
                    if (ip instanceof Inet4Address && ip.isSiteLocalAddress()) {
                        l.add(new Hotspot(a.getName(), ip.getHostAddress(), ia.getNetworkPrefixLength()));
                    }
                }
            }
        } catch (SocketException | NullPointerException e) {
            return l;
        }
        l.sort(Comparator.comparing((Hotspot h) -> !h.yol.equals("Wi-Fi")).thenComparing(h -> h.ip));
        return l;
    }
}
