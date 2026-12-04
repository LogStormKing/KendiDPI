package com.burak.kendipaylas;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.RouteInfo;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

final class NetUtil {
    private NetUtil() {
    }

    /** Bu telefondaki yerel IPv4 adresleri; hotspot arayüzleri başta. */
    static List<String[]> localAddresses() {
        List<String[]> hotspot = new ArrayList<>();
        List<String[]> other = new ArrayList<>();
        try {
            for (NetworkInterface ni : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (!ni.isUp() || ni.isLoopback()) continue;
                String name = ni.getName();
                if (name.startsWith("tun") || name.startsWith("ppp") || name.startsWith("ipsec")) continue;  // VPN
                for (InetAddress a : Collections.list(ni.getInetAddresses())) {
                    if (!(a instanceof Inet4Address) || !a.isSiteLocalAddress()) continue;
                    String[] e = {name, a.getHostAddress()};
                    if (isHotspotIface(name)) hotspot.add(e);
                    else other.add(e);
                }
            }
        } catch (Exception ignored) {
        }
        hotspot.addAll(other);
        return hotspot;
    }

    static boolean isHotspotIface(String name) {
        String n = name.toLowerCase(Locale.ROOT);
        return n.startsWith("swlan") || n.startsWith("ap") || n.startsWith("softap")
                || n.startsWith("wlan") || n.startsWith("rndis") || n.startsWith("ncm")
                || n.startsWith("bt-pan") || n.startsWith("p2p");
    }

    static String primaryAddress() {
        List<String[]> l = localAddresses();
        return l.isEmpty() ? "?" : l.get(0)[1];
    }

    /** Bağlanan telefon için: bağlı Wi-Fi ağının ağ geçidi (genelde paylaşan telefonun adresi). */
    static String wifiGateway(Context ctx) {
        try {
            ConnectivityManager cm = (ConnectivityManager) ctx.getSystemService(Context.CONNECTIVITY_SERVICE);
            for (Network n : cm.getAllNetworks()) {
                NetworkCapabilities nc = cm.getNetworkCapabilities(n);
                if (nc == null || !nc.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) continue;
                LinkProperties lp = cm.getLinkProperties(n);
                if (lp == null) continue;
                for (RouteInfo r : lp.getRoutes()) {
                    InetAddress gw = r.getGateway();
                    if (r.isDefaultRoute() && gw instanceof Inet4Address && !gw.isAnyLocalAddress()) {
                        return gw.getHostAddress();
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return null;
    }
}
