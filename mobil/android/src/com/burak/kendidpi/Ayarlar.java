package com.burak.kendidpi;

import android.content.Context;
import android.content.SharedPreferences;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Kalıcı ayarlar. "Her zaman açık VPN"de sistem servisi doğrudan başlatır; mod da buradan okunur. */
final class Ayarlar {
    private final SharedPreferences p;
    /** Hazır uygulamalar: ad → alan adları (masaüstü sürümüyle aynı liste, motordan gelir). */
    private Map<String, String[]> hazir;

    Ayarlar(Context c) {
        p = c.getSharedPreferences("ayarlar", Context.MODE_PRIVATE);
    }

    Map<String, String[]> hazir() {
        if (hazir == null) {
            hazir = new LinkedHashMap<>();
            for (String s : Motor.hazirListeler().split("\n")) {
                int i = s.indexOf('|');
                hazir.put(s.substring(0, i), s.substring(i + 1).split(","));
            }
        }
        return hazir;
    }

    boolean acikMi(String uygulama) {
        return p.getStringSet("uygulamalar", Collections.singleton("Discord")).contains(uygulama);
    }

    void ac(String uygulama, boolean acik) {
        Set<String> s = new HashSet<>(p.getStringSet("uygulamalar", Collections.singleton("Discord")));
        if (acik) s.add(uygulama);
        else s.remove(uygulama);
        p.edit().putStringSet("uygulamalar", s).apply();
        Motor.siteler(siteler());
    }

    List<String> ekler() {
        List<String> l = new ArrayList<>();
        for (String s : p.getString("ekler", "").split("\n")) if (!s.isEmpty()) l.add(s);
        return l;
    }

    void ekler(List<String> l) {
        p.edit().putString("ekler", String.join("\n", l)).apply();
        Motor.siteler(siteler());
    }

    /** Engelin aşılacağı bütün alan adları, satır satır. */
    String siteler() {
        Set<String> s = new LinkedHashSet<>();
        for (Map.Entry<String, String[]> e : hazir().entrySet()) {
            if (acikMi(e.getKey())) Collections.addAll(s, e.getValue());
        }
        s.addAll(ekler());
        return String.join("\n", s);
    }

    String paylasan() {
        return p.getString("paylasan", "");
    }

    void paylasan(String ip) {
        p.edit().putString("paylasan", ip).apply();
    }

    /** Engel aşma açık bırakıldı mı? Süreç ölünce sistem VPN servisini her zaman geri başlatmıyor. */
    boolean engelAcik() {
        return p.getBoolean("engel_acik", false);
    }

    void engelAcik(boolean acik) {
        p.edit().putBoolean("engel_acik", acik).apply();
    }

    int sekme() {
        return p.getInt("sekme", 0);
    }

    void sekme(int s) {
        p.edit().putInt("sekme", s).apply();
    }
}
