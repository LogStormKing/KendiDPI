package com.burak.kendidpi;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;

/** Servis bildirimi (sessiz) ve "durdu" uyarısı. */
final class Bildirim {
    static final String DURDUR = "com.burak.kendidpi.DURDUR";
    private static final String CALISIYOR = "calisiyor";
    private static final String UYARI = "uyari";

    private Bildirim() {
    }

    private static NotificationManager yonetici(Context c) {
        NotificationManager m = c.getSystemService(NotificationManager.class);
        m.createNotificationChannel(new NotificationChannel(CALISIYOR, "Çalışıyor", NotificationManager.IMPORTANCE_LOW));
        m.createNotificationChannel(new NotificationChannel(UYARI, "Durma uyarıları", NotificationManager.IMPORTANCE_DEFAULT));
        return m;
    }

    private static Notification.Builder temel(Context c, String kanal, String baslik, String metin) {
        PendingIntent ac = PendingIntent.getActivity(c, 0,
                new Intent(c, AnaEkran.class).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP), PendingIntent.FLAG_IMMUTABLE);
        return new Notification.Builder(c, kanal)
                .setSmallIcon(R.drawable.bildirim)
                .setColor(c.getColor(R.color.vurgu))
                .setContentTitle(baslik)
                .setContentText(metin)
                .setContentIntent(ac);
    }

    /** Servisi ön plana alır; aynı kimlikle yeniden çağrılınca bildirim güncellenir. */
    static void onPlan(Service s, int kimlik, int tur, String baslik, String metin) {
        yonetici(s);
        PendingIntent dur = PendingIntent.getService(s, kimlik,
                new Intent(s, s.getClass()).setAction(DURDUR), PendingIntent.FLAG_IMMUTABLE);
        Notification n = temel(s, CALISIYOR, baslik, metin)
                .setOngoing(true)
                .setShowWhen(false)
                .addAction(new Notification.Action.Builder(null, "Durdur", dur).build())
                .build();
        if (tur == ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE && Build.VERSION.SDK_INT < 34) s.startForeground(kimlik, n);
        else s.startForeground(kimlik, n, tur);
    }

    static void uyar(Context c, int kimlik, String metin) {
        yonetici(c).notify(100 + kimlik, temel(c, UYARI, "KendiDPI", metin)
                .setStyle(new Notification.BigTextStyle().bigText(metin)).setAutoCancel(true).build());
    }

    static void uyariyiSil(Context c, int kimlik) {
        yonetici(c).cancel(100 + kimlik);
    }
}
