package com.burak.kendipaylas;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.PowerManager;

/** Paylaşan telefonda proxy'yi ön planda çalıştıran servis. */
public class ProxyService extends Service {

    public static final String ACTION_START = "com.burak.kendipaylas.START";
    public static final String ACTION_STOP = "com.burak.kendipaylas.STOP";
    public static final int DEFAULT_PORT = 8080;

    private static final String CHANNEL = "proxy";
    private static final int NOTIF_ID = 1;

    private static volatile ProxyServer server;

    private PowerManager.WakeLock wakeLock;
    private WifiManager.WifiLock wifiLock;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable notifUpdater = new Runnable() {
        @Override
        public void run() {
            ProxyServer s = server;
            if (s == null || !s.isRunning()) return;
            NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            nm.notify(NOTIF_ID, buildNotification());
            handler.postDelayed(this, 5000);
        }
    };

    public static ProxyServer getServer() {
        return server;
    }

    public static boolean isRunning() {
        ProxyServer s = server;
        return s != null && s.isRunning();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : ACTION_START;
        if (ACTION_STOP.equals(action)) {
            stopEverything();
            return START_NOT_STICKY;
        }

        createChannel();
        Notification n = buildNotification();
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIF_ID, n);
        }

        if (!isRunning()) {
            int port = intent != null ? intent.getIntExtra("port", DEFAULT_PORT) : DEFAULT_PORT;
            ProxyServer s = new ProxyServer(port, new ProxyServer.Logger() {
                @Override
                public void log(String msg) {
                    AppLog.add(msg);
                }
            });
            try {
                s.start();
                server = s;
            } catch (Exception e) {
                AppLog.add("Proxy açılamadı (port " + port + "): " + e.getMessage());
                stopEverything();
                return START_NOT_STICKY;
            }
            acquireLocks();
            handler.removeCallbacks(notifUpdater);
            handler.postDelayed(notifUpdater, 5000);
        }
        return START_STICKY;
    }

    private void stopEverything() {
        handler.removeCallbacks(notifUpdater);
        ProxyServer s = server;
        server = null;
        if (s != null) s.stop();
        releaseLocks();
        if (Build.VERSION.SDK_INT >= 24) {
            stopForeground(STOP_FOREGROUND_REMOVE);
        } else {
            stopForeground(true);
        }
        stopSelf();
    }

    @Override
    public void onDestroy() {
        handler.removeCallbacks(notifUpdater);
        ProxyServer s = server;
        server = null;
        if (s != null) s.stop();
        releaseLocks();
        super.onDestroy();
    }

    @SuppressWarnings("deprecation")
    private void acquireLocks() {
        try {
            PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
            wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "KendiPaylas:proxy");
            wakeLock.setReferenceCounted(false);
            wakeLock.acquire();
        } catch (Exception e) {
            AppLog.add("WakeLock alınamadı: " + e.getMessage());
        }
        try {
            WifiManager wm = (WifiManager) getApplicationContext().getSystemService(Context.WIFI_SERVICE);
            int mode = Build.VERSION.SDK_INT >= 29
                    ? WifiManager.WIFI_MODE_FULL_LOW_LATENCY
                    : WifiManager.WIFI_MODE_FULL_HIGH_PERF;
            wifiLock = wm.createWifiLock(mode, "KendiPaylas:wifi");
            wifiLock.setReferenceCounted(false);
            wifiLock.acquire();
        } catch (Exception e) {
            AppLog.add("WifiLock alınamadı: " + e.getMessage());
        }
    }

    private void releaseLocks() {
        try {
            if (wakeLock != null && wakeLock.isHeld()) wakeLock.release();
        } catch (Exception ignored) {
        }
        try {
            if (wifiLock != null && wifiLock.isHeld()) wifiLock.release();
        } catch (Exception ignored) {
        }
        wakeLock = null;
        wifiLock = null;
    }

    private void createChannel() {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (nm.getNotificationChannel(CHANNEL) == null) {
            NotificationChannel ch = new NotificationChannel(CHANNEL, "Paylaşım durumu",
                    NotificationManager.IMPORTANCE_LOW);
            ch.setShowBadge(false);
            nm.createNotificationChannel(ch);
        }
    }

    private Notification buildNotification() {
        Intent open = new Intent(this, MainActivity.class);
        PendingIntent openPi = PendingIntent.getActivity(this, 0, open,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Intent stop = new Intent(this, ProxyService.class).setAction(ACTION_STOP);
        PendingIntent stopPi = PendingIntent.getService(this, 1, stop,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);

        ProxyServer s = server;
        String text;
        if (s != null) {
            long total = s.bytesToClients.get() + s.bytesFromClients.get();
            text = NetUtil.primaryAddress() + ":" + s.getPort()
                    + "  ·  " + s.activeConnections.get() + " bağlantı  ·  "
                    + ProxyServer.formatBytes(total);
        } else {
            text = "Başlatılıyor…";
        }

        Notification.Builder b = new Notification.Builder(this, CHANNEL)
                .setSmallIcon(R.drawable.ic_notif)
                .setContentTitle("İnternet paylaşılıyor")
                .setContentText(text)
                .setContentIntent(openPi)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .addAction(new Notification.Action.Builder(null, "Durdur", stopPi).build());
        if (Build.VERSION.SDK_INT >= 31) {
            b.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE);
        }
        return b.build();
    }
}
