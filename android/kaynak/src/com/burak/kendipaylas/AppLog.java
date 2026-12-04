package com.burak.kendipaylas;

import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.Date;
import java.util.Locale;

/** Uygulama içi küçük günlük (son 200 satır). */
public final class AppLog {
    private static final int MAX = 200;
    private static final ArrayDeque<String> LINES = new ArrayDeque<>();
    private static final SimpleDateFormat FMT = new SimpleDateFormat("HH:mm:ss", Locale.ROOT);

    private AppLog() {
    }

    public static synchronized void add(String msg) {
        LINES.addLast(FMT.format(new Date()) + "  " + msg);
        while (LINES.size() > MAX) LINES.removeFirst();
    }

    public static synchronized String dump() {
        StringBuilder sb = new StringBuilder();
        java.util.Iterator<String> it = LINES.descendingIterator();
        while (it.hasNext()) sb.append(it.next()).append('\n');
        return sb.toString();
    }
}
