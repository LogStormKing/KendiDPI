package com.burak.kendidpi;

import android.app.Activity;
import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Insets;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.os.Build;
import android.view.Gravity;
import android.view.View;
import android.view.WindowInsets;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/** Ekranların ortak yapı taşları. */
final class Arayuz {
    private Arayuz() {
    }

    static int dp(Context c, float v) {
        return Math.round(v * c.getResources().getDisplayMetrics().density);
    }

    static LinearLayout dikey(Context c) {
        LinearLayout l = new LinearLayout(c);
        l.setOrientation(LinearLayout.VERTICAL);
        return l;
    }

    static LinearLayout yatay(Context c) {
        LinearLayout l = new LinearLayout(c);
        l.setGravity(Gravity.CENTER_VERTICAL);
        return l;
    }

    static LinearLayout.LayoutParams boy(int en, int boy, float agirlik) {
        return new LinearLayout.LayoutParams(en, boy, agirlik);
    }

    /** Tam genişlik, üstten boşluk. */
    static LinearLayout.LayoutParams alt(Context c, int ustDp) {
        LinearLayout.LayoutParams p = boy(-1, -2, 0);
        p.topMargin = dp(c, ustDp);
        return p;
    }

    static GradientDrawable zemin(Context c, int renk, float yaricapDp) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(c.getColor(renk));
        g.setCornerRadius(dp(c, yaricapDp));
        return g;
    }

    static LinearLayout kart(Context c) {
        LinearLayout l = dikey(c);
        l.setBackground(zemin(c, R.color.kart, 20));
        int p = dp(c, 18);
        l.setPadding(p, p, p, p);
        return l;
    }

    static TextView yazi(Context c, String s, float sp, int renk) {
        TextView t = new TextView(c);
        t.setText(s);
        t.setTextSize(sp);
        t.setTextColor(c.getColor(renk));
        t.setLineSpacing(0, 1.12f);
        return t;
    }

    static TextView kalin(Context c, String s, float sp) {
        TextView t = yazi(c, s, sp, R.color.yazi);
        t.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        return t;
    }

    static TextView dugme(Context c, String s, boolean dolu, Runnable is) {
        TextView t = kalin(c, s, 15);
        t.setGravity(Gravity.CENTER);
        t.setMinHeight(dp(c, 48));
        t.setPadding(dp(c, 18), dp(c, 8), dp(c, 18), dp(c, 8));
        t.setOnClickListener(v -> is.run());
        t.setFocusable(true);
        boya(t, dolu);
        return t;
    }

    static void boya(TextView t, boolean dolu) {
        Context c = t.getContext();
        GradientDrawable g = zemin(c, dolu ? R.color.vurgu : R.color.kart, 24);
        if (!dolu) g.setStroke(dp(c, 1), c.getColor(R.color.cizgi));
        t.setTextColor(c.getColor(dolu ? R.color.vurgu_ustu : R.color.vurgu));
        t.setBackground(new RippleDrawable(ColorStateList.valueOf(0x33888888), g, null));
    }

    static View cizgi(Context c) {
        View v = new View(c);
        v.setBackgroundColor(c.getColor(R.color.cizgi));
        v.setLayoutParams(boy(-1, 1, 0));
        return v;
    }

    /** Kaydırılan sayfa. Üstte durum çubuğunun, altta klavyenin yeri ayrılır; gezinme çubuğunun altından kayar. */
    static LinearLayout sayfa(Activity a) {
        LinearLayout ic = dikey(a);
        ScrollView s = new ScrollView(a);
        s.setClipToPadding(false);
        s.setVerticalScrollBarEnabled(false);
        s.addView(ic);
        FrameLayout kok = new FrameLayout(a);
        kok.addView(s);
        int p = dp(a, 16);
        kok.setOnApplyWindowInsetsListener((v, w) -> {
            int ust, alt, klavye = 0;
            if (Build.VERSION.SDK_INT >= 30) {
                Insets i = w.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                ust = i.top;
                alt = i.bottom;
                klavye = w.getInsets(WindowInsets.Type.ime()).bottom;
            } else {
                ust = w.getSystemWindowInsetTop();
                alt = w.getSystemWindowInsetBottom();
            }
            v.setPadding(0, ust, 0, klavye);
            s.setPadding(p, p, p, p + (klavye > 0 ? 0 : alt));
            return w;
        });
        a.setContentView(kok);
        if (Build.VERSION.SDK_INT >= 30) a.getWindow().setDecorFitsSystemWindows(false);
        return ic;
    }

    static String boyut(long b) {
        if (b < 1 << 20) return (b >> 10) + " KB";
        double mb = b / 1048576.0;
        return mb < 1024 ? String.format("%.1f MB", mb) : String.format("%.2f GB", mb / 1024);
    }
}
