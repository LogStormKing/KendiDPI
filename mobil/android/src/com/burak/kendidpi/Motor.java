package com.burak.kendidpi;

/** Rust motoru (mobil/crates/kopru). İşlevlerin açıklaması orada. */
final class Motor {
    static final int TUNEL = 0;
    static final int PAYLASIM = 1;

    /** Motorun Java'yı çağırdığı yerler. Motorun iş parçacığından gelir: beklememeli. */
    interface Geri {
        void doh(long id, byte[] soru);

        /** Yalnız paylaşımda: veri akmaya başladı / 5 sn'dir akmıyor. */
        void veriAkiyor(boolean acik);

        /** Motor kendi kendine durdu. */
        void durdu(int hangi, String neden);
    }

    static {
        System.loadLibrary("kendi");
    }

    private Motor() {
    }

    static native void kur(String klasor, Geri geri);

    static native void siteler(String satirlar);

    static native void dns(String satirlar);

    static native void dohCevabi(long id, byte[] cevap);

    /** Başarıda null, yoksa hata metni. fd'nin sahipliği her durumda motora geçer. */
    static native String engelAsma(int fd);

    static native String baglan(int fd, String ip, long ag);

    static native void tunelDurdur();

    /** Satır satır ip/önek. */
    static native String paylas(String adresler);

    static native void paylasDurdur();

    /** Motor kapalıysa null. Sıra: ACIK, TOPLAM, GIDEN, GELEN, BOLUNEN, DNS, QUIC, ACILAMAYAN, DOHSUZ, ULASILAMAYAN */
    static native long[] sayaclar(boolean paylasim);

    static final int ACIK = 0;
    static final int GIDEN = 2;
    static final int GELEN = 3;
    static final int BOLUNEN = 4;
    static final int ACILAMAYAN = 7;
    static final int DOHSUZ = 8;
    static final int ULASILAMAYAN = 9;

    static native boolean paylasimVarMi(String ip, long ag);

    static native String sina(String ip, long ag);

    static native String duzelt(String adres);

    static native String hazirListeler();

    static native byte[] qr(String metin);

    static native String surum();
}
