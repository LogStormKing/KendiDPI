package com.kendipaylas

/** Rust tarafı (crates/ffi). Fonksiyon adları ffi/src/lib.rs'deki Java_com_kendipaylas_Native_* ile eşleşir. */
object Native {
    init { System.loadLibrary("kendi") }

    /** Rust, aktif bağlantı sayısı 0↔1 geçtiğinde çağırır (Rust thread'inden!). */
    fun interface ActivityListener { fun onActiveChanged(active: Boolean) }

    external fun startServer(bindIp: String, port: Int, subnetIp: String, subnetPrefix: Int, dataDir: String, listener: ActivityListener): Boolean
    external fun startClient(tunFd: Int, serverIp: String, serverPort: Int, listener: ActivityListener): Boolean
    external fun stop()
    external fun isRunning(): Boolean

    /** [aktif, toplam, yukarı bayt, aşağı bayt] */
    external fun stats(): LongArray

    /** BLOKLAR (~25 sn'ye kadar) → arka plan thread'inde çağır. */
    external fun testConnection(serverIp: String, port: Int, host: String): String

    external fun version(): String

    /** [a,b,c,d,prefix]... -1 [a,b,c,d,prefix]... → include, sonra exclude rotaları. */
    external fun routePlan(serverIp: String, sdkInt: Int): IntArray
}
