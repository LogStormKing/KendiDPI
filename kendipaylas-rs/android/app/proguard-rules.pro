# Rust (JNI) bu sınıfları/metotları isimleriyle çağırıyor: küçültme sırasında silinmesin.
-keep class com.kendipaylas.Native { *; }
-keep interface com.kendipaylas.Native$ActivityListener { *; }
-keep class * implements com.kendipaylas.Native$ActivityListener { void onActiveChanged(boolean); }
