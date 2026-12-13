//! JNI köprüsü. Kotlin tarafı: `android/app/src/main/java/com/kendipaylas/Native.kt`.
//!
//! Kural: Kotlin İNCE kalır. Mantık burada. Kotlin sadece:
//!   - start/stop çağırır,
//!   - tun fd'yi verir,
//!   - `onActiveChanged(Boolean)` callback'i ile wake lock / Wi-Fi lock'u açıp kapatır,
//!   - istatistik ve bağlantı testi sonucunu ekranda gösterir.
//!
//! Her motor (server ya da client) kendi thread'inde **current_thread** tokio runtime'ı ile döner.

mod engine;
mod logcat;

use jni::objects::{JClass, JObject, JString};
use jni::sys::{jboolean, jint, jintArray, jlongArray, jstring, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;

fn get(env: &mut JNIEnv, s: &JString) -> Result<String, String> {
    env.get_string(s).map(Into::into).map_err(|e| e.to_string())
}

/// `Native.startServer(bindIp, port, subnetIp, subnetPrefix, dataDir, listener)`
#[no_mangle]
pub extern "system" fn Java_com_kendipaylas_Native_startServer<'l>(
    mut env: JNIEnv<'l>,
    _cls: JClass<'l>,
    bind_ip: JString<'l>,
    port: jint,
    subnet_ip: JString<'l>,
    subnet_prefix: jint,
    data_dir: JString<'l>,
    listener: JObject<'l>,
) -> jboolean {
    logcat::init();
    let res = (|| -> Result<(), String> {
        let bind = get(&mut env, &bind_ip)?;
        let subnet = get(&mut env, &subnet_ip)?;
        let dir = get(&mut env, &data_dir)?;
        let l = engine::JniListener::new(&mut env, listener).map_err(|e| e.to_string())?;
        engine::start_server(&bind, port as u16, &subnet, subnet_prefix as u8, &dir, l)
    })();
    report(res)
}

/// `Native.startClient(tunFd, serverIp, serverPort, listener)` — fd'nin sahipliği Rust'a geçer.
#[no_mangle]
pub extern "system" fn Java_com_kendipaylas_Native_startClient<'l>(
    mut env: JNIEnv<'l>,
    _cls: JClass<'l>,
    tun_fd: jint,
    server_ip: JString<'l>,
    server_port: jint,
    listener: JObject<'l>,
) -> jboolean {
    logcat::init();
    let res = (|| -> Result<(), String> {
        let ip = get(&mut env, &server_ip)?;
        let l = engine::JniListener::new(&mut env, listener).map_err(|e| e.to_string())?;
        engine::start_client(tun_fd, &ip, server_port as u16, l)
    })();
    report(res)
}

/// `Native.stop()` — çalışan motoru durdurur (yoksa bir şey yapmaz).
#[no_mangle]
pub extern "system" fn Java_com_kendipaylas_Native_stop<'l>(_env: JNIEnv<'l>, _cls: JClass<'l>) {
    engine::stop();
}

/// `Native.isRunning()`
#[no_mangle]
pub extern "system" fn Java_com_kendipaylas_Native_isRunning<'l>(
    _env: JNIEnv<'l>,
    _cls: JClass<'l>,
) -> jboolean {
    if engine::is_running() {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

/// `Native.stats()` → [aktif, toplam, yukarı bayt, aşağı bayt]. Motor yoksa sıfırlar.
#[no_mangle]
pub extern "system" fn Java_com_kendipaylas_Native_stats<'l>(
    env: JNIEnv<'l>,
    _cls: JClass<'l>,
) -> jlongArray {
    let v = engine::stats();
    match env.new_long_array(4) {
        Ok(arr) => {
            let _ = env.set_long_array_region(&arr, 0, &v);
            arr.into_raw()
        }
        Err(_) => std::ptr::null_mut(),
    }
}

/// `Native.testConnection(serverIp, port, host)` → Türkçe sonuç metni.
/// BLOKLAR (en fazla ~25 sn): Kotlin bunu arka plan thread'inde çağırmalı.
#[no_mangle]
pub extern "system" fn Java_com_kendipaylas_Native_testConnection<'l>(
    mut env: JNIEnv<'l>,
    _cls: JClass<'l>,
    server_ip: JString<'l>,
    port: jint,
    host: JString<'l>,
) -> jstring {
    logcat::init();
    let text = match (get(&mut env, &server_ip), get(&mut env, &host)) {
        (Ok(ip), Ok(h)) => engine::test_connection(&ip, port as u16, &h),
        _ => "✗ geçersiz parametre".into(),
    };
    env.new_string(text)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

/// `Native.version()`
#[no_mangle]
pub extern "system" fn Java_com_kendipaylas_Native_version<'l>(
    env: JNIEnv<'l>,
    _cls: JClass<'l>,
) -> jstring {
    env.new_string(kendi_core::VERSION)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

/// `Native.routePlan(serverIp, sdkInt)` → [a,b,c,d,prefix, ...] include rotaları, ardından
/// -1 ayırıcı, ardından exclude rotaları. Kotlin bunu VpnService.Builder'a uygular.
#[no_mangle]
pub extern "system" fn Java_com_kendipaylas_Native_routePlan<'l>(
    mut env: JNIEnv<'l>,
    _cls: JClass<'l>,
    server_ip: JString<'l>,
    sdk_int: jint,
) -> jintArray {
    let Ok(ip) = get(&mut env, &server_ip) else {
        return std::ptr::null_mut();
    };
    let flat = engine::route_plan_flat(&ip, sdk_int as u32);
    match env.new_int_array(flat.len() as i32) {
        Ok(arr) => {
            let _ = env.set_int_array_region(&arr, 0, &flat);
            arr.into_raw()
        }
        Err(_) => std::ptr::null_mut(),
    }
}

fn report(r: Result<(), String>) -> jboolean {
    match r {
        Ok(()) => JNI_TRUE,
        Err(e) => {
            tracing::error!("başlatılamadı: {e}");
            JNI_FALSE
        }
    }
}
