//! JNI köprüsü → libkendi.so. Java karşılığı: `android/src/com/burak/kendidpi/Motor.java`.
//!
//! Java ince kalır: servisleri açar, tun'u verir, DoH isteğini yapar, sayaçları gösterir.
#![cfg(target_os = "android")]

mod gunluk;

use jni::objects::{GlobalRef, JByteArray, JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jbyteArray, jint, jlong, jlongArray, jstring};
use jni::{JNIEnv, JavaVM};
use kendi_motor::engine::Engine;
use kendi_motor::server::{Server, PORT};
use kendi_motor::socks::Dial;
use kendi_motor::stats::Stats;
use kendi_motor::tunnel::{self, Mode};
use kendi_motor::{probe, Shared};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr::null_mut;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

static SHARED: OnceLock<Arc<Shared>> = OnceLock::new();
static JAVA: OnceLock<(JavaVM, GlobalRef)> = OnceLock::new();
static TUNNEL: Mutex<Option<Engine>> = Mutex::new(None);
static SHARE: Mutex<Option<Engine>> = Mutex::new(None);

const TUNEL: jint = 0;
const PAYLASIM: jint = 1;

fn kilit(m: &'static Mutex<Option<Engine>>) -> MutexGuard<'static, Option<Engine>> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn shared() -> &'static Arc<Shared> {
    SHARED.get_or_init(|| Shared::new(None))
}

/// Java'daki `Motor.Geri` nesnesini çağırır. Motor iş parçacıkları Java'ya bağlı kaldığı için yerel
/// referanslar kendi çerçevesinde açılır, yoksa hiç bırakılmazlardı.
fn java(f: impl FnOnce(&mut JNIEnv, &JObject) -> jni::errors::Result<()>) {
    let Some((vm, geri)) = JAVA.get() else { return };
    let Ok(mut env) = vm.attach_current_thread_permanently() else { return };
    let r = env.with_local_frame(8, |env| f(env, geri.as_obj()));
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_describe();
        let _ = env.exception_clear();
    }
    if let Err(e) = r {
        log::warn!("Java çağrısı: {e}");
    }
}

fn metin(env: &mut JNIEnv, s: &JString) -> String {
    if s.is_null() {
        return String::new();
    }
    env.get_string(s).map(Into::into).unwrap_or_default()
}

fn dizgi(env: &JNIEnv, s: &str) -> jstring {
    env.new_string(s).map_or(null_mut(), |s| s.into_raw())
}

/// Başarıda `null`, hatada kullanıcıya gösterilecek metin.
fn sonuc(env: &JNIEnv, r: Result<Engine, String>, yer: &'static Mutex<Option<Engine>>) -> jstring {
    match r {
        Ok(e) => {
            *kilit(yer) = Some(e);
            null_mut()
        }
        Err(e) => {
            log::error!("başlatılamadı: {e}");
            dizgi(env, &e)
        }
    }
}

fn durdu(hangi: jint) -> impl FnOnce(String) + Send + 'static {
    move |neden| {
        java(|env, geri| {
            let n = env.new_string(neden)?;
            env.call_method(geri, "durdu", "(ILjava/lang/String;)V", &[JValue::Int(hangi), JValue::Object(&n)])?;
            Ok(())
        })
    }
}

/// `kur(String klasor, Geri geri)`: süreç başına bir kez.
#[no_mangle]
pub extern "system" fn Java_com_burak_kendidpi_Motor_kur<'l>(
    mut env: JNIEnv<'l>,
    _c: JClass<'l>,
    klasor: JString<'l>,
    geri: JObject<'l>,
) {
    gunluk::kur();
    let dosya = std::path::Path::new(&metin(&mut env, &klasor)).join("yontemler.txt");
    let _ = SHARED.set(Shared::new(Some(dosya)));
    if let (Ok(vm), Ok(g)) = (env.get_java_vm(), env.new_global_ref(geri)) {
        let _ = JAVA.set((vm, g));
    }
    shared().resolver.set_doh(Box::new(|id, soru| {
        java(|env, geri| {
            let b = env.byte_array_from_slice(soru)?;
            env.call_method(geri, "doh", "(J[B)V", &[JValue::Long(id as jlong), JValue::Object(&b)])?;
            Ok(())
        })
    }));
}

/// `dohCevabi(long id, byte[] cevap)`: cevap alınamadıysa `null`.
#[no_mangle]
pub extern "system" fn Java_com_burak_kendidpi_Motor_dohCevabi<'l>(
    env: JNIEnv<'l>,
    _c: JClass<'l>,
    id: jlong,
    cevap: JByteArray<'l>,
) {
    let c = if cevap.is_null() { None } else { env.convert_byte_array(&cevap).ok() };
    shared().resolver.doh_answer(id as u64, c);
}

/// `siteler(String)`: satır satır alan adları. Çalışırken de değişebilir.
#[no_mangle]
pub extern "system" fn Java_com_burak_kendidpi_Motor_siteler<'l>(mut env: JNIEnv<'l>, _c: JClass<'l>, s: JString<'l>) {
    let s = metin(&mut env, &s);
    shared().set_domains(s.lines().filter(|l| !l.is_empty()).map(str::to_string).collect());
}

/// `dns(String)`: etkin ağın DNS sunucuları, satır satır IP.
#[no_mangle]
pub extern "system" fn Java_com_burak_kendidpi_Motor_dns<'l>(mut env: JNIEnv<'l>, _c: JClass<'l>, s: JString<'l>) {
    let s = metin(&mut env, &s);
    shared().resolver.set_upstream(s.lines().filter_map(|l| Some((l.parse::<IpAddr>().ok()?, 53).into())).collect());
}

fn tunel_ac(fd: jint, mode: Mode) -> Result<Engine, String> {
    // SAFETY: Java `detachFd()` ile sahipliği devretti; buradan sonra her yolda kapanır.
    let tun = unsafe { OwnedFd::from_raw_fd(fd) };
    drop(kilit(&TUNNEL).take());
    let stats = Arc::new(Stats::default());
    let (sh, st) = (shared().clone(), stats.clone());
    Engine::spawn("kendi-tunel", stats, durdu(TUNEL), move |stop| tunnel::run(tun, mode, sh, st, stop))
        .map_err(|e| e.to_string())
}

/// `engelAsma(int fd)`
#[no_mangle]
pub extern "system" fn Java_com_burak_kendidpi_Motor_engelAsma<'l>(env: JNIEnv<'l>, _c: JClass<'l>, fd: jint) -> jstring {
    sonuc(&env, tunel_ac(fd, Mode::Unblock), &TUNNEL)
}

/// `baglan(int fd, String ip, long ag)`: `ag` = hotspot Wi-Fi'ının `Network.getNetworkHandle()`'ı.
#[no_mangle]
pub extern "system" fn Java_com_burak_kendidpi_Motor_baglan<'l>(
    mut env: JNIEnv<'l>,
    _c: JClass<'l>,
    fd: jint,
    ip: JString<'l>,
    ag: jlong,
) -> jstring {
    // Adres bozuk olsa da fd sahiplenilip kapatılır.
    let r = match paylasan(&mut env, &ip, ag) {
        Some(d) => tunel_ac(fd, Mode::Connect(d)),
        None => {
            // SAFETY: bkz. `tunel_ac`.
            drop(unsafe { OwnedFd::from_raw_fd(fd) });
            Err("geçersiz adres".into())
        }
    };
    sonuc(&env, r, &TUNNEL)
}

#[no_mangle]
pub extern "system" fn Java_com_burak_kendidpi_Motor_tunelDurdur<'l>(_e: JNIEnv<'l>, _c: JClass<'l>) {
    let e = kilit(&TUNNEL).take(); // beklerken kilit tutulmaz
    drop(e);
}

/// `paylas(String adresler)`: satır satır `ip/önek`. Wi-Fi, USB ve Bluetooth paylaşımı aynı anda açık olabilir;
/// her birinin adresinde ayrı dinlenir, sayaçlar ortaktır.
#[no_mangle]
pub extern "system" fn Java_com_burak_kendidpi_Motor_paylas<'l>(
    mut env: JNIEnv<'l>,
    _c: JClass<'l>,
    adresler: JString<'l>,
) -> jstring {
    drop(kilit(&SHARE).take());
    let adresler = metin(&mut env, &adresler);
    let ac = || -> io::Result<Engine> {
        let stats = Stats::with_listener(|acik| {
            java(|env, geri| {
                env.call_method(geri, "veriAkiyor", "(Z)V", &[JValue::Bool(acik as u8)])?;
                Ok(())
            })
        });
        let mut acilan = Vec::new();
        for a in adresler.lines() {
            let (ip, prefix) = a.split_once('/').ok_or(io::ErrorKind::InvalidInput)?;
            let ip: Ipv4Addr = ip.parse().map_err(io::Error::other)?;
            let prefix = prefix.parse().map_err(io::Error::other)?;
            let l = std::net::TcpListener::bind((ip, PORT))?;
            l.set_nonblocking(true)?;
            acilan.push((l, Server { shared: shared().clone(), stats: stats.clone(), ip, prefix, guard: true }));
        }
        Engine::spawn("kendi-paylas", stats, durdu(PAYLASIM), move |stop| async move {
            let mut isler = tokio::task::JoinSet::new();
            for (l, s) in acilan {
                isler.spawn(s.run(tokio::net::TcpListener::from_std(l)?, stop.clone()));
            }
            while let Some(r) = isler.join_next().await {
                r.map_err(io::Error::other)??;
            }
            Ok(())
        })
    };
    let r = ac().map_err(|e| match e.kind() {
        io::ErrorKind::AddrInUse => format!("{PORT} numaralı port dolu. Eski KendiPaylaş açıksa önce onu durdur."),
        _ => e.to_string(),
    });
    sonuc(&env, r, &SHARE)
}

#[no_mangle]
pub extern "system" fn Java_com_burak_kendidpi_Motor_paylasDurdur<'l>(_e: JNIEnv<'l>, _c: JClass<'l>) {
    let e = kilit(&SHARE).take();
    drop(e);
}

/// `sayaclar(boolean paylasim)` → [açık, toplam, giden, gelen, bölünen, dns, quic, açılamayan, DoH'suz,
/// paylaşana ulaşamama], motor
/// kapalıysa `null`.
#[no_mangle]
pub extern "system" fn Java_com_burak_kendidpi_Motor_sayaclar<'l>(
    env: JNIEnv<'l>,
    _c: JClass<'l>,
    paylasim: jboolean,
) -> jlongArray {
    let g = kilit(if paylasim != 0 { &SHARE } else { &TUNNEL });
    let Some(e) = g.as_ref().filter(|e| e.is_running()) else { return null_mut() };
    let s = &e.stats;
    let v = [&s.active, &s.total, &s.up, &s.down, &s.split, &s.dns, &s.quic, &s.failed, &shared().resolver.fallbacks, &*s.missed]
        .map(|a| a.load(Relaxed) as jlong);
    let Ok(d) = env.new_long_array(v.len() as i32) else { return null_mut() };
    let _ = env.set_long_array_region(&d, 0, &v);
    d.into_raw()
}

fn kisa_is<T>(f: impl std::future::Future<Output = T>) -> io::Result<T> {
    Ok(tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(f))
}

#[link(name = "android")]
extern "C" {
    fn android_setsocknetwork(network: u64, fd: i32) -> i32;
}

/// Paylaşan telefonun adresi; ona giden soketler `ag` üzerinden çıkar (0 = varsayılan ağ).
fn paylasan(env: &mut JNIEnv, ip: &JString, ag: jlong) -> Option<Dial> {
    let adr = (metin(env, ip).trim().parse::<Ipv4Addr>().ok()?, PORT).into();
    if ag == 0 {
        return Some(Dial::new(adr));
    }
    Some(Dial::prepared(adr, move |s| {
        // SAFETY: fd çağrı boyunca açık.
        if unsafe { android_setsocknetwork(ag as u64, s.as_raw_fd()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }))
}

/// `paylasimVarMi(String ip, long ag)`: en çok 3 sn bekler, arka planda çağrılmalı.
#[no_mangle]
pub extern "system" fn Java_com_burak_kendidpi_Motor_paylasimVarMi<'l>(
    mut env: JNIEnv<'l>,
    _c: JClass<'l>,
    ip: JString<'l>,
    ag: jlong,
) -> jboolean {
    let Some(d) = paylasan(&mut env, &ip, ag) else { return 0 };
    matches!(kisa_is(probe::ping(&d)), Ok(Ok(()))) as jboolean
}

/// `sina(String ip, long ag)` → ekranda gösterilecek sonuç. En çok ~25 sn, arka planda çağrılmalı.
#[no_mangle]
pub extern "system" fn Java_com_burak_kendidpi_Motor_sina<'l>(
    mut env: JNIEnv<'l>,
    _c: JClass<'l>,
    ip: JString<'l>,
    ag: jlong,
) -> jstring {
    let m = match paylasan(&mut env, &ip, ag) {
        Some(d) => kisa_is(probe::run(&d)).unwrap_or_else(|e| format!("✗ {e}")),
        None => "✗ Geçersiz adres".into(),
    };
    dizgi(&env, &m)
}

/// `duzelt(String)`: yazılan adresi alan adına çevirir, olmuyorsa `null`.
#[no_mangle]
pub extern "system" fn Java_com_burak_kendidpi_Motor_duzelt<'l>(mut env: JNIEnv<'l>, _c: JClass<'l>, s: JString<'l>) -> jstring {
    let d = kendidpi_core::domains::normalize(&metin(&mut env, &s))
        .filter(|d| !kendidpi_core::domains::is_public_suffix(d));
    d.map_or(null_mut(), |d| dizgi(&env, &d))
}

/// `hazirListeler()` → her satır `Ad|alan1,alan2`. Masaüstü sürümüyle aynı liste.
#[no_mangle]
pub extern "system" fn Java_com_burak_kendidpi_Motor_hazirListeler<'l>(env: JNIEnv<'l>, _c: JClass<'l>) -> jstring {
    let s: Vec<String> = kendidpi_core::domains::PRESETS.iter().map(|(ad, d)| format!("{ad}|{}", d.join(","))).collect();
    dizgi(&env, &s.join("\n"))
}

/// `qr(String)` → kenar × kenar bayt (1 = koyu).
#[no_mangle]
pub extern "system" fn Java_com_burak_kendidpi_Motor_qr<'l>(mut env: JNIEnv<'l>, _c: JClass<'l>, s: JString<'l>) -> jbyteArray {
    use qrcodegen::{QrCode, QrCodeEcc};
    let Ok(q) = QrCode::encode_text(&metin(&mut env, &s), QrCodeEcc::Medium) else { return null_mut() };
    let n = q.size();
    let b: Vec<u8> = (0..n * n).map(|i| q.get_module(i % n, i / n) as u8).collect();
    env.byte_array_from_slice(&b).map_or(null_mut(), |b| b.into_raw())
}

#[no_mangle]
pub extern "system" fn Java_com_burak_kendidpi_Motor_surum<'l>(env: JNIEnv<'l>, _c: JClass<'l>) -> jstring {
    dizgi(&env, kendi_motor::VERSION)
}
