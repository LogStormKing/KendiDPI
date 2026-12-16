//! Motoru ayrı bir thread'de, current_thread runtime ile çalıştırır.

use jni::objects::{GlobalRef, JObject, JValue};
use jni::{JNIEnv, JavaVM};
use kendi_core::config::{ClientConfig, ServerConfig};
use kendi_core::policy::Cidr4;
use kendi_core::stats::{ActivityListener, Stats};
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use tokio::sync::watch;

struct Running {
    stop_tx: watch::Sender<bool>,
    thread: JoinHandle<()>,
    stats: Arc<Stats>,
}

static RUNNING: Mutex<Option<Running>> = Mutex::new(None);

/// Kotlin'deki `ActivityListener.onActiveChanged(Z)V` metodunu çağırır.
/// Sadece 0↔1 geçişlerinde çağrılır → Kotlin wake lock'u yalnızca aktif bağlantı varken tutar.
pub struct JniListener {
    vm: JavaVM,
    obj: GlobalRef,
}

impl JniListener {
    pub fn new(env: &mut JNIEnv, obj: JObject) -> jni::errors::Result<Self> {
        Ok(Self {
            vm: env.get_java_vm()?,
            obj: env.new_global_ref(obj)?,
        })
    }
}

impl ActivityListener for JniListener {
    fn on_active_changed(&self, active: bool) {
        if let Ok(mut env) = self.vm.attach_current_thread_permanently() {
            let _ = env.call_method(
                &self.obj,
                "onActiveChanged",
                "(Z)V",
                &[JValue::Bool(active as u8)],
            );
        }
    }
}

fn parse_ip(s: &str) -> Result<Ipv4Addr, String> {
    s.parse().map_err(|_| format!("geçersiz IP: {s}"))
}

fn spawn<F, Fut>(stats: Arc<Stats>, f: F) -> Result<(), String>
where
    F: FnOnce(watch::Receiver<bool>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = std::io::Result<()>>,
{
    let mut g = RUNNING.lock().unwrap();
    // Önceki motor kendi kendine durduysa (hata vb.) kaydını temizle.
    if g.as_ref().is_some_and(|r| r.thread.is_finished()) {
        *g = None;
    }
    if g.is_some() {
        return Err("zaten çalışıyor".into());
    }
    let (stop_tx, stop_rx) = watch::channel(false);
    let thread = std::thread::Builder::new()
        .name("kendi-engine".into())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => return tracing::error!("runtime: {e}"),
            };
            if let Err(e) = rt.block_on(f(stop_rx)) {
                tracing::error!("motor durdu: {e}");
            }
        })
        .map_err(|e| e.to_string())?;
    *g = Some(Running {
        stop_tx,
        thread,
        stats,
    });
    Ok(())
}

pub fn start_server(
    bind: &str,
    port: u16,
    subnet: &str,
    prefix: u8,
    data_dir: &str,
    l: JniListener,
) -> Result<(), String> {
    let mut cfg = ServerConfig::local_test();
    cfg.bind_ip = parse_ip(bind)?;
    cfg.port = port;
    cfg.allowed_subnet = Cidr4::new(parse_ip(subnet)?, prefix);
    if !data_dir.is_empty() {
        // Öğrenilen ClientHello stratejileri burada kalıcı olur.
        cfg.strategy_file = Some(std::path::Path::new(data_dir).join("stratejiler.txt"));
    }
    let stats = Arc::new(Stats::default());
    stats.set_listener(Arc::new(l));
    let s2 = stats.clone();
    spawn(s2, move |rx| kendi_server::Server::new(cfg, stats).run(rx))
}

pub fn start_client(fd: i32, server_ip: &str, port: u16, l: JniListener) -> Result<(), String> {
    let cfg = ClientConfig {
        server_ip: parse_ip(server_ip)?,
        server_port: port,
        ..Default::default()
    };
    let stats = Arc::new(Stats::default());
    stats.set_listener(Arc::new(l));
    let s2 = stats.clone();
    spawn(s2, move |rx| async move {
        #[cfg(unix)]
        {
            // SAFETY: Kotlin `ParcelFileDescriptor.detachFd()` ile sahipliği devretti.
            let dev = unsafe { kendi_client::tun::FdDevice::from_raw(fd)? };
            kendi_client::Client::new(cfg, stats).run(dev, rx).await
        }
        #[cfg(not(unix))]
        {
            let _ = (fd, cfg, stats, rx);
            Err(std::io::Error::other("tun fd sadece unix'te"))
        }
    })
}

pub fn is_running() -> bool {
    RUNNING
        .lock()
        .unwrap()
        .as_ref()
        .is_some_and(|r| !r.thread.is_finished())
}

pub fn stats() -> [i64; 4] {
    use std::sync::atomic::Ordering::Relaxed;
    match RUNNING.lock().unwrap().as_ref() {
        Some(r) => [
            r.stats.active() as i64,
            r.stats.total_conns.load(Relaxed) as i64,
            r.stats.bytes_up.load(Relaxed) as i64,
            r.stats.bytes_down.load(Relaxed) as i64,
        ],
        None => [0; 4],
    }
}

/// Bağlantı testi; kendi geçici runtime'ında çalışır (motordan bağımsız).
pub fn test_connection(ip: &str, port: u16, host: &str) -> String {
    let Ok(ip) = parse_ip(ip) else {
        return format!("✗ geçersiz IP: {ip}");
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return format!("✗ {e}"),
    };
    rt.block_on(kendi_client::probe::run(
        std::net::SocketAddr::from((ip, port)),
        host,
    ))
}

pub fn stop() {
    if let Some(r) = RUNNING.lock().unwrap().take() {
        let _ = r.stop_tx.send(true);
        let _ = r.thread.join();
    }
}

pub fn route_plan_flat(server_ip: &str, sdk: u32) -> Vec<i32> {
    let Ok(ip) = server_ip.parse() else {
        return vec![];
    };
    let p = kendi_client::routes::plan(ip, sdk);
    let push = |v: &mut Vec<i32>, c: &Cidr4| {
        v.extend(c.net.octets().iter().map(|&o| o as i32));
        v.push(c.prefix as i32);
    };
    let mut out = Vec::new();
    p.include.iter().for_each(|c| push(&mut out, c));
    out.push(-1);
    p.exclude.iter().for_each(|c| push(&mut out, c));
    out
}
