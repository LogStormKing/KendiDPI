//! Bağlantı izleyicinin ping döngüsü. Kayıt ve kesinti kararları `core::monitor`'dadır.

use crate::winnet;
use chrono::{DateTime, FixedOffset, Local, Timelike};
use kendidpi_core::monitor::{Durum, Izleyici, AG_GECIDI_YENILE_SN, ARALIK_SN, KAPANIS_NOTU, PING_ZAMAN_ASIMI_MS};
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[derive(Default)]
struct Ortak {
    dur: Mutex<bool>,
    uyandir: Condvar,
    duraklat: AtomicBool,
    son: Mutex<Option<(Durum, Option<u32>)>>,
}

/// Arka planda ping atan izleyici. Bırakılınca durur ve açık kesinti dönemini kapatır.
pub struct IzleyiciDongusu {
    ortak: Arc<Ortak>,
    th: Option<JoinHandle<()>>,
}

fn simdi() -> DateTime<FixedOffset> {
    let t = Local::now().fixed_offset();
    t.with_nanosecond(0).unwrap_or(t)
}

impl IzleyiciDongusu {
    pub fn baslat(klasor: &Path, ttl: u8, ust_sinir: u64) -> std::io::Result<Self> {
        let mut izl = Izleyici::new(klasor);
        izl.ust_sinir = ust_sinir;
        let ortak = Arc::new(Ortak::default());
        let o = Arc::clone(&ortak);
        let th = thread::Builder::new().name("izleyici".into()).spawn(move || {
            dongu(&o, &mut izl, |ip| winnet::icmp_ping(ip, ttl, PING_ZAMAN_ASIMI_MS), winnet::varsayilan_ag_gecidi)
        })?;
        log::info!("Bağlantı izleyici AÇIK (her {ARALIK_SN} sn) -> {}", klasor.display());
        Ok(Self { ortak, th: Some(th) })
    }

    /// Ölçümü geçici olarak keser (ör. hotspot'ta veri harcamamak için).
    pub fn duraklat(&self, evet: bool) {
        self.ortak.duraklat.store(evet, Ordering::Relaxed);
    }

    /// Son turun durumu ve en iyi gecikmesi.
    pub fn son(&self) -> Option<(Durum, Option<u32>)> {
        *self.ortak.son.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Drop for IzleyiciDongusu {
    fn drop(&mut self) {
        *self.ortak.dur.lock().unwrap_or_else(|e| e.into_inner()) = true;
        self.ortak.uyandir.notify_all();
        if let Some(t) = self.th.take() {
            let _ = t.join();
        }
    }
}

fn dongu(
    o: &Ortak,
    izl: &mut Izleyici,
    ping: impl Fn(Ipv4Addr) -> (Option<u32>, String) + Sync,
    ag_gecidi: impl Fn() -> Option<Ipv4Addr>,
) {
    let aralik = Duration::from_secs_f64(ARALIK_SN);
    let mut gecit = ag_gecidi();
    let mut gecit_zamani = Instant::now();
    loop {
        let bas = Instant::now();
        if o.duraklat.load(Ordering::Relaxed) {
            *o.son.lock().unwrap_or_else(|e| e.into_inner()) = None;
        } else {
            let t = simdi();
            izl.gunluk_temizlik(t.date_naive());
            if gecit_zamani.elapsed().as_secs() >= AG_GECIDI_YENILE_SN {
                gecit = ag_gecidi();
                gecit_zamani = Instant::now();
            }
            let mut ipler: Vec<Ipv4Addr> = izl.hedefler.iter().filter_map(|h| h.parse().ok()).collect();
            if let Some(g) = gecit.filter(|g| !ipler.contains(g)) {
                ipler.push(g);
            }
            let sonuc: Vec<(String, Option<u32>, String)> = thread::scope(|s| {
                let isler: Vec<_> = ipler.iter().map(|ip| (ip, s.spawn(|| ping(*ip)))).collect();
                isler
                    .into_iter()
                    .map(|(ip, i)| {
                        let (ms, durum) = i.join().unwrap_or((None, "hata".into()));
                        (ip.to_string(), ms, durum)
                    })
                    .collect()
            });
            izl.tur_isle(t, &sonuc, gecit.map(|g| g.to_string()).as_deref());
            let rtt = izl.son().back().and_then(|x| x.en_iyi_rtt());
            *o.son.lock().unwrap_or_else(|e| e.into_inner()) = Some((izl.durum, rtt));
        }
        let kalan = aralik.saturating_sub(bas.elapsed());
        let g = o.dur.lock().unwrap_or_else(|e| e.into_inner());
        let (g, _) = o.uyandir.wait_timeout_while(g, kalan, |dur| !*dur).unwrap_or_else(|e| e.into_inner());
        if *g {
            break;
        }
    }
    izl.kapat(KAPANIS_NOTU);
    log::info!("Bağlantı izleyici kapandı.");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tur_yazar_durdurulunca_hemen_cikar() {
        let d = tempfile::tempdir().unwrap();
        let o = Arc::new(Ortak::default());
        let mut izl = Izleyici::new(d.path());
        let o2 = Arc::clone(&o);
        let t0 = Instant::now();
        let durdur = thread::spawn(move || {
            thread::sleep(Duration::from_millis(300));
            *o2.dur.lock().unwrap() = true;
            o2.uyandir.notify_all();
        });
        dongu(&o, &mut izl, |ip| (Some(u32::from(ip.octets()[0])), "ok".into()), || Some(Ipv4Addr::new(192, 168, 1, 1)));
        durdur.join().unwrap();
        assert!(t0.elapsed() < Duration::from_millis(1500), "2 sn'lik beklemeyi beklememeli");
        assert_eq!(*o.son.lock().unwrap(), Some((Durum::Normal, Some(1))));
        let csv = std::fs::read_dir(d.path()).unwrap().next().unwrap().unwrap().path();
        let m = std::fs::read_to_string(csv).unwrap();
        assert!(m.contains("1.1.1.1,1,ok,hedef") && m.contains("192.168.1.1,192,ok,ağ geçidi"), "{m}");
    }
}
