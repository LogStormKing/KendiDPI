//! Ana pencere. Yalnız [`Durum`]'u gösterir ve denetleyiciye [`Komut`] yollar.

use crate::denetleyici::{bayt, bugun, guncellemeyi_ertele, Durum, Komut, Motor, Ortak, Test, Yenilik};
use crate::gunluk;
use crate::secenekler::virgullu;
use crate::{ac as ac_dosya, BASLIK, LOGO, VERSION};
use kendidpi_core::{domains, hotspot, monitor};
use kendidpi_engine::guncelleyici::kurulabilir;
use kendidpi_engine::ogren::{self, Grup, Ogrenici};
use kendidpi_engine::workers::QuicModu;
use kendidpi_ui::egui::{self, RichText, Sense, Ui};
use kendidpi_ui::{self as ui_, eframe, win, Kart, Ton};
use serde_json::json;
use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

/// Pencereyi açar; kapanınca döner.
pub fn ac(o: &Arc<Ortak>) -> eframe::Result {
    let logo = ui_::png(LOGO);
    let s = ui_::secenekler(BASLIK, logo.clone(), [980.0, 720.0], [760.0, 540.0]);
    let o2 = Arc::clone(o);
    o.pencere.store(true, Ordering::Release);
    let r = eframe::run_native(
        BASLIK,
        s,
        Box::new(move |cc| {
            ui_::stil(&cc.egui_ctx);
            *o2.ctx.lock().unwrap_or_else(|e| e.into_inner()) = Some(cc.egui_ctx.clone());
            let doku = ui_::doku(&cc.egui_ctx, "logo", &logo);
            Ok(Box::new(Pencere::yeni(o2, doku)))
        }),
    );
    *o.ctx.lock().unwrap_or_else(|e| e.into_inner()) = None;
    o.pencere.store(false, Ordering::Release);
    r
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sekme {
    Genel,
    Uygulamalar,
    Kayit,
    Ayarlar,
}

/// "Uygulamayı öğret" kutusu.
struct Ogretme {
    dinleyen: Option<Ogrenici>,
    gruplar: Vec<Grup>,
    zaten: Vec<String>,
    /// Kullanıcının elle değiştirdiği işaretler
    isaret: HashMap<String, bool>,
    ad: String,
    hata: String,
    son: Instant,
}

/// Metin olarak düzenlenen ayarlar ("Uygula"ya basılınca yazılır).
#[derive(PartialEq, Clone)]
struct MetinAyarlari {
    doh: String,
    istisna: String,
    split: String,
    forward_ttl: String,
}

struct Pencere {
    o: Arc<Ortak>,
    logo: Option<egui::TextureHandle>,
    sekme: Sekme,
    giris: String,
    secili: BTreeSet<String>,
    bolumler: Vec<(String, Vec<String>)>,
    liste_mtime: Option<SystemTime>,
    liste_son: Option<Instant>,
    ogret: Option<Ogretme>,
    metin: MetinAyarlari,
}

fn metin_ayarlari(o: &Ortak) -> MetinAyarlari {
    let a = o.ayar();
    let f = a.int("forward_ttl");
    MetinAyarlari {
        doh: a.str("doh").to_string(),
        istisna: a.strings("dns_istisna").join(", "),
        split: a.str("split").to_string(),
        forward_ttl: if f > 0 { f.to_string() } else { String::new() },
    }
}

/// Metin ayarlarını denetler: (doh, istisna, split, forward_ttl) ya da hata.
fn metni_coz(m: &MetinAyarlari) -> Result<(String, Vec<String>, String, i64), String> {
    let doh = virgullu(&m.doh);
    if let Some(k) = doh.iter().find(|s| s.parse::<std::net::IpAddr>().is_err() && !s.starts_with("https://")) {
        return Err(format!("DoH sunucusu IP adresi ya da https:// adresi olmalı: {k}"));
    }
    let mut istisna = Vec::new();
    for x in virgullu(&m.istisna) {
        istisna.push(domains::normalize(&x).ok_or_else(|| format!("Geçerli alan adı değil: {x}"))?);
    }
    let split = m.split.trim();
    let gecerli = |p: &str| matches!(p, "sni" | "midsni") || p.parse::<u16>().is_ok_and(|n| n > 0);
    if split.is_empty() || !split.split(',').all(|p| gecerli(p.trim())) {
        return Err("Bölme noktaları sayı, sni ya da midsni olmalı (ör. 1,midsni)".into());
    }
    let ttl = match m.forward_ttl.trim() {
        "" => 0,
        t => t.parse::<i64>().ok().filter(|t| (1..=255).contains(t)).ok_or("WSL TTL'i 1-255 arasında olmalı")?,
    };
    Ok((doh.join(","), istisna, split.to_string(), ttl))
}

/// Motorun sayaçları (kartlar için).
#[derive(Default, Clone, Copy)]
struct Sayilar {
    duzeltilen: u64,
    aktarilan: u64,
    bolunen: u64,
    gorulen: u64,
    dns: u64,
    dns_onbellek: u64,
    dns_hata: u64,
    dns_yerel: u64,
    doh_kapali: bool,
}

/// Genel sekmesindeki kartlar.
fn kartlari_hazirla(d: &Durum, s: Sayilar, ttl: u8, dns_acik: bool, alan: usize, bugunku: i64) -> Vec<Kart> {
    let acik = d.motor == Motor::Calisiyor;
    let t = u32::from(ttl);
    let koruma = match d.hops {
        None => Kart::yeni("HOTSPOT KORUMASI", "…", "Kontrol ediliyor", Ton::Soluk),
        Some(h) => {
            let v = |x: Option<u32>| x.map_or("?".to_string(), |x| x.to_string());
            let degerler = format!("IPv4 {} / IPv6 {}", v(h.ipv4), v(h.ipv6));
            let iyi = hotspot::ttl_state(h, t) == Some(true) && d.cakisan.is_empty();
            match (iyi, acik) {
                (true, true) => Kart::yeni("HOTSPOT KORUMASI", "Açık", format!("TTL {ttl} ({degerler}). Bekçi {} paketi, WSL / sanal makine için {} paketi düzeltti.", s.duzeltilen, s.aktarilan), Ton::Iyi),
                (true, false) => Kart::yeni("HOTSPOT KORUMASI", "Bekçi kapalı", format!("Sistem ayarı doğru ({degerler}) ama bekçi çalışmıyor."), Ton::Bilgi),
                (false, true) => Kart::yeni("HOTSPOT KORUMASI", "Bekçi düzeltiyor", format!("Sistem TTL'i {degerler}; bekçi her paketi {ttl} yapıyor ({} paket).", s.duzeltilen), Ton::Uyari),
                (false, false) => Kart::yeni("HOTSPOT KORUMASI", "Risk var", format!("Sistem TTL'i {degerler} ({ttl} olmalı). Başlat'a bas."), Ton::Kotu),
            }
        }
    };
    let dpi = if acik {
        Kart::yeni("ENGELLİ SİTELER", format!("{} bağlantı açıldı", s.bolunen), format!("Listede {alan} alan adı. {} HTTPS bağlantısı görüldü.", s.gorulen), Ton::Iyi)
    } else {
        Kart::yeni("ENGELLİ SİTELER", "Kapalı", format!("Listede {alan} alan adı."), Ton::Soluk)
    };
    let dns = if !dns_acik {
        Kart::yeni("ŞİFRELİ DNS", "Kapalı", "Ayarlardan kapatılmış.", Ton::Soluk)
    } else if !acik {
        Kart::yeni("ŞİFRELİ DNS", "Kapalı", "Program çalışırken açılır.", Ton::Soluk)
    } else if s.doh_kapali {
        Kart::yeni("ŞİFRELİ DNS", "Ulaşılamıyor", format!("Şifreli DNS sunucularına bağlanılamıyor ({} sorgu). Düzelince kendiliğinden döner.", s.dns_hata), Ton::Kotu)
    } else {
        Kart::yeni("ŞİFRELİ DNS", format!("{} sorgu", s.dns), format!("Önbellekten {}, yerel ağa bırakılan {}, başarısız {}.", s.dns_onbellek, s.dns_yerel, s.dns_hata), Ton::Iyi)
    };
    let ag = match (&d.net, d.hotspot) {
        (None, _) => Kart::yeni("BAĞLANTI", "…", "Ağ okunuyor", Ton::Soluk),
        (Some(n), _) if n.iface.is_none() => Kart::yeni("BAĞLANTI", "Bağlantı yok", "İnternete bağlı bir bağdaştırıcı yok.", Ton::Soluk),
        (Some(n), h) => {
            let ad = n.ssid.as_ref().or(n.iface.as_ref()).cloned().unwrap_or_default();
            match h {
                Some(neden) => Kart::yeni("BAĞLANTI", "Telefon hotspot'u", format!("{ad} · {neden}"), if acik { Ton::Iyi } else { Ton::Kotu }),
                None => Kart::yeni("BAĞLANTI", "Normal ağ", format!("{ad} · hotspot değil. Yanlışsa: Ayarlar > Bu ağ hotspot."), Ton::Soluk),
            }
        }
    };
    let veri = Kart::yeni("VERİ", format!("↓ {}   ↑ {}", bayt(d.rx), bayt(d.tx)), format!("Program açıldığından beri. Hotspot'ta bugün: {}.", bayt(bugunku)), Ton::Bilgi);
    let olcum = match d.olcum {
        None => Kart::yeni("BAĞLANTI KALİTESİ", "–", "İzleyici kapalı ya da duraklatıldı.", Ton::Soluk),
        Some((monitor::Durum::Normal, Some(ms))) => Kart::yeni("BAĞLANTI KALİTESİ", format!("{ms} ms"), "1.1.1.1 ve 8.8.8.8'e gecikme. Kesintiler loglar klasörüne yazılır.", if ms < 100 { Ton::Iyi } else { Ton::Uyari }),
        Some((monitor::Durum::Normal, None)) => Kart::yeni("BAĞLANTI KALİTESİ", "Yanıt yok", "Son ping yanıtsız kaldı.", Ton::Uyari),
        Some((x, ms)) => Kart::yeni("BAĞLANTI KALİTESİ", x.metin(), ms.map_or("Yanıt gelmiyor.".to_string(), |m| format!("Gecikme {m} ms.")), Ton::Kotu),
    };
    vec![koruma, dpi, dns, ag, veri, olcum]
}

fn test_yazisi(s: &kendidpi_engine::site_testi::Sonuc) -> (Ton, String) {
    let (ton, mut m) = match s.kod {
        "open" => (Ton::Iyi, "✔  engel yok".to_string()),
        "fixed" => (Ton::Iyi, format!("✔  açıldı ({})", s.yontem.unwrap_or("?"))),
        "ip" => (Ton::Kotu, "✖  IP engeli · VPN gerekir".into()),
        "vpn" => (Ton::Kotu, "✖  açılamadı · VPN gerekir".into()),
        "dpi_off" => (Ton::Uyari, "!  DPI engeli · Başlat'a bas".into()),
        "dns" => (Ton::Uyari, "!  şifreli DNS'e ulaşılamadı".into()),
        _ => (Ton::Soluk, "–  adres yok, test edilemedi".into()),
    };
    if s.dns_engelli {
        m.push_str(" · DNS engeli");
    }
    (ton, m)
}

fn hata_kutusu(m: &str) {
    win::mesaj(BASLIK, m, win::Tur::Hata);
}

impl Pencere {
    fn yeni(o: Arc<Ortak>, logo: Option<egui::TextureHandle>) -> Self {
        let metin = metin_ayarlari(&o);
        Pencere {
            o,
            logo,
            sekme: Sekme::Genel,
            giris: String::new(),
            secili: BTreeSet::new(),
            bolumler: Vec::new(),
            liste_mtime: None,
            liste_son: None,
            ogret: None,
            metin,
        }
    }

    fn yol(&self) -> &Path {
        &self.o.args.domains
    }

    /// domains.txt değiştiyse yeniden okur (en fazla saniyede bir).
    fn listeyi_oku(&mut self, zorla: bool) {
        if !zorla && self.liste_son.is_some_and(|t| t.elapsed() < Duration::from_secs(1)) {
            return;
        }
        self.liste_son = Some(Instant::now());
        let m = std::fs::metadata(self.yol()).and_then(|m| m.modified()).ok();
        if zorla || m != self.liste_mtime {
            self.liste_mtime = m;
            self.bolumler = domains::read_sections(self.yol());
            let var: BTreeSet<&String> = self.bolumler.iter().flat_map(|(_, d)| d).collect();
            self.secili.retain(|s| var.contains(s));
        }
    }

    fn sonuc<T>(&mut self, r: std::io::Result<T>) -> Option<T> {
        self.listeyi_oku(true);
        r.map_err(|e| hata_kutusu(&format!("Liste kaydedilemedi: {e}"))).ok()
    }

    fn sayilar(&self) -> Sayilar {
        let s = &self.o.stats;
        let o = Ordering::Relaxed;
        Sayilar {
            duzeltilen: s.guard_fixed.load(o),
            aktarilan: s.fwd_fixed.load(o),
            bolunen: s.dpi_split.load(o),
            gorulen: s.dpi_hello.load(o),
            dns: s.dns_answered.load(o),
            dns_onbellek: s.dns_cached.load(o),
            dns_hata: s.dns_failed.load(o),
            dns_yerel: s.dns_local.load(o),
            doh_kapali: s.doh_down.load(o),
        }
    }

    // ------------------------------------------------------------ üst kısım
    fn ust(&mut self, ui: &mut Ui, d: &Durum) {
        let (metin, ton) = match d.motor {
            Motor::Calisiyor => ("●  Çalışıyor", Ton::Iyi),
            Motor::Kapali => ("●  Kapalı", Ton::Soluk),
            Motor::Basliyor => ("●  Başlatılıyor…", Ton::Bilgi),
            Motor::Duruyor => ("●  Durduruluyor…", Ton::Bilgi),
        };
        ui_::ust_bant(ui, self.logo.as_ref(), "Kendi DPI", "DPI atlatma, şifreli DNS ve TTL normalleştirme", |ui| {
            let (yazi, renk, k) = match d.motor {
                Motor::Calisiyor | Motor::Duruyor => ("Durdur", ui_::KIRMIZI, Komut::Durdur),
                _ => ("Başlat", ui_::VURGU, Komut::Baslat),
            };
            let bos = matches!(d.motor, Motor::Calisiyor | Motor::Kapali);
            if ui.add_enabled(bos, ui_::dolu(yazi, renk).min_size(egui::vec2(104.0, 36.0))).clicked() {
                self.o.gonder(k);
            }
            ui_::hap(ui, metin, ton);
        });
        if !d.cakisan.is_empty() {
            let adlar: Vec<&str> = d.cakisan.iter().map(|c| c.0).collect();
            ui_::serit(ui, Ton::Uyari, |ui| {
                ui.horizontal(|ui| {
                    if ui.button("Kapat").clicked()
                        && win::onay(BASLIK, &format!("{} kapatılsın mı?\n\nProgram sonlandırılır ve yüklediği WinDivert sürücüsü durdurulur. Kendi DPI çalışıyorsa yeniden başlatılır. Windows hizmeti olarak kuruluysa bilgisayar açılışında yine başlar.", adlar.join(", ")))
                    {
                        self.o.gonder(Komut::CakisanlariKapat);
                    }
                    ui.label(ui_::kalin(format!("⚠  {}: {}", adlar.join(", "), d.cakisan[0].1), 14.0).color(ui_::TURUNCU));
                });
            });
        } else if d.hotspot.is_some() && d.motor == Motor::Kapali {
            ui_::serit(ui, Ton::Uyari, |ui| {
                ui.label(ui_::kalin("⚠  Telefon hotspot'una bağlısın ama Kendi DPI kapalı: TTL normalleştirme çalışmıyor. Başlat'a bas.", 14.0).color(ui_::TURUNCU));
            });
        }
        self.yenilik_seridi(ui, &d.yenilik);
    }

    fn yenilik_seridi(&mut self, ui: &mut Ui, y: &Yenilik) {
        let (s, metin, dugmeler) = match y {
            Yenilik::Yok => return,
            Yenilik::Var(s) => {
                let ek = match kurulabilir(s) {
                    Ok(()) => "Güncellerken program birkaç saniye kapanıp yeniden açılır.".to_string(),
                    Err(n) => format!("Buradan kurulamıyor ({n}); sürüm sayfasından indir."),
                };
                (s, format!("Yeni sürüm: Kendi DPI v{} (şu an v{VERSION}). {ek}", s.version), true)
            }
            Yenilik::Iniyor(s, y) => (s, format!("Kendi DPI v{} indiriliyor… %{y}", s.version), false),
            Yenilik::Kuruluyor(s) => (s, format!("v{} kuruluyor, program yeniden açılacak…", s.version), false),
            Yenilik::Hata(s, e) => (s, format!("Güncelleme yapılamadı: {e}"), true),
        };
        ui_::serit(ui, if matches!(y, Yenilik::Hata(..)) { Ton::Kotu } else { Ton::Bilgi }, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(ui_::kalin(metin, 14.0));
                if !dugmeler {
                    return;
                }
                if kurulabilir(s).is_ok() && ui.add(ui_::dolu("Şimdi güncelle", ui_::VURGU)).clicked() {
                    self.o.gonder(Komut::GuncellemeKur);
                }
                if ui.button("Neler yeni?").on_hover_text(&s.notes).clicked() {
                    ac_dosya(Path::new(&s.page));
                }
                if ui.button("Sonra").clicked() {
                    guncellemeyi_ertele(&self.o, false);
                }
                if ui.button("Bu sürümü atla").clicked() {
                    guncellemeyi_ertele(&self.o, true);
                }
            });
        });
    }

    // ------------------------------------------------------------ Genel
    fn genel(&mut self, ui: &mut Ui, d: &Durum) {
        let (dns, bugunku) = {
            let a = self.o.ayar();
            (a.bool("dns") && !self.o.args.no_dns, a.usage_on(&bugun()))
        };
        let alan = self.bolumler.iter().map(|(_, d)| d.len()).sum();
        ui_::kartlar(ui, &kartlari_hazirla(d, self.sayilar(), self.o.args.ttl, dns, alan, bugunku), 290.0);
        ui.add_space(10.0);
        ui.heading("Nasıl çalışır?");
        for m in [
            "•  Bilgisayardan çıkan her paketin TTL'i 65 yapılır, telefon bunu 64'e düşürür: paylaşılan bağlantıda tüm trafik aynı TTL ile çıkar.",
            "•  Listedeki uygulamaların bağlantısı parçalara bölünür, böylece engel devreye girmez. Düşük TTL'li sahte paket kullanılmaz.",
            "•  DNS sorguları şifreli çözülür, operatörün yönlendirmesi atlanır. Yerel ağ ve VPN adlarına dokunulmaz.",
            "•  Pencereyi kapatınca tepside çalışmaya devam eder. Tamamen kapatmak için tepsi simgesi > Çıkış.",
        ] {
            ui_::soluk(ui, m);
        }
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            if ui.add_enabled(!d.oz_test_suruyor, egui::Button::new("Bağlantıyı test et")).clicked() {
                self.o.gonder(Komut::OzTest);
            }
            if ui.button("Uygulama ekle…").clicked() {
                self.sekme = Sekme::Uygulamalar;
            }
        });
    }

    // ------------------------------------------------------------ Uygulamalar
    fn uygulamalar(&mut self, ui: &mut Ui, d: &Durum) {
        let hepsi: Vec<String> = self.bolumler.iter().flat_map(|(_, d)| d.clone()).collect();
        ui_::kutu(ui, |ui| {
            ui_::ust_baslik(ui, "HAZIR UYGULAMALAR  ·  tıkla: ekle / çıkar");
            ui.horizontal_wrapped(|ui| {
                for (ad, liste) in domains::PRESETS {
                    let var = liste.iter().filter(|x| domains::covered(x, &hepsi)).count();
                    let tam = var == liste.len();
                    let yazi = match var {
                        0 => format!("+  {ad}"),
                        _ if tam => format!("✔  {ad}"),
                        _ => format!("{ad} ({var}/{})", liste.len()),
                    };
                    let b = if tam { ui_::dolu(&yazi, ui_::VURGU) } else { egui::Button::new(yazi) };
                    if ui.add(b.corner_radius(14)).clicked() {
                        let r = if !tam {
                            log::info!("Liste: {ad} eklendi.");
                            domains::add_domains(self.yol(), liste, ad).map(|_| ())
                        } else if win::onay(BASLIK, &format!("{ad} listeden çıkarılsın mı?\n\n{}", liste.join(", "))) {
                            log::info!("Liste: {ad} çıkarıldı.");
                            domains::remove_domains(self.yol(), liste).map(|_| ())
                        } else {
                            Ok(())
                        };
                        self.sonuc(r);
                    }
                }
            });
        });
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.heading("Listedeki siteler");
            ui_::soluk(ui, format!("{} alan adı, alt alan adları dahil", hepsi.len()));
        });
        ui.horizontal_wrapped(|ui| {
            let test = if d.test_suruyor { "Test ediliyor…" } else { "Siteleri test et" };
            if ui.add_enabled(!d.test_suruyor && !hepsi.is_empty(), egui::Button::new(test)).on_hover_text("Seçili siteleri (seçim yoksa hepsini) dener, açan yöntemi hatırlar").clicked() {
                let hedef: Vec<String> = if self.secili.is_empty() { hepsi.clone() } else { self.secili.iter().cloned().collect() };
                if d.motor == Motor::Calisiyor || win::onay(BASLIK, "Kendi DPI kapalı. Test yalnız engel olup olmadığını gösterir, açan yöntemi bulamaz.\n\nYine de test edilsin mi?") {
                    self.o.gonder(Komut::SiteTesti(hedef));
                }
            }
            if ui.button("Dışa aktar…").clicked() {
                self.disa_aktar();
            }
            if ui.button("İçe aktar…").clicked() {
                self.ice_aktar();
            }
            let n = self.secili.len();
            if ui.add_enabled(n > 0, ui_::tehlikeli("Seçileni çıkar")).clicked() {
                let l: Vec<String> = self.secili.iter().cloned().collect();
                let ozet = l.iter().take(8).cloned().collect::<Vec<_>>().join(", ") + if n > 8 { " …" } else { "" };
                if win::onay(BASLIK, &format!("{n} alan adı çıkarılsın mı?\n\n{ozet}")) {
                    log::info!("Liste: çıkarıldı: {ozet}");
                    let r = domains::remove_domains(self.yol(), &l);
                    self.sonuc(r);
                }
            }
        });
        egui::Panel::bottom("ekle").frame(egui::Frame::new().inner_margin(egui::Margin { top: 8, ..Default::default() })).show_separator_line(false).show(ui, |ui| {
            ui.horizontal(|ui| {
                let en = (ui.available_width() - 260.0).max(160.0);
                let g = ui.add(egui::TextEdit::singleline(&mut self.giris).hint_text("Site adresi: roblox.com veya https://site.com/sayfa").desired_width(en).margin(egui::vec2(8.0, 6.0)));
                let enter = g.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if (ui.button("Ekle").clicked() || enter) && !self.giris.trim().is_empty() {
                    self.ekle();
                }
                if ui.add(ui_::dolu("Uygulamayı öğret…", ui_::VURGU)).clicked() {
                    self.ogret = Some(Ogretme { dinleyen: None, gruplar: vec![], zaten: vec![], isaret: HashMap::new(), ad: String::new(), hata: String::new(), son: Instant::now() });
                }
            });
            ui_::soluk(ui, "Değişiklikler hemen uygulanır. Eklediğin uygulama açıksa onu bir kez kapatıp aç.");
        });
        egui::CentralPanel::default().frame(egui::Frame::new()).show(ui, |ui| self.liste(ui, d));
    }

    fn liste(&mut self, ui: &mut Ui, d: &Durum) {
        ui_::kutu(ui, |ui| {
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                if self.bolumler.is_empty() {
                    ui_::soluk(ui, "Liste boş. Yukarıdan hazır bir uygulama seç ya da aşağıya bir adres yaz.");
                }
                let mut yontemler = self.o.yontemler.lock().unwrap_or_else(|e| e.into_inner());
                for (ad, liste) in &self.bolumler {
                    let secili = liste.iter().filter(|x| self.secili.contains(*x)).count();
                    egui::CollapsingHeader::new(ui_::kalin(format!("{ad}  ({})", liste.len()), 14.0)).id_salt(ad).default_open(self.bolumler.len() <= 3).show(ui, |ui| {
                        let mut tumu = secili == liste.len();
                        if ui.checkbox(&mut tumu, RichText::new("tümünü seç").color(ui_::SOLUK)).changed() {
                            for x in liste {
                                if tumu { self.secili.insert(x.clone()); } else { self.secili.remove(x); }
                            }
                        }
                        for x in liste {
                            ui.horizontal(|ui| {
                                let mut s = self.secili.contains(x);
                                let r = ui.checkbox(&mut s, x);
                                if r.changed() {
                                    if s { self.secili.insert(x.clone()); } else { self.secili.remove(x); }
                                }
                                let (ton, m, ayrinti) = match d.testler.get(x) {
                                    Some(Test::Suruyor) => (Ton::Soluk, "…  test ediliyor".into(), String::new()),
                                    Some(Test::Bitti(s)) => { let (t, m) = test_yazisi(s); (t, m, s.metin.clone()) }
                                    None => match yontemler.lookup(x) {
                                        Some((s, ters)) => (Ton::Soluk, format!("⚙  kayıtlı yöntem: {s}{}", if ters { " ters" } else { "" }), String::new()),
                                        None => return,
                                    },
                                };
                                let l = ui.label(RichText::new(m).color(ton.renk()));
                                if !ayrinti.is_empty() {
                                    l.on_hover_text(ayrinti);
                                }
                            });
                        }
                    });
                }
            });
        });
    }

    fn ekle(&mut self) {
        let (mut kotu, mut iyi) = (Vec::new(), Vec::new());
        for x in virgullu(&self.giris) {
            match domains::normalize(&x) {
                Some(d) => iyi.push(d),
                None => kotu.push(x),
            }
        }
        let r = domains::add_domains(self.yol(), &iyi, domains::CUSTOM_SECTION);
        if let Some((eklenen, zaten)) = self.sonuc(r) {
            if !eklenen.is_empty() {
                log::info!("Liste: eklendi: {}", eklenen.join(", "));
            }
            if !zaten.is_empty() {
                win::mesaj(BASLIK, &format!("Zaten listede: {}", zaten.join(", ")), win::Tur::Bilgi);
            }
            self.giris = kotu.join(" ");
        }
        if !kotu.is_empty() {
            win::mesaj(BASLIK, &format!("Geçerli adres değil:\n{}", kotu.join("\n")), win::Tur::Uyari);
        }
    }

    fn disa_aktar(&mut self) {
        // Seçim varsa yalnız seçili sitelerin bulunduğu bölümler
        let adlar: Vec<String> = self.bolumler.iter().filter(|(_, l)| l.iter().any(|x| self.secili.contains(x))).map(|(a, _)| a.clone()).collect();
        let Some(hedef) = win::dosya_sec("Listeyi dışa aktar", "kendidpi_liste.txt", true) else { return };
        match domains::export_sections(self.yol(), &hedef, (!adlar.is_empty()).then_some(&adlar)) {
            Ok(n) => win::mesaj(BASLIK, &format!("{n} alan adı kaydedildi ({}):\n{}", if adlar.is_empty() { "tüm liste".to_string() } else { adlar.join(", ") }, hedef.display()), win::Tur::Bilgi),
            Err(e) => hata_kutusu(&format!("Kaydedilemedi: {e}")),
        }
    }

    fn ice_aktar(&mut self) {
        let Some(kaynak) = win::dosya_sec("Liste içe aktar", "", false) else { return };
        let r = domains::import_file(self.yol(), &kaynak);
        self.listeyi_oku(true);
        match r {
            Ok(b) if b.is_empty() => win::mesaj(BASLIK, "Dosyada geçerli alan adı bulunamadı.", win::Tur::Uyari),
            Ok(b) => {
                let s: Vec<String> = b.iter().map(|(ad, e, z)| format!("{ad}: {} eklendi{}", e.len(), if z.is_empty() { String::new() } else { format!(", {} zaten vardı", z.len()) })).collect();
                log::info!("Liste: içe aktarıldı: {}", s.join("; "));
                win::mesaj(BASLIK, &s.join("\n"), win::Tur::Bilgi);
            }
            Err(e) => hata_kutusu(&format!("Okunamadı: {e}")),
        }
    }

    fn ogretme(&mut self, ctx: &egui::Context) {
        let Some(mut h) = self.ogret.take() else { return };
        if h.dinleyen.is_some() && h.son.elapsed() >= Duration::from_secs(1) {
            h.son = Instant::now();
            let g = h.dinleyen.as_ref().map(Ogrenici::gorulenler).unwrap_or_default();
            (h.gruplar, h.zaten) = ogren::grupla(&g, &domains::read_domains(self.yol()).unwrap_or_default());
        }
        let mut kapat = false;
        let r = egui::Modal::new(egui::Id::unique("ogret")).show(ctx, |ui| {
            ui.set_width(680.0);
            ui.heading("Uygulamayı öğret");
            ui_::soluk(ui, "1. \"Dinlemeyi başlat\"a bas.\n2. Eklemek istediğin uygulamayı aç ve biraz kullan. Zaten açıksa kapatıp yeniden aç.\n3. Görünen alan adlarından istediklerini işaretle, \"Seçilenleri ekle\"ye bas.");
            ui.horizontal(|ui| {
                if h.dinleyen.is_some() {
                    if ui.add(ui_::dolu("Dinlemeyi durdur", ui_::KIRMIZI)).clicked() {
                        h.dinleyen = None;
                    }
                    ui.label(RichText::new("● Dinleniyor… şimdi uygulamayı aç.").color(ui_::YESIL));
                } else if ui.add(ui_::dolu("Dinlemeyi başlat", ui_::VURGU)).clicked() {
                    match Ogrenici::baslat(&self.o.yollar.here) {
                        Ok(o) => (h.dinleyen, h.hata) = (Some(o), String::new()),
                        Err(e) => h.hata = e.to_string(),
                    }
                }
            });
            if !h.hata.is_empty() {
                ui.label(RichText::new(&h.hata).color(ui_::KIRMIZI));
            }
            if !h.zaten.is_empty() {
                ui_::soluk(ui, format!("Zaten listede: {}", h.zaten.join(", ")));
            }
            let mut secilen = Vec::new();
            ui_::kutu(ui, |ui| {
                egui::ScrollArea::vertical().min_scrolled_height(220.0).max_height(260.0).auto_shrink([false, false]).show(ui, |ui| {
                    for g in &h.gruplar {
                        let isaret = h.isaret.entry(g.kok.clone()).or_insert(!g.genel);
                        ui.horizontal(|ui| {
                            ui.checkbox(isaret, RichText::new(&g.kok).color(if g.genel { ui_::SOLUK } else { ui_::YAZI }));
                            let ornek = g.ornekler.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
                            ui.add(egui::Label::new(RichText::new(ornek).color(ui_::SOLUK).size(12.0)).truncate());
                        });
                        if *isaret {
                            secilen.push(g.kok.clone());
                        }
                    }
                });
            });
            ui_::soluk(ui, "Gri olanlar Google / Microsoft gibi her uygulamanın kullandığı genel servisler; genelde eklemeye gerek yok.");
            ui.horizontal(|ui| {
                ui.label("Uygulama adı:");
                ui.add(egui::TextEdit::singleline(&mut h.ad).desired_width(180.0).margin(egui::vec2(8.0, 6.0)));
                if ui.add_enabled(!secilen.is_empty(), ui_::dolu("Seçilenleri ekle", ui_::VURGU)).clicked() {
                    let ad = domains::clean_section_name(&h.ad);
                    let ad = if ad.is_empty() { domains::CUSTOM_SECTION.to_string() } else { ad };
                    let r = domains::add_domains(&self.o.args.domains, &secilen, &ad);
                    if let Some((e, _)) = self.sonuc(r) {
                        log::info!("Liste: {ad}: {}", if e.is_empty() { "yeni alan adı yok".into() } else { e.join(", ") });
                        kapat = true;
                    }
                }
                if ui.button("Kapat").clicked() {
                    kapat = true;
                }
            });
        });
        if !kapat && !r.should_close() {
            self.ogret = Some(h);
        }
    }

    // ------------------------------------------------------------ Kayıt
    fn kayit(&mut self, ui: &mut Ui, d: &Durum) {
        egui::Panel::bottom("kayit-dugme").frame(egui::Frame::new().inner_margin(egui::Margin { top: 8, ..Default::default() })).show_separator_line(false).show(ui, |ui| {
            ui.horizontal(|ui| {
                if ui.add_enabled(!d.oz_test_suruyor, egui::Button::new(if d.oz_test_suruyor { "Test sürüyor…" } else { "Bağlantıyı test et" })).clicked() {
                    self.o.gonder(Komut::OzTest);
                }
                if ui.button("Log klasörünü aç").clicked() {
                    ac_dosya(&self.o.yollar.log_dir);
                }
                if ui.button("Kopyala").clicked() {
                    let m = gunluk::satirlar(|s| s.iter().map(|(_, m)| m.as_str()).collect::<Vec<_>>().join("\r\n"));
                    ui.ctx().copy_text(m);
                }
                if ui.button("Temizle").clicked() {
                    gunluk::satirlar(|s| s.clear());
                }
            });
        });
        egui::CentralPanel::default().frame(egui::Frame::new()).show(ui, |ui| {
            let n = gunluk::satirlar(|s| s.len());
            ui_::kayit(ui, n, |i| {
                gunluk::satirlar(|s| s.get(i).cloned()).map_or((Ton::Soluk, String::new()), |(l, m)| {
                    let t = match l {
                        log::Level::Error => Ton::Kotu,
                        log::Level::Warn => Ton::Uyari,
                        _ => Ton::Soluk,
                    };
                    (t, m)
                })
            });
        });
    }

    // ------------------------------------------------------------ Ayarlar
    /// Onay kutusu; değişince kaydeder. Değiştiyse `true`.
    fn ayar_kutusu(&self, ui: &mut Ui, k: &str, metin: &str) -> bool {
        let mut v = self.o.ayar().bool(k);
        let degisti = ui.checkbox(&mut v, metin).changed();
        if degisti {
            self.o.ayar_yaz(k, json!(v));
        }
        degisti
    }

    fn ayarlar(&mut self, ui: &mut Ui, d: &Durum) {
        ui_::kutu(ui, |ui| {
            ui_::ust_baslik(ui, "ÇALIŞMA");
            self.ayar_kutusu(ui, "start_on_open", "Program açılınca korumayı hemen başlat");
            self.ayar_kutusu(ui, "auto_start_hotspot", "Telefon hotspot'una bağlanınca, kapalıysa kendiliğinden başlat");
            self.ayar_kutusu(ui, "tray_on_close", "Pencereyi kapatınca tepside çalışmaya devam et");
            let mut acilista = d.acilista == Some(true);
            if ui.add_enabled(d.acilista.is_some(), egui::Checkbox::new(&mut acilista, "Windows açılınca tepside başlat (her seferinde yönetici izni sormaz)")).changed() {
                self.o.durum().acilista = None;
                self.o.gonder(Komut::Acilista(acilista));
            }
            self.ayar_kutusu(ui, "update_check", "Yeni sürümleri kendiliğinden denetle (günde iki kez, GitHub'dan; kurmadan önce sorar)");
            ui.horizontal(|ui| {
                if ui.button("Güncellemeleri şimdi denetle").clicked() {
                    self.o.gonder(Komut::GuncellemeDenetle);
                }
                ui_::soluk(ui, &d.denetim_metni);
            });
        });
        ui.add_space(8.0);
        ui_::kutu(ui, |ui| {
            ui_::ust_baslik(ui, "HOTSPOT AĞLARI");
            let ssid = d.net.as_ref().and_then(|n| n.ssid.clone());
            if let Some(n) = &d.net {
                let ad = n.ssid.as_ref().or(n.iface.as_ref()).map_or("bağlantı yok", |s| s);
                ui.label(format!("Şu anki ağ: {ad}   ·   ağ geçidi {}   ·   {}", n.gw.as_deref().unwrap_or("-"), d.hotspot.map_or("hotspot değil".to_string(), |h| format!("hotspot ✔ ({h})"))));
            }
            ui.horizontal(|ui| {
                for (yazi, evet) in [("Bu ağ hotspot", true), ("Bu ağ hotspot değil", false)] {
                    if ui.add_enabled(ssid.is_some(), egui::Button::new(yazi)).on_disabled_hover_text("Şu an bir Wi-Fi ağına bağlı değilsin").clicked() {
                        if let Err(e) = self.o.ayar().mark_ssid(ssid.as_deref().unwrap_or(""), evet) {
                            log::warn!("Ayarlar kaydedilemedi: {e}");
                        }
                        self.o.gonder(Komut::AgYenile);
                    }
                }
            });
            let isaretli: Vec<(String, bool)> = {
                let a = self.o.ayar();
                a.strings("hotspot_ssids").into_iter().map(|s| (s, true)).chain(a.strings("not_hotspot_ssids").into_iter().map(|s| (s, false))).collect()
            };
            for (s, evet) in isaretli {
                ui.horizontal(|ui| {
                    ui.label(format!("{}  {s}", if evet { "✔ hotspot" } else { "✖ hotspot değil" }));
                    if ui.small_button("işareti kaldır").clicked() {
                        if let Err(e) = self.o.ayar().unmark_ssid(&s) {
                            log::warn!("Ayarlar kaydedilemedi: {e}");
                        }
                        self.o.gonder(Komut::AgYenile);
                    }
                });
            }
            ui_::soluk(ui, "USB paylaşımı, iPhone (172.20.10.x), eski Android (192.168.43.x) ve adı telefon markası geçen Wi-Fi'lar kendiliğinden hotspot sayılır.");
            let gunler: Vec<String> = {
                let a = self.o.ayar();
                let mut g: Vec<(String, i64)> = a.get("usage").as_object().map(|m| m.iter().map(|(k, v)| (k.clone(), v.as_i64().unwrap_or(0))).collect()).unwrap_or_default();
                g.sort();
                g.iter().rev().take(7).rev().map(|(k, v)| format!("{}: {}", k.get(5..).unwrap_or(k), bayt(*v))).collect()
            };
            if !gunler.is_empty() {
                ui_::soluk(ui, format!("Hotspot'ta geçen veri:   {}", gunler.join("   ")));
            }
        });
        ui.add_space(8.0);
        ui_::kutu(ui, |ui| {
            ui_::ust_baslik(ui, "BAĞLANTI İZLEYİCİ");
            let mut degisti = self.ayar_kutusu(ui, "izleyici", "1.1.1.1 ve 8.8.8.8'e ping atıp kesintileri kaydet (loglar klasörü)");
            degisti |= self.ayar_kutusu(ui, "izleyici_hotspot", "Hotspot'tayken de ölç (günde yaklaşık 10 MB veri)");
            if degisti {
                self.o.gonder(Komut::IzleyiciAyari);
            }
            if ui.button("Rapor (son 7 gün)").clicked() {
                self.o.gonder(Komut::Rapor);
            }
        });
        ui.add_space(8.0);
        ui_::kutu(ui, |ui| {
            egui::CollapsingHeader::new(ui_::kalin("GELİŞMİŞ", 12.5).color(ui_::SOLUK)).show(ui, |ui| self.gelismis(ui));
        });
    }

    fn gelismis(&mut self, ui: &mut Ui) {
        let mut motor = self.ayar_kutusu(ui, "dns", "DNS sorgularını şifreli çöz");
        motor |= self.ayar_kutusu(ui, "dns_yedek", "Şifreli DNS çalışmazsa düz DNS'e izin ver (kapalıysa adlar çözülmez ama operatör de göremez)");
        motor |= self.ayar_kutusu(ui, "wsl_dpi", "WSL / sanal makine bağlantılarında da engeli aş (deneysel)");
        motor |= self.ayar_kutusu(ui, "all_domains", "Bölmeyi listedekilere değil tüm HTTPS sitelerine uygula");
        motor |= self.ayar_kutusu(ui, "disorder", "Parçaları ters sırada gönder");
        ui.horizontal(|ui| {
            ui.label("QUIC (UDP 443) engeli:");
            let simdi = QuicModu::coz(self.o.ayar().str("quic")).unwrap_or_default();
            for (m, ad) in [(QuicModu::Liste, "listedeki siteler"), (QuicModu::Hepsi, "hepsi"), (QuicModu::Kapali, "kapalı")] {
                if ui.radio(simdi == m, ad).clicked() && simdi != m {
                    self.o.ayar_yaz("quic", json!(m.ad()));
                    motor = true;
                }
            }
        });
        egui::Grid::new("metin-ayar").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
            for (ad, alan, ipucu) in [
                ("DoH sunucuları", &mut self.metin.doh, "boş: 1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4"),
                ("DoH'a gitmeyecek adlar", &mut self.metin.istisna, "ör. sirket.com.tr, okul.edu.tr"),
                ("Bölme noktaları", &mut self.metin.split, "1,midsni"),
                ("WSL / sanal makine TTL'i", &mut self.metin.forward_ttl, "boş: 65"),
            ] {
                ui.label(ad);
                ui.add(egui::TextEdit::singleline(alan).hint_text(ipucu).desired_width(420.0).margin(egui::vec2(8.0, 5.0)));
                ui.end_row();
            }
        });
        let degisti = self.metin != metin_ayarlari(&self.o);
        if ui.add_enabled(degisti, ui_::dolu("Uygula", ui_::VURGU)).clicked() {
            match metni_coz(&self.metin) {
                Ok((doh, istisna, split, ttl)) => {
                    for (k, v) in [("doh", json!(doh)), ("dns_istisna", json!(istisna)), ("split", json!(split)), ("forward_ttl", json!(ttl))] {
                        self.o.ayar_yaz(k, v);
                    }
                    self.metin = metin_ayarlari(&self.o);
                    motor = true;
                }
                Err(e) => hata_kutusu(&e),
            }
        }
        if motor {
            self.o.gonder(Komut::MotorAyari);
        }
    }
}

impl eframe::App for Pencere {
    fn ui(&mut self, ui: &mut Ui, _: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        if self.o.cikiliyor.load(Ordering::Acquire) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        ctx.request_repaint_after(Duration::from_secs(1));
        self.listeyi_oku(false);
        let d = {
            let mut d = self.o.durum();
            let k = d.clone();
            d.hata = None;
            d.kayda_git = false;
            k
        };
        if d.kayda_git {
            self.sekme = Sekme::Kayit;
        }
        egui::Panel::top("ust").frame(egui::Frame::new()).show(ui, |ui| self.ust(ui, &d));
        egui::Panel::top("sekmeler").frame(egui::Frame::new().fill(ui_::KART).inner_margin(egui::Margin::symmetric(20, 0))).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 20.0;
                for (s, ad) in [(Sekme::Genel, "Genel"), (Sekme::Uygulamalar, "Uygulamalar"), (Sekme::Kayit, "Kayıt"), (Sekme::Ayarlar, "Ayarlar")] {
                    let acik = self.sekme == s;
                    let r = ui.add(egui::Label::new(ui_::kalin(ad, 14.5).color(if acik { ui_::VURGU } else { ui_::SOLUK })).selectable(false).sense(Sense::click()));
                    let r = r.on_hover_cursor(egui::CursorIcon::PointingHand);
                    if acik {
                        let y = ui.max_rect().bottom() - 1.0;
                        ui.painter().hline(r.rect.x_range(), y, egui::Stroke::new(2.5, ui_::VURGU));
                    }
                    if r.clicked() {
                        self.sekme = s;
                    }
                }
            });
            ui.add_space(4.0);
        });
        let ic = egui::Frame::new().fill(ui_::ZEMIN).inner_margin(egui::Margin::symmetric(20, 14));
        egui::CentralPanel::default().frame(ic).show(ui, |ui| match self.sekme {
            Sekme::Genel => {
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| self.genel(ui, &d));
            }
            Sekme::Uygulamalar => self.uygulamalar(ui, &d),
            Sekme::Kayit => self.kayit(ui, &d),
            Sekme::Ayarlar => {
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| self.ayarlar(ui, &d));
            }
        });
        self.ogretme(&ctx);
        if let Some(h) = d.hata {
            hata_kutusu(&h);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kendidpi_core::hotspot::{HopLimits, NetInfo};

    fn durum(motor: Motor, v4: u32) -> Durum {
        Durum { motor, hops: Some(HopLimits { ipv4: Some(v4), ipv6: Some(v4) }), ..Default::default() }
    }

    #[test]
    fn kartlar_durumu_dogru_anlatir() {
        let k = |d: &Durum, s: Sayilar, dns| kartlari_hazirla(d, s, 65, dns, 3, 0);
        let d = durum(Motor::Calisiyor, 65);
        let l = k(&d, Sayilar::default(), true);
        assert_eq!((l[0].ton, l[1].ton, l[2].ton), (Ton::Iyi, Ton::Iyi, Ton::Iyi));
        assert_eq!(k(&durum(Motor::Kapali, 128), Sayilar::default(), true)[0].deger, "Risk var");
        assert_eq!(k(&durum(Motor::Calisiyor, 128), Sayilar::default(), true)[0].ton, Ton::Uyari);
        // Şifreli DNS çalışmıyorsa kart yeşil kalmamalı
        let s = Sayilar { doh_kapali: true, dns: 500, dns_hata: 1, ..Default::default() };
        assert_eq!(k(&d, s, true)[2].ton, Ton::Kotu);
        assert_eq!(k(&d, s, false)[2].ton, Ton::Soluk);
        let mut h = durum(Motor::Kapali, 65);
        h.net = Some(NetInfo { iface: Some("Wi-Fi".into()), ..Default::default() });
        h.hotspot = Some("iPhone hotspot adresi");
        assert_eq!(k(&h, Sayilar::default(), true)[3].ton, Ton::Kotu);
    }

    #[test]
    fn metin_ayarlari_denetlenir() {
        let m = |doh: &str, i: &str, s: &str, t: &str| metni_coz(&MetinAyarlari { doh: doh.into(), istisna: i.into(), split: s.into(), forward_ttl: t.into() });
        assert_eq!(m("1.1.1.1, 9.9.9.9", "https://Okul.edu.tr/x, banka.com", "2,sni", "66").unwrap(), ("1.1.1.1,9.9.9.9".into(), vec!["okul.edu.tr".into(), "banka.com".into()], "2,sni".into(), 66));
        assert_eq!(m("", "", "1,midsni", "").unwrap().3, 0);
        for k in [m("sunucu", "", "1", ""), m("", "??", "1", ""), m("", "", "orta", ""), m("", "", "0", ""), m("", "", "", ""), m("", "", "1", "300"), m("", "", "1", "a")] {
            assert!(k.is_err());
        }
    }
}
