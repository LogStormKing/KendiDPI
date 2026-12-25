//! Ayarlayıcı penceresi: üstte durum, ortada işlemler, altta yapılanların kaydı.

use crate::dns;
use crate::islem::{daha_yeni_kurulu, klasor, Eylem, Is, Tanim, EYLEMLER, TTL, VERSION};
use crate::kurulum::{dosya_surumu, surum_metni};
use kendidpi_core::hotspot::ttl_state;
use kendidpi_engine::{system, winnet};
use kendidpi_ui::egui::{self, RichText, Ui};
use kendidpi_ui::{self as ui_, eframe, win, Kart, Ton};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

pub const BASLIK: &str = "Kendi DPI Ayarlayıcı";
const LOGO: &[u8] = include_bytes!("../../../logo/ayarlayici.png");

#[derive(Default)]
struct Hal {
    satirlar: Vec<(Ton, String)>,
    kartlar: Vec<Kart>,
    mesgul: Option<&'static str>,
    yenileniyor: bool,
}

struct Pencere {
    hal: Arc<Mutex<Hal>>,
    logo: Option<egui::TextureHandle>,
}

fn kilit(h: &Mutex<Hal>) -> MutexGuard<'_, Hal> {
    h.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn ac() -> eframe::Result {
    let logo = ui_::png(LOGO);
    let s = ui_::secenekler(BASLIK, logo.clone(), [980.0, 740.0], [820.0, 620.0]);
    eframe::run_native(
        BASLIK,
        s,
        Box::new(move |cc| {
            ui_::stil(&cc.egui_ctx);
            let p = Pencere { hal: Arc::default(), logo: ui_::doku(&cc.egui_ctx, "logo", &logo) };
            kilit(&p.hal).satirlar.push((Ton::Soluk, "Hazır. Bir işlem seç.".into()));
            p.yenile(&cc.egui_ctx);
            Ok(Box::new(p))
        }),
    )
}

/// Bu bilgisayarın durumu (birkaç saniye sürebilir).
fn kartlari_oku() -> Vec<Kart> {
    let h = system::system_hop_limits();
    let y = |x: Option<u32>| x.map_or("?".to_string(), |x| x.to_string());
    let ttl = if ttl_state(h, u32::from(TTL)) == Some(true) {
        Kart::yeni("TTL (HOTSPOT)", format!("{TTL}  ✔"), "TTL normalleştirme etkin.", Ton::Iyi)
    } else {
        Kart::yeni("TTL (HOTSPOT)", format!("{} / {}", y(h.ipv4), y(h.ipv6)), format!("{TTL} olmalı. \"Uygula\"ya bas."), Ton::Kotu)
    };

    let acik = winnet::surecler().is_ok_and(|l| l.iter().any(|(_, a)| a.eq_ignore_ascii_case("KendiDPI.exe")));
    let ek = if acik { " Kendi DPI açık: sorgular yine de şifreli." } else { "" };
    let dns = match dns::durum() {
        Err(e) => Kart::yeni("DNS", "Okunamadı", e.to_string(), Ton::Uyari),
        Ok(l) => {
            let l: Vec<_> = l.into_iter().filter(|s| s.tur != "DESTEKYOK").collect();
            let adlar = l.iter().map(|s| format!("{}: {}", s.ad, s.metin)).collect::<Vec<_>>().join(" · ");
            if l.is_empty() {
                Kart::yeni("DNS", "Bağlantı yok", "İnternete bağlı bağdaştırıcı yok.", Ton::Uyari)
            } else if l.iter().all(|s| s.tur == "SIFRELI") {
                let ad = l.iter().map(|s| s.ad.as_str()).collect::<Vec<_>>().join(", ");
                Kart::yeni("DNS", "Şifreli  ✔", ad, Ton::Iyi)
            } else if l.iter().any(|s| s.tur != "ACIK") {
                Kart::yeni("DNS", "Kısmen şifreli", adlar + "." + ek, Ton::Uyari)
            } else {
                Kart::yeni("DNS", "Şifresiz", adlar + "." + ek, Ton::Uyari)
            }
        }
    };

    let exe = klasor().join("KendiDPI.exe");
    let dpi = if exe.exists() {
        let v = dosya_surumu(&exe).map_or("?".into(), surum_metni);
        let eski = dosya_surumu(&exe).is_some_and(|v| v < crate::kurulum::surum_coz(VERSION));
        let m = match (eski, acik) {
            (true, _) => format!("v{VERSION} sürümüne güncelleyebilirsin."),
            (_, true) => "Çalışıyor.".into(),
            _ => "Masaüstündeki \"Kendi DPI\" ile aç.".into(),
        };
        Kart::yeni("DPI ARACI", format!("v{v}{}", if acik { "  ·  açık" } else { "" }), m, if acik { Ton::Iyi } else { Ton::Bilgi })
    } else {
        Kart::yeni("DPI ARACI", "Kurulu değil", "Discord / Roblox gibi engelli uygulamalar için kur.", Ton::Soluk)
    };

    let mut c: Vec<String> = system::cakisan_programlar().iter().map(|c| c.0.to_string()).collect();
    let hizmet = system::sistem_komutu("sc.exe").args(["query", "GoodbyeDPI"]).output().is_ok_and(|o| o.status.success());
    if hizmet && !c.iter().any(|x| x.starts_with("goodbye")) {
        c.push("GoodbyeDPI hizmeti (kurulu)".into());
    }
    let cak = if c.is_empty() {
        Kart::yeni("ÇAKIŞMA", "Yok  ✔", "GoodbyeDPI / zapret çalışmıyor.", Ton::Iyi)
    } else {
        Kart::yeni("ÇAKIŞMA", "Var", format!("{}. TTL ayarıyla çakışır, kapat ya da kaldır.", c.join(", ")), Ton::Kotu)
    };
    vec![ttl, dns, dpi, cak]
}

impl Pencere {
    fn yenile(&self, ctx: &egui::Context) {
        {
            let mut h = kilit(&self.hal);
            if h.yenileniyor {
                return;
            }
            h.yenileniyor = true;
        }
        let (hal, ctx) = (Arc::clone(&self.hal), ctx.clone());
        std::thread::spawn(move || {
            let k = catch_unwind(kartlari_oku).unwrap_or_default();
            let mut h = kilit(&hal);
            h.kartlar = k;
            h.yenileniyor = false;
            drop(h);
            ctx.request_repaint();
        });
    }

    fn baslat(&self, ctx: &egui::Context, t: &'static Tanim) {
        if t.onay.is_some_and(|m| !win::onay(BASLIK, m)) {
            return;
        }
        let mut geri_surum = false;
        if t.eylem == Eylem::Dpi {
            if let Some(v) = daha_yeni_kurulu() {
                geri_surum = win::onay(BASLIK, &format!("Kurulu Kendi DPI (v{v}) bu Ayarlayıcı'dakinden (v{VERSION}) daha yeni.\n\nYine de eski sürüm kurulsun mu?"));
                if !geri_surum {
                    return;
                }
            }
        }
        kilit(&self.hal).mesgul = Some(t.baslik);
        let (hal, ctx) = (Arc::clone(&self.hal), ctx.clone());
        std::thread::spawn(move || {
            let mut yaz = |ton: Ton, m: &str| {
                let mut h = kilit(&hal);
                h.satirlar.extend(m.split('\n').map(|s| (ton, s.to_string())));
                drop(h);
                ctx.request_repaint();
            };
            let r = catch_unwind(AssertUnwindSafe(|| Is::yeni(false, geri_surum, &mut yaz).calistir(t.eylem)));
            if r.is_err() {
                yaz(Ton::Kotu, "  [HATA]  Beklenmeyen hata, işlem yarıda kaldı.");
            }
            let k = catch_unwind(kartlari_oku).unwrap_or_default();
            let mut h = kilit(&hal);
            h.mesgul = None;
            h.kartlar = k;
            drop(h);
            ctx.request_repaint();
        });
    }
}

impl eframe::App for Pencere {
    fn ui(&mut self, ui: &mut Ui, _: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let (mesgul, yenileniyor, mut kartlar) = {
            let h = kilit(&self.hal);
            (h.mesgul, h.yenileniyor, h.kartlar.clone())
        };
        if mesgul.is_some() && ctx.input(|i| i.viewport().close_requested()) {
            // Yarıda kesilen kurulum bozuk kalırdı
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            kilit(&self.hal).satirlar.push((Ton::Uyari, "İşlem sürüyor; bitince pencereyi kapatabilirsin.".into()));
        }
        if kartlar.is_empty() {
            kartlar = ["TTL (HOTSPOT)", "DNS", "DPI ARACI", "ÇAKIŞMA"].map(|b| Kart::yeni(b, "…", "Kontrol ediliyor", Ton::Soluk)).into();
        }
        let mut sec: Option<&'static Tanim> = None;
        let bos = mesgul.is_none();
        egui::Panel::top("ust").frame(egui::Frame::new()).show(ui, |ui| {
            ui_::ust_bant(ui, self.logo.as_ref(), BASLIK, &format!("Bu bilgisayarın hotspot ve DNS ayarları  ·  v{VERSION}"), |ui| {
                if ui.add_enabled(bos && !yenileniyor, egui::Button::new("Yenile")).clicked() {
                    self.yenile(&ctx);
                }
            });
        });
        let ic = egui::Frame::new().fill(ui_::ZEMIN).inner_margin(egui::Margin::symmetric(20, 14));
        egui::CentralPanel::default().frame(ic).show(ui, |ui| {
            ui_::kartlar(ui, &kartlar, 200.0);
            egui::Frame::new().fill(Ton::Bilgi.zemin()).corner_radius(8).inner_margin(egui::Margin::symmetric(16, 12)).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.heading(EYLEMLER[0].baslik);
                        ui_::soluk(ui, EYLEMLER[0].aciklama);
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add_enabled(bos, ui_::dolu("Uygula", ui_::VURGU).min_size(egui::vec2(120.0, 38.0))).clicked() {
                            sec = Some(&EYLEMLER[0]);
                        }
                    });
                });
            });
            ui.add_space(6.0);
            for satir in EYLEMLER[1..].chunks(4) {
                ui.columns(4, |s| {
                    for (ui, t) in s.iter_mut().zip(satir) {
                        let tehlikeli = matches!(t.eylem, Eylem::AyarGeriAl | Eylem::GeriAl | Eylem::DpiKaldir);
                        let b = if tehlikeli { ui_::tehlikeli(t.baslik) } else { egui::Button::new(t.baslik) };
                        if ui.add_enabled(bos, b).clicked() {
                            sec = Some(t);
                        }
                        ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                            ui.label(RichText::new(t.aciklama).color(ui_::SOLUK).size(12.5));
                        });
                    }
                });
                ui.add_space(4.0);
            }
            ui.horizontal(|ui| {
                ui.heading("Kayıt");
                if let Some(m) = mesgul {
                    ui.spinner();
                    ui_::soluk(ui, format!("{m}: çalışıyor…"));
                }
            });
            let n = kilit(&self.hal).satirlar.len();
            ui_::kayit(ui, n, |i| kilit(&self.hal).satirlar.get(i).cloned().unwrap_or_default());
        });
        if let Some(t) = sec {
            self.baslat(&ctx, t);
        }
        if mesgul.is_some() || yenileniyor {
            ctx.request_repaint_after(Duration::from_millis(200));
        }
    }
}
