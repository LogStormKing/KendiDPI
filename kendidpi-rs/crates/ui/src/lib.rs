//! KendiDPI ve Ayarlayıcı'nın ortak görünümü.

pub mod win;

pub use eframe;
pub use eframe::egui;

use egui::{Align, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Frame, Layout, Margin, RichText, Stroke, TextStyle, Ui};
use std::sync::Arc;

pub const ZEMIN: Color32 = Color32::from_rgb(0xF4, 0xF6, 0xFA);
pub const KART: Color32 = Color32::WHITE;
pub const CIZGI: Color32 = Color32::from_rgb(0xE3, 0xE7, 0xEE);
pub const YAZI: Color32 = Color32::from_rgb(0x1F, 0x29, 0x37);
pub const SOLUK: Color32 = Color32::from_rgb(0x5F, 0x67, 0x74);
pub const VURGU: Color32 = Color32::from_rgb(0x2F, 0x6F, 0xED);
pub const YESIL: Color32 = Color32::from_rgb(0x08, 0x7F, 0x5B);
pub const KIRMIZI: Color32 = Color32::from_rgb(0xD6, 0x29, 0x29);
pub const TURUNCU: Color32 = Color32::from_rgb(0xC9, 0x4A, 0x06);

/// Bir durumun rengi.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Ton {
    Iyi,
    Kotu,
    Uyari,
    Bilgi,
    #[default]
    Soluk,
}

impl Ton {
    pub fn renk(self) -> Color32 {
        match self {
            Ton::Iyi => YESIL,
            Ton::Kotu => KIRMIZI,
            Ton::Uyari => TURUNCU,
            Ton::Bilgi => VURGU,
            Ton::Soluk => SOLUK,
        }
    }

    pub fn zemin(self) -> Color32 {
        match self {
            Ton::Iyi => Color32::from_rgb(0xE6, 0xFC, 0xF5),
            Ton::Kotu => Color32::from_rgb(0xFF, 0xE9, 0xE9),
            Ton::Uyari => Color32::from_rgb(0xFF, 0xF4, 0xE6),
            Ton::Bilgi => Color32::from_rgb(0xE9, 0xF0, 0xFF),
            Ton::Soluk => Color32::from_rgb(0xEE, 0xF0, 0xF4),
        }
    }
}

/// Yazı tipi (Windows'un Segoe UI'ı, yoksa egui'ninki), renkler ve aralıklar.
pub fn stil(ctx: &egui::Context) {
    let mut f = FontDefinitions::default();
    let klasor = win::windows_klasoru().join("Fonts");
    for (ad, dosya, aile) in [
        ("segoe", "segoeui.ttf", FontFamily::Proportional),
        ("segoe-kalin", "seguisb.ttf", FontFamily::Name("kalin".into())),
        ("consolas", "consola.ttf", FontFamily::Monospace),
        ("simge", "seguisym.ttf", FontFamily::Name("simge".into())), // ✔ ✖ ⚠ gibi işaretler
    ] {
        let mut liste = f.families.get(&aile).cloned().unwrap_or_else(|| f.families[&FontFamily::Proportional].clone());
        if let Ok(b) = std::fs::read(klasor.join(dosya)) {
            f.font_data.insert(ad.into(), Arc::new(FontData::from_owned(b)));
            liste.insert(0, ad.into());
        }
        f.families.insert(aile, liste);
    }
    if f.font_data.contains_key("simge") {
        for liste in f.families.values_mut() {
            if !liste.iter().any(|x| x == "simge") {
                liste.insert(1, "simge".into());
            }
        }
    }
    ctx.set_fonts(f);
    ctx.set_theme(egui::Theme::Light);
    ctx.all_styles_mut(|s| {
        s.text_styles = [
            (TextStyle::Small, FontId::proportional(12.0)),
            (TextStyle::Body, FontId::proportional(14.0)),
            (TextStyle::Button, FontId::proportional(14.0)),
            (TextStyle::Heading, FontId::new(17.0, FontFamily::Name("kalin".into()))),
            (TextStyle::Monospace, FontId::monospace(12.5)),
        ]
        .into();
        s.spacing.item_spacing = egui::vec2(8.0, 6.0);
        s.spacing.button_padding = egui::vec2(12.0, 6.0);
        s.spacing.interact_size.y = 28.0;
        let v = &mut s.visuals;
        v.panel_fill = ZEMIN;
        v.window_fill = KART;
        v.extreme_bg_color = KART;
        v.override_text_color = Some(YAZI);
        v.selection.bg_fill = Color32::from_rgb(0xD3, 0xE1, 0xFF);
        v.selection.stroke = Stroke::new(1.5, VURGU);
        v.hyperlink_color = VURGU;
        for w in [&mut v.widgets.inactive, &mut v.widgets.hovered, &mut v.widgets.active, &mut v.widgets.open, &mut v.widgets.noninteractive] {
            w.corner_radius = CornerRadius::same(6);
        }
        v.widgets.inactive.weak_bg_fill = KART;
        v.widgets.inactive.bg_fill = KART;
        v.widgets.inactive.bg_stroke = Stroke::new(1.0, Color32::from_rgb(0xBF, 0xC6, 0xD2));
        v.widgets.hovered.weak_bg_fill = Color32::from_rgb(0xEE, 0xF3, 0xFF);
        v.widgets.hovered.bg_stroke = Stroke::new(1.0, VURGU);
        v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, CIZGI);
    });
}

pub fn kalin(metin: impl Into<String>, boy: f32) -> RichText {
    RichText::new(metin).font(FontId::new(boy, FontFamily::Name("kalin".into())))
}

pub fn soluk(ui: &mut Ui, metin: impl Into<String>) {
    ui.label(RichText::new(metin).color(SOLUK));
}

/// Beyaz, ince çerçeveli kutu.
pub fn kutu<R>(ui: &mut Ui, ic: impl FnOnce(&mut Ui) -> R) -> R {
    Frame::new()
        .fill(KART)
        .stroke(Stroke::new(1.0, CIZGI))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(16, 12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            // `columns` metni iki yana yaslar; kutunun içi hep sola dayalı
            ui.with_layout(Layout::top_down(Align::Min), ic).inner
        })
        .inner
}

/// Kutunun küçük üst başlığı.
pub fn ust_baslik(ui: &mut Ui, metin: &str) {
    ui.label(kalin(metin, 12.5).color(SOLUK));
}

/// Durum kartının içeriği.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Kart {
    pub baslik: &'static str,
    pub deger: String,
    pub ayrinti: String,
    pub ton: Ton,
}

impl Kart {
    pub fn yeni(baslik: &'static str, deger: impl Into<String>, ayrinti: impl Into<String>, ton: Ton) -> Self {
        Kart { baslik, deger: deger.into(), ayrinti: ayrinti.into(), ton }
    }
}

/// Kartları eşit genişlikte yan yana dizer; dar pencerede alt satıra geçirir.
pub fn kartlar(ui: &mut Ui, liste: &[Kart], en_az: f32) {
    let sutun = ((ui.available_width() / en_az) as usize).clamp(1, liste.len().max(1));
    for satir in liste.chunks(sutun) {
        // Aynı satırdaki kartlar en uzun olanın boyuna eşitlenir (boy bir önceki kareden)
        let id = ui.scope_id().with(("kart-boyu", satir[0].baslik));
        let boy: f32 = ui.data(|d| d.get_temp(id)).unwrap_or(0.0);
        let mut en_uzun: f32 = 0.0;
        ui.columns(sutun, |s| {
            for (ui, k) in s.iter_mut().zip(satir) {
                kutu(ui, |ui| {
                    let ust = ui.cursor().top();
                    ust_baslik(ui, k.baslik);
                    ui.label(kalin(&k.deger, 19.0).color(k.ton.renk()));
                    ui.label(RichText::new(&k.ayrinti).color(SOLUK).size(13.0));
                    let dogal = ui.min_rect().bottom() - ust;
                    en_uzun = en_uzun.max(dogal);
                    if dogal < boy {
                        ui.add_space(boy - dogal - ui.spacing().item_spacing.y);
                    }
                });
            }
        });
        if (en_uzun - boy).abs() > 0.5 {
            ui.data_mut(|d| d.insert_temp(id, en_uzun));
            ui.ctx().request_repaint();
        }
        ui.add_space(4.0);
    }
}

/// Yuvarlak köşeli durum etiketi (`●  Çalışıyor`).
pub fn hap(ui: &mut Ui, metin: &str, ton: Ton) {
    Frame::new().fill(ton.zemin()).corner_radius(CornerRadius::same(14)).inner_margin(Margin::symmetric(12, 5)).show(ui, |ui| {
        ui.label(kalin(metin, 14.0).color(ton.renk()));
    });
}

/// Dolgulu düğme.
pub fn dolu(metin: &str, renk: Color32) -> egui::Button<'static> {
    egui::Button::new(RichText::new(metin).color(Color32::WHITE)).fill(renk).stroke(Stroke::NONE)
}

/// Kırmızı yazılı düğme (silme / geri alma).
pub fn tehlikeli(metin: &str) -> egui::Button<'static> {
    egui::Button::new(RichText::new(metin).color(KIRMIZI))
}

/// Renkli bilgi şeridi.
pub fn serit<R>(ui: &mut Ui, ton: Ton, ic: impl FnOnce(&mut Ui) -> R) -> R {
    Frame::new().fill(ton.zemin()).inner_margin(Margin::symmetric(20, 8)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ic(ui)
    }).inner
}

/// Pencere başlığı: logo, ad, alt yazı; sağda `sag`.
pub fn ust_bant(ui: &mut Ui, logo: Option<&egui::TextureHandle>, ad: &str, alt: &str, sag: impl FnOnce(&mut Ui)) {
    Frame::new().fill(KART).inner_margin(Margin::symmetric(20, 12)).show(ui, |ui| {
        ui.horizontal(|ui| {
            if let Some(l) = logo {
                ui.add(egui::Image::new(l).fit_to_exact_size(egui::vec2(44.0, 44.0)));
            }
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 1.0;
                ui.label(kalin(ad, 19.0));
                ui.label(RichText::new(alt).color(SOLUK).size(13.0));
            });
            ui.with_layout(Layout::right_to_left(Align::Center), sag);
        });
    });
}

/// Kayıt satırlarını sona kaydırılmış gösterir. `(ton, metin)`; yalnız görünen satırlar çizilir.
pub fn kayit(ui: &mut Ui, sayi: usize, mut satir: impl FnMut(usize) -> (Ton, String)) {
    Frame::new().fill(KART).stroke(Stroke::new(1.0, CIZGI)).corner_radius(CornerRadius::same(8)).inner_margin(Margin::same(10)).show(ui, |ui| {
        let boy = ui.text_style_height(&TextStyle::Monospace);
        ui.spacing_mut().item_spacing.y = 2.0;
        egui::ScrollArea::both().auto_shrink([false, false]).stick_to_bottom(true).show_rows(ui, boy, sayi, |ui, aralik| {
            for i in aralik {
                let (ton, m) = satir(i);
                let renk = if ton == Ton::Soluk { YAZI } else { ton.renk() };
                ui.add(egui::Label::new(RichText::new(m).monospace().color(renk)).extend());
            }
        });
    });
}

pub fn png(veri: &[u8]) -> egui::IconData {
    eframe::icon_data::from_png_bytes(veri).unwrap_or_default()
}

pub fn doku(ctx: &egui::Context, ad: &str, i: &egui::IconData) -> Option<egui::TextureHandle> {
    if i.rgba.is_empty() {
        return None;
    }
    let r = egui::ColorImage::from_rgba_unmultiplied([i.width as usize, i.height as usize], &i.rgba);
    let secenek = egui::TextureOptions { mipmap_mode: Some(egui::TextureFilter::Linear), ..egui::TextureOptions::LINEAR };
    Some(ctx.load_texture(ad, r, secenek))
}

pub fn secenekler(baslik: &str, simge: egui::IconData, boyut: [f32; 2], en_az: [f32; 2]) -> eframe::NativeOptions {
    eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(baslik)
            .with_icon(simge)
            .with_inner_size(boyut)
            .with_min_inner_size(en_az),
        centered: true,
        ..Default::default()
    }
}
