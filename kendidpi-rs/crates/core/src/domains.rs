//! domains.txt yönetimi: hazır uygulama listeleri, adres → alan adı
//! çevirme, ekleme / silme, bölümler, dışa / içe aktarma.
//!
//! Dosya biçimi Python sürümüyle aynıdır (UTF-8, BOM'lu da okunur, `\n` ile yazılır):
//! ```text
//! # yorum
//! # --- Discord ---
//! discord.com
//! ```

use std::io;
use std::path::Path;

/// Hazır uygulamalar: ad → alan adları. Alt alan adları otomatik kapsanır.
pub const PRESETS: &[(&str, &[&str])] = &[
    ("Discord", &["discord.com", "discord.gg", "discord.media", "discord.new", "discord.gift",
                  "discord.gifts", "discord.dev", "discord.co", "discord.app", "discordapp.com",
                  "discordapp.net", "discordcdn.com", "discordstatus.com",
                  "discord-activities.com", "discordsays.com", "discordactivities.com",
                  "dis.gd"]),
    ("Roblox", &["roblox.com", "rbxcdn.com", "rbx.com", "robloxlabs.com"]),
    ("Instagram", &["instagram.com", "cdninstagram.com", "ig.me"]),
    ("X (Twitter)", &["x.com", "twitter.com", "twimg.com", "t.co"]),
    ("Wattpad", &["wattpad.com"]),
    ("Imgur", &["imgur.com"]),
];

pub const CUSTOM_SECTION: &str = "Kendi eklemelerin";

/// İkinci seviye uzantılar: "site.com.tr" gibi adreslerde kök alan adı 3 parçalıdır.
const SECOND_LEVEL: &[&str] = &["com", "net", "org", "gov", "edu", "co", "gen", "biz", "info",
                                "web", "k12", "av", "bel", "pol", "tv", "ac", "or", "ne", "go"];

pub fn preset(name: &str) -> Option<&'static [&'static str]> {
    PRESETS.iter().find(|(n, _)| *n == name).map(|(_, d)| *d)
}

/// `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`
fn valid_label(l: &str) -> bool {
    let b = l.as_bytes();
    let alnum = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    !b.is_empty()
        && b.len() <= 63
        && alnum(b[0])
        && alnum(b[b.len() - 1])
        && b.iter().all(|&c| alnum(c) || c == b'-')
}

/// Baştaki `şema://` kısmını atar (`^[a-z][a-z0-9+.-]*://`).
fn strip_scheme(s: &str) -> &str {
    if let Some(i) = s.find("://") {
        let scheme = &s.as_bytes()[..i];
        if !scheme.is_empty()
            && scheme[0].is_ascii_lowercase()
            && scheme.iter().all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"+.-".contains(&c))
        {
            return &s[i + 3..];
        }
    }
    s
}

/// Kullanıcının yazdığı adresi alan adına çevirir; geçersizse `None`.
///
/// `https://www.Roblox.com/games/123` → `roblox.com`, `*.rbxcdn.com` → `rbxcdn.com`,
/// `cdn.site.net:443` → `cdn.site.net`, `ekşi.com` → `xn--eki-tza.com`.
pub fn normalize(text: &str) -> Option<String> {
    let lower = text.trim().to_lowercase();
    if lower.is_empty() {
        return None;
    }
    let mut s = strip_scheme(&lower);
    s = s.split(['/', '?', '#', '\\']).next().unwrap_or("");
    s = s.rsplit('@').next().unwrap_or("");
    if let Some(i) = s.rfind(':') {
        if i + 1 < s.len() && s[i + 1..].bytes().all(|c| c.is_ascii_digit()) {
            s = &s[..i];
        }
    }
    s = s.trim_matches('.').trim_start_matches(['*', '.']);
    s = s.strip_prefix("www.").unwrap_or(s);
    let ascii = if s.is_ascii() {
        s.to_string()
    } else {
        idna::domain_to_ascii(s).ok()? // Türkçe karakterli alan adları
    };
    let labels: Vec<&str> = ascii.split('.').collect();
    if labels.len() < 2 || !labels.iter().all(|l| valid_label(l)) {
        return None;
    }
    if labels[labels.len() - 1].bytes().all(|c| c.is_ascii_digit()) {
        return None; // IP adresi: SNI'da olmaz
    }
    Some(ascii)
}

/// `apis.roblox.com` → `roblox.com`, `cdn.site.com.tr` → `site.com.tr`.
pub fn base_domain(host: &str) -> String {
    let host = host.to_lowercase();
    let p: Vec<&str> = host.trim_end_matches('.').split('.').collect();
    let n = p.len();
    let keep = if n >= 3 && p[n - 1].chars().count() == 2 && SECOND_LEVEL.contains(&p[n - 2]) {
        3
    } else {
        2
    };
    p[n.saturating_sub(keep)..].join(".")
}

/// `com`, `com.tr` gibi altında herkesin ad alabildiği uzantı mı?
pub fn is_public_suffix(d: &str) -> bool {
    match d.trim_matches('.').rsplit_once('.') {
        None => true,
        Some((on, son)) => son.chars().count() == 2 && SECOND_LEVEL.contains(&on),
    }
}

/// `host` listedeki bir alan adı ya da onun alt alan adı mı?
pub fn covered<S: AsRef<str>>(host: &str, domains: &[S]) -> bool {
    crate::tls::domain_matches(host, domains)
}

// --------------------------------------------------------------------- dosya

/// Python'un `str.splitlines()`'ı gibi satırlara böler (\n, \r\n, \r).
fn split_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\n' => out.push(std::mem::take(&mut cur)),
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push(std::mem::take(&mut cur));
            }
            _ => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn read_text(path: &Path) -> io::Result<String> {
    Ok(crate::metin::coz(&std::fs::read(path)?))
}

/// Satırdaki alan adı (yorum ve `*.` öneki atılmış, küçük harf); boşsa "".
fn line_domain(line: &str) -> String {
    let d = line.split('#').next().unwrap_or("").trim().to_lowercase();
    d.trim_start_matches(['*', '.']).trim_end_matches('.').to_string()
}

fn is_header(line: &str) -> bool {
    line.trim().starts_with("# ---")
}

fn header(section: &str) -> String {
    format!("# --- {section} ---")
}

/// domains.txt'deki alan adları (sırayla). Dosya yoksa boş liste.
pub fn read_domains(path: &Path) -> io::Result<Vec<String>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    Ok(split_lines(&read_text(path)?)
        .iter()
        .map(|l| line_domain(l))
        .filter(|d| !d.is_empty())
        .collect())
}

fn read_lines(path: &Path) -> io::Result<Vec<String>> {
    if !path.exists() {
        return Ok(vec![
            "# DPI atlatmanın uygulanacağı alan adları. Her satıra bir alan adı.".into(),
            "# Alt alan adları otomatik dahildir. '#' ile başlayan satırlar yorumdur.".into(),
            String::new(),
        ]);
    }
    Ok(split_lines(&read_text(path)?))
}

fn trim_trailing_blank(lines: &mut Vec<String>) {
    while lines.last().is_some_and(|l| l.trim().is_empty()) {
        lines.pop();
    }
}

/// Geçici dosyaya yazıp yerine taşır: yarım kalmış dosya olmaz.
fn write_atomic(path: &Path, text: &str) -> io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)
}

fn write_lines(path: &Path, mut lines: Vec<String>) -> io::Result<()> {
    trim_trailing_blank(&mut lines);
    write_atomic(path, &(lines.join("\n") + "\n"))
}

/// Alan adlarını ilgili bölümün sonuna ekler (bölüm yoksa dosyanın sonunda açılır).
/// `(eklenenler, zaten_kapsananlar)` döner: listede olanlar ya da listedeki bir alan adının
/// alt alanı olanlar eklenmez.
pub fn add_domains<S: AsRef<str>>(
    path: &Path,
    domains: &[S],
    section: &str,
) -> io::Result<(Vec<String>, Vec<String>)> {
    let existing = read_domains(path)?;
    let (mut added, mut skipped): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
    for d in domains {
        let d = d.as_ref().to_string();
        if added.contains(&d) || skipped.contains(&d) {
            continue;
        }
        if covered(&d, &existing) || covered(&d, &added) {
            skipped.push(d);
        } else {
            added.push(d);
        }
    }
    if added.is_empty() {
        return Ok((added, skipped));
    }
    let mut lines = read_lines(path)?;
    let head = header(section);
    match lines.iter().position(|l| l.trim().to_lowercase() == head.to_lowercase()) {
        None => {
            trim_trailing_blank(&mut lines);
            lines.push(String::new());
            lines.push(head);
            lines.extend(added.iter().cloned());
        }
        Some(idx) => {
            // Bölümün sonu: bir sonraki "# ---" başlığından önceki son dolu satır.
            let mut end = idx + 1;
            while end < lines.len() && !is_header(&lines[end]) {
                end += 1;
            }
            let mut ins = end;
            while ins > idx + 1 && lines[ins - 1].trim().is_empty() {
                ins -= 1;
            }
            lines.splice(ins..ins, added.iter().cloned());
        }
    }
    write_lines(path, lines)?;
    Ok((added, skipped))
}

/// Verilen alan adlarını (ve alt alanlarını) siler, silinenleri döner. İçi boşalan bölüm
/// başlıkları da silinir.
pub fn remove_domains<S: AsRef<str>>(path: &Path, domains: &[S]) -> io::Result<Vec<String>> {
    let targets: Vec<String> = domains.iter().map(|d| d.as_ref().to_lowercase()).collect();
    let (mut removed, mut kept) = (Vec::new(), Vec::new());
    for line in read_lines(path)? {
        let d = line_domain(&line);
        if !d.is_empty() && covered(&d, &targets) {
            removed.push(d);
        } else {
            kept.push(line);
        }
    }
    if !removed.is_empty() {
        write_lines(path, drop_empty_sections(kept))?;
    }
    Ok(removed)
}

fn drop_empty_sections(lines: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if is_header(&lines[i]) {
            let mut j = i + 1;
            while j < lines.len() && !is_header(&lines[j]) {
                j += 1;
            }
            let has_domain =
                lines[i + 1..j].iter().any(|l| !l.split('#').next().unwrap_or("").trim().is_empty());
            if has_domain {
                out.extend_from_slice(&lines[i..j]);
            } else {
                trim_trailing_blank(&mut out);
                out.push(String::new());
            }
            i = j;
        } else {
            out.push(lines[i].clone());
            i += 1;
        }
    }
    out
}

/// Her hazır uygulama için `(ad, listede olan, toplam)`, PRESETS sırasıyla.
pub fn preset_status(path: &Path) -> io::Result<Vec<(&'static str, usize, usize)>> {
    let existing = read_domains(path)?;
    Ok(PRESETS
        .iter()
        .map(|(name, ds)| (*name, ds.iter().filter(|d| covered(d, &existing)).count(), ds.len()))
        .collect())
}

/// Ada göre hazır uygulama: tam ad ya da ilk kelime (`"x"` → `"X (Twitter)"`), büyük/küçük
/// harf duyarsız.
pub fn find_preset(name: &str) -> Option<&'static str> {
    let n = name.trim().to_lowercase();
    PRESETS.iter().map(|(k, _)| *k).find(|k| {
        let k = k.to_lowercase();
        k == n || k.split_whitespace().next() == Some(n.as_str())
    })
}

/// Görülen SNI'ları kök alan adına göre gruplar: `(kök, toplam, alt alanlar)`; çok
/// görülenden aza (eşitlikte kök adına göre). Girdi sırası eşitlikleri belirler.
pub fn group_seen(hosts: &[(String, u64)]) -> Vec<(String, u64, Vec<String>)> {
    let mut groups: Vec<(String, Vec<(String, u64)>)> = Vec::new();
    for (h, c) in hosts {
        let b = base_domain(h);
        match groups.iter_mut().find(|g| g.0 == b) {
            Some(g) => g.1.push((h.clone(), *c)),
            None => groups.push((b, vec![(h.clone(), *c)])),
        }
    }
    let mut out: Vec<(String, u64, Vec<String>)> = groups
        .into_iter()
        .map(|(b, mut sub)| {
            let total = sub.iter().map(|s| s.1).sum();
            sub.sort_by_key(|a| std::cmp::Reverse(a.1)); // kararlı sıralama: eşitlikte girdi sırası
            (b, total, sub.into_iter().map(|s| s.0).collect())
        })
        .collect();
    out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    out
}

// --------------------------------------------------------------------- bölümler

/// domains.txt'i `(bölüm adı, alan adları)` olarak okur; boş bölümler atlanır, başlıksız
/// satırlar "Diğer" bölümüne düşer. Okunamayan dosya boş liste verir.
pub fn read_sections(path: &Path) -> Vec<(String, Vec<String>)> {
    let Ok(text) = read_text(path) else { return Vec::new() };
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    let mut has_cur = false;
    for line in split_lines(&text) {
        let st = line.trim();
        if st.starts_with("# ---") {
            let name = st.trim_matches(['#', '-', ' ']).trim();
            out.push((if name.is_empty() { "Diğer".into() } else { name.into() }, Vec::new()));
            has_cur = true;
            continue;
        }
        let d = line_domain(st);
        if !d.is_empty() {
            if !has_cur {
                out.push(("Diğer".into(), Vec::new()));
                has_cur = true;
            }
            out.last_mut().unwrap().1.push(d);
        }
    }
    out.retain(|s| !s.1.is_empty());
    out
}

/// Seçili bölümleri (`names = None` ise hepsini) domains.txt biçiminde `out_path`'e yazar.
/// Yazılan alan adı sayısını döner.
pub fn export_sections(path: &Path, out_path: &Path, names: Option<&[String]>) -> io::Result<usize> {
    let mut lines =
        vec!["# Kendi DPI uygulama listesi. Kendi DPI > Uygulamalar > İçe aktar ile eklenir.".to_string(),
             String::new()];
    let mut n = 0;
    for (name, doms) in read_sections(path) {
        if names.is_some_and(|ns| !ns.contains(&name)) {
            continue;
        }
        lines.push(header(&name));
        n += doms.len();
        lines.extend(doms);
        lines.push(String::new());
    }
    std::fs::write(out_path, lines.join("\n").trim_end_matches('\n').to_string() + "\n")?;
    Ok(n)
}

/// Bölüm adından `#` ve satır sonlarını atar; boş kalırsa [`CUSTOM_SECTION`].
pub fn clean_section_name(name: &str) -> String {
    let s: String = name.chars().filter(|c| !matches!(c, '#' | '\r' | '\n')).collect();
    let s = s.trim();
    if s.is_empty() { CUSTOM_SECTION.to_string() } else { s.to_string() }
}

/// İçe aktarılan bir bölüm: (ad, eklenenler, zaten listede olanlar)
pub type Aktarilan = (String, Vec<String>, Vec<String>);

/// `src` dosyasındaki bölümleri `path`'e ekler: `(bölüm, eklenenler, atlananlar)`.
/// Geçersiz satırlar sessizce atlanır.
pub fn import_file(path: &Path, src: &Path) -> io::Result<Vec<Aktarilan>> {
    let mut result = Vec::new();
    for (name, doms) in read_sections(src) {
        let valid: Vec<String> = doms.iter().filter_map(|d| normalize(d)).collect();
        if valid.is_empty() {
            continue;
        }
        let section = clean_section_name(&name);
        let (added, skipped) = add_domains(path, &valid, &section)?;
        result.push((section, added, skipped));
    }
    Ok(result)
}
