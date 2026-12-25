//! Kullanıcının düzenlediği metin dosyalarını hangi kodlamayla kaydedilmiş olursa olsun okur.
//!
//! Not Defteri "ANSI" ya da "Unicode" ile kaydedebilir. Python sürümü yalnız UTF-8 okuyordu:
//! ANSI kaydedilmiş bir domains.txt programı "Başlatılıyor…" ekranında kilitliyordu.

/// Baytları metne çevirir: BOM'a göre UTF-8 / UTF-16, geçerliyse UTF-8, değilse Windows-1254
/// (Türkçe ANSI). Hiçbir girdi hata vermez.
pub fn coz(bytes: &[u8]) -> String {
    if let Some(r) = bytes.strip_prefix(b"\xEF\xBB\xBF") {
        return String::from_utf8_lossy(r).into_owned();
    }
    let utf16 = |r: &[u8], f: fn([u8; 2]) -> u16| {
        let u: Vec<u16> = r.as_chunks::<2>().0.iter().map(|c| f(*c)).collect();
        String::from_utf16_lossy(&u)
    };
    if let Some(r) = bytes.strip_prefix(b"\xFF\xFE") {
        return utf16(r, u16::from_le_bytes);
    }
    if let Some(r) = bytes.strip_prefix(b"\xFE\xFF") {
        return utf16(r, u16::from_be_bytes);
    }
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => bytes.iter().map(|&b| cp1254(b)).collect(),
    }
}

fn cp1254(b: u8) -> char {
    const UST: [char; 32] = [
        '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8D}', '\u{8E}', '\u{8F}', '\u{90}',
        '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9D}', '\u{9E}', 'Ÿ',
    ];
    match b {
        0x80..=0x9F => UST[usize::from(b - 0x80)],
        0xD0 => 'Ğ',
        0xDD => 'İ',
        0xDE => 'Ş',
        0xF0 => 'ğ',
        0xFD => 'ı',
        0xFE => 'ş',
        _ => char::from(b),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn her_kodlama_okunur() {
        let m = "# Türkçe şarkı ĞİŞğış\ndiscord.com\n";
        assert_eq!(coz(m.as_bytes()), m);
        assert_eq!(coz(&[b"\xEF\xBB\xBF", m.as_bytes()].concat()), m);
        let le: Vec<u8> = [0xFF, 0xFE].into_iter().chain(m.encode_utf16().flat_map(u16::to_le_bytes)).collect();
        assert_eq!(coz(&le), m);
        // Windows-1254 (ANSI)
        assert_eq!(coz(b"T\xFCrk\xE7e \xFEark\xFD \xD0\xDD\xDE\xF0\xFD\xFE \x80"), "Türkçe şarkı ĞİŞğış €");
    }
}
