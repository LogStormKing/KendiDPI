//! Güncelleme imzası (Ed25519) ve SHA-256.
//!
//! SHA-256 özeti exe ile aynı GitHub hesabından geldiği için tek başına yalnız bozuk indirmeyi
//! yakalar. İmza ise GitHub'da bulunmayan özel anahtarla atılır: hesap ele geçirilse bile
//! sahte sürüm kurulmaz. İmzalanan metin sürümü de içerir; eski bir exe yeni sürüm diye
//! sunulamaz.

use ed25519_dalek::{Signature, Signer};
pub use ed25519_dalek::{SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::io::{self, Read};
use std::path::Path;

/// Depodaki açık anahtar dosyası (`yayin anahtar-uret` yazar). Boşsa uygulama içi kurulum
/// kapalıdır: yeni sürüm yalnız haber verilir.
const ANAHTAR_DOSYASI: &str = include_str!("../../../guncelleme_anahtari.pub");

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn hex_coz<const N: usize>(s: &str) -> Option<[u8; N]> {
    let s = s.trim();
    if s.len() != N * 2 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

pub fn sha256(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

pub fn sha256_dosya(path: &Path) -> io::Result<String> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            return Ok(hex(&h.finalize()));
        }
        h.update(&buf[..n]);
    }
}

/// `#` ile başlayan satırlar yorumdur; ilk dolu satır 64 haneli hex anahtardır.
pub fn anahtar_oku(metin: &str) -> Option<VerifyingKey> {
    let satir = metin.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with('#'))?;
    VerifyingKey::from_bytes(&hex_coz::<32>(satir)?).ok()
}

/// Bu derlemeye gömülü açık anahtar.
pub fn gomulu_anahtar() -> Option<VerifyingKey> {
    anahtar_oku(ANAHTAR_DOSYASI)
}

fn mesaj(surum: &str, sha256: &str) -> String {
    let v = crate::update::parse_version(surum);
    let v: Vec<String> = v.iter().map(u64::to_string).collect();
    format!("KendiDPI-guncelleme-1\n{}\n{}\n", v.join("."), sha256.to_ascii_lowercase())
}

/// Release'e konan `KendiDPI.exe.imza` içeriği (128 haneli hex).
pub fn imzala(anahtar: &SigningKey, surum: &str, sha256: &str) -> String {
    hex(&anahtar.sign(mesaj(surum, sha256).as_bytes()).to_bytes())
}

pub fn dogrula(anahtar: &VerifyingKey, surum: &str, sha256: &str, imza: &str) -> bool {
    hex_coz::<64>(imza)
        .is_some_and(|b| anahtar.verify_strict(mesaj(surum, sha256).as_bytes(), &Signature::from_bytes(&b)).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imza_surume_ozete_ve_anahtara_bagli() {
        let k = SigningKey::from_bytes(&[7; 32]);
        let acik = k.verifying_key();
        let sha = sha256(b"exe");
        let i = imzala(&k, "v2.0.0", &sha);
        assert!(dogrula(&acik, "2.0.0", &sha, &i));
        assert!(dogrula(&acik, "2.0", &sha, &format!(" {i}\r\n")));
        assert!(!dogrula(&acik, "2.0.1", &sha, &i), "başka sürüm");
        assert!(!dogrula(&acik, "2.0.0", &sha256(b"sahte"), &i), "başka dosya");
        assert!(!dogrula(&SigningKey::from_bytes(&[8; 32]).verifying_key(), "2.0.0", &sha, &i), "başka anahtar");
        for bozuk in ["", "zz", &i[..126], &format!("{i}00")] {
            assert!(!dogrula(&acik, "2.0.0", &sha, bozuk));
        }
    }

    #[test]
    fn anahtar_dosyasi() {
        let k = SigningKey::from_bytes(&[7; 32]).verifying_key();
        assert_eq!(anahtar_oku(&format!("# açıklama\n\n{}\n", hex(k.as_bytes()))), Some(k));
        assert_eq!(anahtar_oku("# yalnız yorum\n"), None);
        assert_eq!(anahtar_oku("abc"), None);
        assert_eq!(sha256(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
}
