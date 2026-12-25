include!("../ui/kaynak.rs");

fn main() {
    kaynak_derle("Ayarlayici", "ayarlayici", "Kendi DPI Ayarlayıcı - TTL, DNS ve kurulum");
    // Kurulacak KendiDPI.exe bu dosyanın içine gömülür; yolunu yayın aracı verir.
    println!("cargo:rerun-if-env-changed=KENDIDPI_EXE");
    println!("cargo:rustc-check-cfg=cfg(gomulu)");
    if let Ok(p) = std::env::var("KENDIDPI_EXE") {
        println!("cargo:rerun-if-changed={p}");
        println!("cargo:rustc-cfg=gomulu");
        println!("cargo:rustc-env=KENDIDPI_EXE={p}");
    }
}
