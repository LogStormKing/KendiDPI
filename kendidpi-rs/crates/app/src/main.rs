//! KendiDPI.exe (Aşama 2: konsol motoru, Aşama 4: arayüz).

fn main() {
    println!("Kendi DPI v{} (Rust, geliştirme sürümü) - hedef TTL {}",
             env!("CARGO_PKG_VERSION"), kendidpi_engine::DEFAULT_TTL);
}
