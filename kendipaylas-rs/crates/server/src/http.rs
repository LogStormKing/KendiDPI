//! HTTP proxy + küçük web sunucusu.
//!
//! - `CONNECT host:443`         → tünel (HTTPS; iPhone'un "Elle/Otomatik proxy" modu bunu kullanır)
//! - `GET http://site/...`      → düz HTTP proxy (istek yeniden yazılıp iletilir)
//! - `GET /proxy.pac`           → PAC dosyası
//! - `GET /`                    → durum sayfası (sürüm, aktif bağlantı, bayt sayacı)
//! - `GET /ping`                → bağlantı testi için kısa cevap (sürüm)

use crate::{pac, relay, Server};
use kendi_core::TargetAddr;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

const MAX_HEADER: usize = 16 * 1024;

/// Bir HTTP isteğinin başı (gövde hariç).
struct Head {
    method: String,
    uri: String,
    version: String,
    headers: Vec<(String, String)>,
}

pub async fn handle(srv: Arc<Server>, sock: TcpStream, _peer: SocketAddr) -> std::io::Result<()> {
    let mut rd = BufReader::new(sock);
    let head = match read_head(&mut rd).await? {
        Some(h) => h,
        None => return Ok(()),
    };
    // BufReader'da okunmuş ama henüz işlenmemiş baytlar (ör. POST gövdesinin başı).
    let leftover = rd.buffer().to_vec();
    let mut sock = rd.into_inner();

    if head.method == "CONNECT" {
        let target = match TargetAddr::parse_host_port(&head.uri) {
            Ok(t) => t,
            Err(_) => {
                return respond(&mut sock, "400 Bad Request", "text/plain", "bad target").await
            }
        };
        let out = match srv.dns.connect(&target).await {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return respond(&mut sock, "403 Forbidden", "text/plain", "forbidden target").await
            }
            Err(_) => {
                return respond(&mut sock, "502 Bad Gateway", "text/plain", "connect failed").await
            }
        };
        sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        return relay::tcp(srv, sock, out, &target, leftover).await;
    }

    if let Some(rest) = head.uri.strip_prefix("http://") {
        return forward_plain(srv, sock, &head, rest, leftover).await;
    }

    // Proxy isteği değil → paylaşanın kendi küçük web sayfaları.
    match (head.method.as_str(), head.uri.as_str()) {
        ("GET", "/proxy.pac") | ("GET", "/wpad.dat") => {
            let body = pac::render(srv.config.bind_ip, srv.config.port);
            respond(
                &mut sock,
                "200 OK",
                "application/x-ns-proxy-autoconfig",
                &body,
            )
            .await
        }
        ("GET", "/ping") => {
            respond(
                &mut sock,
                "200 OK",
                "text/plain",
                &format!("kendipaylas {}", kendi_core::VERSION),
            )
            .await
        }
        ("GET", "/") => {
            let s = &srv.stats;
            let body = format!(
                "<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width'>\
                 <title>KendiPaylaş</title><h2>KendiPaylaş {}</h2>\
                 <p>Aktif bağlantı: {}<br>Toplam bağlantı: {}<br>Yukarı: {}<br>Aşağı: {}</p>\
                 <p>PAC adresi: <code>http://{}:{}/proxy.pac</code></p>",
                kendi_core::VERSION,
                s.active(),
                s.total_conns.load(Ordering::Relaxed),
                human(s.bytes_up.load(Ordering::Relaxed)),
                human(s.bytes_down.load(Ordering::Relaxed)),
                srv.config.bind_ip,
                srv.config.port,
            );
            respond(&mut sock, "200 OK", "text/html; charset=utf-8", &body).await
        }
        _ => respond(&mut sock, "404 Not Found", "text/plain", "not found").await,
    }
}

/// Düz HTTP: `GET http://host:port/yol` → hedefe `GET /yol` olarak ilet.
/// Basit tutmak için her istek ayrı bağlantı (`Connection: close`). Bugün trafiğin
/// neredeyse tamamı HTTPS (CONNECT) olduğu için bu yeterli.
async fn forward_plain(
    srv: Arc<Server>,
    mut sock: TcpStream,
    head: &Head,
    rest: &str,
    leftover: Vec<u8>,
) -> std::io::Result<()> {
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let hostport = if authority.contains(':') && !authority.ends_with(']') {
        authority.to_string()
    } else {
        format!("{authority}:80")
    };
    let target = match TargetAddr::parse_host_port(&hostport) {
        Ok(t) => t,
        Err(_) => return respond(&mut sock, "400 Bad Request", "text/plain", "bad url").await,
    };
    let mut out = match srv.dns.connect(&target).await {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return respond(&mut sock, "403 Forbidden", "text/plain", "forbidden target").await
        }
        Err(_) => {
            return respond(&mut sock, "502 Bad Gateway", "text/plain", "connect failed").await
        }
    };

    let mut req = format!("{} {} {}\r\n", head.method, path, head.version);
    let mut has_host = false;
    for (k, v) in &head.headers {
        let kl = k.to_ascii_lowercase();
        if matches!(
            kl.as_str(),
            "proxy-connection" | "proxy-authorization" | "connection" | "keep-alive"
        ) {
            continue;
        }
        has_host |= kl == "host";
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_host {
        req.push_str(&format!("Host: {authority}\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");
    out.write_all(req.as_bytes()).await?;
    if !leftover.is_empty() {
        out.write_all(&leftover).await?;
    }
    srv.stats
        .bytes_up
        .fetch_add((req.len() + leftover.len()) as u64, Ordering::Relaxed);
    relay::plain(srv, sock, out).await
}

async fn read_head(rd: &mut BufReader<TcpStream>) -> std::io::Result<Option<Head>> {
    let mut line = String::new();
    if rd.read_line(&mut line).await? == 0 {
        return Ok(None);
    }
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let uri = parts.next().unwrap_or("").to_string();
    let version = parts.next().unwrap_or("HTTP/1.1").to_string();
    let mut headers = Vec::new();
    let mut total = line.len();
    loop {
        let mut l = String::new();
        let n = rd.read_line(&mut l).await?;
        total += n;
        if total > MAX_HEADER {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "başlık çok büyük",
            ));
        }
        let t = l.trim_end();
        if n == 0 || t.is_empty() {
            break;
        }
        if let Some((k, v)) = t.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Ok(Some(Head {
        method,
        uri,
        version,
        headers,
    }))
}

async fn respond(
    sock: &mut TcpStream,
    status: &str,
    ctype: &str,
    body: &str,
) -> std::io::Result<()> {
    let msg = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    sock.write_all(msg.as_bytes()).await?;
    sock.shutdown().await
}

fn human(b: u64) -> String {
    match b {
        b if b >= 1 << 30 => format!("{:.2} GB", b as f64 / (1u64 << 30) as f64),
        b if b >= 1 << 20 => format!("{:.1} MB", b as f64 / (1u64 << 20) as f64),
        b if b >= 1 << 10 => format!("{:.0} KB", b as f64 / 1024.0),
        b => format!("{b} B"),
    }
}
