//! HTTP vekil sunucu ve küçük durum sayfası.
//!
//! `CONNECT ad:443` tüneli, `GET http://...` düz iletim, `/proxy.pac`, `/ping` ve `/`.

use super::{Server, REQUEST};
use crate::addr::TargetAddr;
use crate::serve::serve;
use std::io;
use std::sync::atomic::Ordering::Relaxed;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const MAX_HEAD: usize = 16 * 1024;

pub async fn handle(srv: &Server, mut sock: TcpStream) -> io::Result<()> {
    let (bas, kalan) = timeout(REQUEST, read_head(&mut sock)).await??;
    let mut satirlar = bas.split("\r\n");
    let mut ilk = satirlar.next().unwrap_or("").split(' ');
    let (yontem, uri, surum) = (ilk.next().unwrap_or(""), ilk.next().unwrap_or(""), ilk.next().unwrap_or("HTTP/1.1"));

    if yontem == "CONNECT" {
        let Some(t) = TargetAddr::parse(uri) else { return respond(sock, "400 Bad Request", TEXT, "bad target").await };
        return tunnel(srv, sock, t, Vec::new(), kalan, true).await;
    }
    if let Some(son) = uri.strip_prefix("http://") {
        let (yer, yol) = son.split_at(son.find('/').unwrap_or(son.len()));
        let yer = yer.rsplit('@').next().unwrap_or(yer);
        let Some(t) = TargetAddr::parse(yer).or_else(|| TargetAddr::parse(&format!("{yer}:80"))) else {
            return respond(sock, "400 Bad Request", TEXT, "bad url").await;
        };
        let istek = rewrite(yontem, if yol.is_empty() { "/" } else { yol }, surum, yer, satirlar);
        return tunnel(srv, sock, t, istek.into_bytes(), kalan, false).await;
    }
    match (yontem, uri) {
        ("GET", "/proxy.pac" | "/wpad.dat") => {
            respond(sock, "200 OK", "application/x-ns-proxy-autoconfig", &pac(srv)).await
        }
        ("GET", "/ping") => respond(sock, "200 OK", TEXT, &format!("kendipaylas {}", crate::VERSION)).await,
        ("GET", "/") => respond(sock, "200 OK", "text/html; charset=utf-8", &status(srv)).await,
        _ => respond(sock, "404 Not Found", TEXT, "not found").await,
    }
}

const TEXT: &str = "text/plain";

async fn tunnel(
    srv: &Server,
    mut sock: TcpStream,
    t: TargetAddr,
    mut on: Vec<u8>,
    kalan: Vec<u8>,
    connect: bool,
) -> io::Result<()> {
    let listed = t.domain().is_some_and(|d| srv.shared.is_listed(d));
    let up = match srv.shared.resolver.connect(&t, listed, srv.guard).await {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            return respond(sock, "403 Forbidden", TEXT, "forbidden target").await
        }
        Err(_) => return respond(sock, "502 Bad Gateway", TEXT, "connect failed").await,
    };
    if connect {
        sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
    }
    on.extend_from_slice(&kalan);
    serve(&srv.shared, &srv.stats, sock, up, &t, on, srv.guard).await
}

/// Boş satıra kadar okur → (başlık, sonrasından gelen baytlar). En çok 16 KB.
async fn read_head(sock: &mut TcpStream) -> io::Result<(String, Vec<u8>)> {
    let mut d = Vec::with_capacity(1024);
    loop {
        let bakilan = d.len().saturating_sub(3);
        if sock.read_buf(&mut d).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if let Some(i) = d[bakilan..].windows(4).position(|w| w == b"\r\n\r\n") {
            let kalan = d.split_off(bakilan + i + 4);
            d.truncate(bakilan + i);
            return Ok((String::from_utf8(d).map_err(|_| io::ErrorKind::InvalidData)?, kalan));
        }
        if d.len() > MAX_HEAD {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "başlık çok büyük"));
        }
    }
}

/// `GET http://ad/yol` → `GET /yol`. Her istek ayrı bağlantı: trafiğin neredeyse tamamı zaten CONNECT.
fn rewrite<'a>(yontem: &str, yol: &str, surum: &str, yer: &str, satirlar: impl Iterator<Item = &'a str>) -> String {
    let mut out = format!("{yontem} {yol} {surum}\r\n");
    let mut host = false;
    for s in satirlar {
        let ad = s.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
        if matches!(ad.as_str(), "proxy-connection" | "proxy-authorization" | "connection" | "keep-alive" | "upgrade") {
            continue;
        }
        host |= ad == "host";
        out += s;
        out += "\r\n";
    }
    if !host {
        out += &format!("Host: {yer}\r\n");
    }
    out + "Connection: close\r\n\r\n"
}

async fn respond(mut sock: TcpStream, durum: &str, tur: &str, govde: &str) -> io::Result<()> {
    let m = format!(
        "HTTP/1.1 {durum}\r\nContent-Type: {tur}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{govde}",
        govde.len()
    );
    sock.write_all(m.as_bytes()).await?;
    sock.shutdown().await
}

/// `dnsResolve()` bilerek yok: iPhone'un adı hotspot'tan kendisinin sormasına yol açar.
fn pac(srv: &Server) -> String {
    let (ip, port) = (srv.ip, super::PORT);
    format!(
        "function FindProxyForURL(url, host) {{\n  if (isPlainHostName(host) || shExpMatch(host, \"*.local\") ||\n      \
         shExpMatch(host, \"10.*\") || shExpMatch(host, \"192.168.*\") || shExpMatch(host, \"127.*\"))\n    \
         return \"DIRECT\";\n  return \"SOCKS5 {ip}:{port}; SOCKS {ip}:{port}; PROXY {ip}:{port}\";\n}}\n"
    )
}

fn status(srv: &Server) -> String {
    let s = &srv.stats;
    let mb = |b: &std::sync::atomic::AtomicU64| b.load(Relaxed) as f64 / 1_048_576.0;
    format!(
        "<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width'>\
         <title>KendiDPI</title><h2>KendiDPI paylaşım {}</h2>\
         <p>Açık bağlantı: {}<br>Giden: {:.1} MB<br>Gelen: {:.1} MB</p>\
         <p>PAC adresi: <code>http://{}:{}/proxy.pac</code></p>",
        crate::VERSION, s.active.load(Relaxed), mb(&s.up), mb(&s.down), srv.ip, super::PORT
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn istek_yazimi() {
        let b = ["Host: a.com", "Proxy-Connection: keep-alive", "X: 1", "Connection: Upgrade"];
        assert_eq!(rewrite("GET", "/x", "HTTP/1.1", "a.com", b.into_iter()),
                   "GET /x HTTP/1.1\r\nHost: a.com\r\nX: 1\r\nConnection: close\r\n\r\n");
        assert!(rewrite("GET", "/", "HTTP/1.0", "a.com:81", [].into_iter()).contains("\r\nHost: a.com:81\r\n"));
    }
}
