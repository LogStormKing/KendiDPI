//! İki soket arasında veri taşıma.
//!
//! Bütün bağlantılar tek bir 64 KB tamponu paylaşır: boştaki bağlantı bellek tutmaz, büyük okuma sayesinde
//! sistem çağrısı (ve ısı) azalır. Karşı taraf yavaşsa yalnız artan kısım ayrılır.

use crate::stats::Stats;
use socket2::SockRef;
use std::cell::RefCell;
use std::future::{poll_fn, Future};
use std::io;
use std::pin::{pin, Pin};
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

const BUF: usize = 64 * 1024;
/// Bir yön kapandıktan sonra öbür yönde bu kadar sessizlik olursa bağlantı biter.
const HALF_OPEN: Duration = Duration::from_secs(60);

thread_local! {
    static SHARED: RefCell<Box<[u8]>> = RefCell::new(vec![0; BUF].into_boxed_slice());
}

/// İş parçacığının ortak tamponu. İçeride beklenemez (`await`), iç içe çağrılamaz.
pub fn with_buf<R>(f: impl FnOnce(&mut [u8]) -> R) -> R {
    SHARED.with(|b| f(&mut b.borrow_mut()))
}

/// Uygulama "bağlantı düzgün bitti" sanmasın: yarım kalan veride RST gönderilir.
pub fn reset(s: TcpStream) {
    let _ = SockRef::from(&s).set_linger(Some(Duration::ZERO));
}

/// `from`'da veri bitene kadar `to`'ya taşır.
async fn pump<R, W>(from: &mut R, to: &mut W, count: impl Fn(usize)) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut rest: Vec<u8> = Vec::new();
    let mut off = 0;
    let write = |w: &mut W, cx: &mut Context<'_>, data: &[u8]| match Pin::new(w).poll_write(cx, data) {
        Poll::Ready(Ok(0)) => Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
        r => r,
    };
    poll_fn(|cx| loop {
        while off < rest.len() {
            off += ready!(write(to, cx, &rest[off..]))?;
        }
        if off > 0 {
            rest = Vec::new(); // geçici yer geri verilir
            off = 0;
        }
        let bitti = ready!(with_buf(|b| -> Poll<io::Result<bool>> {
            let mut rb = ReadBuf::new(b);
            ready!(Pin::new(&mut *from).poll_read(cx, &mut rb))?;
            let data = rb.filled();
            count(data.len());
            let mut n = 0;
            while n < data.len() {
                match write(to, cx, &data[n..]) {
                    Poll::Ready(r) => n += r?,
                    Poll::Pending => {
                        rest = data[n..].to_vec();
                        break;
                    }
                }
            }
            Poll::Ready(Ok(data.is_empty()))
        }))?;
        if bitti {
            return Poll::Ready(Ok(()));
        }
    })
    .await
}

/// İki yönü de bitene kadar taşır. Hatada iki uca da RST gider.
pub async fn relay(mut client: TcpStream, mut upstream: TcpStream, stats: &Arc<Stats>) -> io::Result<()> {
    let r = {
        let (mut cr, mut cw) = client.split();
        let (mut ur, mut uw) = upstream.split();
        let up = async {
            pump(&mut cr, &mut uw, |n| stats.add_up(n)).await?;
            uw.shutdown().await
        };
        let down = async {
            pump(&mut ur, &mut cw, |n| stats.add_down(n)).await?;
            cw.shutdown().await
        };
        let (mut up, mut down) = (pin!(up), pin!(down));
        tokio::select! {
            r = &mut up => match r { Ok(()) => finish(down, stats).await, e => e },
            r = &mut down => match r { Ok(()) => finish(up, stats).await, e => e },
        }
    };
    if r.is_err() {
        reset(client);
        reset(upstream);
    }
    r
}

async fn finish(mut yon: Pin<&mut impl Future<Output = io::Result<()>>>, stats: &Arc<Stats>) -> io::Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    loop {
        let once = stats.up.load(Relaxed) + stats.down.load(Relaxed);
        if let Ok(r) = tokio::time::timeout(HALF_OPEN, &mut yon).await {
            return r;
        }
        if stats.up.load(Relaxed) + stats.down.load(Relaxed) == once {
            return Err(io::ErrorKind::TimedOut.into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    async fn cift() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (a, b) = tokio::join!(TcpStream::connect(l.local_addr().unwrap()), l.accept());
        (a.unwrap(), b.unwrap().0)
    }

    #[tokio::test]
    async fn buyuk_veri_ve_yarim_kapanis() {
        let (mut uyg, ic) = cift().await;
        let (dis, mut sunucu) = cift().await;
        let stats = Arc::new(Stats::default());
        let s = stats.clone();
        let is = tokio::spawn(async move { relay(ic, dis, &s).await });

        let veri: Vec<u8> = (0..5_000_000u32).map(|i| (i % 251) as u8).collect();
        let beklenen = veri.clone();
        let srv = tokio::spawn(async move {
            let mut al = Vec::new();
            sunucu.read_to_end(&mut al).await.unwrap(); // istemci yarım kapattı
            tokio::time::sleep(Duration::from_millis(50)).await;
            sunucu.write_all(&al[..1_000_000]).await.unwrap();
            al
        });
        uyg.write_all(&veri).await.unwrap();
        uyg.shutdown().await.unwrap();
        let mut geri = Vec::new();
        uyg.read_to_end(&mut geri).await.unwrap();
        assert!(srv.await.unwrap() == beklenen);
        assert!(geri == beklenen[..1_000_000]);
        is.await.unwrap().unwrap();
        use std::sync::atomic::Ordering::Relaxed;
        assert_eq!((stats.up.load(Relaxed), stats.down.load(Relaxed)), (5_000_000, 1_000_000));
    }

    #[tokio::test]
    async fn kopan_baglanti_temiz_bitmis_gorunmez() {
        let (mut uyg, ic) = cift().await;
        let (dis, mut sunucu) = cift().await;
        let stats = Arc::new(Stats::default());
        let is = tokio::spawn(async move { relay(ic, dis, &stats).await });
        sunucu.write_all(b"yarim").await.unwrap();
        let mut b = [0u8; 5];
        uyg.read_exact(&mut b).await.unwrap();
        reset(sunucu);
        assert!(is.await.unwrap().is_err());
        assert!(uyg.read(&mut b).await.is_err()); // EOF değil, hata
    }
}
