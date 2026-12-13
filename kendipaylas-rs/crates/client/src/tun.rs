//! tun cihazı: IP paketi okuyup yazabilen bir dosya tanıtıcısı (fd).
//!
//! - Android: VpnService'in verdiği fd (Kotlin `detachFd()` ile Rust'a devreder)
//! - Linux:   `open_linux_tun("kendi0")` (test ve masaüstü istemci için)
//! - Windows (wintun) / macOS (utun): ileride
//!
//! fd non-blocking yapılıp tokio'ya kaydedilir → paket yokken thread tamamen uyur
//! (eski Java'daki 100 ms timer yok). `AsyncRead`/`AsyncWrite` olarak ipstack'e verilir:
//! her `read` tam olarak BİR IP paketi döndürür.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::pin::Pin;
use std::task::{ready, Context, Poll};
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub struct FdDevice {
    inner: AsyncFd<OwnedFd>,
}

impl FdDevice {
    /// Tokio runtime içinden çağrılmalı.
    ///
    /// # Safety
    /// `fd` geçerli, sahipliği bize devredilmiş bir tun fd olmalı. Bu nesne düşünce fd kapanır.
    pub unsafe fn from_raw(fd: RawFd) -> io::Result<Self> {
        set_nonblocking(fd)?;
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: fd'nin tek sahibi artık bu AsyncFd.
        let inner = unsafe { AsyncFd::register(owned) }.map_err(io::Error::from)?;
        Ok(Self { inner })
    }
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: basit fcntl çağrıları, fd geçerli.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

impl AsyncRead for FdDevice {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            let mut guard = ready!(self.inner.poll_read_ready(cx))?;
            let unfilled = buf.initialize_unfilled();
            let res = guard.try_io(|fd| {
                // SAFETY: unfilled geçerli, yazılabilir bir dilim.
                let n = unsafe {
                    libc::read(fd.as_raw_fd(), unfilled.as_mut_ptr().cast(), unfilled.len())
                };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            });
            match res {
                Ok(Ok(n)) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Ok(Err(e)) => return Poll::Ready(Err(e)),
                Err(_would_block) => continue,
            }
        }
    }
}

impl AsyncWrite for FdDevice {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            let mut guard = ready!(self.inner.poll_write_ready(cx))?;
            let res = guard.try_io(|fd| {
                // SAFETY: data geçerli bir dilim.
                let n = unsafe { libc::write(fd.as_raw_fd(), data.as_ptr().cast(), data.len()) };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            });
            match res {
                Ok(r) => return Poll::Ready(r),
                Err(_would_block) => continue,
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Linux'ta tun arayüzü açar (root / CAP_NET_ADMIN gerekir). Adres ve rotaları ayrıca
/// `ip` komutuyla vermek gerekir (bkz. README → "Linux'ta client testi").
#[cfg(target_os = "linux")]
pub fn open_linux_tun(name: &str) -> io::Result<RawFd> {
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    #[repr(C)]
    struct IfReq {
        name: [u8; libc::IFNAMSIZ],
        flags: libc::c_short,
        _pad: [u8; 22],
    }
    if name.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "arayüz adı çok uzun",
        ));
    }
    // SAFETY: standart TUNSETIFF kullanımı.
    unsafe {
        let fd = libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut req = IfReq {
            name: [0; libc::IFNAMSIZ],
            flags: (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short,
            _pad: [0; 22],
        };
        req.name[..name.len()].copy_from_slice(name.as_bytes());
        if libc::ioctl(fd, TUNSETIFF as _, &mut req) < 0 {
            let e = io::Error::last_os_error();
            libc::close(fd);
            return Err(e);
        }
        Ok(fd)
    }
}
