//! Motoru kendi iş parçacığında çalıştırır.

use crate::stats::Stats;
use std::future::Future;
use std::io;
use std::sync::Arc;
use std::thread::JoinHandle;
use tokio::sync::watch;

pub struct Engine {
    stop: watch::Sender<bool>,
    thread: Option<JoinHandle<()>>,
    pub stats: Arc<Stats>,
}

impl Engine {
    /// `on_exit` yalnız motor kendi kendine durursa çağrılır (motorun iş parçacığından).
    pub fn spawn<F, Fut>(name: &str, stats: Arc<Stats>, on_exit: impl FnOnce(String) + Send + 'static, f: F) -> io::Result<Self>
    where
        F: FnOnce(watch::Receiver<bool>) -> Fut + Send + 'static,
        Fut: Future<Output = io::Result<()>>,
    {
        let (stop, rx) = watch::channel(false);
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let thread = std::thread::Builder::new().name(name.into()).spawn(move || {
            let durduruldu = rx.clone();
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| rt.block_on(f(rx))));
            // Görevler, soketler ve tun burada kapanır; haber ondan sonra gider.
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(rt)));
            if *durduruldu.borrow() {
                return;
            }
            let neden = match r {
                Ok(Ok(())) => "motor durdu".to_string(),
                Ok(Err(e)) => e.to_string(),
                Err(_) => "motorda beklenmeyen hata".to_string(),
            };
            log::error!("motor durdu: {neden}");
            on_exit(neden);
        })?;
        Ok(Self { stop, thread: Some(thread), stats })
    }

    pub fn is_running(&self) -> bool {
        self.thread.as_ref().is_some_and(|t| !t.is_finished())
    }
}

/// Bırakılınca durur. Motorda engelleyen çağrı olmadığı için bekleme birkaç milisaniyedir.
impl Drop for Engine {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        if let Some(t) = self.thread.take() {
            if t.thread().id() != std::thread::current().id() {
                let _ = t.join();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn durunca_haber_verir_durdurulunca_vermez() {
        let (tx, rx) = mpsc::channel();
        let baslat = |hata: Option<&'static str>, panik: bool| {
            let tx = tx.clone();
            Engine::spawn("t", Arc::default(), move |n| tx.send(n).unwrap(), move |mut stop| async move {
                assert!(!panik, "deneme");
                match hata {
                    Some(h) => Err(io::Error::other(h)),
                    None => stop.changed().await.map_err(io::Error::other),
                }
            })
            .unwrap()
        };
        let e = baslat(Some("tun koptu"), false);
        assert_eq!(rx.recv().unwrap(), "tun koptu");
        drop(e);
        let e = baslat(None, true);
        assert_eq!(rx.recv().unwrap(), "motorda beklenmeyen hata");
        drop(e);
        let e = baslat(None, false);
        assert!(e.is_running());
        drop(e);
        assert!(rx.try_recv().is_err());
    }
}
