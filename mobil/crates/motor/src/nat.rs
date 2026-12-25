//! Uygulamanın TCP bağlantısını çekirdeğin kendi TCP'sine bağlatan adres tablosu.
//!
//! ```text
//! uygulama  198.18.0.1:S → 198.18.1.7:443        (tun'dan okunur)
//!           198.18.0.3:N → 198.18.0.1:L          (bize dinleyen sokete geri yazılır)
//! ```
//! `N` tablodaki yerdir; cevap paketleri aynı yoldan geri çevrilir. Yeniden iletim, pencere ve sıkışma
//! denetimi çekirdekte kalır. Zamanlayıcı yok: eski kayıtlar yeni bağlantı gelince geri kazanılır.

use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

const FIRST_PORT: u16 = 10_000;
const MAX: usize = 16_384;
/// Kapanan bağlantının son paketleri bitmeden numarası yeniden verilmez (TIME_WAIT = 60 sn).
const LINGER: Duration = Duration::from_secs(65);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Flow {
    pub sport: u16,
    pub dst: Ipv4Addr,
    pub dport: u16,
}

#[derive(Clone, Copy, PartialEq)]
enum State {
    /// SYN geldi, bağlantı daha kabul edilmedi
    Pending(Instant),
    Open,
    Closed,
}

#[derive(Default)]
pub struct Nat {
    by_flow: HashMap<Flow, u16>,
    slots: Vec<(Flow, State)>,
    closed: VecDeque<(u16, Instant)>,
}

impl Nat {
    /// Uygulamadan gelen paketin NAT portu. `syn` yeni bağlantı açar; bilinmeyen akışta `None`.
    pub fn outgoing(&mut self, flow: Flow, syn: bool, now: Instant) -> Option<u16> {
        if let Some(&n) = self.by_flow.get(&flow) {
            if !syn || self.slots[usize::from(n - FIRST_PORT)].1 != State::Closed {
                return Some(n); // süren bağlantı ya da yinelenen SYN
            }
        }
        if !syn {
            return None;
        }
        let i = self.free_slot(now)?;
        let kayit = (flow, State::Pending(now));
        if i == self.slots.len() {
            self.slots.push(kayit);
        } else {
            let eski = self.slots[i].0;
            if self.by_flow.get(&eski) == Some(&(FIRST_PORT + i as u16)) {
                self.by_flow.remove(&eski);
            }
            self.slots[i] = kayit;
        }
        let n = FIRST_PORT + i as u16;
        self.by_flow.insert(flow, n);
        Some(n)
    }

    fn free_slot(&mut self, now: Instant) -> Option<usize> {
        if let Some(&(n, t)) = self.closed.front() {
            if now.duration_since(t) >= LINGER {
                self.closed.pop_front();
                return Some(usize::from(n - FIRST_PORT));
            }
        }
        if self.slots.len() < MAX {
            return Some(self.slots.len());
        }
        // Tablo dolu: el sıkışması hiç tamamlanmamış eski bir kayıt var mı?
        self.slots.iter().position(|(_, s)| matches!(s, State::Pending(t) if now.duration_since(*t) >= LINGER))
    }

    /// Bizim dinleyen soketimizden çıkan paketin gerçek akışı.
    pub fn incoming(&self, n: u16) -> Option<Flow> {
        Some(self.slots.get(usize::from(n.checked_sub(FIRST_PORT)?))?.0)
    }

    pub fn accepted(&mut self, n: u16) -> Option<Flow> {
        let s = self.slots.get_mut(usize::from(n.checked_sub(FIRST_PORT)?))?;
        s.1 = State::Open;
        Some(s.0)
    }

    pub fn close(&mut self, n: u16, now: Instant) {
        if let Some(s) = n.checked_sub(FIRST_PORT).and_then(|i| self.slots.get_mut(usize::from(i))) {
            if s.1 != State::Closed {
                s.1 = State::Closed;
                self.closed.push_back((n, now));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn akis(sport: u16) -> Flow {
        Flow { sport, dst: Ipv4Addr::new(198, 18, 1, 1), dport: 443 }
    }

    #[test]
    fn omur() {
        let mut n = Nat::default();
        let t = Instant::now();
        assert_eq!(n.outgoing(akis(1), false, t), None); // SYN'siz bilinmeyen akış
        let a = n.outgoing(akis(1), true, t).unwrap();
        assert_eq!(n.outgoing(akis(1), true, t), Some(a)); // yinelenen SYN aynı yere gider
        let b = n.outgoing(akis(2), true, t).unwrap();
        assert_ne!(a, b);
        assert_eq!(n.accepted(a), Some(akis(1)));
        assert_eq!((n.incoming(a), n.incoming(b)), (Some(akis(1)), Some(akis(2))));

        n.close(a, t);
        n.close(a, t); // iki kez kapatmak zararsız
        assert_eq!(n.outgoing(akis(1), false, t), Some(a)); // kapanış paketleri hâlâ geçer
        // aynı port hemen yeniden kullanılırsa yeni numara
        let c = n.outgoing(akis(1), true, t).unwrap();
        assert!(c != a && c != b);
        assert_eq!(n.outgoing(akis(1), false, t), Some(c));

        // süre dolunca eski numara geri kazanılır; yeni akışın kaydı bozulmaz
        let d = n.outgoing(akis(3), true, t + LINGER).unwrap();
        assert_eq!((d, n.incoming(a)), (a, Some(akis(3))));
        assert_eq!(n.outgoing(akis(1), false, t), Some(c));
        for kotu in [0, 9_999, 30_000, u16::MAX] {
            assert_eq!((n.incoming(kotu), n.accepted(kotu)), (None, None));
            n.close(kotu, t);
        }
    }

    #[test]
    fn dolunca_reddeder_sonra_toparlar() {
        let mut n = Nat::default();
        let t = Instant::now();
        for i in 0..MAX as u16 {
            assert!(n.outgoing(akis(i), true, t).is_some());
        }
        assert_eq!(n.outgoing(akis(50_000), true, t), None);
        assert!(n.outgoing(akis(50_000), true, t + LINGER).is_some()); // hiç kabul edilmemiş eski kayıt
    }
}
