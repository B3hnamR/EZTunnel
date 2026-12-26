//! Speed limits: a cap for everything a tunnel carries and one for each forwarded port, each
//! for download (to the users) and upload (from the users), set on the server the users connect
//! to. TCP waits for its turn (the other side slows down through the tunnel's flow control); a
//! UDP datagram over the limit is dropped, as a slow link would.
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::time::Instant;

/// Download and upload caps in megabits per second (0 = no cap).
#[derive(Debug, Clone, Copy, Default, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct SpeedLimit {
    pub download_mbps: f64,
    pub upload_mbps: f64,
}
impl SpeedLimit {
    pub fn is_none(&self) -> bool {
        self.download_mbps == 0.0 && self.upload_mbps == 0.0
    }
    pub fn validate(&self, what: &str) -> Result<()> {
        for (name, value) in [("download_mbps", self.download_mbps), ("upload_mbps", self.upload_mbps)] {
            ensure!(
                value.is_finite() && (value == 0.0 || (0.1..=100_000.0).contains(&value)),
                "{what} {name} must be 0 (no limit) or 0.1..100000 Mbit/s"
            );
        }
        Ok(())
    }
}

/// A token bucket in bytes: `rate` a second, at most `burst` saved up.
#[derive(Debug)]
pub struct Bucket {
    rate: f64,
    burst: f64,
    state: Mutex<(f64, Instant)>,
}
/// Largest wait for one turn; a larger amount is taken in turns.
const TURN: f64 = 64.0 * 1024.0;
impl Bucket {
    /// A bucket for `mbps` megabits a second, or `None` for no cap.
    pub fn new(mbps: f64) -> Option<Arc<Self>> {
        (mbps > 0.0).then(|| {
            let rate = mbps * 1_000_000.0 / 8.0;
            // A quarter of a second saved up at most, and never less than one turn.
            let burst = (rate / 4.0).max(TURN);
            Arc::new(Self { rate, burst, state: Mutex::new((burst, Instant::now())) })
        })
    }
    fn refill(&self, state: &mut (f64, Instant)) {
        let now = Instant::now();
        state.0 = (state.0 + now.duration_since(state.1).as_secs_f64() * self.rate).min(self.burst);
        state.1 = now;
    }
    /// Takes `bytes` now if there is room (for a datagram); false means drop it.
    pub fn try_take(&self, bytes: usize) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.refill(&mut state);
        if state.0 >= bytes as f64 {
            state.0 -= bytes as f64;
            true
        } else {
            false
        }
    }
    fn give_back(&self, bytes: usize) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.0 = (state.0 + bytes as f64).min(self.burst);
    }
    /// Takes `bytes`, waiting until the cap allows them.
    pub async fn take(&self, bytes: usize) {
        let mut left = bytes as f64;
        while left > 0.0 {
            let part = left.min(TURN);
            let wait = {
                let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                self.refill(&mut state);
                // Goes into debt for this part and waits it off: turns stay in order and fair.
                state.0 -= part;
                if state.0 >= 0.0 { Duration::ZERO } else { Duration::from_secs_f64(-state.0 / self.rate) }
            };
            if !wait.is_zero() {
                tokio::time::sleep(wait).await;
            }
            left -= part;
        }
    }
}

/// The caps one user connection passes: the tunnel's and its forwarded port's.
#[derive(Debug, Clone, Default)]
pub struct Limit {
    down: Vec<Arc<Bucket>>,
    up: Vec<Arc<Bucket>>,
}
/// The buckets of one cap.
#[derive(Debug, Clone, Default)]
pub struct Caps {
    pub down: Option<Arc<Bucket>>,
    pub up: Option<Arc<Bucket>>,
}
impl Caps {
    pub fn new(limit: &SpeedLimit) -> Self {
        Self { down: Bucket::new(limit.download_mbps), up: Bucket::new(limit.upload_mbps) }
    }
}
impl Limit {
    /// No cap.
    pub fn none() -> Self {
        Self::default()
    }
    /// Every cap in `caps`.
    pub fn of(caps: &[&Caps]) -> Self {
        Self {
            down: caps.iter().filter_map(|caps| caps.down.clone()).collect(),
            up: caps.iter().filter_map(|caps| caps.up.clone()).collect(),
        }
    }
    pub fn is_none(&self) -> bool {
        self.down.is_empty() && self.up.is_empty()
    }
    pub async fn download(&self, bytes: usize) {
        for bucket in &self.down {
            bucket.take(bytes).await;
        }
    }
    pub async fn upload(&self, bytes: usize) {
        for bucket in &self.up {
            bucket.take(bytes).await;
        }
    }
    /// For a datagram: whether every cap has room for it now (and takes it).
    pub fn try_download(&self, bytes: usize) -> bool {
        try_every(&self.down, bytes)
    }
    pub fn try_upload(&self, bytes: usize) -> bool {
        try_every(&self.up, bytes)
    }
}

/// Takes `bytes` from every bucket or from none: what one port's cap drops must not use up the
/// tunnel's cap, which the other ports share.
fn try_every(buckets: &[Arc<Bucket>], bytes: usize) -> bool {
    for (at, bucket) in buckets.iter().enumerate() {
        if !bucket.try_take(bytes) {
            for taken in &buckets[..at] {
                taken.give_back(bytes);
            }
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_are_checked() {
        assert!(SpeedLimit::default().validate("x").is_ok());
        assert!(SpeedLimit { download_mbps: 10.0, upload_mbps: 0.0 }.validate("x").is_ok());
        assert!(SpeedLimit { download_mbps: 0.05, upload_mbps: 0.0 }.validate("x").is_err());
        assert!(SpeedLimit { download_mbps: -1.0, upload_mbps: 0.0 }.validate("x").is_err());
        assert!(SpeedLimit { download_mbps: f64::NAN, upload_mbps: 0.0 }.validate("x").is_err());
        assert!(SpeedLimit::default().is_none());
        assert!(Bucket::new(0.0).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_bucket_holds_its_rate() {
        // 8 Mbit/s = 1 MB/s; 2.25 MB after the saved-up quarter second takes two seconds.
        let bucket = Bucket::new(8.0).unwrap();
        let started = Instant::now();
        bucket.take(250_000 + 2_000_000).await;
        let took = started.elapsed().as_secs_f64();
        assert!((1.95..=2.05).contains(&took), "{took}");
    }

    #[tokio::test(start_paused = true)]
    async fn datagrams_over_the_cap_are_dropped() {
        let bucket = Bucket::new(8.0).unwrap();
        let mut passed = 0;
        for _ in 0..1000 {
            if bucket.try_take(1000) {
                passed += 1;
            }
        }
        assert_eq!(passed, 250, "only the saved-up quarter second at once");
        tokio::time::advance(Duration::from_millis(100)).await;
        let mut later = 0;
        for _ in 0..1000 {
            if bucket.try_take(1000) {
                later += 1;
            }
        }
        assert_eq!(later, 100, "then 1 MB/s");
    }

    #[tokio::test(start_paused = true)]
    async fn the_tighter_of_two_caps_wins() {
        let tunnel = Caps::new(&SpeedLimit { download_mbps: 80.0, upload_mbps: 0.0 });
        let port = Caps::new(&SpeedLimit { download_mbps: 8.0, upload_mbps: 0.0 });
        let limit = Limit::of(&[&tunnel, &port]);
        let started = Instant::now();
        limit.download(250_000 + 1_000_000).await;
        let took = started.elapsed().as_secs_f64();
        assert!((0.95..=1.05).contains(&took), "{took}");
        limit.upload(10_000_000).await;
        assert!(started.elapsed().as_secs_f64() < 1.1, "no upload cap");
    }

    #[tokio::test(start_paused = true)]
    async fn users_sharing_a_cap_share_its_rate() {
        let caps = Caps::new(&SpeedLimit { download_mbps: 8.0, upload_mbps: 0.0 });
        let started = Instant::now();
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let limit = Limit::of(&[&caps]);
            tasks.push(tokio::spawn(async move { limit.download(500_000).await }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        let took = started.elapsed().as_secs_f64();
        assert!((1.7..=1.8).contains(&took), "2 MB minus the saved quarter second at 1 MB/s: {took}");
    }

    #[tokio::test(start_paused = true)]
    async fn datagrams_a_port_drops_leave_the_tunnels_cap_to_the_other_ports() {
        let cap = |mbps| Caps::new(&SpeedLimit { download_mbps: mbps, upload_mbps: mbps });
        let (tunnel, slow, other) = (cap(80.0), cap(1.0), cap(0.0));
        let (slow, other) = (Limit::of(&[&tunnel, &slow]), Limit::of(&[&tunnel, &other]));
        // Far more than either cap: only what the slow port lets through counts.
        let passed = (0..10_000).filter(|_| slow.try_download(1000) && slow.try_upload(1000)).count();
        assert!(passed < 100, "{passed}");
        assert!((0..2000).all(|_| other.try_download(1000) && other.try_upload(1000)));
    }
}
