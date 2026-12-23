//! How much one TCP user connection may have on its way to this side.
//!
//! A connection's speed is at most its window per round trip, so a long link needs a large one.
//! Everything in the window may end up queued in memory here when the user reads slowly, so
//! windows are paid for from the tunnel's memory budget. A connection therefore starts small and
//! gets more only while it keeps using what it has, and one that carries nothing for a while pays
//! nothing. A window larger than the connection's speed needs is taken back, because the rest would
//! only wait in a queue. Only this side decides: the sender just sees credit arrive, as with every version.
use super::{CREDITS, Session};
use crate::wire::Frame;
use anyhow::Result;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::{
    sync::mpsc,
    time::{self, Instant},
};

/// Window a connection starts with while the budget has room (frames; 1 MiB), so that ordinary
/// pages do not wait for the window to grow.
const START: usize = 64;
/// The window grows while half of it is used within this share of a round trip (percent)...
const GROW_WITHIN: usize = 75;
const GROW_WITHIN_ALONE: usize = 25;
/// ...and holds at most this much of what the connection moves in a round trip (percent). More only
/// waits in a queue, with light traffic behind it. The `_ALONE` part is divided among the busy
/// connections: one alone needs the room for resent packets on a link with loss, many cover for
/// each other. Growth must stop before this limit does: half of `ENOUGH` is above `GROW_WITHIN`.
const ENOUGH: usize = 160;
const ENOUGH_ALONE: usize = 240;
/// Round trip assumed until a heartbeat has measured one, and the shortest one used.
const UNKNOWN_RTT: Duration = Duration::from_millis(100);
const SHORTEST_RTT: Duration = Duration::from_millis(5);
/// A connection that received nothing for this long stops paying for its window.
const PARK_AFTER: Duration = Duration::from_secs(5);
/// The connection's speed is the best of this many measurements of this length, so that a short
/// stall (lost packets) does not shrink its window.
const PERIOD: Duration = Duration::from_millis(250);
const PERIODS: usize = 8;
/// Most frames one credit message may carry (a wire limit).
const CREDIT_MESSAGE: usize = 16;

/// The shortest round trip seen on a session. Later ones include queues of our own making.
pub(super) struct BestRtt(AtomicU64);

impl Default for BestRtt {
    fn default() -> Self {
        Self(AtomicU64::new(u64::MAX))
    }
}

impl BestRtt {
    pub(super) fn observe(&self, rtt: Duration) {
        self.0.fetch_min(rtt.as_micros().min(u128::from(u64::MAX - 1)) as u64, Ordering::Relaxed);
    }

    fn known(&self) -> Option<Duration> {
        match self.0.load(Ordering::Relaxed) {
            u64::MAX => None,
            micros => Some(Duration::from_micros(micros).max(SHORTEST_RTT)),
        }
    }

    fn get(&self) -> Duration {
        self.known().unwrap_or(UNKNOWN_RTT)
    }
}

pub(super) struct ReceiveWindow<'a> {
    session: &'a Session,
    id: u32,
    /// Frames the sender may have in flight.
    size: usize,
    /// The part of `size` paid from the budget.
    paid: usize,
    /// The part of `size` that is not paid for although the connection is active again: its
    /// credit is kept back as the frames are consumed.
    owed: usize,
    /// Idle: the sender still holds credit, but nothing is paid for it.
    parked: bool,
    /// Start of the current measurement and the frames consumed since.
    since: Instant,
    used: usize,
    /// How much the connection really moved lately.
    speed: Speed,
    /// Frames whose credit is kept back because the window is larger than that speed needs.
    surplus: usize,
    /// Counted among the connections that needed more than the first window.
    busy: bool,
}

/// The most frames consumed per round trip, over the last `PERIODS` measurements.
struct Speed {
    since: Instant,
    frames: usize,
    recent: [usize; PERIODS],
    filled: usize,
}

impl Speed {
    fn new() -> Self {
        Self { since: Instant::now(), frames: 0, recent: [0; PERIODS], filled: 0 }
    }

    /// Counts one frame; the peak whenever a measurement ends and there are enough of them.
    fn count(&mut self, now: Instant, rtt: Duration) -> Option<usize> {
        self.frames += 1;
        let took = now - self.since;
        if took < rtt.max(PERIOD) {
            return None;
        }
        self.recent[self.filled % PERIODS] = (self.frames as f64 * rtt.as_secs_f64() / took.as_secs_f64()).ceil() as usize;
        self.filled += 1;
        self.since = now;
        self.frames = 0;
        (self.filled >= PERIODS).then(|| self.recent.into_iter().max().unwrap_or(0))
    }
}

impl<'a> ReceiveWindow<'a> {
    /// Before the far side knows the stream: only the initial credit both ends start from.
    pub(super) fn new(session: &'a Session, id: u32) -> Self {
        Self { session, id, size: CREDITS, paid: 0, owed: 0, parked: false, since: Instant::now(), used: 0, speed: Speed::new(), surplus: 0, busy: false }
    }

    /// Opens the window once the stream is known at both ends.
    pub(super) async fn open(&mut self) -> Result<()> {
        let budget = &self.session.stats.window_budget;
        // The second half of the budget is kept for connections that prove they need it.
        let roomy = budget.limit().is_none_or(|limit| budget.used() < limit / 2);
        let extra = if roomy { self.pay(START.min(self.session.window).saturating_sub(self.size)) } else { 0 };
        self.credit(extra).await
    }

    /// The next frame for this connection. While nothing arrives the window stops being paid for.
    pub(super) async fn next(&mut self, frames: &mut mpsc::Receiver<Frame>) -> Option<Frame> {
        if self.paid > 0 {
            if let Ok(frame) = time::timeout(PARK_AFTER, frames.recv()).await {
                return frame;
            }
            self.session.stats.window_budget.release(self.paid);
            self.paid = 0;
            self.parked = true;
            self.mark_busy(false);
        }
        let frame = frames.recv().await;
        // Paid before the user has taken the data: a stalled user must be counted too.
        if self.parked && matches!(frame, Some(Frame::Data { .. })) && !self.wake() {
            tracing::debug!("no memory left for the window of a connection that was idle; closing it");
            return None;
        }
        frame
    }

    /// One data frame went to the user: hands its credit back, with more if the window is what
    /// holds the connection up.
    pub(super) async fn consumed(&mut self) -> Result<()> {
        if self.owed > 0 {
            self.owed -= 1;
            self.size -= 1;
            self.session.stats.window_budget.repaid(1);
            return Ok(());
        }
        self.fit();
        if self.surplus > 0 && self.paid > 0 {
            self.surplus -= 1;
            self.size -= 1;
            self.paid -= 1;
            self.mark_busy(self.size > START);
            self.session.stats.window_budget.release(1);
            return Ok(());
        }
        let extra = self.growth();
        self.credit(1 + extra).await
    }

    /// Pays for the window again. What the budget cannot pay is taken back from the sender;
    /// `false` when even that would keep too much memory in use.
    fn wake(&mut self) -> bool {
        self.parked = false;
        self.used = 0;
        let wanted = self.size - CREDITS;
        let budget = &self.session.stats.window_budget;
        self.paid = budget.reserve(wanted);
        let owed = wanted - self.paid;
        // Keeps the memory bounded even if every idle connection comes back at once.
        if !budget.owe(owed) {
            return false;
        }
        self.owed = owed;
        self.surplus = 0;
        self.speed = Speed::new();
        self.mark_busy(self.size > START);
        true
    }

    /// Notes when the window is larger than the connection's speed needs: the rest only waits in a
    /// queue, and light traffic waits behind it.
    fn fit(&mut self) {
        let Some(rtt) = self.session.best_rtt.known() else { return };
        if let Some(peak) = self.speed.count(Instant::now(), rtt) {
            let enough = (peak * (ENOUGH + ENOUGH_ALONE / self.sharing()) / 100).max(START);
            self.surplus = self.size.saturating_sub(enough);
        }
    }

    /// How many connections of the tunnel move enough to need more than the first window.
    fn sharing(&self) -> usize {
        self.session.stats.window_budget.busy().max(1)
    }

    fn mark_busy(&mut self, busy: bool) {
        if self.busy != busy {
            self.busy = busy;
            self.session.stats.window_budget.count_busy(busy);
        }
    }

    fn growth(&mut self) -> usize {
        let most = self.session.window;
        if self.size >= most {
            return 0;
        }
        let now = Instant::now();
        if self.used == 0 {
            self.since = now;
        }
        self.used += 1;
        if self.used < self.size / 2 {
            return 0;
        }
        self.used = 0;
        let within = GROW_WITHIN + GROW_WITHIN_ALONE / self.sharing();
        if now - self.since > self.session.best_rtt.get() * within as u32 / 100 {
            return 0;
        }
        let extra = self.pay(self.size.min(most - self.size));
        self.mark_busy(self.size > START);
        extra
    }

    /// Widens the window by up to `frames`, as far as the budget pays for it.
    fn pay(&mut self, frames: usize) -> usize {
        let got = self.session.stats.window_budget.reserve(frames);
        self.paid += got;
        self.size += got;
        got
    }

    async fn credit(&self, mut frames: usize) -> Result<()> {
        while frames > 0 {
            let now = frames.min(CREDIT_MESSAGE);
            self.session.send(Frame::Credit { id: self.id, frames: now as u32 }).await?;
            frames -= now;
        }
        Ok(())
    }
}

impl Drop for ReceiveWindow<'_> {
    fn drop(&mut self) {
        self.mark_busy(false);
        self.session.stats.window_budget.release(self.paid);
        self.session.stats.window_budget.repaid(self.owed);
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{credited, lone_session};
    use super::*;
    use crate::stats::Stats;
    use std::sync::Arc;

    fn data() -> Frame {
        Frame::Data { id: 1, data: vec![0; 10] }
    }

    /// Consumes `frames`, one every `pace`, and returns the credit handed back.
    async fn consume(window: &mut ReceiveWindow<'_>, credits: &mut mpsc::Receiver<Frame>, frames: usize, pace: Duration) -> usize {
        let mut back = 0;
        for _ in 0..frames {
            time::advance(pace).await;
            window.consumed().await.unwrap();
            back += credited(credits);
        }
        back
    }

    #[tokio::test(start_paused = true)]
    async fn a_fast_connection_gets_the_whole_window_and_a_slow_one_keeps_the_first() {
        let (session, mut credits) = lone_session(1024, Arc::new(Stats::default()));
        session.best_rtt.observe(Duration::from_millis(80));
        let mut fast = ReceiveWindow::new(&session, 1);
        fast.open().await.unwrap();
        assert_eq!(credited(&mut credits), START - CREDITS);
        // As fast as the first window allows: 64 frames per round trip.
        let back = consume(&mut fast, &mut credits, 2000, Duration::from_micros(1250)).await;
        assert!(fast.size >= 128, "{}", fast.size);
        assert_eq!(back, 2000 + fast.size - START, "every credit is either returned or growth");
        consume(&mut fast, &mut credits, 4000, Duration::from_micros(50)).await;
        assert_eq!(fast.size, 1024, "never above stream_window");

        let mut slow = ReceiveWindow::new(&session, 2);
        slow.open().await.unwrap();
        credited(&mut credits);
        // 32 frames in 320 ms: this user reads slower than the window allows.
        assert_eq!(consume(&mut slow, &mut credits, 500, Duration::from_millis(10)).await, 500);
        assert_eq!(slow.size, START);
    }

    #[tokio::test(start_paused = true)]
    async fn a_window_larger_than_the_speed_needs_is_taken_back() {
        let stats = Arc::new(Stats::default());
        let (session, mut credits) = lone_session(1024, stats.clone());
        session.best_rtt.observe(Duration::from_millis(80));
        let mut window = ReceiveWindow::new(&session, 1);
        window.open().await.unwrap();
        consume(&mut window, &mut credits, 4000, Duration::from_micros(50)).await;
        assert_eq!((window.size, stats.window_budget.busy()), (1024, 1));
        // 80 frames per round trip from now on: alone it keeps four times that.
        consume(&mut window, &mut credits, 6000, Duration::from_millis(1)).await;
        assert_eq!(window.size, 320);
        // With others busy as well it keeps less, so that they do not build a queue together.
        for _ in 0..7 {
            stats.window_budget.count_busy(true);
        }
        consume(&mut window, &mut credits, 6000, Duration::from_millis(1)).await;
        assert_eq!(window.size, 80 * (ENOUGH + ENOUGH_ALONE / 8) / 100);
        assert_eq!(stats.window_budget.used(), window.size - CREDITS, "what was taken back is no longer paid for");
        // A slow reader ends at the first window and no longer counts as busy.
        consume(&mut window, &mut credits, 600, Duration::from_millis(20)).await;
        assert_eq!((window.size, stats.window_budget.busy()), (START, 7));
        drop(window);
        assert_eq!((stats.window_budget.used(), stats.window_budget.busy()), (0, 7));
    }

    #[tokio::test(start_paused = true)]
    async fn a_short_stall_does_not_shrink_the_window() {
        let (session, mut credits) = lone_session(1024, Arc::new(Stats::default()));
        session.best_rtt.observe(Duration::from_millis(80));
        let mut window = ReceiveWindow::new(&session, 1);
        window.open().await.unwrap();
        consume(&mut window, &mut credits, 40_000, Duration::from_micros(200)).await;
        assert_eq!(window.size, 1024);
        time::advance(Duration::from_millis(900)).await;
        consume(&mut window, &mut credits, 2500, Duration::from_micros(200)).await;
        assert_eq!(window.size, 1024);
    }

    /// The reported case: idle connections took the whole budget, and whoever came next was slow.
    #[tokio::test(start_paused = true)]
    async fn idle_connections_leave_the_budget_to_busy_ones() {
        let stats = Arc::new(Stats::default());
        stats.window_budget.set_limit(400);
        let (session, mut credits) = lone_session(256, stats.clone());
        let mut idle: Vec<_> = (0..50).map(|id| ReceiveWindow::new(&session, id)).collect();
        for window in &mut idle {
            window.open().await.unwrap();
        }
        assert!(stats.window_budget.used() <= 200 + START, "half stays free: {}", stats.window_budget.used());
        let (_keep, mut nothing) = mpsc::channel(1);
        for window in &mut idle {
            let _ = time::timeout(PARK_AFTER * 2, window.next(&mut nothing)).await;
        }
        assert_eq!(stats.window_budget.used(), 0, "nothing arrives, nothing is paid");
        credited(&mut credits);
        let mut busy = ReceiveWindow::new(&session, 99);
        busy.open().await.unwrap();
        consume(&mut busy, &mut credits, 1000, Duration::from_micros(50)).await;
        assert_eq!(busy.size, 256);
    }

    #[tokio::test(start_paused = true)]
    async fn a_window_that_can_no_longer_be_paid_for_is_taken_back() {
        let stats = Arc::new(Stats::default());
        stats.window_budget.set_limit(240);
        let (session, mut credits) = lone_session(256, stats.clone());
        let mut old = ReceiveWindow::new(&session, 1);
        old.open().await.unwrap();
        consume(&mut old, &mut credits, 1000, Duration::from_micros(50)).await;
        assert_eq!((old.size, stats.window_budget.used()), (256, 240));
        let (sender, mut frames) = mpsc::channel(4);
        let _ = time::timeout(PARK_AFTER * 2, old.next(&mut frames)).await;
        // Another connection takes 200 of the 240 frames while the first one is idle.
        assert_eq!(stats.window_budget.reserve(200), 200);
        sender.send(data()).await.unwrap();
        assert!(old.next(&mut frames).await.is_some());
        let back = consume(&mut old, &mut credits, 500, Duration::from_millis(50)).await;
        assert_eq!(old.size, CREDITS + 40, "only what is paid for stays");
        assert_eq!(back, 500 - 200, "the rest is not handed back");
        drop(old);
        assert_eq!(stats.window_budget.used(), 200);
        assert!(stats.window_budget.owe(240), "nothing is owed any more");
    }

    #[tokio::test(start_paused = true)]
    async fn idle_windows_coming_back_together_stay_within_twice_the_budget() {
        let stats = Arc::new(Stats::default());
        stats.window_budget.set_limit(240);
        let (session, mut credits) = lone_session(256, stats.clone());
        let mut windows = Vec::new();
        for id in 0..4 {
            let (sender, mut frames) = mpsc::channel(1);
            let mut window = ReceiveWindow::new(&session, id);
            window.open().await.unwrap();
            consume(&mut window, &mut credits, 1000, Duration::from_micros(50)).await;
            assert_eq!(window.size, 256);
            let _ = time::timeout(PARK_AFTER * 2, window.next(&mut frames)).await;
            windows.push((window, sender, frames));
        }
        let mut open = Vec::new();
        for (window, sender, frames) in &mut windows {
            sender.send(data()).await.unwrap();
            open.push(window.next(frames).await.is_some());
        }
        assert_eq!(open, [true, true, false, false], "one paid, one owed, no more than that");
        drop(windows);
        assert_eq!(stats.window_budget.used(), 0);
    }

    #[tokio::test]
    async fn a_full_budget_leaves_the_initial_credit() {
        let stats = Arc::new(Stats::default());
        stats.window_budget.set_limit(10);
        assert_eq!(stats.window_budget.reserve(10), 10);
        let (session, mut credits) = lone_session(256, stats);
        let mut window = ReceiveWindow::new(&session, 1);
        window.open().await.unwrap();
        assert_eq!((window.size, credited(&mut credits)), (CREDITS, 0));
        window.consumed().await.unwrap();
        assert_eq!(credited(&mut credits), 1);
    }
}
