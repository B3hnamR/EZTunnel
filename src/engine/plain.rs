//! `tcp-plain`: each user connection gets a connection of its own between the servers, and its
//! bytes cross as they are.
//!
//! The tunnel keeps its normal encrypted sessions, for UDP, heartbeats and everything else. Next
//! to them the side that dials keeps a stock of ready connections ("lanes"), each past the normal
//! key handshake. A user takes a lane: the server names the destination on it, still encrypted,
//! and from then on both sides move raw bytes, on Linux inside the kernel (`splice`). That costs
//! next to no processor time, and nothing on the way between the servers hides or protects those
//! bytes. With no lane ready, the user goes through a session as on `tcp`.
use super::{POOL_IDLE, Tuning, clock, control, target_allowed, udp_idle};
use crate::{
    config::Config,
    rate::Limit,
    stats::Stats,
    transport::{LANE_SPARE, Lane, SecureReader, SecureWriter},
    wire::{Frame, ProxyInfo, StreamKind},
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::TcpStream,
    sync::{Notify, OwnedSemaphorePermit, oneshot},
    task::JoinSet,
    time::{self, Instant},
};

/// Lanes dialed at once. Below `max_pending_per_ip` (16), with room for the sessions beside them.
const DIALS: usize = 8;
/// A lane that breaks sooner than this counts as one that could not be opened.
const EARLY: Duration = Duration::from_secs(10);
/// Waiting lanes a listening side keeps; the dialing side never opens this many.
const MOST_WAITING: usize = 2048;

/// Reads one frame and hands the reader back with it. A lane is given to a user while this waits
/// for the other side, and a frame must never be left half read.
type Reading = Pin<Box<dyn Future<Output = (SecureReader, Result<Frame>)> + Send>>;

fn read(mut reader: SecureReader) -> Reading {
    Box::pin(async move {
        let frame = reader.recv().await;
        (reader, frame)
    })
}

/// The ready lanes of one listener on the side users connect to.
#[derive(Default)]
pub(super) struct Lanes {
    waiting: Mutex<Vec<Waiting>>,
    next: AtomicU64,
}

struct Waiting {
    id: u64,
    ask: oneshot::Sender<oneshot::Sender<Ready>>,
    /// When the unanswered heartbeat went out (`clock()`; 0 = none).
    unanswered: Arc<AtomicU64>,
}

/// Takes the lane out of the list when its task ends for whatever reason.
struct Listed<'a>(&'a Lanes, u64);
impl Drop for Listed<'_> {
    fn drop(&mut self) {
        self.0.list().retain(|lane| lane.id != self.1);
    }
}

/// A lane taken by a user, still before its destination is named.
pub(super) struct Ready {
    reading: Reading,
    writer: SecureWriter,
    socket: Arc<TcpStream>,
}

impl Lanes {
    fn list(&self) -> std::sync::MutexGuard<'_, Vec<Waiting>> {
        self.waiting.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Keeps `lane` ready until a user takes it (`Ok`) or it breaks.
    /// `ticket` is there when this side dialed the lane.
    pub(super) async fn offer(&self, lane: Lane, config: &Config, mut ticket: Option<Ticket>) -> Result<()> {
        let Lane { reader, mut writer, socket } = lane;
        let (ask, mut asked) = oneshot::channel();
        let unanswered = Arc::new(AtomicU64::new(0));
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        {
            let mut list = self.list();
            ensure!(list.len() < MOST_WAITING, "too many waiting connections");
            list.push(Waiting { id, ask, unanswered: unanswered.clone() });
        }
        let _listed = Listed(self, id);
        let dead = Duration::from_secs(config.dead_timeout_sec);
        let every = Duration::from_secs(config.heartbeat_sec);
        let mut beat = time::interval_at(Instant::now() + every, every);
        beat.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        let since = Instant::now();
        let mut heard = since;
        let mut reading = read(reader);
        loop {
            tokio::select! {
                biased;
                user = &mut asked => {
                    if let Ok(user) = user {
                        let _ = user.send(Ready { reading, writer, socket });
                    }
                    if let Some(ticket) = ticket {
                        ticket.taken();
                    }
                    return Ok(());
                }
                (reader, frame) = &mut reading => {
                    match frame? {
                        // A user who took the lane just now finds it gone and gets a session.
                        Frame::Pong { nonce: LANE_SPARE } => return Ok(()),
                        Frame::Pong { .. } => {}
                        _ => bail!("unexpected frame on a waiting connection"),
                    }
                    heard = Instant::now();
                    unanswered.store(0, Ordering::Relaxed);
                    reading = read(reader);
                }
                _ = beat.tick() => {
                    ensure!(heard.elapsed() < dead, "a waiting connection stopped answering");
                    if since.elapsed() > POOL_IDLE && ticket.as_mut().is_some_and(Ticket::leave) {
                        return Ok(());
                    }
                    let _ = unanswered.compare_exchange(0, clock().max(1), Ordering::Relaxed, Ordering::Relaxed);
                    time::timeout(dead, writer.send(&Frame::Ping { nonce: 0 })).await.context("tunnel write timeout")??;
                }
            }
        }
    }

    /// The newest ready lane that is not waiting for an overdue answer. Its task hands it over
    /// through the receiver.
    pub(super) fn take(&self, probe: Duration) -> Option<oneshot::Receiver<Ready>> {
        let mut list = self.list();
        let overdue = |lane: &Waiting| match lane.unanswered.load(Ordering::Relaxed) {
            0 => false,
            since => clock().saturating_sub(since) >= probe.as_millis() as u64,
        };
        while let Some(at) = list.iter().rposition(|lane| !overdue(lane)) {
            let (user, lane) = oneshot::channel();
            if list.remove(at).ask.send(user).is_ok() {
                return Some(lane);
            }
        }
        None
    }

    #[cfg(test)]
    pub(super) fn ready(&self) -> usize {
        self.list().len()
    }
}

/// Names the destination on a lane that `Lanes::take` gave; `None` when it broke meanwhile.
pub(super) async fn open(lane: oneshot::Receiver<Ready>, target: &str, proxy: Option<ProxyInfo>, tuning: Tuning) -> Option<Opened> {
    lane.await.ok()?.open(target.to_owned(), proxy, tuning.probe).await.ok()
}

/// A user's lane whose destination has been named.
pub(super) struct Opened {
    /// Still waiting for the other side's word that it reached the destination.
    reading: Option<Reading>,
    socket: Arc<TcpStream>,
}

impl Ready {
    pub(super) async fn open(mut self, target: String, proxy: Option<ProxyInfo>, wait: Duration) -> Result<Opened> {
        let open = Frame::Open { id: 1, kind: StreamKind::Tcp, target, proxy };
        time::timeout(wait, self.writer.send(&open)).await.context("tunnel write timeout")??;
        Ok(Opened { reading: Some(self.reading), socket: self.socket })
    }
}

impl Opened {
    pub(super) async fn confirmed(&mut self, wait: Duration) -> Result<()> {
        match &mut self.reading {
            Some(reading) => confirm(reading, wait).await?,
            None => return Ok(()),
        }
        self.reading = None;
        Ok(())
    }

    /// The server's end of a speed test. Returns the bytes moved.
    pub(super) async fn test(mut self, download: bool, bytes: u64, tuning: Tuning) -> Result<u64> {
        self.confirmed(tuning.open).await?;
        carry_data(&self.socket);
        if download {
            return count_all(&self.socket).await;
        }
        send_zeros(&self.socket, bytes).await?;
        end(&self.socket)?;
        let mut answer = [0; 8];
        let mut filled = 0;
        while filled < answer.len() {
            match receive(&self.socket, &mut answer[filled..]).await? {
                0 => bail!("speed test stream closed early"),
                count => filled += count,
            }
        }
        Ok(u64::from_be_bytes(answer))
    }

    /// Relays the user's connection until both directions ended.
    pub(super) async fn relay(self, user: TcpStream, tuning: Tuning, rate: &Limit, stats: &Stats) -> Result<()> {
        let Self { mut reading, socket } = self;
        carry_data(&socket);
        let activity = Mutex::new(Instant::now());
        let up = move_bytes(&user, &socket, &activity, &stats.bytes_to_peer, |n| rate.upload(n));
        let down = async {
            if let Some(reading) = &mut reading {
                confirm(reading, tuning.open).await.map_err(Stop::Reading)?;
            }
            move_bytes(&socket, &user, &activity, &stats.bytes_from_peer, |n| rate.download(n)).await
        };
        let result = both_ways(&user, &socket, up, down, &activity, tuning.tcp_idle).await;
        if result.is_err() {
            drop(user);
            let_go(&socket).await;
        }
        result
    }
}

async fn confirm(reading: &mut Reading, wait: Duration) -> Result<()> {
    let answer = async {
        loop {
            let (reader, frame) = (&mut *reading).await;
            match frame? {
                // The answer to a heartbeat sent just before the lane was taken.
                Frame::Pong { .. } => *reading = read(reader),
                Frame::Opened { .. } => return Ok(()),
                Frame::Error { message, .. } => bail!("target rejected: {message}"),
                _ => bail!("unexpected answer on a plain connection"),
            }
        }
    };
    time::timeout(wait, answer).await.context("target open timeout")?
}

/// Why a direction stopped before its end.
enum Stop {
    Reading(anyhow::Error),
    Writing(anyhow::Error),
}

impl From<Stop> for anyhow::Error {
    fn from(stop: Stop) -> Self {
        match stop {
            Stop::Reading(error) | Stop::Writing(error) => error,
        }
    }
}

type Moved = std::result::Result<(), Stop>;

/// Runs `up` (from `a` to `b`) and `down` (from `b` to `a`) until both ended.
async fn both_ways(
    a: &TcpStream,
    b: &TcpStream,
    up: impl Future<Output = Moved> + Send,
    down: impl Future<Output = Moved> + Send,
    activity: &Mutex<Instant>,
    idle: Option<Duration>,
) -> Result<()> {
    let moving = async {
        let (mut up, mut down): (Pin<Box<dyn Future<Output = Moved> + Send>>, Pin<Box<dyn Future<Output = Moved> + Send>>) =
            (Box::pin(up), Box::pin(down));
        // `from` is where the ended direction read and the other one writes.
        let (ended, from, other) = tokio::select! {
            ended = &mut up => (ended, a, &mut down),
            ended = &mut down => (ended, b, &mut up),
        };
        match ended {
            Err(Stop::Reading(error)) => Err(error),
            // The other direction may wait long for its next bytes; nothing else would tell it
            // that nobody is left to take them.
            Ok(()) => tokio::select! {
                result = other => Ok(result?),
                () = broken(from) => bail!("connection reset"),
            },
            // The receiver is gone, but what it sent before (an early answer to an upload) still
            // goes out. Whatever arrives for it meanwhile is thrown away.
            Err(Stop::Writing(error)) => {
                tokio::select! {
                    _ = other => {}
                    () = async { let _ = count_all(from).await; std::future::pending().await } => {}
                }
                Err(error)
            }
        }
    };
    let watchdog = async {
        match idle {
            Some(idle) => udp_idle(activity, idle).await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        result = moving => result,
        () = watchdog => bail!("connection idle for too long"),
    }
}

/// Returns when the other end of `socket` is gone (reset, or no longer answering).
pub(super) async fn broken(socket: &TcpStream) {
    while let Ok(ready) = socket.ready(tokio::io::Interest::ERROR).await {
        if ready.is_error() {
            return;
        }
    }
}

/// How long a lane that ended with an error waits for the other server to end it too, and how long
/// a user whose upload was refused may still take the answer.
pub(super) const GIVE_UP: Duration = Duration::from_secs(10);

/// Ends a lane whose user is gone. What the user sent before still arrives; a download is not taken
/// any further, and the reset makes the other server let go of the destination.
async fn let_go(lane: &TcpStream) {
    let delivered = async {
        while unsent(lane) {
            time::sleep(Duration::from_millis(20)).await;
        }
    };
    if end(lane).is_ok() && time::timeout(GIVE_UP, delivered).await.is_ok() {
        let _ = lane.set_zero_linger();
    }
}

/// Whether the other server has yet to receive some of what went out on `lane`.
fn unsent(lane: &TcpStream) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let mut unsent: libc::c_int = 0;
        // SAFETY: the pointer is to a live integer for this call.
        let known = unsafe { libc::ioctl(lane.as_raw_fd(), libc::TIOCOUTQ, &mut unsent) } == 0;
        !known || unsent != 0
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = lane;
        true
    }
}

/// Ends a lane whose destination is gone, as `Close` does on a session: everything sent before
/// still arrives, and then the other server lets go of its side.
async fn give_up(lane: &TcpStream) {
    if end(lane).is_err() || time::timeout(GIVE_UP, count_all(lane)).await.is_ok() {
        return;
    }
    // The other side still waits for its user or destination: a reset tells it that this is over.
    if !unsent(lane) {
        let _ = lane.set_zero_linger();
    }
}

/// Counts a user connection on a lane like one on a session.
pub(super) struct Counted(Arc<Stats>);
impl Counted {
    pub(super) fn new(stats: &Arc<Stats>) -> Self {
        stats.streams.fetch_add(1, Ordering::Relaxed);
        stats.streams_total.fetch_add(1, Ordering::Relaxed);
        Self(stats.clone())
    }
}
impl Drop for Counted {
    fn drop(&mut self) {
        self.0.streams.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The client's end of a lane: answers heartbeats until the server names a destination, then
/// connects there and relays. `ticket` is there when this side dialed the lane. `_room` is the
/// lane's place among the users this side takes: a lane that could not serve one is never offered.
pub(super) async fn answer(
    lane: Lane,
    config: Arc<Config>,
    stats: Arc<Stats>,
    _room: OwnedSemaphorePermit,
    mut ticket: Option<Ticket>,
) -> Result<()> {
    let Lane { reader, mut writer, socket } = lane;
    let tuning = Tuning::from_config(&config);
    let dead = Duration::from_secs(config.dead_timeout_sec);
    let since = Instant::now();
    let mut reading = read(reader);
    let mut leaving = false;
    let (target, proxy) = loop {
        let (reader, frame) = time::timeout(dead, &mut reading).await.context("tunnel heartbeat timeout")?;
        if leaving && frame.is_err() {
            return Ok(());
        }
        match frame? {
            Frame::Ping { nonce } => {
                // Closing it here could hit a user who is just taking it.
                leaving = leaving || since.elapsed() > POOL_IDLE && ticket.as_mut().is_some_and(Ticket::leave);
                let nonce = if leaving { LANE_SPARE } else { nonce };
                time::timeout(dead, writer.send(&Frame::Pong { nonce })).await.context("tunnel write timeout")??;
                reading = read(reader);
            }
            Frame::Open { kind: StreamKind::Tcp, target, proxy, .. } => break (target, proxy),
            _ => bail!("unexpected frame on a waiting connection"),
        }
    };
    // The stock is one short from here on.
    if let Some(ticket) = ticket {
        ticket.taken();
    }
    let refused = |message: &str| Frame::Error { id: 1, message: message.into() };
    if let Some((download, bytes)) = control::speedtest_target(&target) {
        writer.send(&Frame::Opened { id: 1 }).await?;
        carry_data(&socket);
        return time::timeout(TEST_MOST, answer_test(&socket, download, bytes)).await.context("speed test took too long")?;
    }
    if !allowed(&config, &target, &stats) {
        writer.send(&refused("target not allowed")).await?;
        give_up(&socket).await;
        return Ok(());
    }
    let _counted = Counted::new(&stats);
    let destination = async {
        let mut destination = crate::dial::tcp(&target, tuning.connect).await?;
        destination.set_nodelay(true)?;
        if let Some(info) = &proxy {
            use tokio::io::AsyncWriteExt;
            destination.write_all(&crate::proxy_protocol::header(info)).await.context("write the PROXY protocol header")?;
        }
        Ok::<_, anyhow::Error>(destination)
    };
    let destination = match destination.await {
        Ok(destination) => destination,
        Err(error) => {
            writer.send(&refused("target unavailable")).await?;
            give_up(&socket).await;
            return Err(error);
        }
    };
    writer.send(&Frame::Opened { id: 1 }).await?;
    carry_data(&socket);
    let activity = Mutex::new(Instant::now());
    let none = Limit::none();
    let up = move_bytes(&destination, &socket, &activity, &stats.bytes_to_peer, |n| none.upload(n));
    let down = move_bytes(&socket, &destination, &activity, &stats.bytes_from_peer, |n| none.download(n));
    let result = both_ways(&destination, &socket, up, down, &activity, tuning.tcp_idle).await;
    if result.is_err() {
        drop(destination);
        give_up(&socket).await;
    }
    result
}

/// Longest a speed test may hold a lane.
const TEST_MOST: Duration = Duration::from_secs(600);

/// The client's end of a speed test on a lane.
async fn answer_test(socket: &TcpStream, download: bool, bytes: u64) -> Result<()> {
    if download {
        send_zeros(socket, bytes).await?;
        end(socket)?;
        // Until the server has everything and closes.
        count_all(socket).await?;
    } else {
        let received = count_all(socket).await?;
        // The server stops its clock on this.
        send_all(socket, &received.to_be_bytes()).await?;
        end(socket)?;
    }
    Ok(())
}

async fn send_zeros(to: &TcpStream, bytes: u64) -> Result<()> {
    let chunk = vec![0; 64 * 1024];
    let mut left = bytes;
    while left > 0 {
        let size = left.min(chunk.len() as u64) as usize;
        send_all(to, &chunk[..size]).await?;
        left -= size as u64;
    }
    Ok(())
}

/// Reads to the end and returns how much there was.
async fn count_all(from: &TcpStream) -> Result<u64> {
    let mut buffer = vec![0; 64 * 1024];
    let mut total = 0;
    loop {
        match receive(from, &mut buffer).await? {
            0 => return Ok(total),
            count => total += count as u64,
        }
        tokio::task::consume_budget().await;
    }
}

async fn receive(from: &TcpStream, buffer: &mut [u8]) -> Result<usize> {
    loop {
        from.readable().await?;
        match from.try_read(buffer) {
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            result => return Ok(result?),
        }
    }
}

async fn send_all(to: &TcpStream, mut data: &[u8]) -> Result<()> {
    while !data.is_empty() {
        to.writable().await?;
        match to.try_write(data) {
            Ok(count) => data = &data[count..],
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

/// No more bytes to `to` (TCP half-close).
fn end(to: &TcpStream) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: the descriptor is open for the call.
        if unsafe { libc::shutdown(to.as_raw_fd(), libc::SHUT_WR) } != 0 {
            let error = std::io::Error::last_os_error();
            // The other end is gone already; the other direction reports it.
            if error.kind() != std::io::ErrorKind::NotConnected {
                return Err(error.into());
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = to;
    Ok(())
}

/// Whether `allowed_targets` lists `target`. Refusals are logged on the 1st, 2nd, 4th, 8th ...
/// time: visible, but a peer that keeps asking cannot flood the log.
pub(super) fn allowed(config: &Config, target: &str, stats: &Stats) -> bool {
    if config.allowed_targets.iter().any(|allowed| target_allowed(allowed, target)) {
        return true;
    }
    let count = stats.targets_denied.fetch_add(1, Ordering::Relaxed) + 1;
    if count.is_power_of_two() {
        tracing::warn!(
            target = %target.chars().take(100).collect::<String>(),
            refused = count,
            "the other server asked for a destination that allowed_targets does not list; refused"
        );
    }
    false
}

/// The dialing side's stock of lanes.
#[derive(Default)]
struct Stock {
    /// Dialed or being dialed, and not taken by a user.
    waiting: AtomicUsize,
    dialing: AtomicUsize,
    wanted: AtomicUsize,
    /// Taken by users since the last look.
    taken: AtomicUsize,
    working: AtomicBool,
    failed: AtomicBool,
    changed: Notify,
}

/// One lane's place in the stock.
pub(super) struct Ticket {
    stock: Arc<Stock>,
    connected: bool,
    taken: bool,
    /// No longer counted as waiting.
    left: bool,
    since: Instant,
}

impl Ticket {
    fn new(stock: &Arc<Stock>) -> Self {
        stock.waiting.fetch_add(1, Ordering::Relaxed);
        stock.dialing.fetch_add(1, Ordering::Relaxed);
        Self { stock: stock.clone(), connected: false, taken: false, left: false, since: Instant::now() }
    }

    /// The other side is ready to use the lane.
    pub(super) fn connected(&mut self) {
        if !self.connected {
            self.connected = true;
            self.stock.dialing.fetch_sub(1, Ordering::Relaxed);
            self.stock.working.store(true, Ordering::Relaxed);
            self.stock.changed.notify_one();
        }
    }

    pub(super) fn taken(mut self) {
        self.taken = true;
        self.stock.taken.fetch_add(1, Ordering::Relaxed);
    }

    /// Takes the lane out of the stock if more wait than the last minutes needed.
    fn leave(&mut self) -> bool {
        let wanted = self.stock.wanted.load(Ordering::Relaxed);
        let fewer = |waiting: usize| (waiting > wanted).then(|| waiting - 1);
        if !self.left && self.stock.waiting.fetch_update(Ordering::Relaxed, Ordering::Relaxed, fewer).is_ok() {
            self.left = true;
        }
        self.left
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        // Not dialed, or gone before anybody could use it.
        if !self.taken && (!self.connected || self.since.elapsed() < EARLY) {
            self.stock.failed.store(true, Ordering::Relaxed);
        }
        if !self.left {
            self.stock.waiting.fetch_sub(1, Ordering::Relaxed);
        }
        if !self.connected {
            self.stock.dialing.fetch_sub(1, Ordering::Relaxed);
        }
        self.stock.changed.notify_one();
    }
}

/// How many lanes to keep ready: twice what users took in the busiest recent second.
fn wanted(busiest: usize, ready: usize, most: usize) -> usize {
    (busiest * 2).clamp(ready, most.max(ready))
}

/// Keeps lanes ready on the side that dials. `run` dials one, tells its ticket when it is
/// connected, and lives as long as the lane does.
pub(super) async fn keep_ready<F, Fut>(ready_connections: usize, retry_max: u64, run: F) -> Result<()>
where
    F: Fn(Ticket) -> Fut,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    let (ready, most) = crate::config::ready_sizes(ready_connections);
    let stock = Arc::new(Stock::default());
    let mut lanes = JoinSet::new();
    let mut busiest = 0;
    let mut failures = 0u32;
    let mut pause = Instant::now();
    let mut second = time::interval(Duration::from_secs(1));
    second.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
    loop {
        let want = wanted(busiest.max(stock.taken.load(Ordering::Relaxed)), ready, most);
        stock.wanted.store(want, Ordering::Relaxed);
        // After a failure one lane at a time tests the way.
        let dials = if failures > 0 { 1 } else { DIALS };
        while Instant::now() >= pause
            && stock.waiting.load(Ordering::Relaxed) < want
            && stock.dialing.load(Ordering::Relaxed) < dials
        {
            lanes.spawn(run(Ticket::new(&stock)));
        }
        tokio::select! {
            () = stock.changed.notified() => {}
            _ = second.tick() => {
                let taken = stock.taken.swap(0, Ordering::Relaxed);
                busiest = taken.max(busiest - busiest.div_ceil(32));
            }
            Some(ended) = lanes.join_next() => match ended {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::debug!(error = format!("{error:#}"), "plain connection ended"),
                Err(error) => tracing::warn!(%error, "plain connection task failed"),
            },
        }
        if stock.working.swap(false, Ordering::Relaxed) {
            failures = 0;
        }
        // Lanes dialed together fail together: that is one failure.
        if stock.failed.swap(false, Ordering::Relaxed) && Instant::now() >= pause {
            failures = (failures + 1).min(10);
            let wait = Duration::from_secs((1u64 << (failures - 1)).min(retry_max.max(1)));
            pause = Instant::now() + crate::limits::jitter(wait);
        }
    }
}

/// Settings of a lane's socket from the moment it carries a user's data: the system's own send
/// buffer (nothing else waits behind it), and a check that the other server is still there, which
/// the heartbeats of a session do for the users on it.
fn carry_data(socket: &TcpStream) {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        for (level, name, value) in [
            (libc::IPPROTO_TCP, libc::TCP_NOTSENT_LOWAT, 0),
            (libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, 30),
            (libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 10),
            (libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 4),
            (libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1),
        ] {
            let value: libc::c_int = value;
            // SAFETY: the pointer and length describe a live integer for this call. A failure only
            // leaves the system's own value.
            unsafe {
                libc::setsockopt(socket.as_raw_fd(), level, name, std::ptr::from_ref(&value).cast(), size_of::<libc::c_int>() as libc::socklen_t);
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = socket;
}

/// Moves everything `from` sends to `to`, then ends that direction (TCP half-close).
async fn move_bytes<W: Future<Output = ()>>(
    from: &TcpStream,
    to: &TcpStream,
    activity: &Mutex<Instant>,
    counter: &AtomicU64,
    allow: impl Fn(usize) -> W,
) -> Moved {
    let reading = |error: std::io::Error| Stop::Reading(error.into());
    let touch = || *activity.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Instant::now();
    #[cfg(target_os = "linux")]
    {
        use pipes::Pipe;
        loop {
            // A connection that waits for data holds no pipe, so idle users cost no memory for one.
            from.readable().await.map_err(reading)?;
            let Some(mut pipe) = Pipe::get() else { break };
            loop {
                let count = match pipe.fill(from) {
                    Ok(0) => {
                        pipe.put_back();
                        return end(to).map_err(Stop::Writing);
                    }
                    Ok(count) => count,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        pipe.put_back();
                        break;
                    }
                    Err(error) => return Err(reading(error)),
                };
                allow(count).await;
                pipe.empty(to).await.map_err(|error| Stop::Writing(error.into()))?;
                touch();
                counter.fetch_add(count as u64, Ordering::Relaxed);
                // Moving data that is always ready never waits; let the other users go on.
                tokio::task::consume_budget().await;
            }
        }
    }
    // Without pipes (none left on this server): through a buffer.
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let count = receive(from, &mut buffer).await.map_err(Stop::Reading)?;
        if count == 0 {
            return end(to).map_err(Stop::Writing);
        }
        allow(count).await;
        send_all(to, &buffer[..count]).await.map_err(Stop::Writing)?;
        touch();
        counter.fetch_add(count as u64, Ordering::Relaxed);
        tokio::task::consume_budget().await;
    }
}

#[cfg(target_os = "linux")]
mod pipes {
    //! Pipes that carry bytes from one socket to another without a copy through this program.
    use std::{
        io,
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
        sync::Mutex,
    };
    use tokio::{io::Interest, net::TcpStream};

    /// What a pipe is asked to hold. The kernel's usual 16 pieces are few for small packets.
    const SIZE: usize = 256 * 1024;
    /// Unused pipes kept for the next connection with data.
    const KEPT: usize = 64;
    static UNUSED: Mutex<Vec<Pipe>> = Mutex::new(Vec::new());

    pub(super) struct Pipe {
        read: OwnedFd,
        write: OwnedFd,
        held: usize,
    }

    fn splice(from: i32, to: i32, most: usize) -> io::Result<usize> {
        // SAFETY: both descriptors are open for the call and no offsets are given.
        let moved = unsafe {
            libc::splice(from, std::ptr::null_mut(), to, std::ptr::null_mut(), most, libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK)
        };
        if moved < 0 { Err(io::Error::last_os_error()) } else { Ok(moved as usize) }
    }

    impl Pipe {
        pub(super) fn get() -> Option<Self> {
            if let Some(pipe) = UNUSED.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).pop() {
                return Some(pipe);
            }
            let mut ends = [0; 2];
            // SAFETY: `ends` has room for the two descriptors; on success they are ours alone.
            let (read, write) = unsafe {
                if libc::pipe2(ends.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) != 0 {
                    return None;
                }
                // Refused for a user without privileges who has many pipes; the usual size works too.
                libc::fcntl(ends[1], libc::F_SETPIPE_SZ, SIZE as libc::c_int);
                (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1]))
            };
            Some(Self { read, write, held: 0 })
        }

        /// Keeps an empty pipe for later.
        pub(super) fn put_back(self) {
            let mut unused = UNUSED.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if self.held == 0 && unused.len() < KEPT {
                unused.push(self);
            }
        }

        /// Takes what `from` has into this empty pipe; 0 = the other end finished.
        pub(super) fn fill(&mut self, from: &TcpStream) -> io::Result<usize> {
            loop {
                match from.try_io(Interest::READABLE, || splice(from.as_raw_fd(), self.write.as_raw_fd(), SIZE)) {
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Ok(count) => {
                        self.held = count;
                        return Ok(count);
                    }
                    Err(error) => return Err(error),
                }
            }
        }

        pub(super) async fn empty(&mut self, to: &TcpStream) -> io::Result<()> {
            while self.held > 0 {
                let (read, held) = (self.read.as_raw_fd(), self.held);
                match to.async_io(Interest::WRITABLE, || splice(read, to.as_raw_fd(), held)).await {
                    Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                    Ok(count) => self.held -= count,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => return Err(error),
                }
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::SecureConnection;
    use tokio::sync::Semaphore;

    async fn socket() -> TcpStream {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        TcpStream::connect(listener.local_addr().unwrap()).await.unwrap()
    }

    /// Both ends of a connection past its handshake; the socket only stands in for the data part.
    async fn lane() -> (Lane, (SecureReader, SecureWriter)) {
        let [near, far]: [SecureConnection; 2] = crate::transport::test_pair().unwrap();
        let (reader, writer) = near.split();
        (Lane { reader, writer, socket: Arc::new(socket().await) }, far.split())
    }

    fn config() -> Arc<Config> {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("client.json");
        let key = crate::tunnel_key::TunnelKey::generate().unwrap().display();
        let text = serde_json::json!({"mode": "client", "tunnel_key": key, "allowed_targets": ["127.0.0.1:1"],
            "paths": [{"addr": "127.0.0.1:1", "transport": "tcp-plain"}]});
        std::fs::write(&path, text.to_string()).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        Arc::new(Config::load(&path).unwrap())
    }

    #[tokio::test]
    async fn a_lane_the_client_no_longer_needs_is_not_given_to_a_user() {
        let lanes = Arc::new(Lanes::default());
        let (lane, (_reader, mut writer)) = lane().await;
        let offering = tokio::spawn({
            let lanes = lanes.clone();
            async move { lanes.offer(lane, &config(), None).await }
        });
        while lanes.ready() == 0 {
            tokio::task::yield_now().await;
        }
        writer.send(&Frame::Pong { nonce: LANE_SPARE }).await.unwrap();
        offering.await.unwrap().unwrap();
        assert!(lanes.take(Duration::from_secs(3)).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_spare_lane_still_serves_a_user_who_took_it_meanwhile() {
        let stock = Arc::new(Stock::default());
        let mut ticket = Ticket::new(&stock);
        ticket.connected();
        let (lane, (mut reader, mut writer)) = lane().await;
        let room = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        let answering = tokio::spawn(answer(lane, config(), Arc::default(), room, Some(ticket)));
        let mut answers = Vec::new();
        for nonce in 1..=8 {
            time::sleep(Duration::from_secs(30)).await;
            writer.send(&Frame::Ping { nonce }).await.unwrap();
            answers.push(reader.recv().await.unwrap());
        }
        assert_eq!(answers[0], Frame::Pong { nonce: 1 });
        assert_eq!(answers[7], Frame::Pong { nonce: LANE_SPARE });
        assert_eq!(stock.waiting.load(Ordering::Relaxed), 0, "a leaving lane is not part of the stock");
        writer.send(&Frame::Open { id: 1, kind: StreamKind::Tcp, target: "127.0.0.1:2".into(), proxy: None }).await.unwrap();
        assert!(matches!(reader.recv().await.unwrap(), Frame::Error { message, .. } if message == "target not allowed"));
        answering.await.unwrap().unwrap();
        assert_eq!(stock.waiting.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn only_as_many_lanes_leave_as_are_spare() {
        let stock = Arc::new(Stock::default());
        let mut tickets: Vec<Ticket> = (0..5).map(|_| Ticket::new(&stock)).collect();
        stock.wanted.store(3, Ordering::Relaxed);
        assert_eq!(tickets.iter_mut().filter_map(|ticket| ticket.leave().then_some(())).count(), 2);
        assert!(tickets[0].leave(), "asked again, it is still leaving");
        assert_eq!(stock.waiting.load(Ordering::Relaxed), 3);
        drop(tickets);
        assert_eq!(stock.waiting.load(Ordering::Relaxed), 0);
    }
}
