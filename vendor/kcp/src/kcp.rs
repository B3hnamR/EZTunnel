//! KCP

use std::cmp;
use std::cmp::Ordering;
use std::collections::VecDeque;
use std::fmt::{self, Debug};
use std::io::{self, Cursor, Read, Write};

use bytes::{Buf, BufMut, BytesMut};

use crate::error::Error;
use crate::KcpResult;

const KCP_RTO_NDL: u32 = 30; // no delay min rto
const KCP_RTO_MIN: u32 = 100; // normal min rto
const KCP_RTO_DEF: u32 = 200;
const KCP_RTO_MAX: u32 = 60000;

const KCP_CMD_PUSH: u8 = 81; // cmd: push data
const KCP_CMD_ACK: u8 = 82; // cmd: ack
const KCP_CMD_WASK: u8 = 83; // cmd: window probe (ask)
const KCP_CMD_WINS: u8 = 84; // cmd: window size (tell)

const KCP_ASK_SEND: u32 = 1; // need to send IKCP_CMD_WASK
const KCP_ASK_TELL: u32 = 2; // need to send IKCP_CMD_WINS

const KCP_WND_SND: u16 = 32;
const KCP_WND_RCV: u16 = 128; // must >= max fragment size

const KCP_MTU_DEF: usize = 1400;
// const KCP_ACK_FAST: u32 = 3;

const KCP_INTERVAL: u32 = 100;
/// KCP Header size
pub const KCP_OVERHEAD: usize = 24;
const KCP_DEADLINK: u32 = 20;

const KCP_THRESH_INIT: u16 = 2;
const KCP_THRESH_MIN: u16 = 2;

const KCP_PROBE_INIT: u32 = 7000; // 7 secs to probe window size
const KCP_PROBE_LIMIT: u32 = 120000; // up to 120 secs to probe window
const KCP_FASTACK_LIMIT: u32 = 5; // max times to trigger fastack

/// Read `conv` from raw buffer
pub fn get_conv(mut buf: &[u8]) -> u32 {
    assert!(buf.len() >= KCP_OVERHEAD as usize);
    buf.get_u32_le()
}

/// Set `conv` to raw buffer
pub fn set_conv(mut buf: &mut [u8], conv: u32) {
    assert!(buf.len() >= KCP_OVERHEAD as usize);
    buf.put_u32_le(conv)
}

/// Get `sn` from raw buffer
pub fn get_sn(buf: &[u8]) -> u32 {
    assert!(buf.len() >= KCP_OVERHEAD as usize);
    (&buf[12..]).get_u32_le()
}

#[inline]
fn bound(lower: u32, v: u32, upper: u32) -> u32 {
    cmp::min(cmp::max(lower, v), upper)
}

#[inline]
fn timediff(later: u32, earlier: u32) -> i32 {
    later.wrapping_sub(earlier) as i32
}

#[derive(Default, Clone, Debug)]
struct KcpSegment {
    conv: u32,
    cmd: u8,
    frg: u8,
    wnd: u16,
    ts: u32,
    sn: u32,
    una: u32,
    resendts: u32,
    rto: u32,
    fastack: u32,
    xmit: u32,
    /// Position of this segment's last transmission among all transmissions (see `Recovery`).
    order: u64,
    data: BytesMut,
}

impl Recovery {
    /// Transmission `order`, which left at `ts`, arrived.
    fn arrival(&mut self, order: u64, ts: u32) {
        if order > self.arrived {
            self.arrived = order;
            self.arrived_ts = ts;
            self.evidence = true;
        }
    }
    fn look_at(&mut self, at: u32) {
        if self.scan_at.is_none_or(|known| timediff(at, known) < 0) {
            self.scan_at = Some(at);
        }
    }
    fn sample(&mut self, rtt: u32, now: u32) {
        if self.base[0] == u32::MAX {
            self.base_since = now;
            self.low_at = now;
        } else if timediff(now, self.base_since) >= RECOVERY_BASE_MS {
            self.base = [rtt, self.base[0]];
            self.base_since = now;
        }
        self.base[0] = self.base[0].min(rtt);
        let base = self.base[0].min(self.base[1]);
        if rtt <= base + base / 16 + 1 {
            self.low_at = now;
        }
        self.round_rtt = self.round_rtt.min(rtt);
        self.round_worst = self.round_worst.max(rtt);
    }
}

impl KcpSegment {
    fn new_with_data(data: BytesMut) -> Self {
        KcpSegment {
            conv: 0,
            cmd: 0,
            frg: 0,
            wnd: 0,
            ts: 0,
            sn: 0,
            una: 0,
            resendts: 0,
            rto: 0,
            fastack: 0,
            xmit: 0,
            order: 0,
            data,
        }
    }

    fn encode(&self, buf: &mut BytesMut) {
        if buf.remaining_mut() < self.encoded_len() {
            panic!(
                "REMAIN {} encoded {} {:?}",
                buf.remaining_mut(),
                self.encoded_len(),
                self
            );
        }

        buf.put_u32_le(self.conv);
        buf.put_u8(self.cmd);
        buf.put_u8(self.frg);
        buf.put_u16_le(self.wnd);
        buf.put_u32_le(self.ts);
        buf.put_u32_le(self.sn);
        buf.put_u32_le(self.una);
        buf.put_u32_le(self.data.len() as u32);
        buf.put_slice(&self.data);
    }

    fn encoded_len(&self) -> usize {
        KCP_OVERHEAD as usize + self.data.len()
    }
}

#[derive(Default)]
struct KcpOutput<O: Write>(O);

impl<O: Write> Write for KcpOutput<O> {
    #[inline]
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        trace!("[RO] {} bytes", data.len());
        self.0.write(data)
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// Loss recovery by evidence (EZTunnel, see LOCAL-PATCH.md). Off unless `Kcp::set_recovery` turns
/// it on. Local behaviour only: the packets have the same format, and any KCP peer understands them.
#[derive(Default)]
struct Recovery {
    enabled: bool,
    /// Number of the last transmission, first or repeated.
    sent: u64,
    /// The latest transmission known to have arrived, and when it left.
    arrived: u64,
    arrived_ts: u32,
    /// New evidence arrived since the last scan for lost segments.
    evidence: bool,
    /// When the next segment without evidence is due for a look.
    scan_at: Option<u32>,
    /// When an acknowledgement last released a segment.
    released: u32,
    /// The same, or when the first segment left after a time with none in flight; and how many
    /// more rounds say nothing about the line because an outage took what was in flight.
    heard: u32,
    outage: u8,
    /// How long the unfinished last segment may wait for more data while much is in flight
    /// (0 = never waits), and since when it waits.
    hold: u32,
    held_since: Option<u32>,
    /// Segments acknowledged beyond a gap with the last acknowledgements: said once more with the
    /// next, so one lost packet of acknowledgements does not cause resends.
    repeat: VecDeque<(u32, u32)>,
    /// The send window follows the line (`end_round`), up to `ceiling` (0 = fixed window).
    ceiling: u16,
    /// The send window that was set. A longer round-trip time alone never takes the window below
    /// it: others may fill the queue, and yielding to them would give up the line. Losses may, to
    /// a quarter of it.
    floor: u16,
    /// Smallest round-trip time of this and the previous ten seconds.
    base: [u32; 2],
    base_since: u32,
    /// The current round: ends when a transmission after `round_end` arrives.
    round_end: u64,
    round_rtt: u32,
    round_worst: u32,
    round_sent: u32,
    round_lost: u32,
    round_full: bool,
    /// The most segments in flight during the round.
    round_peak: usize,
    /// The peer's receive window, not this one, stopped the sender.
    round_blocked: bool,
    /// Nothing has shown the end of the line yet: the window doubles each round.
    starting: bool,
    /// Full rounds in a row that brought no more speed.
    stalled: u8,
    /// Full rounds in a row without losses that shrank the window.
    whole: u8,
    /// When the round-trip time was last near its minimum. A transfer that keeps a short queue
    /// all the time would take that queue for part of the line, so now and then the window
    /// shrinks for `draining` rounds to look, and is `refill` again after them.
    low_at: u32,
    draining: u8,
    refill: u16,
    round_start: u32,
    round_acked: u32,
    /// Segments acknowledged per millisecond in the last rounds.
    speeds: [f64; RECOVERY_ROUNDS],
    round: usize,
    /// A comparison of the losses at two window sizes is running.
    trial: Option<Trial>,
    /// The next comparison starts at this time at the earliest, this long after the last one.
    trial_at: u32,
    trial_wait: u32,
    /// The window a comparison found to be what the line has room for (0 = unknown).
    room: f64,
    /// When it was found or last raised, to see whether there is more room now; how long until the
    /// next raise, and by which share; and what it was before (0 = the raise has proved good).
    room_since: u32,
    room_wait: u32,
    room_step: f64,
    room_before: f64,
    /// Segments that may leave now, and when that was last counted: a window is spread over the
    /// round trip, because a line with a short queue drops most of one that leaves at once.
    credit: f64,
    credit_at: u32,
}

/// Losses by chance stay the same with a smaller window, and losses for lack of room go away. So
/// when segments are lost, the sender counts for a few rounds, sends much less for a few rounds,
/// and compares.
#[derive(Default)]
struct Trial {
    /// The window while this counts.
    window: f64,
    /// Once the smaller window is in use: the larger one, the share lost with it, and what the
    /// line delivered in one round trip then. 0 before that.
    larger: f64,
    before: f64,
    line: f64,
    rounds: u8,
    sent: u32,
    lost: u32,
    acked: u32,
    time: i32,
}

impl Recovery {
    /// The next window, given the one the other rules ask for: compares the losses at two sizes
    /// when there are any, and keeps to the room that such a comparison found. `small`: the peer
    /// offers no more than the set send window, which then is the limit unless much is lost.
    fn within_room(&mut self, next: f64, window: f64, lossy: bool, small: bool, took: i32, base: f64, now: u32) -> f64 {
        let small = small && self.trial.is_none() && self.room == 0.0;
        if small || self.round_blocked && !lossy {
            // The peer's window decides how much is in flight, not this one.
            return self.trial.take().map_or(next, |trial| next.max(trial.larger));
        }
        if self.trial_wait == 0 {
            // The losses of the start are over by then.
            self.trial_wait = TRIAL_WAIT_MS;
            self.trial_at = now.wrapping_add(TRIAL_WAIT_MS);
        }
        if self.trial.is_none() && lossy && timediff(now, self.trial_at) >= 0 {
            self.trial = Some(Trial { window, ..Trial::default() });
        }
        if let Some(trial) = &mut self.trial {
            trial.rounds += 1;
            let smaller = trial.larger > 0.0;
            let skip = if smaller { TRIAL_SKIP } else { 0 };
            if trial.rounds <= skip {
                return trial.window;
            }
            trial.sent = trial.sent.saturating_add(self.round_sent);
            trial.lost = trial.lost.saturating_add(self.round_lost);
            trial.acked = trial.acked.saturating_add(self.round_acked);
            trial.time = trial.time.saturating_add(took);
            if trial.rounds < TRIAL_ROUNDS + skip {
                return trial.window;
            }
            let share = f64::from(trial.lost) / f64::from(trial.sent.max(1));
            if !smaller {
                let line = f64::from(trial.acked) / f64::from(trial.time.max(1)) * base;
                let larger = trial.window.max(line);
                if share <= TRIAL_LOSS {
                    self.trial = None;
                    return larger;
                }
                let window = (TRIAL_LESS * line).max(RECOVERY_LEAST);
                self.trial = Some(Trial { window, larger, before: share, line, ..Trial::default() });
                return window;
            }
            // Few losses vary by themselves: the difference has to be a clear one.
            let expected = trial.before * f64::from(trial.sent);
            let cause = share < trial.before * TRIAL_CAUSE && expected - f64::from(trial.lost) > 3.0 * expected.sqrt();
            let (larger, line) = (trial.larger, trial.line);
            self.trial = None;
            if cause {
                self.room = 1.05 * line;
                self.room_before = 0.0;
                self.room_since = now;
                self.room_wait = ROOM_WAIT_MS;
                self.room_step = ROOM_STEP;
                self.trial_wait = TRIAL_WAIT_MS;
            } else {
                self.room = 0.0;
                self.trial_wait = (self.trial_wait * 2).min(TRIAL_WAIT_MAX_MS);
            }
            self.trial_at = now.wrapping_add(self.trial_wait);
            return if cause { self.room } else { larger };
        }
        if self.room == 0.0 {
            return next;
        }
        let since = timediff(now, self.room_since);
        if self.room_before > 0.0 && lossy {
            // No more room than before.
            self.room = self.room_before;
            self.room_before = 0.0;
            self.room_since = now;
            self.room_step = ROOM_STEP;
            self.room_wait = (self.room_wait * 2).min(ROOM_WAIT_MAX_MS);
            // What is lost now was sent before.
            self.trial_at = now.wrapping_add(TRIAL_WAIT_MS);
        } else if self.room_before > 0.0 && since > ROOM_JUDGE_MS {
            self.room_before = 0.0;
            self.room_wait = ROOM_WAIT_MS;
            self.room_step = (self.room_step * 2.0).min(1.0);
        } else if self.room_before == 0.0 && since > self.room_wait as i32 {
            self.room_before = self.room;
            self.room *= 1.0 + self.room_step;
            self.room_since = now;
        }
        next.min(self.room)
    }
}

/// Segments sent after a missing one that must arrive before it counts as lost, unless enough
/// time has passed too. More than an FEC group, so a repair has its chance first.
const RECOVERY_REORDER: u64 = 48;
/// In flight from here on, an unfinished segment may wait for more data.
const RECOVERY_BUSY: usize = 32;
/// Rounds whose best speed counts as the speed of the line.
const RECOVERY_ROUNDS: usize = 10;
/// The window starts with this many segments at most, and never shrinks below the second.
const RECOVERY_FIRST: u16 = 256;
const RECOVERY_LEAST: f64 = 64.0;
/// More loss than this is taken for lack of room, at least in part.
const RECOVERY_CHANCE: f64 = 0.25;
/// Without a round-trip time near the minimum for this long, the window shrinks to look for it.
const RECOVERY_LOOK_MS: i32 = 8_000;
/// A comparison of losses: rounds left out after a change of the window, rounds counted, the
/// smaller window as a share of what the line delivers, and the share of the losses that may
/// remain for the window to be their cause.
const TRIAL_SKIP: u8 = 2;
const TRIAL_ROUNDS: u8 = 3;
const TRIAL_LESS: f64 = 0.6;
const TRIAL_CAUSE: f64 = 0.4;
/// Fewer losses than this are not worth a comparison.
const TRIAL_LOSS: f64 = 0.03;
/// Time to the next comparison after one that found losses by chance: doubles up to the second.
const TRIAL_WAIT_MS: u32 = 1_000;
const TRIAL_WAIT_MAX_MS: u32 = 32_000;
/// How long the sender stays within the room it found before it tries for a little more, and what
/// that becomes while more brings losses. A raise is judged for as long as the third says.
const ROOM_WAIT_MS: u32 = 2_000;
const ROOM_WAIT_MAX_MS: u32 = 32_000;
const ROOM_JUDGE_MS: i32 = 1_000;
const ROOM_STEP: f64 = 0.06;
/// Nothing acknowledged for a round trip and this long is an outage, and so many rounds after it
/// still count what it took.
const OUTAGE_MS: u32 = 100;
const OUTAGE_ROUNDS: u8 = 3;
/// How many milliseconds of sending may leave at once, and how many segments at least.
const PACE_BURST_MS: f64 = 8.0;
const PACE_BURST_LEAST: f64 = 32.0;
/// How long a round-trip minimum is trusted (twice this at most).
const RECOVERY_BASE_MS: i32 = 10_000;

/// KCP control
#[derive(Default)]
pub struct Kcp<Output: Write> {
    /// Conversation ID
    conv: u32,
    /// Maximum Transmission Unit
    mtu: usize,
    /// Maximum Segment Size
    mss: usize,
    /// Connection state
    state: i32,

    /// First unacknowledged packet
    snd_una: u32,
    /// Next packet
    snd_nxt: u32,
    /// Next packet to be received
    rcv_nxt: u32,

    /// Congestion window threshold
    ssthresh: u16,

    /// ACK receive variable RTT
    rx_rttval: u32,
    /// ACK receive static RTT
    rx_srtt: u32,
    /// Resend time (calculated by ACK delay time)
    rx_rto: u32,
    /// Minimal resend timeout
    rx_minrto: u32,

    /// Send window
    snd_wnd: u16,
    /// Receive window
    rcv_wnd: u16,
    /// Remote receive window
    rmt_wnd: u16,
    /// Congestion window
    cwnd: u16,
    /// Check window
    /// - IKCP_ASK_TELL, telling window size to remote
    /// - IKCP_ASK_SEND, ask remote for window size
    probe: u32,

    /// Last update time
    current: u32,
    /// Flush interval
    interval: u32,
    /// Next flush interval
    ts_flush: u32,
    xmit: u32,

    /// Enable nodelay
    nodelay: bool,
    /// Updated has been called or not
    updated: bool,

    /// Next check window timestamp
    ts_probe: u32,
    /// Check window wait time
    probe_wait: u32,

    /// Maximum resend time
    dead_link: u32,
    /// Maximum payload size
    incr: usize,

    snd_queue: VecDeque<KcpSegment>,
    rcv_queue: VecDeque<KcpSegment>,
    snd_buf: VecDeque<KcpSegment>,
    rcv_buf: VecDeque<KcpSegment>,

    /// Pending ACK
    acklist: VecDeque<(u32, u32)>,
    buf: BytesMut,

    /// ACK number to trigger fast resend
    fastresend: u32,
    fastlimit: u32,
    /// Disable congestion control
    nocwnd: bool,
    /// Most segments resent in one flush because their timer expired (0 = no limit)
    resend_burst: u32,
    /// Monotonic local observations. No new fields are serialized on the wire.
    first_transmissions: u64,
    retransmissions: u64,
    acknowledged_bytes: u64,
    pacing_rate: u64,
    pacing_tokens: f64,
    pacing_time: u32,
    /// Enable stream mode
    stream: bool,

    /// Get conv from the next input call
    input_conv: bool,

    recovery: Recovery,

    output: KcpOutput<Output>,
}

impl<Output: Write> Debug for Kcp<Output> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Kcp")
            .field("conv", &self.conv)
            .field("mtu", &self.mtu)
            .field("mss", &self.mss)
            .field("state", &self.state)
            .field("snd_una", &self.snd_una)
            .field("snd_nxt", &self.snd_nxt)
            .field("rcv_nxt", &self.rcv_nxt)
            .field("ssthresh", &self.ssthresh)
            .field("rx_rttval", &self.rx_rttval)
            .field("rx_srtt", &self.rx_srtt)
            .field("rx_rto", &self.rx_rto)
            .field("rx_minrto", &self.rx_minrto)
            .field("snd_wnd", &self.snd_wnd)
            .field("rcv_wnd", &self.rcv_wnd)
            .field("rmt_wnd", &self.rmt_wnd)
            .field("cwnd", &self.cwnd)
            .field("probe", &self.probe)
            .field("current", &self.current)
            .field("interval", &self.interval)
            .field("ts_flush", &self.ts_flush)
            .field("xmit", &self.xmit)
            .field("nodelay", &self.nodelay)
            .field("updated", &self.updated)
            .field("ts_probe", &self.ts_probe)
            .field("probe_wait", &self.probe_wait)
            .field("dead_link", &self.dead_link)
            .field("incr", &self.incr)
            .field("snd_queue.len", &self.snd_queue.len())
            .field("rcv_queue.len", &self.rcv_queue.len())
            .field("snd_buf.len", &self.snd_buf.len())
            .field("rcv_buf.len", &self.rcv_buf.len())
            .field("acklist.len", &self.acklist.len())
            .field("buf.len", &self.buf.len())
            .field("fastresend", &self.fastresend)
            .field("fastlimit", &self.fastlimit)
            .field("nocwnd", &self.nocwnd)
            .field("resend_burst", &self.resend_burst)
            .field("stream", &self.stream)
            .field("input_conv", &self.input_conv)
            .finish()
    }
}

impl<Output: Write> Kcp<Output> {
    /// Creates a KCP control object, `conv` must be equal in both endpoints in one connection.
    /// `output` is the callback object for writing.
    ///
    /// `conv` represents conversation.
    pub fn new(conv: u32, output: Output) -> Self {
        Kcp::construct(conv, output, false)
    }

    /// Creates a KCP control object in stream mode, `conv` must be equal in both endpoints in one connection.
    /// `output` is the callback object for writing.
    ///
    /// `conv` represents conversation.
    pub fn new_stream(conv: u32, output: Output) -> Self {
        Kcp::construct(conv, output, true)
    }

    fn construct(conv: u32, output: Output, stream: bool) -> Self {
        Kcp {
            conv,
            snd_una: 0,
            snd_nxt: 0,
            rcv_nxt: 0,
            ts_probe: 0,
            probe_wait: 0,
            snd_wnd: KCP_WND_SND,
            rcv_wnd: KCP_WND_RCV,
            rmt_wnd: KCP_WND_RCV,
            cwnd: 0,
            incr: 0,
            probe: 0,
            mtu: KCP_MTU_DEF,
            mss: KCP_MTU_DEF - KCP_OVERHEAD,
            stream,

            buf: BytesMut::with_capacity((KCP_MTU_DEF + KCP_OVERHEAD) as usize * 3),

            snd_queue: VecDeque::new(),
            rcv_queue: VecDeque::new(),
            snd_buf: VecDeque::new(),
            rcv_buf: VecDeque::new(),

            state: 0,

            acklist: VecDeque::new(),

            rx_srtt: 0,
            rx_rttval: 0,
            rx_rto: KCP_RTO_DEF,
            rx_minrto: KCP_RTO_MIN,

            current: 0,
            interval: KCP_INTERVAL,
            ts_flush: KCP_INTERVAL,
            nodelay: false,
            updated: false,
            ssthresh: KCP_THRESH_INIT,
            fastresend: 0,
            fastlimit: KCP_FASTACK_LIMIT,
            nocwnd: false,
            resend_burst: 0,
            first_transmissions: 0,
            retransmissions: 0,
            acknowledged_bytes: 0,
            pacing_rate: 0,
            pacing_tokens: 0.0,
            pacing_time: 0,
            xmit: 0,
            dead_link: KCP_DEADLINK,

            input_conv: false,
            recovery: Recovery::default(),
            output: KcpOutput(output),
        }
    }

    // move available data from rcv_buf -> rcv_queue
    pub fn move_buf(&mut self) {
        while !self.rcv_buf.is_empty() {
            let nrcv_que = self.rcv_queue.len();
            {
                let seg = self.rcv_buf.front().unwrap();
                if seg.sn == self.rcv_nxt && nrcv_que < self.rcv_wnd as usize {
                    self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
                } else {
                    break;
                }
            }

            let seg = self.rcv_buf.pop_front().unwrap();
            self.rcv_queue.push_back(seg);
        }
    }

    /// Receive data from buffer
    pub fn recv(&mut self, buf: &mut [u8]) -> KcpResult<usize> {
        if self.rcv_queue.is_empty() {
            return Err(Error::RecvQueueEmpty);
        }

        let peeksize = self.peeksize()?;

        if peeksize > buf.len() {
            debug!("recv peeksize={} bufsize={} too small", peeksize, buf.len());
            return Err(Error::UserBufTooSmall);
        }

        let recover = self.rcv_queue.len() >= self.rcv_wnd as usize;

        // Merge fragment
        let mut cur = Cursor::new(buf);
        while let Some(seg) = self.rcv_queue.pop_front() {
            cur.write_all(&seg.data)?;

            trace!("recv sn={}", seg.sn);

            if seg.frg == 0 {
                break;
            }
        }
        assert_eq!(cur.position() as usize, peeksize);

        self.move_buf();

        // fast recover
        if self.rcv_queue.len() < self.rcv_wnd as usize && recover {
            // ready to send back IKCP_CMD_WINS in ikcp_flush
            // tell remote my window size
            self.probe |= KCP_ASK_TELL;
        }

        Ok(cur.position() as usize)
    }

    /// Check buffer size without actually consuming it
    pub fn peeksize(&self) -> KcpResult<usize> {
        match self.rcv_queue.front() {
            Some(segment) => {
                if segment.frg == 0 {
                    return Ok(segment.data.len());
                }

                if self.rcv_queue.len() < (segment.frg + 1) as usize {
                    return Err(Error::ExpectingFragment);
                }

                let mut len = 0;

                for segment in &self.rcv_queue {
                    len += segment.data.len();
                    if segment.frg == 0 {
                        break;
                    }
                }

                Ok(len)
            }
            None => Err(Error::RecvQueueEmpty),
        }
    }

    /// Send bytes into buffer
    pub fn send(&mut self, mut buf: &[u8]) -> KcpResult<usize> {
        let mut sent_size = 0;

        assert!(self.mss > 0);

        // append to previous segment in streaming mode (if possible)
        if self.stream {
            if let Some(old) = self.snd_queue.back_mut() {
                let l = old.data.len();
                if l < self.mss as usize {
                    let capacity = self.mss as usize - l;
                    let extend = cmp::min(buf.len(), capacity);

                    trace!(
                        "send stream mss={} last length={} extend={}",
                        self.mss,
                        l,
                        extend
                    );

                    let (lf, rt) = buf.split_at(extend);
                    old.data.extend_from_slice(lf);
                    buf = rt;

                    old.frg = 0;
                    sent_size += extend;
                }
            }

            if buf.is_empty() {
                return Ok(sent_size);
            }
        }

        let count = if buf.len() <= self.mss as usize {
            1
        } else {
            (buf.len() + self.mss as usize - 1) / self.mss as usize
        };

        if count >= KCP_WND_RCV as usize {
            debug!("send bufsize={} mss={} too large", buf.len(), self.mss);
            return Err(Error::UserBufTooBig);
        }

        let count = cmp::max(1, count);

        for i in 0..count {
            let size = cmp::min(self.mss as usize, buf.len());

            let (lf, rt) = buf.split_at(size);

            let mut new_segment = KcpSegment::new_with_data(lf.into());
            buf = rt;

            new_segment.frg = if self.stream {
                0
            } else {
                (count - i - 1) as u8
            };

            self.snd_queue.push_back(new_segment);
            sent_size += size;
        }

        Ok(sent_size)
    }

    fn update_ack(&mut self, rtt: u32) {
        if self.rx_srtt == 0 {
            self.rx_srtt = rtt;
            self.rx_rttval = rtt / 2;
        } else {
            let delta = if rtt > self.rx_srtt {
                rtt - self.rx_srtt
            } else {
                self.rx_srtt - rtt
            };
            self.rx_rttval = (3 * self.rx_rttval + delta) / 4;
            self.rx_srtt = (7 * self.rx_srtt + rtt) / 8;
            if self.rx_srtt < 1 {
                self.rx_srtt = 1;
            }
        }
        let rto = self.rx_srtt + cmp::max(self.interval, 4 * self.rx_rttval);
        self.rx_rto = bound(self.rx_minrto, rto, KCP_RTO_MAX);
    }

    #[inline]
    fn shrink_buf(&mut self) {
        self.snd_una = match self.snd_buf.front() {
            Some(seg) => seg.sn,
            None => self.snd_nxt,
        };
    }

    fn parse_ack(&mut self, sn: u32) {
        if timediff(sn, self.snd_una) < 0 || timediff(sn, self.snd_nxt) >= 0 {
            return;
        }

        if self.recovery.enabled {
            if let Some(index) = self.find_sent(sn) {
                if let Some(segment) = self.snd_buf.remove(index) {
                    self.acknowledged_bytes = self.acknowledged_bytes.saturating_add(segment.data.len() as u64);
                    self.recovery.released = self.current;
                    self.recovery.heard = self.current;
                    self.recovery.round_acked = self.recovery.round_acked.saturating_add(1);
                }
            }
            return;
        }

        let mut i = 0 as usize;
        while i < self.snd_buf.len() {
            match sn.cmp(&self.snd_buf[i].sn) {
                Ordering::Equal => {
                    if let Some(segment) = self.snd_buf.remove(i) {
                        self.acknowledged_bytes = self.acknowledged_bytes.saturating_add(segment.data.len() as u64);
                    }
                    break;
                }
                Ordering::Less => break,
                _ => i = i + 1,
            }
        }
    }

    /// Where segment `sn` is in `snd_buf` (kept in order of `sn`).
    fn find_sent(&self, sn: u32) -> Option<usize> {
        let first = self.snd_buf.front()?.sn;
        if timediff(sn, first) < 0 {
            return None;
        }
        let wanted = sn.wrapping_sub(first);
        self.snd_buf
            .binary_search_by(|segment| segment.sn.wrapping_sub(first).cmp(&wanted))
            .ok()
    }

    fn parse_una(&mut self, una: u32) {
        while let Some(seg) = self.snd_buf.front() {
            if timediff(una, seg.sn) > 0 {
                if let Some(segment) = self.snd_buf.pop_front() {
                    if self.recovery.enabled {
                        self.recovery.released = self.current;
                        self.recovery.heard = self.current;
                        self.recovery.round_acked = self.recovery.round_acked.saturating_add(1);
                        // After a resend it is unknown which copy arrived.
                        if segment.xmit == 1 {
                            self.recovery.arrival(segment.order, segment.ts);
                        }
                    }
                    self.acknowledged_bytes = self.acknowledged_bytes.saturating_add(segment.data.len() as u64);
                }
            } else {
                break;
            }
        }
    }

    fn parse_fastack(&mut self, sn: u32, ts: u32) {
        if timediff(sn, self.snd_una) < 0 || timediff(sn, self.snd_nxt) >= 0 {
            return;
        }

        for seg in &mut self.snd_buf {
            if timediff(sn, seg.sn) < 0 {
                break;
            } else if sn != seg.sn {
                #[cfg(feature = "fastack-conserve")]
                {
                    seg.fastack += 1;
                }
                #[cfg(not(feature = "fastack-conserve"))]
                if timediff(ts, seg.ts) >= 0 {
                    seg.fastack += 1;
                }
            }
        }
    }

    #[inline]
    fn ack_push(&mut self, sn: u32, ts: u32) {
        self.acklist.push_back((sn, ts));
    }

    fn parse_data(&mut self, new_segment: KcpSegment) {
        let sn = new_segment.sn;

        if timediff(sn, self.rcv_nxt.wrapping_add(self.rcv_wnd as u32)) >= 0 || timediff(sn, self.rcv_nxt) < 0 {
            return;
        }

        let mut repeat = false;
        let mut new_index = self.rcv_buf.len();

        for segment in self.rcv_buf.iter().rev() {
            if segment.sn == sn {
                repeat = true;
                break;
            }
            if timediff(sn, segment.sn) > 0 {
                break;
            }
            new_index -= 1;
        }

        if !repeat {
            self.rcv_buf.insert(new_index, new_segment);
        }

        // move available data from rcv_buf -> rcv_queue
        self.move_buf();
    }

    /// Get `conv` from the next `input` call
    #[inline]
    pub fn input_conv(&mut self) {
        self.input_conv = true;
    }

    /// Check if Kcp is waiting for the next input
    #[inline]
    pub fn waiting_conv(&self) -> bool {
        self.input_conv
    }

    /// Set `conv` value
    #[inline]
    pub fn set_conv(&mut self, conv: u32) {
        self.conv = conv;
    }

    /// Get `conv`
    #[inline]
    pub fn conv(&self) -> u32 {
        self.conv
    }

    /// Call this when you received a packet from raw connection
    pub fn input(&mut self, buf: &[u8]) -> KcpResult<usize> {
        let input_size = buf.len();

        trace!("[RI] {} bytes", buf.len());

        if buf.len() < KCP_OVERHEAD as usize {
            debug!(
                "input bufsize={} too small, at least {}",
                buf.len(),
                KCP_OVERHEAD
            );
            return Err(Error::InvalidSegmentSize(buf.len()));
        }

        let mut flag = false;
        let mut max_ack = 0;
        let old_una = self.snd_una;
        let mut latest_ts = 0;

        let mut buf = Cursor::new(buf);
        while buf.remaining() >= KCP_OVERHEAD as usize {
            let conv = buf.get_u32_le();
            if conv != self.conv && !self.input_conv {
                debug!("input conv={} expected conv={} not match", conv, self.conv);
                return Err(Error::ConvInconsistent(self.conv, conv));
            }

            let cmd = buf.get_u8();
            let frg = buf.get_u8();
            let wnd = buf.get_u16_le();
            let ts = buf.get_u32_le();
            let sn = buf.get_u32_le();
            let una = buf.get_u32_le();
            let len = buf.get_u32_le() as usize;

            if buf.remaining() < len as usize {
                debug!(
                    "input bufsize={} payload length={} remaining={} not match",
                    input_size,
                    len,
                    buf.remaining()
                );
                return Err(Error::InvalidSegmentDataSize(len, buf.remaining()));
            }

            match cmd {
                KCP_CMD_PUSH | KCP_CMD_ACK | KCP_CMD_WASK | KCP_CMD_WINS => {}
                _ => {
                    debug!("input cmd={} unrecognized", cmd);
                    return Err(Error::UnsupportedCmd(cmd));
                }
            }

            // Learn a server-allocated id only after validating this segment's
            // length and command. Malformed input must not consume the allocation.
            if conv != self.conv {
                self.conv = conv;
                self.input_conv = false;
            }

            self.rmt_wnd = wnd;

            // A repeated acknowledgement says nothing about the round-trip time.
            let mut fresh = true;
            if self.recovery.enabled && cmd == KCP_CMD_ACK {
                fresh = false;
                // Before `una` releases the segment: which transmission does this answer?
                if let Some(index) = self.find_sent(sn) {
                    let segment = &self.snd_buf[index];
                    if segment.ts == ts {
                        fresh = true;
                        self.recovery.arrival(segment.order, ts);
                    }
                }
            }
            self.parse_una(una);
            self.shrink_buf();

            let mut has_read_data = false;

            match cmd {
                KCP_CMD_ACK => {
                    let rtt = timediff(self.current, ts);
                    if rtt >= 0 && fresh {
                        self.update_ack(rtt as u32);
                        if self.recovery.enabled {
                            self.recovery.sample(rtt as u32, self.current);
                        }
                    }
                    self.parse_ack(sn);
                    self.shrink_buf();

                    if !flag {
                        flag = true;
                        max_ack = sn;
                        latest_ts = ts;
                    } else if timediff(sn, max_ack) > 0 {
                        #[cfg(feature = "fastack-conserve")]
                        {
                            max_ack = sn;
                            latest_ts = ts;
                        }
                        #[cfg(not(feature = "fastack-conserve"))]
                        if timediff(ts, latest_ts) > 0 {
                            max_ack = sn;
                            latest_ts = ts;
                        }
                    }

                    trace!(
                        "input ack: sn={} rtt={} rto={}",
                        sn,
                        timediff(self.current, ts),
                        self.rx_rto
                    );
                }
                KCP_CMD_PUSH => {
                    trace!("input psh: sn={} ts={}", sn, ts);

                    if timediff(sn, self.rcv_nxt.wrapping_add(self.rcv_wnd as u32)) < 0 {
                        self.ack_push(sn, ts);
                        if timediff(sn, self.rcv_nxt) >= 0 {
                            let mut sbuf = BytesMut::with_capacity(len as usize);
                            unsafe {
                                sbuf.set_len(len as usize);
                            }
                            buf.read_exact(&mut sbuf).unwrap();
                            has_read_data = true;

                            let mut segment = KcpSegment::new_with_data(sbuf);

                            segment.conv = conv;
                            segment.cmd = cmd;
                            segment.frg = frg;
                            segment.wnd = wnd;
                            segment.ts = ts;
                            segment.sn = sn;
                            segment.una = una;

                            self.parse_data(segment);
                        }
                    }
                }
                KCP_CMD_WASK => {
                    // ready to send back IKCP_CMD_WINS in ikcp_flush
                    // tell remote my window size
                    trace!("input probe");
                    self.probe |= KCP_ASK_TELL;
                }
                KCP_CMD_WINS => {
                    // Do nothing
                    trace!("input wins: {}", wnd);
                }
                _ => unreachable!(),
            }

            // Force skip unread data
            if !has_read_data {
                let next_pos = buf.position() + len as u64;
                buf.set_position(next_pos);
            }
        }

        if self.recovery.enabled {
            self.end_round();
        } else if flag {
            self.parse_fastack(max_ack, latest_ts);
        }

        if timediff(self.snd_una, old_una) > 0 && self.cwnd < self.rmt_wnd {
            let mss = self.mss;
            if self.cwnd < self.ssthresh {
                self.cwnd += 1;
                self.incr += mss;
            } else {
                if self.incr < mss {
                    self.incr = mss;
                }
                self.incr += (mss * mss) / self.incr + (mss / 16);
                if (self.cwnd as usize + 1) * mss <= self.incr {
                    // self.cwnd += 1;
                    self.cwnd = ((self.incr + mss - 1) / if mss > 0 { mss } else { 1 }) as u16;
                }
            }
            if self.cwnd > self.rmt_wnd {
                self.cwnd = self.rmt_wnd;
                self.incr = self.rmt_wnd as usize * mss;
            }
        }

        Ok(buf.position() as usize)
    }

    fn wnd_unused(&self) -> u16 {
        if self.rcv_queue.len() < self.rcv_wnd as usize {
            self.rcv_wnd - self.rcv_queue.len() as u16
        } else {
            0
        }
    }

    fn _flush_ack(&mut self, segment: &mut KcpSegment) -> KcpResult<()> {
        if self.recovery.enabled {
            return self._flush_ack_compact(segment);
        }

        // flush acknowledges
        // while let Some((sn, ts)) = self.acklist.pop_front() {
        for &(sn, ts) in &self.acklist {
            if self.buf.len() + KCP_OVERHEAD as usize > self.mtu as usize {
                self.output.write_all(&self.buf)?;
                self.buf.clear();
            }
            segment.sn = sn;
            segment.ts = ts;
            segment.encode(&mut self.buf);
        }
        self.acklist.clear();

        Ok(())
    }

    /// `una` in every header already acknowledges everything before the first gap, so only the
    /// newest of those needs its own entry (for the sender's round-trip time); the segments
    /// beyond the gap are acknowledged one by one as always.
    fn _flush_ack_compact(&mut self, segment: &mut KcpSegment) -> KcpResult<()> {
        let mut newest: Option<(u32, u32)> = None;
        let mut entries = std::mem::take(&mut self.acklist);
        entries.retain(|&(sn, ts)| {
            if timediff(sn, self.rcv_nxt) >= 0 {
                return true;
            }
            if newest.is_none_or(|(_, latest)| timediff(ts, latest) >= 0) {
                newest = Some((sn, ts));
            }
            false
        });
        let mut repeat = std::mem::take(&mut self.recovery.repeat);
        repeat.retain(|&(sn, _)| timediff(sn, self.rcv_nxt) >= 0);
        if newest.is_none() && entries.is_empty() {
            // Nothing new to acknowledge: the repetition waits for company.
            self.recovery.repeat = repeat;
            return Ok(());
        }
        for (sn, ts) in newest.into_iter().chain(repeat.drain(..)).chain(entries.iter().copied()) {
            if self.buf.len() + KCP_OVERHEAD as usize > self.mtu as usize {
                self.output.write_all(&self.buf)?;
                self.buf.clear();
            }
            segment.sn = sn;
            segment.ts = ts;
            segment.encode(&mut self.buf);
        }
        self.recovery.repeat = entries;
        // Keep the allocation for the next acknowledgements.
        self.acklist = repeat;
        Ok(())
    }

    fn probe_wnd_size(&mut self) {
        // probe window size (if remote window size equals zero)
        if self.rmt_wnd == 0 {
            if self.probe_wait == 0 {
                self.probe_wait = KCP_PROBE_INIT;
                self.ts_probe = self.current.wrapping_add(self.probe_wait);
            } else {
                if timediff(self.current, self.ts_probe) >= 0 {
                    if self.probe_wait < KCP_PROBE_INIT {
                        self.probe_wait = KCP_PROBE_INIT;
                    }

                    self.probe_wait += self.probe_wait / 2;

                    if self.probe_wait > KCP_PROBE_LIMIT {
                        self.probe_wait = KCP_PROBE_LIMIT;
                    }

                    self.ts_probe = self.current.wrapping_add(self.probe_wait);
                    self.probe |= KCP_ASK_SEND;
                }
            }
        } else {
            self.ts_probe = 0;
            self.probe_wait = 0;
        }
    }

    fn _flush_probe_commands(&mut self, cmd: u8, segment: &mut KcpSegment) -> KcpResult<()> {
        segment.cmd = cmd;
        if self.buf.len() + KCP_OVERHEAD as usize > self.mtu as usize {
            self.output.write_all(&self.buf)?;
            self.buf.clear();
        }
        segment.encode(&mut self.buf);
        Ok(())
    }

    fn flush_probe_commands(&mut self, segment: &mut KcpSegment) -> KcpResult<()> {
        // flush window probing commands
        if (self.probe & KCP_ASK_SEND) != 0 {
            self._flush_probe_commands(KCP_CMD_WASK, segment)?;
        }

        // flush window probing commands
        if (self.probe & KCP_ASK_TELL) != 0 {
            self._flush_probe_commands(KCP_CMD_WINS, segment)?;
        }
        self.probe = 0;
        Ok(())
    }

    /// Flush pending ACKs
    pub fn flush_ack(&mut self) -> KcpResult<()> {
        if !self.updated {
            debug!("flush updated() must be called at least once");
            return Err(Error::NeedUpdate);
        }

        let mut segment = KcpSegment {
            conv: self.conv,
            cmd: KCP_CMD_ACK,
            wnd: self.wnd_unused(),
            una: self.rcv_nxt,
            ..Default::default()
        };

        self._flush_ack(&mut segment)?;
        if !self.buf.is_empty(){self.output.write_all(&self.buf)?;self.buf.clear();}
        Ok(())
    }

    /// Turns on loss recovery by evidence, for a sender without congestion control (`nc`).
    ///
    /// - A segment is resent when segments sent after it arrived, not when its timer ran out
    ///   while acknowledgements keep coming; the timer remains for the end of a transfer.
    /// - The send window counts the segments in flight, not the distance to the oldest missing
    ///   one, so a gap does not stop the sender while the receiver has room.
    /// - `hold` milliseconds (0 = off): how long an unfinished segment may wait for more data
    ///   while many segments are in flight.
    /// - With a `ceiling` (0 = off) the window follows the line: it starts small, grows up to the
    ///   ceiling while the round-trip time stays near its minimum, returns towards the set send
    ///   window when a long queue builds up, and shrinks to what the line delivers (a quarter of
    ///   the set window at least) when segments are lost.
    ///
    /// Call it after `set_wndsize` and `set_nodelay`.
    pub fn set_recovery(&mut self, hold: u32, ceiling: u16) {
        self.recovery = Recovery {
            enabled: true,
            hold,
            ceiling: if ceiling > 0 { ceiling.max(self.snd_wnd) } else { 0 },
            starting: true,
            whole: u8::MAX,
            floor: self.snd_wnd,
            base: [u32::MAX; 2],
            round_rtt: u32::MAX,
            ..Recovery::default()
        };
        if ceiling > 0 {
            self.snd_wnd = self.snd_wnd.min(RECOVERY_FIRST);
        }
    }

    /// Recovery only: tells KCP the time between two updates, so round trips are measured to
    /// the millisecond.
    pub fn set_clock(&mut self, now: u32) {
        if self.recovery.enabled && self.updated && timediff(now, self.current) > 0 {
            self.current = now;
        }
    }

    /// Recovery only: acknowledgements that wait to be sent.
    pub fn pending_acks(&self) -> usize {
        self.acklist.len()
    }

    /// Recovery only: whether a flush now would send data, because of what was just received.
    pub fn wants_flush(&self) -> bool {
        self.recovery.enabled
            && (self.recovery.evidence && !self.snd_buf.is_empty()
                || !self.snd_queue.is_empty() && self.room())
    }

    fn room(&self) -> bool {
        self.snd_buf.len() < usize::from(self.snd_wnd)
            && timediff(self.snd_nxt, self.snd_una.wrapping_add(u32::from(self.rmt_wnd))) < 0
    }

    /// A round of the send window is over once something sent after it began has arrived: one
    /// round trip, whatever was lost. Then the window is judged by what the round showed.
    fn end_round(&mut self) {
        let took = timediff(self.current, self.recovery.round_start);
        // When nearly everything is lost, time ends the round.
        let over = self.recovery.arrived > self.recovery.round_end || took >= 2 * self.rx_rto as i32;
        if self.recovery.ceiling == 0 || !over || took < 1 {
            return;
        }
        let recovery = &mut self.recovery;
        let (rtt, base) = (recovery.round_rtt, recovery.base[0].min(recovery.base[1]));
        if recovery.outage > 0 {
            if recovery.arrived > recovery.round_end {
                recovery.outage -= 1;
            }
            recovery.low_at = self.current;
            recovery.room_since = self.current;
            recovery.trial_at = self.current.wrapping_add(TRIAL_WAIT_MS);
        } else if recovery.draining > 0 {
            recovery.draining -= 1;
            if recovery.draining == 0 {
                self.snd_wnd = recovery.refill;
                recovery.low_at = self.current;
            }
        } else if base != u32::MAX && recovery.round_sent >= 32 {
            let best = recovery.speeds.iter().copied().fold(0.0, f64::max);
            let speed = f64::from(recovery.round_acked) / f64::from(took.max(base as i32));
            let faster = speed > 1.25 * best;
            recovery.speeds[recovery.round % RECOVERY_ROUNDS] = speed;
            recovery.round = recovery.round.wrapping_add(1);
            let loss = f64::from(recovery.round_lost) / f64::from(recovery.round_sent);
            let near = u64::from(rtt) * 4 <= u64::from(base) * 5 + 20;
            let far = u64::from(rtt) * 2 > u64::from(base) * 3 + 20;
            // The last packets of a round already met the queue its first ones made.
            let queued = u64::from(recovery.round_worst) * 2 > u64::from(base) * 3 + 20;
            // What the line holds without a queue: its best speed lately times the shortest
            // round trip.
            let line = best.max(speed) * f64::from(base.max(1));
            // A window the sender did not fill says nothing about the line, except when what is in
            // flight is too much all the same: losses, more of them with the peer's window as the
            // limit, or a queue.
            let held = !recovery.round_full
                && (recovery.round_blocked && loss > 0.1
                    || !recovery.round_blocked && loss > TRIAL_LOSS && recovery.round_peak > usize::from(recovery.floor)
                    || !near && self.snd_buf.len() > usize::from(recovery.floor));
            let flight = if loss > TRIAL_LOSS { recovery.round_peak } else { self.snd_buf.len() };
            let window = if held { f64::from(self.snd_wnd).min(flight as f64) } else { f64::from(self.snd_wnd) };
            if recovery.round_full || held {
                let lossy = loss > if recovery.round_blocked { 0.1 } else { 0.02 };
                // The line answers each doubling with more speed until it is full.
                recovery.stalled = if faster { 0 } else { recovery.stalled.saturating_add(1) };
                recovery.whole = if lossy { 0 } else { recovery.whole.saturating_add(1) };
                let least = (f64::from(recovery.floor) / 4.0).max(RECOVERY_LEAST);
                let started = recovery.starting;
                recovery.starting &= near && !queued && loss < 0.3 && recovery.stalled < if lossy { 1 } else { 2 };
                let next = if recovery.starting {
                    window * 2.0
                } else if lossy {
                    // Lost by chance or for lack of room: a third more than the line delivers
                    // keeps it busy in the first case and ends most losses in the second.
                    let enough = 1.35 * line / (1.0 - loss.min(RECOVERY_CHANCE));
                    (window * (1.0 - loss.clamp(0.1, 0.3))).max(enough)
                } else if started {
                    // The last doubling went too far.
                    window.min((2.0 * line).max(f64::from(recovery.floor)))
                } else if near && loss <= 0.01 {
                    // Back to the set window quickly, unless losses took it down; beyond it with
                    // care.
                    let quickly = window < f64::from(recovery.floor) && recovery.whole >= 20;
                    if quickly {
                        window * 1.5
                    } else {
                        // On a line with room the speed grows with the window, and a quarter more
                        // than it delivers is no limit.
                        (window * 1.125).min(1.25 * line).max(window)
                    }
                } else if !near && window > f64::from(recovery.floor) {
                    // More than the line holds only waits in its queue, and everything else
                    // on the line waits behind it.
                    (window * if far { 0.875 } else { 0.95 }).max(1.2 * line).max(f64::from(recovery.floor)).min(window)
                } else {
                    window
                };
                let next = if recovery.starting { next } else {
                    recovery.within_room(next, window, lossy, self.rmt_wnd <= recovery.floor && loss <= 0.1, took.max(base as i32), f64::from(base.max(1)), self.current)
                };
                // What a comparison found may be less than losses alone can lead to.
                let least = if recovery.room > 0.0 || recovery.trial.is_some() { RECOVERY_LEAST } else { least };
                self.snd_wnd = next.clamp(least, f64::from(recovery.ceiling)) as u16;
                if !recovery.starting && recovery.trial.is_none() && timediff(self.current, recovery.low_at) > RECOVERY_LOOK_MS {
                    recovery.draining = 2;
                    recovery.refill = self.snd_wnd;
                    self.snd_wnd = (0.75 * line).clamp(RECOVERY_LEAST, f64::from(self.snd_wnd)) as u16;
                }
            }
        }
        recovery.round_end = recovery.sent;
        recovery.round_start = self.current;
        recovery.round_rtt = u32::MAX;
        recovery.round_worst = 0;
        recovery.round_sent = 0;
        recovery.round_lost = 0;
        recovery.round_acked = 0;
        recovery.round_full = false;
        recovery.round_peak = 0;
        recovery.round_blocked = false;
    }

    /// `flush` with recovery by evidence. `hold`: an unfinished segment may wait, and so may
    /// acknowledgements that no data takes along.
    fn flush_recovering(&mut self, hold: bool) -> KcpResult<()> {
        let mut segment = KcpSegment {
            conv: self.conv,
            cmd: KCP_CMD_ACK,
            wnd: self.wnd_unused(),
            una: self.rcv_nxt,
            ..Default::default()
        };
        if !hold {
            self._flush_ack(&mut segment)?;
        }
        let before = self.recovery.sent;
        self.probe_wnd_size();
        self.flush_probe_commands(&mut segment)?;
        if self.recovery.sent == 0 {
            // The clock may start anywhere.
            self.recovery.released = self.current;
            self.recovery.heard = self.current;
            self.recovery.round_start = self.current;
        }

        if self.pacing_rate > 0 {
            let elapsed = timediff(self.current, self.pacing_time).clamp(0, 1000) as f64;
            self.pacing_time = self.current;
            let ceiling = (self.pacing_rate as f64 * 0.025).clamp((self.mss * 2) as f64, 65536.0);
            self.pacing_tokens = (self.pacing_tokens + self.pacing_rate as f64 * elapsed / 1000.0).min(ceiling);
        }

        if self.recovery.ceiling > 0
            && !self.snd_buf.is_empty()
            && self.rx_srtt > 0
            && timediff(self.current, self.recovery.heard) > (self.rx_srtt + OUTAGE_MS) as i32
        {
            // Not even a line that is too full goes silent. What is lost now is no reason to send
            // less once it is back.
            let recovery = &mut self.recovery;
            recovery.outage = OUTAGE_ROUNDS;
            let larger = recovery.trial.take().map_or(0, |trial| trial.larger as u16);
            let refill = if recovery.draining > 0 { recovery.refill } else { 0 };
            recovery.draining = 0;
            self.snd_wnd = self.snd_wnd.max(larger).max(refill);
        }

        if self.recovery.ceiling > 0
            && self.snd_buf.is_empty()
            && !self.snd_queue.is_empty()
            && timediff(self.current, self.recovery.released) > cmp::max(self.rx_rto, 1000) as i32
        {
            // After a pause the line may be another one: a grown window would leave in one burst.
            let larger = self.recovery.trial.take().map_or(0, |trial| trial.larger as u16);
            self.snd_wnd = self.snd_wnd.max(self.recovery.refill).max(larger).min(self.recovery.floor);
            self.recovery.draining = 0;
            self.recovery.refill = 0;
            self.recovery.starting = true;
            self.recovery.stalled = 0;
            self.recovery.speeds = [0.0; RECOVERY_ROUNDS];
            self.recovery.trial_wait = 0;
            self.recovery.room = 0.0;
        }

        if self.recovery.ceiling > 0 {
            // A little faster than a window for each round trip, so that pacing never is the
            // limit; twice as fast while the window doubles.
            let pace = if self.recovery.starting { 2.0 } else { 1.25 };
            let rate = pace * f64::from(self.snd_wnd) / f64::from(self.rx_srtt.max(1));
            // Enough to last until the next update when no acknowledgement comes before it.
            let burst_ms = if self.interval > 10 { f64::from(self.interval) } else { PACE_BURST_MS };
            let burst = (rate * burst_ms).max(PACE_BURST_LEAST);
            let passed = timediff(self.current, self.recovery.credit_at).clamp(0, 1000);
            self.recovery.credit_at = self.current;
            self.recovery.credit = if self.rx_srtt == 0 {
                f64::from(self.snd_wnd)
            } else {
                (self.recovery.credit + rate * f64::from(passed)).clamp(-burst, burst)
            };
        }

        let due = self.recovery.scan_at.is_some_and(|at| timediff(self.current, at) >= 0);
        if self.recovery.evidence || due {
            self.resend_lost(segment.wnd)?;
        }

        while self.room() {
            let Some(next) = self.snd_queue.front() else { break };
            if hold && self.recovery.hold > 0 && self.stream && next.data.len() < self.mss
                && self.snd_buf.len() >= RECOVERY_BUSY
            {
                // Only the last segment can be unfinished. More data is likely on its way.
                let since = *self.recovery.held_since.get_or_insert(self.current);
                if timediff(self.current, since) < self.recovery.hold as i32 {
                    break;
                }
            }
            let cost = (KCP_OVERHEAD + next.data.len()) as f64;
            if self.pacing_rate > 0 && self.pacing_tokens < cost
                || self.recovery.ceiling > 0 && self.recovery.credit < 1.0
            {
                break;
            }
            let Some(mut new_segment) = self.snd_queue.pop_front() else { break };
            self.recovery.held_since = None;
            new_segment.conv = self.conv;
            new_segment.cmd = KCP_CMD_PUSH;
            new_segment.sn = self.snd_nxt;
            self.snd_nxt = self.snd_nxt.wrapping_add(1);
            new_segment.rto = self.rx_rto;
            new_segment.resendts = self.current.wrapping_add(self.rx_rto + (self.rx_rto >> 3));
            self.first_transmissions = self.first_transmissions.saturating_add(1);
            self.transmit(&mut new_segment, segment.wnd)?;
            self.recovery.look_at(new_segment.resendts);
            if self.snd_buf.is_empty() {
                self.recovery.heard = self.current;
            }
            self.snd_buf.push_back(new_segment);
        }
        self.recovery.round_peak = self.recovery.round_peak.max(self.snd_buf.len());
        if self.snd_buf.len() >= usize::from(self.snd_wnd) {
            self.recovery.round_full = true;
        } else if !self.room() {
            self.recovery.round_blocked = true;
        }

        if hold && self.recovery.sent != before {
            self._flush_ack(&mut segment)?;
        }
        if !self.buf.is_empty() {
            self.output.write_all(&self.buf)?;
            self.buf.clear();
        }
        Ok(())
    }

    /// Resends what the acknowledgements show to be lost, and the end of a transfer nobody
    /// acknowledged in time.
    fn resend_lost(&mut self, wnd: u16) -> KcpResult<()> {
        let limit = if self.resend_burst == 0 { u32::MAX } else { self.resend_burst };
        // How much later than a missing segment another one must have left before its arrival
        // proves the loss: a repair or a late packet gets this long.
        let reorder = (self.rx_srtt / 16).clamp(3, 10) as i32;
        let overdue = self.rx_srtt.max(1) as i32 + reorder + self.interval as i32;
        let quiet = timediff(self.current, self.recovery.released) >= (self.rx_srtt / 4).max(self.interval) as i32;
        // A small receive window at the peer (older versions) is nearly used up behind the oldest
        // missing segment: losing its repair too would stop the sender, so it goes twice.
        let span = self.snd_nxt.wrapping_sub(self.snd_una);
        let urgent = (span > u32::from(self.rmt_wnd) / 4 * 3)
            .then(|| self.snd_una.wrapping_add(u32::from(self.rmt_wnd) / 4));
        let (arrived, arrived_ts) = (self.recovery.arrived, self.recovery.arrived_ts);
        self.recovery.evidence = false;
        self.recovery.scan_at = None;
        let soon = self.current.wrapping_add(self.interval);
        let mut resent = 0u32;
        let now = self.current;
        let is_lost = |segment: &KcpSegment| {
            arrived > segment.order
                && (timediff(arrived_ts, segment.ts) >= reorder
                    || arrived - segment.order >= RECOVERY_REORDER
                    || timediff(now, segment.ts) >= overdue)
        };
        let mut sent = std::mem::take(&mut self.snd_buf);
        // The window holds for repairs too: what is lost is no longer on the way, the rest is.
        // From the first segment that was sent once and that nothing has passed, none is lost.
        let ahead = |segment: &KcpSegment| segment.xmit == 1 && segment.order > arrived;
        let lost = sent.iter().take_while(|segment| !ahead(segment)).filter(|segment| is_lost(segment)).count();
        let mut allowed = usize::from(self.snd_wnd).saturating_sub(sent.len() - lost).max(1);
        let mut result = Ok(());
        for segment in sent.iter_mut() {
            let passed = arrived > segment.order;
            let lost = is_lost(segment);
            // Nothing sent later arrived: only the timer can tell, and not while other
            // acknowledgements still come in (the queue on the path may just be growing).
            let expired = !passed && timediff(self.current, segment.resendts) >= 0;
            if !lost && !expired {
                let at = if passed { segment.ts.wrapping_add(overdue as u32) } else { segment.resendts };
                self.recovery.look_at(at);
                if ahead(segment) {
                    // Those behind it left later still.
                    break;
                }
                continue;
            }
            let cost = (KCP_OVERHEAD + segment.data.len()) as f64;
            if (expired && !quiet) || (lost && allowed == 0) || resent >= limit || (self.pacing_rate > 0 && self.pacing_tokens < cost) {
                self.recovery.look_at(soon);
                continue;
            }
            resent += 1;
            allowed = allowed.saturating_sub(1);
            self.xmit = self.xmit.wrapping_add(1);
            if expired {
                segment.rto += cmp::max(segment.rto, self.rx_rto);
                segment.rto = segment.rto.min(KCP_RTO_MAX);
            } else {
                segment.rto = self.rx_rto + (self.rx_rto >> 3);
            }
            segment.resendts = self.current.wrapping_add(segment.rto);
            self.retransmissions = self.retransmissions.saturating_add(1);
            self.recovery.round_lost = self.recovery.round_lost.saturating_add(1);
            result = self.transmit(segment, wnd);
            if result.is_ok() && lost && urgent.is_some_and(|end| timediff(segment.sn, end) < 0) {
                self.retransmissions = self.retransmissions.saturating_add(1);
                result = self.transmit(segment, wnd);
            }
            self.recovery.look_at(segment.resendts);
            if result.is_err() {
                break;
            }
        }
        self.snd_buf = sent;
        result
    }

    /// Puts one data segment into the output, with a fresh time and place in the order.
    fn transmit(&mut self, segment: &mut KcpSegment, wnd: u16) -> KcpResult<()> {
        self.recovery.sent += 1;
        self.recovery.round_sent = self.recovery.round_sent.saturating_add(1);
        self.recovery.credit -= 1.0;
        segment.order = self.recovery.sent;
        segment.xmit += 1;
        segment.ts = self.current;
        segment.wnd = wnd;
        segment.una = self.rcv_nxt;
        let need = KCP_OVERHEAD as usize + segment.data.len();
        if self.pacing_rate > 0 {
            self.pacing_tokens -= need as f64;
        }
        if self.buf.len() + need > self.mtu as usize {
            self.output.write_all(&self.buf)?;
            self.buf.clear();
        }
        segment.encode(&mut self.buf);
        if segment.xmit >= self.dead_link {
            self.state = -1;
        }
        Ok(())
    }

    /// Recovery only: `flush` right after a write, when more data may follow at once.
    pub fn flush_written(&mut self) -> KcpResult<()> {
        if self.recovery.enabled && self.updated {
            return self.flush_recovering(true);
        }
        self.flush()
    }

    /// Flush pending data in buffer.
    pub fn flush(&mut self) -> KcpResult<()> {
        if !self.updated {
            debug!("flush updated() must be called at least once");
            return Err(Error::NeedUpdate);
        }
        if self.recovery.enabled {
            return self.flush_recovering(false);
        }

        let mut segment = KcpSegment {
            conv: self.conv,
            cmd: KCP_CMD_ACK,
            wnd: self.wnd_unused(),
            una: self.rcv_nxt,
            ..Default::default()
        };

        self._flush_ack(&mut segment)?;
        self.probe_wnd_size();
        self.flush_probe_commands(&mut segment)?;

        // println!("SNDBUF size {}", self.snd_buf.len());

        // calculate window size
        let mut cwnd = cmp::min(self.snd_wnd, self.rmt_wnd);
        if !self.nocwnd {
            cwnd = cmp::min(self.cwnd, cwnd);
        }

        // move data from snd_queue to snd_buf
        while timediff(self.snd_nxt, self.snd_una.wrapping_add(cwnd as u32)) < 0 {
            match self.snd_queue.pop_front() {
                Some(mut new_segment) => {
                    new_segment.conv = self.conv;
                    new_segment.cmd = KCP_CMD_PUSH;
                    new_segment.wnd = segment.wnd;
                    new_segment.ts = self.current;
                    new_segment.sn = self.snd_nxt;
                    self.snd_nxt = self.snd_nxt.wrapping_add(1);
                    new_segment.una = self.rcv_nxt;
                    new_segment.resendts = self.current;
                    new_segment.rto = self.rx_rto;
                    new_segment.fastack = 0;
                    new_segment.xmit = 0;
                    self.snd_buf.push_back(new_segment);
                }
                None => break,
            }
        }

        // calculate resent
        let resent = if self.fastresend > 0 {
            self.fastresend
        } else {
            u32::MAX
        };

        let rtomin = if !self.nodelay { self.rx_rto >> 3 } else { 0 };

        let mut lost = false;
        let mut change = 0;
        // Segments resent in this flush because their timer expired (EZTunnel: `resend_burst`).
        let mut timed_out = 0u32;

        if self.pacing_rate > 0 {
            let elapsed = timediff(self.current, self.pacing_time).clamp(0, 1000) as f64;
            self.pacing_time = self.current;
            let ceiling = (self.pacing_rate as f64 * 0.025).clamp((self.mss * 2) as f64, 65536.0);
            self.pacing_tokens = (self.pacing_tokens + self.pacing_rate as f64 * elapsed / 1000.0).min(ceiling);
        }

        for snd_segment in &mut self.snd_buf {
            let cost = (KCP_OVERHEAD + snd_segment.data.len()) as f64;
            if self.pacing_rate > 0 && self.pacing_tokens < cost {
                continue;
            }
            let mut need_send = false;

            if snd_segment.xmit == 0 {
                need_send = true;
                snd_segment.xmit += 1;
                snd_segment.rto = self.rx_rto;
                snd_segment.resendts = self.current.wrapping_add(snd_segment.rto).wrapping_add(rtomin);
            } else if timediff(self.current, snd_segment.resendts) >= 0
                && (self.resend_burst == 0 || timed_out < self.resend_burst)
            {
                timed_out += 1;
                need_send = true;
                snd_segment.xmit += 1;
                self.xmit += 1;
                if !self.nodelay {
                    snd_segment.rto += cmp::max(snd_segment.rto, self.rx_rto);
                } else {
                    let step = snd_segment.rto; // (kcp->nodelay < 2) ? ((IINT32)(segment->rto)) : kcp->rx_rto;
                    snd_segment.rto += step / 2;
                }
                snd_segment.resendts = self.current.wrapping_add(snd_segment.rto);
                lost = true;
            } else if timediff(self.current,snd_segment.resendts)>=0 {
                // The timeout burst allowance is consumed. Keep the original
                // RTO/backoff until this segment really transmits, but schedule
                // another update instead of spinning on an already-due timer.
                snd_segment.resendts = self.current.wrapping_add(self.interval);
            } else if snd_segment.fastack >= resent {
                if snd_segment.xmit <= self.fastlimit || self.fastlimit <= 0 {
                    need_send = true;
                    snd_segment.xmit += 1;
                    snd_segment.fastack = 0;
                    snd_segment.resendts = self.current.wrapping_add(snd_segment.rto);
                    change += 1;
                }
            }

            if need_send {
                if self.pacing_rate > 0 {
                    self.pacing_tokens -= cost;
                }
                if snd_segment.xmit == 1 {
                    self.first_transmissions = self.first_transmissions.saturating_add(1);
                } else {
                    self.retransmissions = self.retransmissions.saturating_add(1);
                }
                snd_segment.ts = self.current;
                snd_segment.wnd = segment.wnd;
                snd_segment.una = self.rcv_nxt;

                let need = KCP_OVERHEAD as usize + snd_segment.data.len();

                if self.buf.len() + need > self.mtu as usize {
                    self.output.write_all(&self.buf)?;
                    self.buf.clear();
                }

                snd_segment.encode(&mut self.buf);

                if snd_segment.xmit >= self.dead_link {
                    self.state = -1; // (IUINT32)-1
                }
            }
        }

        // Flush all data in buffer
        if !self.buf.is_empty() {
            self.output.write_all(&self.buf)?;
            self.buf.clear();
        }

        // update ssthresh
        if change > 0 {
            let inflight = self.snd_nxt.wrapping_sub(self.snd_una);
            self.ssthresh = inflight as u16 / 2;
            if self.ssthresh < KCP_THRESH_MIN {
                self.ssthresh = KCP_THRESH_MIN;
            }
            self.cwnd = self.ssthresh + resent as u16;
            self.incr = self.cwnd as usize * self.mss;
        }

        if lost {
            self.ssthresh = cwnd / 2;
            if self.ssthresh < KCP_THRESH_MIN {
                self.ssthresh = KCP_THRESH_MIN;
            }
            self.cwnd = 1;
            self.incr = self.mss;
        }

        if self.cwnd < 1 {
            self.cwnd = 1;
            self.incr = self.mss;
        }

        Ok(())
    }

    /// Update state every 10ms ~ 100ms.
    ///
    /// Or you can ask `check` when to call this again.
    pub fn update(&mut self, current: u32) -> KcpResult<()> {
        self.current = current;

        if !self.updated {
            self.updated = true;
            self.ts_flush = self.current;
        }

        let mut slap = timediff(self.current, self.ts_flush);

        if slap >= 10000 || slap < -10000 {
            self.ts_flush = self.current;
            slap = 0;
        }

        if slap >= 0 {
            self.ts_flush = self.ts_flush.wrapping_add(self.interval);
            if timediff(self.current, self.ts_flush) >= 0 {
                self.ts_flush = self.current.wrapping_add(self.interval);
            }
            self.flush()?;
        }

        Ok(())
    }

    /// Determine when you should call `update`.
    /// Return when you should invoke `update` in millisec, if there is no `input`/`send` calling.
    /// You can call `update` in that time without calling it repeatly.
    pub fn check(&self, current: u32) -> u32 {
        if !self.updated {
            return 0;
        }

        let mut ts_flush = self.ts_flush;
        let mut tm_packet = u32::MAX;

        if timediff(current, ts_flush) >= 10000 || timediff(current, ts_flush) < -10000 {
            ts_flush = current;
        }

        if timediff(current, ts_flush) >= 0 {
            return 0;
        }

        let tm_flush = timediff(ts_flush, current) as u32;
        if self.recovery.enabled {
            // Lost segments and held data go out with the next flush; acknowledgements cause
            // their own.
            return tm_flush.min(self.interval);
        }
        for seg in &self.snd_buf {
            let diff = timediff(seg.resendts, current);
            if diff <= 0 {
                if timediff(self.current,seg.resendts)<0{
                    // A timer became due between scheduled flushes; update()
                    // does not flush again until ts_flush. Return that deadline.
                    tm_packet=tm_packet.min(tm_flush);continue;
                }
                // A due retransmission can still be rate-limited. Do not spin
                // the update worker at zero delay waiting for pacing tokens.
                let cost = (KCP_OVERHEAD + seg.data.len()) as f64;
                if self.pacing_rate > 0 && self.pacing_tokens < cost {
                    return (((cost - self.pacing_tokens) * 1000.0 / self.pacing_rate as f64).ceil() as u32).clamp(1, self.interval.max(1));
                }
                return 0;
            }
            if (diff as u32) < tm_packet {
                tm_packet = diff as u32;
            }
        }

        let mut minimal = cmp::min(tm_packet, tm_flush);
        if minimal >= self.interval {
            minimal = self.interval;
        }

        minimal
    }

    /// Change MTU size, default is 1400
    ///
    /// MTU = Maximum Transmission Unit
    pub fn set_mtu(&mut self, mtu: usize) -> KcpResult<()> {
        if mtu < 50 || mtu < KCP_OVERHEAD {
            debug!("set_mtu mtu={} invalid", mtu);
            return Err(Error::InvalidMtu(mtu));
        }

        self.mtu = mtu;
        self.mss = self.mtu - KCP_OVERHEAD;

        let target_size = ((mtu + KCP_OVERHEAD) * 3) as usize;
        if target_size > self.buf.capacity() {
            self.buf.reserve(target_size - self.buf.capacity());
        }

        Ok(())
    }

    /// Get MTU
    #[inline]
    pub fn mtu(&self) -> usize {
        self.mtu
    }

    /// Set check interval
    pub fn set_interval(&mut self, mut interval: u32) {
        if interval > 5000 {
            interval = 5000;
        } else if interval < 10 {
            interval = 10;
        }
        self.interval = interval;
    }

    /// Set nodelay
    ///
    /// fastest config: nodelay(true, 20, 2, true)
    ///
    /// `nodelay`: default is disable (false)
    /// `interval`: internal update timer interval in millisec, default is 100ms
    /// `resend`: 0:disable fast resend(default), 1:enable fast resend
    /// `nc`: `false`: normal congestion control(default), `true`: disable congestion control
    pub fn set_nodelay(&mut self, nodelay: bool, interval: i32, resend: i32, nc: bool) {
        if nodelay {
            self.nodelay = true;
            self.rx_minrto = KCP_RTO_NDL;
        } else {
            self.nodelay = false;
            self.rx_minrto = KCP_RTO_MIN;
        }

        match interval {
            interval if interval < 10 => self.interval = 10,
            interval if interval > 5000 => self.interval = 5000,
            _ => self.interval = interval as u32,
        }

        if resend >= 0 {
            self.fastresend = resend as u32;
        }

        self.nocwnd = nc;
    }

    /// Set `wndsize`
    /// set maximum window size: `sndwnd=32`, `rcvwnd=32` by default
    pub fn set_wndsize(&mut self, sndwnd: u16, rcvwnd: u16) {
        if sndwnd > 0 {
            self.snd_wnd = sndwnd as u16;
        }

        if rcvwnd > 0 {
            self.rcv_wnd = cmp::max(rcvwnd, KCP_WND_RCV) as u16;
        }
    }

    /// `snd_wnd` Send window
    #[inline]
    pub fn snd_wnd(&self) -> u16 {
        self.snd_wnd
    }

    /// `rcv_wnd` Receive window
    #[inline]
    pub fn rcv_wnd(&self) -> u16 {
        self.rcv_wnd
    }

    /// Get `waitsnd`, how many packet is waiting to be sent
    #[inline]
    pub fn wait_snd(&self) -> usize {
        self.snd_buf.len() + self.snd_queue.len()
    }
    pub fn queued_unsent(&self)->usize{
        self.snd_queue.len()+self.snd_buf.iter().filter(|segment|segment.xmit==0).count()
    }

    /// Get `rmt_wnd`, remote window size
    #[inline]
    pub fn rmt_wnd(&self) -> u16 {
        self.rmt_wnd
    }

    /// Smoothed round-trip time in milliseconds (0 before the first sample).
    #[inline]
    pub fn srtt(&self) -> u32 {
        self.rx_srtt
    }

    /// First transmissions, retransmissions and payload bytes acknowledged once.
    pub fn traffic_stats(&self) -> (u64, u64, u64) {
        (self.first_transmissions, self.retransmissions, self.acknowledged_bytes)
    }

    /// Controller floor; raising it also raises an already-computed lower RTO.
    pub fn set_controller_min_rto(&mut self, milliseconds: u32) {
        self.rx_minrto = milliseconds.clamp(30, 60_000);
        self.rx_rto = self.rx_rto.max(self.rx_minrto);
    }

    /// Pace actual PUSH output, including retransmissions, without delaying ACKs.
    pub fn set_pacing_rate(&mut self, bytes_per_second: u64) {
        if self.pacing_rate == 0 && bytes_per_second > 0 {
            self.pacing_time = self.current;
            self.pacing_tokens = (self.mss * 2 + KCP_OVERHEAD * 2) as f64;
        }
        self.pacing_rate = bytes_per_second;
    }

    /// Set `rx_minrto`
    #[inline]
    pub fn set_rx_minrto(&mut self, rto: u32) {
        self.rx_minrto = rto;
    }

    /// Set the most segments one flush resends because their retransmission timer expired
    /// (0 = no limit, the upstream behaviour). The rest keep their expired timer and go out in the
    /// next flushes, oldest first.
    #[inline]
    pub fn set_resend_burst(&mut self, segments: u32) {
        self.resend_burst = segments;
    }

    /// Set `fastresend`
    #[inline]
    pub fn set_fast_resend(&mut self, fr: u32) {
        self.fastresend = fr;
    }

    /// KCP header size
    #[inline]
    pub fn header_len() -> usize {
        KCP_OVERHEAD as usize
    }

    /// Enabled stream or not
    #[inline]
    pub fn is_stream(&self) -> bool {
        self.stream
    }

    /// Maximum Segment Size
    #[inline]
    pub fn mss(&self) -> usize {
        self.mss
    }

    /// Set maximum resend times
    #[inline]
    pub fn set_maximum_resend_times(&mut self, dead_link: u32) {
        self.dead_link = dead_link;
    }

    /// Check if KCP connection is dead (resend times excceeded)
    #[inline]
    pub fn is_dead_link(&self) -> bool {
        self.state != 0
    }
}
