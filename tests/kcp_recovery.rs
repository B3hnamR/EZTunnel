//! The vendored KCP core with loss recovery by evidence (`Kcp::set_recovery`), over a simulated
//! link with a delay, a speed, a queue and losses, in virtual time.
use kcp::Kcp;
use std::{
    cell::RefCell,
    collections::VecDeque,
    io::{self, Write},
    rc::Rc,
};

#[derive(Clone, Default)]
struct Wire(Rc<RefCell<Vec<Vec<u8>>>>);
impl Write for Wire {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.borrow_mut().push(buf.to_vec());
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// One direction of the link.
struct Way {
    /// Packets on their way: when each arrives, and its bytes.
    flight: VecDeque<(f64, Vec<u8>)>,
    /// When the link is free for the next packet.
    free: f64,
    bytes_per_ms: f64,
    delay: f64,
    queue_ms: f64,
    loss: f64,
    random: u64,
    dropped: usize,
    trouble: Trouble,
    /// A burst of losses is going on.
    bad: bool,
}
/// What else is wrong with a link.
#[derive(Clone, Copy, Default)]
struct Trouble {
    /// Nothing arrives for this many milliseconds, every so many milliseconds.
    outage: f64,
    every: f64,
    /// Losses in bursts: how often one starts, and how often it ends, per packet.
    burst: f64,
    burst_end: f64,
}
impl Way {
    fn new(bytes_per_ms: f64, delay: f64, queue_ms: f64, loss: f64, seed: u64) -> Self {
        Self { flight: VecDeque::new(), free: 0.0, bytes_per_ms, delay, queue_ms, loss, random: seed, dropped: 0, trouble: Trouble::default(), bad: false }
    }
    fn chance(&mut self) -> f64 {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        (self.random >> 11) as f64 / ((1u64 << 53) as f64)
    }
    fn send(&mut self, now: f64, packet: Vec<u8>) {
        let start = self.free.max(now);
        let trouble = self.trouble;
        if trouble.burst > 0.0 {
            self.bad = self.chance() < if self.bad { 1.0 - trouble.burst_end } else { trouble.burst };
        }
        let away = trouble.outage > 0.0 && now > trouble.every / 2.0 && (now - trouble.every / 2.0) % trouble.every < trouble.outage;
        if start - now > self.queue_ms || self.chance() < self.loss || self.bad || away {
            self.dropped += 1;
            return;
        }
        self.free = start + (packet.len() + 36) as f64 / self.bytes_per_ms;
        self.flight.push_back((self.free + self.delay, packet));
    }
    fn arrived(&mut self, now: f64) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while self.flight.front().is_some_and(|(at, _)| *at <= now) {
            out.push(self.flight.pop_front().unwrap().1);
        }
        out
    }
}

struct Link {
    mbit: f64,
    delay: f64,
    queue_ms: f64,
    loss: f64,
}
#[derive(Clone, Copy)]
struct Rules {
    sender: bool,
    receiver: bool,
    ceiling: u16,
}
struct Outcome {
    /// Payload delivered per second, as Mbit/s.
    mbit: f64,
    /// Data segments sent again, as a share of those sent once.
    repeated: f64,
    /// Data segments repeated although nothing of that kind was dropped.
    acks_per_data: f64,
    window: u16,
    /// Milliseconds of packets in the queue at the end.
    waiting: f64,
}

/// A bulk transfer for `seconds`. The clock starts just before it wraps, to test that too.
fn transfer(link: &Link, rules: Rules, seconds: u32) -> Outcome {
    troubled(link, Trouble::default(), rules, seconds)
}

fn troubled(link: &Link, trouble: Trouble, rules: Rules, seconds: u32) -> Outcome {
    let start = u32::MAX - 700;
    let (wire_a, wire_b) = (Wire::default(), Wire::default());
    let make = |wire: &Wire, recover: bool, receive: u16| {
        let mut kcp = Kcp::new_stream(7, wire.clone());
        kcp.set_mtu(1342).unwrap();
        kcp.set_nodelay(false, 10, 2, true);
        kcp.set_wndsize(1024, receive);
        kcp.set_resend_burst(128);
        if recover {
            kcp.set_recovery(3, rules.ceiling);
        }
        kcp.update(start).unwrap();
        kcp
    };
    let mut a = make(&wire_a, rules.sender, 1024);
    let mut b = make(&wire_b, rules.receiver, if rules.receiver { 4096 } else { 1024 });
    let mut to_b = Way::new(link.mbit * 125.0, link.delay, link.queue_ms, link.loss, 0x9e37_79b9_7f4a_7c15);
    let mut to_a = Way::new(link.mbit * 125.0, link.delay, link.queue_ms, link.loss, 0x1234_5678_9abc_def1);
    (to_b.trouble, to_a.trouble) = (trouble, trouble);
    let (mut written, mut read, mut acks) = (0u64, 0u64, 0u64);
    let mut buffer = vec![0u8; 1 << 16];
    for tick in 0..seconds * 1000 {
        let (now, clock) = (f64::from(tick), start.wrapping_add(tick));
        for packet in to_a.arrived(now) {
            a.set_clock(clock);
            a.input(&packet).unwrap();
            if a.wants_flush() {
                a.flush_written().unwrap();
            }
        }
        while a.wait_snd() < usize::from(a.snd_wnd()) && a.wait_snd() < usize::from(a.rmt_wnd()) {
            // Records of the tunnel's size, with the position as content.
            let record: Vec<u8> = (0..16_400u64).map(|i| ((written + i) % 251) as u8).collect();
            assert_eq!(a.send(&record).unwrap(), record.len());
            written += record.len() as u64;
            a.set_clock(clock);
            a.flush_written().unwrap();
        }
        let packets = to_b.arrived(now);
        let some = !packets.is_empty();
        for packet in packets {
            b.set_clock(clock);
            b.input(&packet).unwrap();
            if !rules.receiver {
                b.flush_ack().unwrap();
            }
        }
        if some && rules.receiver {
            b.flush_ack().unwrap();
        }
        while let Ok(size) = b.recv(&mut buffer) {
            for (i, byte) in buffer[..size].iter().enumerate() {
                assert_eq!(*byte, ((read + i as u64) % 251) as u8, "the data arrives whole and in order");
            }
            read += size as u64;
        }
        if std::env::var_os("TRACE").is_some() && tick % if tick < 1000 { 40 } else { 400 } == 0 {
            let (first, again, _) = a.traffic_stats();
            println!("{tick} ms: window {} in flight {} sent {first} again {again} dropped {} read {} queue {:.0} ms", a.snd_wnd(), a.wait_snd(), to_b.dropped, read / 1318, (to_b.free - now).max(0.0));
        }
        a.update(clock).unwrap();
        b.update(clock).unwrap();
        for packet in wire_a.0.borrow_mut().drain(..) {
            to_b.send(now, packet);
        }
        for packet in wire_b.0.borrow_mut().drain(..) {
            acks += 1;
            to_a.send(now, packet);
        }
    }
    let (first, repeated, _) = a.traffic_stats();
    Outcome {
        mbit: read as f64 * 8.0 / 1e6 / f64::from(seconds),
        repeated: repeated as f64 / first as f64,
        acks_per_data: acks as f64 / (first + repeated) as f64,
        window: a.snd_wnd(),
        waiting: (to_b.free - f64::from(seconds * 1000)).max(0.0),
    }
}

const NEW: Rules = Rules { sender: true, receiver: true, ceiling: 4096 };
const OLD: Rules = Rules { sender: false, receiver: false, ceiling: 0 };

#[test]
fn nothing_is_resent_on_a_clean_line() {
    for (mbit, delay, queue_ms) in [(200.0, 20.0, 400.0), (50.0, 45.0, 500.0), (500.0, 40.0, 100.0)] {
        let result = transfer(&Link { mbit, delay, queue_ms, loss: 0.0 }, NEW, 6);
        assert!(result.repeated < 0.001, "{mbit} Mbit/s: {}", result.repeated);
        assert!(result.mbit > 0.75 * mbit, "{mbit} Mbit/s: {}", result.mbit);
        assert!(result.acks_per_data < 0.6, "{}", result.acks_per_data);
    }
}

#[test]
fn a_lost_packet_is_resent_about_once_and_does_not_stop_the_sender() {
    for loss in [0.01, 0.05, 0.15] {
        let link = Link { mbit: 200.0, delay: 20.0, queue_ms: 400.0, loss };
        let (new, old) = (transfer(&link, NEW, 6), transfer(&link, OLD, 6));
        println!("loss {loss}: new {:.0} Mbit/s, {:.3} again; old {:.0} Mbit/s, {:.3} again", new.mbit, new.repeated, old.mbit, old.repeated);
        assert!(new.repeated < 1.35 * loss / (1.0 - loss) + 0.002, "loss {loss}: {}", new.repeated);
        assert!(new.mbit > 0.8 * 200.0 * (1.0 - loss), "loss {loss}: {}", new.mbit);
        assert!(new.mbit > old.mbit, "loss {loss}: {} against {}", new.mbit, old.mbit);
    }
}

#[test]
fn every_mix_of_versions_works() {
    for loss in [0.0, 0.02] {
        let link = Link { mbit: 100.0, delay: 40.0, queue_ms: 300.0, loss };
        let old = transfer(&link, OLD, 6);
        for (sender, receiver) in [(true, false), (false, true)] {
            let mixed = transfer(&link, Rules { sender, receiver, ceiling: 4096 }, 6);
            println!("loss {loss} sender {sender} receiver {receiver}: {:.0} Mbit/s, {:.3} again (both old: {:.0}, {:.3})", mixed.mbit, mixed.repeated, old.mbit, old.repeated);
            assert!(mixed.mbit > 0.9 * old.mbit, "{} against {}", mixed.mbit, old.mbit);
            // A repair may go twice while the old end's small window holds the sender up.
            assert!(mixed.repeated <= old.repeated + 0.01);
        }
    }
}

#[test]
fn the_window_grows_on_a_fast_line_and_not_into_a_queue() {
    let fast = transfer(&Link { mbit: 400.0, delay: 45.0, queue_ms: 200.0, loss: 0.0 }, NEW, 8);
    assert!(fast.window > 2048, "{}", fast.window);
    let fixed = transfer(&Link { mbit: 400.0, delay: 45.0, queue_ms: 200.0, loss: 0.0 }, Rules { ceiling: 0, ..NEW }, 8);
    assert!(fast.mbit > 1.5 * fixed.mbit, "{} against {}", fast.mbit, fixed.mbit);
    let slow = transfer(&Link { mbit: 20.0, delay: 45.0, queue_ms: 2000.0, loss: 0.0 }, NEW, 8);
    println!("fast: {:.0} Mbit/s, window {}; slow: {:.0} Mbit/s, window {}", fast.mbit, fast.window, slow.mbit, slow.window);
    assert!(slow.window <= 1024, "a queue ends the growth: {}", slow.window);
    assert!(slow.mbit > 17.0, "{}", slow.mbit);
}

/// Losses by chance must not be taken for a full line, however many.
#[test]
fn heavy_random_loss_does_not_starve_the_window() {
    for loss in [0.08, 0.2, 0.3] {
        let result = transfer(&Link { mbit: 100.0, delay: 45.0, queue_ms: 300.0, loss }, NEW, 10);
        println!("random loss {loss}: {:.0} Mbit/s, {:.3} again, window {}", result.mbit, result.repeated, result.window);
        assert!(result.mbit > 0.7 * 100.0 * (1.0 - loss), "loss {loss}: {}", result.mbit);
    }
}

/// Growth beyond the set window must not fill the queue: everything else would wait behind it.
#[test]
fn a_grown_window_keeps_the_queue_short() {
    let result = transfer(&Link { mbit: 200.0, delay: 45.0, queue_ms: 1000.0, loss: 0.0 }, NEW, 60);
    println!("long queue: {:.0} Mbit/s, window {}, {:.0} ms in the queue", result.mbit, result.window, result.waiting);
    assert!(result.mbit > 170.0, "{}", result.mbit);
    assert!(result.waiting < 35.0, "{}", result.waiting);
}

#[test]
fn a_full_queue_that_drops_does_not_collapse_the_transfer() {
    let result = transfer(&Link { mbit: 50.0, delay: 20.0, queue_ms: 20.0, loss: 0.0 }, NEW, 8);
    println!("short queue: {:.0} Mbit/s, {:.3} again, window {}", result.mbit, result.repeated, result.window);
    assert!(result.mbit > 40.0, "{}", result.mbit);
    assert!(result.repeated < 0.15, "{}", result.repeated);
}

/// A line that drops what is above its speed and has no queue to show it: sending more than fits
/// brings nothing but losses.
#[test]
fn losses_for_lack_of_room_shrink_the_window() {
    for (mbit, delay) in [(300.0, 40.0), (60.0, 40.0), (200.0, 15.0)] {
        let result = transfer(&Link { mbit, delay, queue_ms: 10.0, loss: 0.0 }, NEW, 30);
        println!("no queue, {mbit} Mbit/s: {:.0} Mbit/s, {:.3} again, window {}", result.mbit, result.repeated, result.window);
        assert!(result.mbit > 0.6 * mbit, "{}", result.mbit);
        assert!(result.repeated < 0.1, "{}", result.repeated);
    }
}

/// The same on a line that holds far less than a quarter of the set window, with either version at
/// the other end.
#[test]
fn a_slow_line_with_a_short_queue_is_not_overfilled() {
    for receiver in [true, false] {
        let result = transfer(&Link { mbit: 20.0, delay: 20.0, queue_ms: 20.0, loss: 0.0 }, Rules { receiver, ..NEW }, 20);
        println!("slow line, new receiver {receiver}: {:.0} Mbit/s, {:.3} again, window {}", result.mbit, result.repeated, result.window);
        assert!(result.mbit > 13.0, "{}", result.mbit);
        assert!(result.repeated < 0.35, "{}", result.repeated);
    }
}

/// The end of a transfer: nothing sent later can prove the loss, so the timer has to.
#[test]
fn the_last_packets_and_the_first_are_resent_by_the_timer() {
    let wire = Wire::default();
    let mut kcp = Kcp::new_stream(7, wire.clone());
    kcp.set_nodelay(false, 10, 2, true);
    kcp.set_wndsize(1024, 1024);
    kcp.set_recovery(3, 0);
    // A clock in its upper half.
    let start = 0xc000_0000u32;
    kcp.update(start).unwrap();
    kcp.send(b"hello").unwrap();
    kcp.flush_written().unwrap();
    assert_eq!(wire.0.borrow().len(), 1);
    let mut times = Vec::new();
    for now in (10..3000).step_by(10) {
        kcp.update(start + now).unwrap();
        if wire.0.borrow().len() > times.len() + 1 {
            times.push(now);
        }
    }
    assert!((200..400).contains(&times[0]), "{times:?}");
    assert!((2..6).contains(&times.len()), "it backs off: {times:?}");
}

#[test]
fn an_unfinished_segment_waits_only_while_much_is_in_flight() {
    let wire = Wire::default();
    let mut kcp = Kcp::new_stream(7, wire.clone());
    kcp.set_mtu(1000).unwrap();
    kcp.set_nodelay(false, 10, 2, true);
    kcp.set_wndsize(1024, 1024);
    kcp.set_recovery(3, 0);
    kcp.update(1000).unwrap();
    kcp.send(&[1; 10]).unwrap();
    kcp.flush_written().unwrap();
    assert_eq!(wire.0.borrow().len(), 1, "a lone small write leaves at once");
    kcp.send(&vec![2; 976 * 60 + 5]).unwrap();
    kcp.flush_written().unwrap();
    assert_eq!(wire.0.borrow().len(), 61, "the five bytes wait");
    kcp.send(&[3; 971]).unwrap();
    kcp.flush_written().unwrap();
    assert_eq!(wire.0.borrow().len(), 62, "and leave in a full packet");
    kcp.send(&[4; 7]).unwrap();
    kcp.flush_written().unwrap();
    assert_eq!(wire.0.borrow().len(), 62);
    kcp.set_clock(1003);
    kcp.flush_written().unwrap();
    assert_eq!(wire.0.borrow().len(), 63, "three milliseconds at most");
}

#[test]
fn a_grown_window_does_not_leave_in_one_burst_after_a_pause() {
    let wire = Wire::default();
    let mut kcp = Kcp::new_stream(7, wire.clone());
    kcp.set_mtu(1000).unwrap();
    kcp.set_nodelay(false, 10, 2, true);
    kcp.set_wndsize(1024, 1024);
    kcp.set_recovery(0, 4096);
    assert_eq!(kcp.snd_wnd(), 256, "it starts small");
    kcp.update(1000).unwrap();
    let fill = |kcp: &mut Kcp<Wire>| (0..50).for_each(|_| assert!(kcp.send(&vec![1; 976 * 100]).is_ok()));
    // A peer that answers everything after 40 ms and has room.
    let mut now = 1000;
    let answer = |kcp: &mut Kcp<Wire>| {
        let packets: Vec<Vec<u8>> = wire.0.borrow_mut().drain(..).collect();
        for packet in packets.iter().filter(|packet| packet[4] == 81) {
            let mut ack = packet[..24].to_vec();
            ack[4] = 82;
            ack[6..8].copy_from_slice(&8192u16.to_le_bytes());
            let next = u32::from_le_bytes(packet[12..16].try_into().unwrap()) + 1;
            ack[16..20].copy_from_slice(&next.to_le_bytes());
            ack[20..24].copy_from_slice(&0u32.to_le_bytes());
            kcp.input(&ack).unwrap();
        }
        packets.len()
    };
    for _ in 0..12 {
        fill(&mut kcp);
        for _ in 0..8 {
            kcp.flush_written().unwrap();
            now += 5;
            kcp.set_clock(now);
        }
        answer(&mut kcp);
    }
    assert!(kcp.snd_wnd() > 2048, "{}", kcp.snd_wnd());
    while kcp.wait_snd() > 0 {
        kcp.flush_written().unwrap();
        now += 40;
        kcp.set_clock(now);
        answer(&mut kcp);
    }
    kcp.set_clock(now + 5000);
    fill(&mut kcp);
    kcp.flush_written().unwrap();
    assert!(answer(&mut kcp) <= 1024);
}

/// What the lines of real users do, against the old rules.
#[test]
fn lines_with_every_kind_of_trouble() {
    let none = Trouble::default();
    let outage = Trouble { outage: 2000.0, every: 8000.0, ..none };
    let bursts = Trouble { burst: 0.01, burst_end: 0.25, ..none };
    for (name, link, trouble, least) in [
        ("50 Mbit/s", Link { mbit: 50.0, delay: 40.0, queue_ms: 100.0, loss: 0.0 }, none, 0.8),
        ("50 Mbit/s, short queue", Link { mbit: 50.0, delay: 40.0, queue_ms: 30.0, loss: 0.0 }, none, 0.7),
        ("50 Mbit/s, 2%", Link { mbit: 50.0, delay: 40.0, queue_ms: 100.0, loss: 0.02 }, none, 0.75),
        ("50 Mbit/s, bursts", Link { mbit: 50.0, delay: 40.0, queue_ms: 100.0, loss: 0.0 }, bursts, 0.65),
        ("50 Mbit/s, outages", Link { mbit: 50.0, delay: 40.0, queue_ms: 100.0, loss: 0.0 }, outage, 0.5),
        ("200 Mbit/s, outages", Link { mbit: 200.0, delay: 40.0, queue_ms: 60.0, loss: 0.0 }, outage, 0.4),
        ("15 Mbit/s, 3%", Link { mbit: 15.0, delay: 70.0, queue_ms: 180.0, loss: 0.03 }, none, 0.7),
    ] {
        for seconds in [10, 25] {
            let (new, old) = (troubled(&link, trouble, NEW, seconds), troubled(&link, trouble, OLD, seconds));
            println!("{name}, {seconds} s: new {:.0} Mbit/s, {:.3} again; old {:.0} Mbit/s, {:.3} again", new.mbit, new.repeated, old.mbit, old.repeated);
            if std::env::var_os("LOOK").is_none() {
                assert!(new.mbit > least * link.mbit, "{name}, {seconds} s: {}", new.mbit);
            }
        }
    }
}
