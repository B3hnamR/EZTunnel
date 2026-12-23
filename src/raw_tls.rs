//! A TLS connection as a watcher sees it, around the raw TCP packets of FEC-RAW (`raw.tls_hello`).
//!
//! Raw TCP packets belong to no connection: a filter that reads the first packets of a flow finds
//! no opening and no name. Here each session starts as a visit to a website does: the TCP opening,
//! a browser's ClientHello with the chosen site name, a server's answer of the usual size. Every
//! packet of the tunnel is then one encrypted TLS record, and the TCP numbers count what was sent.
//!
//! Nothing here is a TLS connection: the records are sealed with a key derived from the tunnel key,
//! one for each direction, so no marker of the tunnel shows and a packet from anyone else is
//! dropped. The tunnel's own encryption inside is unchanged, and lost packets stay lost for the
//! layer above, which repairs them.
use crate::raw_packet::{PacketOptions, tcp_segment};
use anyhow::{Context, Result, ensure};
use ring::{aead, hkdf, hmac};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const RECORD: usize = 5;
const NONCE: usize = 8;
const TAG: usize = 16;
/// Bytes added to every packet, after the TCP header.
pub const OVERHEAD: usize = RECORD + NONCE + TAG;
/// TCP header with timestamps, and the one that opens a connection.
pub const TCP_HEADER: usize = 32;
/// What one segment carries at most: a 1500-byte network, as nearly every connection announces.
/// On an interface with a smaller MTU, at either end, it is less.
const SEGMENT: usize = 1448;
/// The smallest segment size taken from the other side's announcement.
const LEAST: usize = 524;
/// The timestamps every segment but the opening ones carries; an announced size counts them.
const TIMES: usize = 12;
const HANDSHAKE: u8 = 22;
const SWITCH: [u8; 6] = [20, 3, 3, 0, 1, 1];
const DATA: u8 = 23;
const FIN: u8 = 1;
const SYN: u8 = 2;
const RST: u8 = 4;
const PSH: u8 = 8;
const ACK: u8 = 16;
/// How long an unanswered step of the opening waits, and how long all of it may take.
pub const STEP: Duration = Duration::from_millis(500);
pub const OPENING: Duration = Duration::from_secs(5);
/// Unanswered tries of one step after which the dialing side begins another connection.
const TRIES: u32 = 3;
/// The ports the dialing side takes one of for each connection, as Linux does. A filter on the way
/// can hold an earlier connection, or a verdict about it, against the next one between two ports.
const PORTS: std::ops::Range<u16> = 32_768..61_000;
/// Openings the listening side follows at once.
const WAITING: usize = 8;
/// Hellos the listening side remembers, so that a copied one opens nothing.
const REMEMBERED: usize = 256;
/// A server answers one hello about this often, whoever repeats it.
const ANSWER_EVERY: Duration = Duration::from_millis(150);

#[derive(Clone)]
pub struct Key(Zeroizing<[u8; 32]>);
impl Key {
    pub(crate) fn new(bytes: Zeroizing<[u8; 32]>) -> Self {
        Self(bytes)
    }
}
impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RawTlsKey(REDACTED)")
    }
}

struct Length(usize);
impl hkdf::KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

fn random<const N: usize>() -> [u8; N] {
    use ring::rand::SecureRandom;
    let mut bytes = [0; N];
    ring::rand::SystemRandom::new().fill(&mut bytes).expect("system randomness");
    bytes
}

/// How far the opening has come. The server's side has no steps of its own: it answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Syn,
    Hello,
    Open,
}

/// What a received frame was.
#[derive(Debug)]
pub enum Received {
    /// The tunnel's packets: several when the segments that carried them were joined on arrival.
    Packets(Vec<Vec<u8>>),
    /// Part of the opening: frames to send back now.
    Answer(Vec<Vec<u8>>),
    Nothing,
}

/// One TCP connection, as a watcher counts it.
#[derive(Debug, Clone, Default)]
struct Flow {
    /// The dialing side's port; 0 while the listening side knows none.
    port: u16,
    /// The next number to send, and the next one expected.
    send_next: u32,
    receive_next: u32,
    /// Something was heard, so `receive_next` means something.
    synced: bool,
    /// The other side's last timestamp, sent back as TCP does.
    echo: u32,
    /// What this side puts into one segment.
    most: usize,
    /// The listening side: the number its answer to the SYN had.
    start: u32,
    /// The listening side: the hello it answered, by its number, with the answer and its number.
    flight: Option<(u32, u32, Vec<u8>)>,
}

pub struct Stream {
    server: bool,
    seal: aead::LessSafeKey,
    open: aead::LessSafeKey,
    mark: hmac::Key,
    /// The dialing side's hello, as a browser makes it.
    hello: Vec<u8>,
    step: Step,
    /// How often this step was tried.
    tries: u32,
    /// The dialing side takes another port for each connection.
    floating: bool,
    /// The connection in use, or the one the dialing side opens.
    flow: Flow,
    /// The listening side: connections that are being opened, the newest first. Anyone can send a SYN,
    /// so one takes the place of the connection in use only when a sealed packet arrives in it.
    waiting: Vec<Flow>,
    /// The random values of hellos answered before.
    seen: std::collections::VecDeque<[u8; 32]>,
    began: Instant,
    clock: u32,
    /// Counted from a random start, so a nonce is never used twice under one key.
    nonce: u64,
    ip_id: u16,
    answered: Option<Instant>,
    /// What this side announces as its largest segment.
    mss: u16,
}

impl Stream {
    /// `hello`: the ClientHello record of the dialing side; the listening side has none. `mtu`: of
    /// this server's interface, which refuses a longer packet. `port`: the dialing side's, when it is
    /// fixed; otherwise every connection has another one.
    pub fn new(key: &Key, server: bool, hello: Vec<u8>, mtu: usize, port: Option<u16>) -> Result<Self> {
        let mss = mtu.saturating_sub(40).clamp(LEAST + TIMES, SEGMENT + TIMES);
        let secret = hkdf::Salt::new(hkdf::HKDF_SHA256, b"eztunnel/raw-tls/v1").extract(&*key.0);
        let derive = |purpose: &[u8]| -> Result<Zeroizing<[u8; 32]>> {
            let mut out = Zeroizing::new([0; 32]);
            secret
                .expand(&[purpose], Length(32))
                .and_then(|okm| okm.fill(&mut *out))
                .map_err(|_| anyhow::anyhow!("derive the raw TLS keys"))?;
            Ok(out)
        };
        let cipher = |purpose: &[u8]| -> Result<aead::LessSafeKey> {
            let key = aead::UnboundKey::new(&aead::AES_256_GCM, &*derive(purpose)?).map_err(|_| anyhow::anyhow!("raw TLS key"))?;
            Ok(aead::LessSafeKey::new(key))
        };
        let (up, down) = (cipher(b"to server")?, cipher(b"to client")?);
        let (seal, open) = if server { (down, up) } else { (up, down) };
        let mark = hmac::Key::new(hmac::HMAC_SHA256, &*derive(b"hello")?);
        ensure!(server || hello_random(&hello).is_some(), "a ClientHello is needed");
        let numbers: [u8; 18] = random();
        let word = |at: usize| u32::from_be_bytes(numbers[at..at + 4].try_into().expect("four bytes"));
        let mut stream = Self {
            server,
            seal,
            open,
            mark,
            hello,
            step: if server { Step::Open } else { Step::Syn },
            tries: 0,
            floating: port.is_none(),
            flow: Flow { port: port.filter(|_| !server).unwrap_or(0), send_next: word(0), most: mss - TIMES, ..Flow::default() },
            waiting: Vec::new(),
            seen: Default::default(),
            began: Instant::now(),
            clock: word(4),
            nonce: u64::from_be_bytes(numbers[8..16].try_into().expect("eight bytes")),
            ip_id: u16::from_be_bytes([numbers[16], numbers[17]]),
            answered: None,
            mss: mss as u16,
        };
        if !server {
            stream.begin();
        }
        Ok(stream)
    }

    /// The dialing side: a connection nothing on the way has seen, with a hello of its own.
    fn begin(&mut self) {
        let port = if self.floating { PORTS.start + u16::from_be_bytes(random()) % (PORTS.end - PORTS.start) } else { self.flow.port };
        self.flow = Flow { port, send_next: u32::from_be_bytes(random()), most: usize::from(self.mss) - TIMES, ..Flow::default() };
        self.hello[RANDOM_AT..RANDOM_AT + 32].copy_from_slice(&tagged(&self.mark));
        (self.step, self.tries) = (Step::Syn, 0);
    }

    pub fn is_open(&self) -> bool {
        self.step == Step::Open
    }

    fn segment(&mut self, packet: &PacketOptions, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        self.ip_id = self.ip_id.wrapping_add(1);
        let now = self.clock.wrapping_add(self.began.elapsed().as_millis() as u32);
        let ack = if flags & ACK != 0 { self.flow.receive_next } else { 0 };
        let mut packet = packet.clone();
        if self.flow.port != 0 {
            *(if self.server { &mut packet.destination_port } else { &mut packet.source_port }) = self.flow.port;
        }
        tcp_segment(&packet, self.ip_id, (seq, ack), flags, (now, self.flow.echo), self.mss, payload)
    }

    /// Bytes of the connection, cut into segments as TCP cuts them.
    fn bytes(&mut self, packet: &PacketOptions, bytes: &[u8]) -> Vec<Vec<u8>> {
        let count = bytes.len().div_ceil(self.flow.most);
        let mut frames = Vec::with_capacity(count);
        for (index, part) in bytes.chunks(self.flow.most).enumerate() {
            let flags = if index + 1 == count { PSH | ACK } else { ACK };
            let seq = self.flow.send_next;
            frames.push(self.segment(packet, seq, flags, part));
            self.flow.send_next = self.flow.send_next.wrapping_add(part.len() as u32);
        }
        frames
    }

    /// What ends this connection for the firewalls on the way.
    pub fn close(&mut self, packet: &PacketOptions) -> Option<Vec<u8>> {
        let seq = self.flow.send_next;
        self.flow.synced.then(|| self.segment(packet, seq, RST | ACK, &[]))
    }

    /// What the dialing side sends now while it opens the connection (again when nothing came).
    pub fn opening(&mut self, packet: &PacketOptions) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        if self.step != Step::Open && self.tries >= TRIES {
            frames.extend(self.close(packet));
            self.begin();
        }
        self.tries += 1;
        let start = self.flow.send_next;
        match self.step {
            Step::Syn => frames.push(self.segment(packet, start, SYN, &[])),
            Step::Hello => {
                let hello = self.hello.clone();
                frames.extend(self.bytes(packet, &hello));
                // Sent again with the same numbers until it is answered.
                self.flow.send_next = start;
            }
            Step::Open => {}
        }
        frames
    }

    /// `payload` as the next record of the connection.
    pub fn seal(&mut self, packet: &PacketOptions, payload: &[u8]) -> Vec<u8> {
        let number = crate::udp_look::scatter(self.nonce).to_be_bytes();
        self.nonce = self.nonce.wrapping_add(1);
        let length = (NONCE + payload.len() + TAG) as u16;
        let mut record = Vec::with_capacity(OVERHEAD + payload.len());
        record.extend_from_slice(&[DATA, 3, 3]);
        record.extend_from_slice(&length.to_be_bytes());
        record.extend_from_slice(&number);
        record.extend_from_slice(payload);
        let (head, body) = record.split_at_mut(RECORD + NONCE);
        let tag = self
            .seal
            .seal_in_place_separate_tag(nonce(&number), aead::Aad::from(&head[..RECORD]), body)
            .expect("a packet is within the cipher's limits");
        record.extend_from_slice(tag.as_ref());
        let seq = self.flow.send_next;
        self.flow.send_next = seq.wrapping_add(record.len() as u32);
        self.segment(packet, seq, PSH | ACK, &record)
    }

    /// Takes one TCP segment of the other server: `body` starts at the TCP header, whose port on the
    /// listening side was checked.
    pub fn receive(&mut self, packet: &PacketOptions, body: &[u8]) -> Received {
        let Some(segment) = Segment::read(body) else { return Received::Nothing };
        if !self.server && segment.to != self.flow.port {
            return Received::Nothing;
        }
        // While this end still opens, only the opening counts.
        if self.step == Step::Open {
            let packets: Vec<_> = records(segment.payload).filter(|record| record[0] == DATA).filter_map(|record| self.unseal(record)).collect();
            if !packets.is_empty() {
                if self.server && !self.belongs(&segment) {
                    return Received::Nothing;
                }
                self.flow.heard(&segment);
                return Received::Packets(packets);
            }
        }
        if segment.flags & RST != 0 {
            return Received::Nothing;
        }
        if self.server { self.answer(packet, &segment) } else { self.proceed(packet, &segment) }
    }

    /// The listening side: whether sealed packets in `segment` count. They do in the connection in
    /// use and in the one just opened, which is in use from then on; the rest are late ones.
    fn belongs(&mut self, segment: &Segment<'_>) -> bool {
        let opened = |flow: &Flow| flow.port == segment.from && flow.flight.is_some() && segment.seq.wrapping_sub(flow.receive_next) < 1 << 24;
        if let Some(at) = self.waiting.iter().position(opened) {
            self.flow = Flow { flight: None, ..self.waiting.swap_remove(at) };
            self.waiting.clear();
        } else if self.flow.port == 0 {
            // This program restarted, and the other one goes on where it was.
            (self.flow.port, self.flow.send_next) = (segment.from, segment.ack);
        }
        self.flow.port == segment.from
    }

    fn unseal(&self, record: &[u8]) -> Option<Vec<u8>> {
        let length = usize::from(u16::from_be_bytes([*record.get(3)?, *record.get(4)?]));
        if record[1..3] != [3, 3] || length != record.len() - RECORD || length < NONCE + TAG {
            return None;
        }
        let mut body = record[RECORD + NONCE..].to_vec();
        let number: [u8; NONCE] = record[RECORD..RECORD + NONCE].try_into().ok()?;
        let size = self.open.open_in_place(nonce(&number), aead::Aad::from(&record[..RECORD]), &mut body).ok()?.len();
        body.truncate(size);
        Some(body)
    }

    /// The listening side: the TCP opening, and a hello that carries the tunnel key's mark.
    fn answer(&mut self, packet: &PacketOptions, segment: &Segment<'_>) -> Received {
        let most = segment.most.min(usize::from(self.mss) - TIMES);
        let known = self.waiting.iter().position(|flow| flow.port == segment.from);
        if segment.flags & (SYN | ACK | FIN) == SYN {
            let expected = segment.seq.wrapping_add(1);
            let mut flow = match known.map(|at| &self.waiting[at]) {
                // A late copy of a SYN whose hello was answered already.
                Some(flow) if flow.flight.as_ref().is_some_and(|(hello, ..)| *hello == expected) => return Received::Nothing,
                // A repeated SYN gets the same answer.
                Some(flow) if flow.flight.is_none() && flow.receive_next == expected => flow.clone(),
                _ => {
                    // The next connection between two ports starts beyond the one before, as TCP does it.
                    let start = if self.flow.port == segment.from {
                        self.flow.send_next.wrapping_add(65_536 + u32::from(u16::from_be_bytes(random())))
                    } else {
                        u32::from_be_bytes(random())
                    };
                    Flow { port: segment.from, start, send_next: start.wrapping_add(1), receive_next: expected, synced: true, most, ..Flow::default() }
                }
            };
            flow.echo = segment.time;
            return Received::Answer(self.within(flow, |stream| {
                let start = stream.flow.start;
                vec![stream.segment(packet, start, SYN | ACK, &[])]
            }));
        }
        let Some(value) = hello_random(segment.payload).filter(|value| is_tagged(&self.mark, value)) else {
            // What ends the browser's side of the handshake.
            if let Some(flow) = known.map(|at| &mut self.waiting[at]).filter(|flow| flow.flight.is_some()) {
                flow.heard(segment);
            }
            return Received::Nothing;
        };
        if self.answered.is_some_and(|at| at.elapsed() < ANSWER_EVERY) {
            return Received::Nothing;
        }
        let mut flow = match known {
            Some(at) => self.waiting[at].clone(),
            // This program restarted after the SYN: the numbers are in the hello as well.
            None => Flow { port: segment.from, send_next: segment.ack, most, ..Flow::default() },
        };
        let again = flow.flight.take().filter(|(hello, ..)| *hello == segment.seq);
        if again.is_none() {
            if self.seen.iter().any(|seen| seen == value) {
                return Received::Nothing;
            }
            self.seen.truncate(REMEMBERED - 1);
            self.seen.push_front(value.try_into().expect("32 bytes"));
            // The whole hello, also what is still under way in its next segment.
            let whole = RECORD + usize::from(u16::from_be_bytes([segment.payload[3], segment.payload[4]]));
            flow.receive_next = segment.seq.wrapping_add(whole as u32);
            flow.synced = true;
            flow.echo = segment.time;
        }
        self.answered = Some(Instant::now());
        // Lost on the way: the same bytes with the same numbers.
        let (start, bytes) = again.map_or_else(|| (flow.send_next, server_flight(segment.payload)), |(_, start, bytes)| (start, bytes));
        flow.send_next = start;
        Received::Answer(self.within(flow, |stream| {
            let frames = stream.bytes(packet, &bytes);
            stream.flow.flight = Some((segment.seq, start, bytes));
            frames
        }))
    }

    /// Makes frames of the connection that is being opened, and keeps it.
    fn within(&mut self, flow: Flow, make: impl FnOnce(&mut Self) -> Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        let used = std::mem::replace(&mut self.flow, flow);
        let frames = make(self);
        let flow = std::mem::replace(&mut self.flow, used);
        self.waiting.retain(|other| other.port != flow.port);
        self.waiting.insert(0, flow);
        self.waiting.truncate(WAITING);
        frames
    }

    /// The dialing side: the next step of its opening.
    fn proceed(&mut self, packet: &PacketOptions, segment: &Segment<'_>) -> Received {
        match self.step {
            Step::Syn if segment.flags & (SYN | ACK) == SYN | ACK && segment.ack == self.flow.send_next.wrapping_add(1) => {
                self.flow.send_next = self.flow.send_next.wrapping_add(1);
                self.flow.receive_next = segment.seq.wrapping_add(1);
                self.flow.synced = true;
                self.flow.echo = segment.time;
                (self.step, self.tries) = (Step::Hello, 0);
                self.flow.most = self.flow.most.min(segment.most);
                let seq = self.flow.send_next;
                let mut frames = vec![self.segment(packet, seq, ACK, &[])];
                frames.extend(self.opening(packet));
                Received::Answer(frames)
            }
            Step::Hello if segment.payload.first() == Some(&HANDSHAKE) => {
                self.flow.heard(segment);
                self.flow.send_next = self.flow.send_next.wrapping_add(self.hello.len() as u32);
                self.step = Step::Open;
                // What ends a browser's side of the handshake.
                let mut finish = SWITCH.to_vec();
                finish.extend_from_slice(&[DATA, 3, 3, 0, 53]);
                finish.extend_from_slice(&random::<53>());
                Received::Answer(self.bytes(packet, &finish))
            }
            // The rest of the server's flight.
            Step::Open if !segment.payload.is_empty() && segment.seq.wrapping_sub(self.flow.receive_next) == 0 => {
                self.flow.heard(segment);
                Received::Nothing
            }
            _ => Received::Nothing,
        }
    }
}

impl Flow {
    /// Counts what arrived; an old or repeated segment does not count back.
    fn heard(&mut self, segment: &Segment<'_>) {
        let end = segment.seq.wrapping_add(segment.payload.len() as u32);
        if !self.synced || (end.wrapping_sub(self.receive_next) as i32) > 0 {
            self.synced = true;
            self.receive_next = end;
            self.echo = segment.time;
        }
    }
}

/// The whole TLS records `bytes` starts with, one after another.
fn records(mut bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        let head = bytes.get(..RECORD).filter(|head| head[1] == 3)?;
        let (record, rest) = bytes.split_at_checked(RECORD + usize::from(u16::from_be_bytes([head[3], head[4]])))?;
        bytes = rest;
        Some(record)
    })
}

fn nonce(number: &[u8; NONCE]) -> aead::Nonce {
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(number);
    aead::Nonce::assume_unique_for_key(nonce)
}

/// The parts of a TCP segment this module looks at.
struct Segment<'a> {
    from: u16,
    to: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    time: u32,
    /// What the sender takes in one segment, from its announcement in an opening one.
    most: usize,
    payload: &'a [u8],
}
impl<'a> Segment<'a> {
    fn read(body: &'a [u8]) -> Option<Self> {
        let word = |at: usize| body.get(at..at + 4).map(|b| u32::from_be_bytes(b.try_into().expect("four bytes")));
        let header = usize::from(*body.get(12)? >> 4) * 4;
        let payload = body.get(header..)?;
        let mut at = 20;
        let (mut time, mut most) = (0, SEGMENT);
        while at < header {
            match body[at] {
                0 => break,
                1 => at += 1,
                kind => {
                    let size = usize::from(*body.get(at + 1)?);
                    if size < 2 {
                        break;
                    }
                    if kind == 8 && size == 10 {
                        time = word(at + 2)?;
                    }
                    if kind == 2 && size == 4 {
                        most = usize::from(u16::from_be_bytes([*body.get(at + 2)?, *body.get(at + 3)?])).saturating_sub(TIMES).clamp(LEAST, SEGMENT);
                    }
                    at += size;
                }
            }
        }
        Some(Self { from: (word(0)? >> 16) as u16, to: word(0)? as u16, seq: word(4)?, ack: word(8)?, flags: body[13], time, most, payload })
    }
}

/// Where a ClientHello record has its random value.
const RANDOM_AT: usize = RECORD + 4 + 2;

fn hello_random(record: &[u8]) -> Option<&[u8]> {
    (record.len() > RANDOM_AT + 33 && record[0] == HANDSHAKE && record[1] == 3 && record[5] == 1).then(|| &record[RANDOM_AT..RANDOM_AT + 32])
}

/// 32 bytes that look random to anyone without the key: half random, half a tag over it.
fn tagged(key: &hmac::Key) -> [u8; 32] {
    let mut out: [u8; 32] = random();
    let tag = hmac::sign(key, &out[..16]);
    out[16..].copy_from_slice(&tag.as_ref()[..16]);
    out
}
fn is_tagged(key: &hmac::Key, value: &[u8]) -> bool {
    let expected = hmac::sign(key, &value[..16]);
    expected.as_ref()[..16].iter().zip(&value[16..32]).fold(0, |all, (a, b)| all | (a ^ b)) == 0
}

/// A TLS 1.3 server's first answer: its hello, the switch, and what it encrypts after them (its
/// certificate and signature), as long as those usually are.
fn server_flight(client: &[u8]) -> Vec<u8> {
    let session = client
        .get(RANDOM_AT + 32)
        .and_then(|&length| client.get(RANDOM_AT + 33..RANDOM_AT + 33 + usize::from(length)))
        .unwrap_or(&[]);
    let mut hello = vec![3, 3];
    hello.extend_from_slice(&random::<32>());
    hello.push(session.len() as u8);
    hello.extend_from_slice(session);
    // AES-128-GCM; key share X25519; TLS 1.3.
    hello.extend_from_slice(&[0x13, 0x01, 0, 0, 46, 0, 51, 0, 36, 0, 29, 0, 32]);
    hello.extend_from_slice(&random::<32>());
    hello.extend_from_slice(&[0, 43, 0, 2, 3, 4]);
    let mut flight = vec![HANDSHAKE, 3, 3];
    flight.extend_from_slice(&(hello.len() as u16 + 4).to_be_bytes());
    flight.extend_from_slice(&[2, 0]);
    flight.extend_from_slice(&(hello.len() as u16).to_be_bytes());
    flight.extend_from_slice(&hello);
    flight.extend_from_slice(&SWITCH);
    let size = 2300 + u16::from_be_bytes(random()) % 1900;
    flight.extend_from_slice(&[DATA, 3, 3]);
    flight.extend_from_slice(&size.to_be_bytes());
    let start = flight.len();
    flight.resize(start + usize::from(size), 0);
    use ring::rand::SecureRandom;
    ring::rand::SystemRandom::new().fill(&mut flight[start..]).expect("system randomness");
    flight
}

/// The ClientHello a browser sends to `site` (this program's own look without the browser's TLS
/// client). The name is within the first packet, where a filter looks for it.
pub async fn browser_hello(site: &str) -> Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let profile = if cfg!(feature = "browser-tls") { "chrome" } else { "classic" };
    let path: crate::config::ClientPath = serde_json::from_value(serde_json::json!({
        "addr": "127.0.0.1:443", "transport": "reality", "reality": {"site": site}, "server_name": site, "tls_profile": profile,
    }))?;
    let mut last = Vec::new();
    // Chrome shuffles the order of its extensions, so the name is sometimes far back.
    for _ in 0..24 {
        let (near, mut far) = tokio::io::duplex(65_536);
        let path = path.clone();
        let dial = tokio::spawn(async move { crate::carrier::tls_handshake(&path, Box::new(near)).await.map(|_| ()) });
        let read = async {
            let mut record = vec![0; RECORD];
            far.read_exact(&mut record).await?;
            let length = usize::from(u16::from_be_bytes([record[3], record[4]]));
            record.resize(RECORD + length, 0);
            far.read_exact(&mut record[RECORD..]).await?;
            anyhow::Ok(record)
        };
        let record = tokio::time::timeout(Duration::from_secs(5), read).await;
        dial.abort();
        last = record.context("no ClientHello was made")??;
        let name = last.windows(site.len()).position(|part| part == site.as_bytes());
        if name.is_some_and(|at| at + site.len() < SEGMENT) {
            return Ok(last);
        }
    }
    ensure!(!last.is_empty(), "no ClientHello was made");
    Ok(last)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raw_packet::{self, RawProfile};

    fn end(server: bool) -> PacketOptions {
        let (own, other): (std::net::Ipv4Addr, std::net::Ipv4Addr) = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
        let (source_ip, destination_ip, source_port, destination_port) = if server { (own, other, 8443, 8444) } else { (other, own, 8444, 8443) };
        PacketOptions {
            source_mac: [2; 6], destination_mac: [4; 6], source_ip, destination_ip, source_port, destination_port,
            profile: RawProfile::Tcp, proto58: false, server, tcp_camouflage: true, tcp_flags: 24, timestamp_seed: 0, icmp_id_mirror: false,
        }
    }
    fn key(byte: u8) -> Key {
        Key::new(Zeroizing::new([byte; 32]))
    }
    async fn pair(client: u8, server: u8) -> (Stream, Stream) {
        let hello = browser_hello("www.example.com").await.unwrap();
        (Stream::new(&key(client), false, hello, 1500, None).unwrap(), Stream::new(&key(server), true, Vec::new(), 1500, None).unwrap())
    }

    /// An interface refuses a packet longer than its MTU, so neither end may make one that the
    /// smaller of the two does not take: not in the opening either.
    #[tokio::test]
    async fn no_packet_is_longer_than_the_smaller_of_the_two_interfaces_takes() {
        for (near, far) in [(1500, 1400), (1400, 1500), (1420, 1280), (1500, 9000)] {
            let hello = browser_hello("www.example.com").await.unwrap();
            let mut client = Stream::new(&key(7), false, hello, near, None).unwrap();
            let mut server = Stream::new(&key(7), true, Vec::new(), far, None).unwrap();
            let mut wire = Vec::new();
            let first = client.opening(&end(false));
            talk(&mut client, &mut server, first, &mut wire);
            assert!(client.is_open());
            let longest = wire.iter().map(|(_, frame)| frame.len() - 14).max().unwrap();
            assert_eq!(longest, near.min(far).min(1500), "{near} {far}");
            let announced = |from: bool| {
                let frame = &wire.iter().find(|(client, _)| *client == from).unwrap().1;
                u16::from_be_bytes([frame[56], frame[57]])
            };
            assert_eq!((announced(true), announced(false)), (near.min(1500) as u16 - 40, far.min(1500) as u16 - 40));
            let up = stream_of(&wire, true);
            assert_eq!(crate::fingerprint::parse_stream(&up).unwrap().server_name.as_deref(), Some("www.example.com"));
        }
    }
    /// Gives frames to one end, and its answers to the other, until nobody has anything to say.
    fn talk(client: &mut Stream, server: &mut Stream, first: Vec<Vec<u8>>, wire: &mut Vec<(bool, Vec<u8>)>) {
        let mut waiting: std::collections::VecDeque<_> = first.into_iter().map(|frame| (true, frame)).collect();
        while let Some((from_client, frame)) = waiting.pop_front() {
            wire.push((from_client, frame.clone()));
            let (stream, side) = if from_client { (&mut *server, true) } else { (&mut *client, false) };
            let options = end(side);
            if let Received::Answer(frames) = stream.receive(&options, raw_packet::tcp_body(&options, &frame).unwrap()) {
                waiting.extend(frames.into_iter().map(|frame| (!from_client, frame)));
            }
        }
    }
    /// The bytes of one direction, put together by their TCP numbers as a filter does it.
    fn stream_of(wire: &[(bool, Vec<u8>)], client: bool) -> Vec<u8> {
        let mut parts = std::collections::BTreeMap::new();
        let mut start = None;
        for (_, frame) in wire.iter().filter(|(from, _)| *from == client) {
            let segment = Segment::read(&frame[34..]).unwrap();
            if segment.flags & SYN != 0 {
                start = Some(segment.seq.wrapping_add(1));
            } else if !segment.payload.is_empty() {
                parts.insert(segment.seq.wrapping_sub(start.expect("a connection starts with SYN")), segment.payload.to_vec());
            }
        }
        let mut bytes = Vec::new();
        for (at, part) in parts {
            assert_eq!(at as usize, bytes.len(), "no hole and no overlap");
            bytes.extend(part);
        }
        bytes
    }
    fn kinds(mut bytes: &[u8]) -> Vec<u8> {
        let mut kinds = Vec::new();
        while !bytes.is_empty() {
            assert_eq!(bytes[1], 3);
            let length = usize::from(u16::from_be_bytes([bytes[3], bytes[4]]));
            kinds.push(bytes[0]);
            bytes = &bytes[RECORD + length..];
        }
        kinds
    }

    #[tokio::test]
    async fn a_watcher_sees_one_tls_connection_from_the_first_packet_on() {
        let (mut client, mut server) = pair(1, 1).await;
        let mut wire = Vec::new();
        let first = client.opening(&end(false));
        talk(&mut client, &mut server, first, &mut wire);
        assert!(client.is_open());
        for size in [1usize, 60, 700, 1350, 1] {
            for from_client in [true, false] {
                let payload: Vec<u8> = (0..size).map(|i| i as u8).collect();
                let (from, to) = if from_client { (&mut client, &mut server) } else { (&mut server, &mut client) };
                let frame = from.seal(&end(!from_client), &payload);
                assert_eq!(frame.len(), 14 + 20 + TCP_HEADER + OVERHEAD + size);
                let options = end(from_client);
                let Received::Packets(got) = to.receive(&options, raw_packet::tcp_body(&options, &frame).unwrap()) else { panic!("{size}") };
                assert_eq!(got, [payload]);
                wire.push((from_client, frame));
            }
        }
        let (up, down) = (stream_of(&wire, true), stream_of(&wire, false));
        let hello = crate::fingerprint::parse_stream(&up).unwrap();
        assert_eq!(hello.server_name.as_deref(), Some("www.example.com"));
        assert_eq!(kinds(&up), [22, 20, 23, 23, 23, 23, 23, 23]);
        assert_eq!(kinds(&down), [22, 20, 23, 23, 23, 23, 23, 23]);
        // The site name is in the first packet that carries data, and nothing of ours is in the open.
        let opening = wire.iter().find(|(from, frame)| *from && frame.len() > 200).unwrap();
        assert!(opening.1.windows(15).any(|part| part == b"www.example.com"));
        // What each end acknowledges is what the other one sent.
        let last = |from: bool| Segment::read(&wire.iter().rfind(|(f, _)| *f == from).unwrap().1[34..]).unwrap().ack;
        assert_eq!((last(false), server.flow.receive_next), (client.flow.send_next, client.flow.send_next));
        assert_eq!(client.flow.receive_next, server.flow.send_next);
    }

    #[tokio::test]
    async fn lost_steps_are_repeated_and_lost_packets_do_not_stop_the_rest() {
        let (mut client, mut server) = pair(2, 2).await;
        let (near, far) = (end(false), end(true));
        // The first SYN is lost, then the answer to the second, then the hello, then its answer.
        let _ = client.opening(&near);
        let hear = |stream: &mut Stream, options: &PacketOptions, frame: &[u8]| match stream.receive(options, raw_packet::tcp_body(options, frame).unwrap()) {
            Received::Answer(frames) => frames,
            _ => Vec::new(),
        };
        let syn = client.opening(&near);
        assert_eq!(hear(&mut server, &far, &syn[0]).len(), 1);
        let syn = client.opening(&near);
        let accepted = hear(&mut server, &far, &syn[0]);
        assert!(hear(&mut client, &near, &accepted[0]).len() >= 2, "ACK and the hello");
        let numbers = |frames: &[Vec<u8>]| frames.iter().map(|f| Segment::read(&f[34..]).unwrap().seq).collect::<Vec<_>>();
        let (one, two) = (client.opening(&near), client.opening(&near));
        assert_eq!(numbers(&one), numbers(&two), "a repeated hello has the same numbers");
        assert!(!hear(&mut server, &far, &two[0]).is_empty());
        assert!(hear(&mut server, &far, &two[0]).is_empty(), "not again at once");
        std::thread::sleep(ANSWER_EVERY);
        let flight = hear(&mut server, &far, &two[0]);
        assert!(!client.is_open());
        assert_eq!(server.waiting[0].send_next, Segment::read(&flight.last().unwrap()[34..]).map(|s| s.seq.wrapping_add(s.payload.len() as u32)).unwrap());
        hear(&mut client, &near, &flight[0]);
        assert!(client.is_open());
        // Every other packet is lost, and one arrives twice and late.
        let frames: Vec<_> = (0..10u8).map(|i| client.seal(&near, &[i; 40])).collect();
        for i in [0usize, 2, 4, 8, 6, 6] {
            let got = server.receive(&far, raw_packet::tcp_body(&far, &frames[i]).unwrap());
            assert!(matches!(got, Received::Packets(p) if p == [[i as u8; 40]]));
        }
        // A server that restarted never saw the opening and takes the packets all the same.
        let mut again = Stream::new(&key(2), true, Vec::new(), 1500, None).unwrap();
        assert!(matches!(again.receive(&far, raw_packet::tcp_body(&far, &frames[9]).unwrap()), Received::Packets(_)));
        assert_eq!(again.flow.receive_next, client.flow.send_next);
    }

    /// What a network card makes of segments that arrive together: one, with the first one's header
    /// and an unfinished checksum.
    fn joined(frames: &[Vec<u8>]) -> Vec<u8> {
        let mut one = frames[0].clone();
        for frame in &frames[1..] {
            one.extend_from_slice(Segment::read(&frame[34..]).unwrap().payload);
        }
        let length = (one.len() - 14) as u16;
        one[16..18].copy_from_slice(&length.to_be_bytes());
        one[24..26].fill(0);
        let sum = raw_packet::checksum(&one[14..34]);
        one[24..26].copy_from_slice(&sum.to_be_bytes());
        one[50] ^= 0x55;
        one
    }

    #[tokio::test]
    async fn segments_joined_on_arrival_lose_nothing() {
        let (mut client, mut server) = pair(6, 6).await;
        let (near, far) = (end(false), end(true));
        let hear = |stream: &mut Stream, options: &PacketOptions, frame: &[u8]| stream.receive(options, raw_packet::tcp_body(options, frame).unwrap());
        let syn = client.opening(&near);
        let Received::Answer(accepted) = hear(&mut server, &far, &syn[0]) else { panic!() };
        // The acknowledgement and the hello, joined.
        let Received::Answer(hello) = hear(&mut client, &near, &accepted[0]) else { panic!() };
        assert!(raw_packet::decode(&far, &joined(&hello)).is_err(), "the checksum is unfinished");
        let Received::Answer(flight) = hear(&mut server, &far, &joined(&hello)) else { panic!("the joined hello was not answered") };
        assert!(flight.len() > 1);
        let Received::Answer(mut finish) = hear(&mut client, &near, &joined(&flight)) else { panic!() };
        assert!(client.is_open());
        // The end of the opening together with the first packets.
        finish.extend((0..3u8).map(|i| client.seal(&near, &[i; 700])));
        let Received::Packets(got) = hear(&mut server, &far, &joined(&finish)) else { panic!("the first packets were lost") };
        assert_eq!(got, [[0u8; 700], [1; 700], [2; 700]]);
        assert_eq!(server.flow.receive_next, client.flow.send_next);
        let frames: Vec<_> = (0..40u8).map(|i| server.seal(&far, &vec![i; 1300 + usize::from(i % 3)])).collect();
        let Received::Packets(got) = hear(&mut client, &near, &joined(&frames)) else { panic!() };
        assert_eq!(got.len(), 40);
        assert!(got.iter().enumerate().all(|(i, p)| p[..] == vec![i as u8; 1300 + i % 3]));
        // A damaged one in the middle takes nothing else with it.
        let mut frames: Vec<_> = (0..3u8).map(|i| server.seal(&far, &[i; 50])).collect();
        frames[1][34 + TCP_HEADER + RECORD + 20] ^= 1;
        let Received::Packets(got) = hear(&mut client, &near, &joined(&frames)) else { panic!() };
        assert_eq!(got, [[0u8; 50], [2; 50]]);
    }

    #[tokio::test]
    async fn a_connection_is_closed_and_the_next_one_starts_beyond_it() {
        let (mut client, mut server) = pair(8, 8).await;
        let (near, far) = (end(false), end(true));
        assert!(client.close(&near).is_none(), "nothing was opened");
        let first = client.opening(&near);
        talk(&mut client, &mut server, first, &mut Vec::new());
        let sent = client.seal(&near, b"packet");
        assert!(matches!(server.receive(&far, &sent[34..]), Received::Packets(_)));
        let (last, before) = (client.flow.send_next, server.flow.send_next);
        let closing = client.close(&near).unwrap();
        let segment = Segment::read(&closing[34..]).unwrap();
        assert_eq!((segment.flags, segment.seq), (RST | ACK, last));
        assert!(matches!(server.receive(&far, &closing[34..]), Received::Nothing));
        // Between the same two ports (`source_port`) the next one starts further on, not anywhere.
        let hello = browser_hello("www.example.com").await.unwrap();
        let mut again = Stream::new(&key(8), false, hello, 1500, Some(client.flow.port)).unwrap();
        let Received::Answer(accepted) = server.receive(&far, &again.opening(&near)[0][34..]) else { panic!() };
        let beyond = Segment::read(&accepted[0][34..]).unwrap().seq.wrapping_sub(before);
        assert!((65_536..=131_072).contains(&beyond), "{beyond}");
        // Its answers never arrive: the same bytes come again, then the dialing side begins anew.
        let Received::Answer(hello) = again.receive(&near, &accepted[0][34..]) else { panic!() };
        std::thread::sleep(ANSWER_EVERY);
        let Received::Answer(one) = server.receive(&far, &hello[1][34..]) else { panic!() };
        std::thread::sleep(ANSWER_EVERY);
        let Received::Answer(two) = server.receive(&far, &again.opening(&near)[0][34..]) else { panic!() };
        let shown = |frames: &[Vec<u8>]| frames.iter().map(|f| Segment::read(&f[34..]).map(|s| (s.seq, s.payload.to_vec())).unwrap()).collect::<Vec<_>>();
        assert_eq!(shown(&one), shown(&two));
        again.opening(&near);
        let anew = again.opening(&near);
        let flags: Vec<_> = anew.iter().map(|f| Segment::read(&f[34..]).unwrap().flags).collect();
        assert_eq!(flags, [RST | ACK, SYN]);
        std::thread::sleep(ANSWER_EVERY);
        talk(&mut again, &mut server, vec![anew[1].clone()], &mut Vec::new());
        assert!(again.is_open());
    }

    #[tokio::test]
    async fn a_stranger_cannot_move_the_numbers_of_a_connection_in_use() {
        let (mut client, mut server) = pair(5, 5).await;
        let (near, far) = (end(false), end(true));
        let first = client.opening(&near);
        talk(&mut client, &mut server, first, &mut Vec::new());
        for from_client in [true, false] {
            let (from, to, options) = if from_client { (&mut client, &mut server, &near) } else { (&mut server, &mut client, &far) };
            let frame = from.seal(options, b"packet");
            let options = end(from_client);
            assert!(matches!(to.receive(&options, raw_packet::tcp_body(&options, &frame).unwrap()), Received::Packets(_)));
        }
        let before = [(server.flow.send_next, server.flow.receive_next), (client.flow.send_next, client.flow.receive_next)];
        // A SYN from nowhere is answered, as any server answers it, and nothing else happens.
        let syn = tcp_segment(&near, 1, (77, 0), SYN, (1, 0), 1460, &[]);
        let Received::Answer(frames) = server.receive(&far, raw_packet::tcp_body(&far, &syn).unwrap()) else { panic!() };
        assert_eq!(Segment::read(&frames[0][34..]).unwrap().ack, 78);
        let far_off = client.flow.receive_next.wrapping_add(1 << 20);
        for data in [&b"noise"[..], &[DATA, 3, 3, 0, 40], &[HANDSHAKE, 3, 3, 0, 9]] {
            let far = PacketOptions { destination_port: client.flow.port, ..far.clone() };
            let forged = tcp_segment(&far, 1, (far_off, 0), ACK, (1, 0), 1460, data);
            assert!(matches!(client.receive(&near, raw_packet::tcp_body(&near, &forged).unwrap()), Received::Nothing));
        }
        assert_eq!([(server.flow.send_next, server.flow.receive_next), (client.flow.send_next, client.flow.receive_next)], before);
        // The dialing side starting over does move them.
        let hello = browser_hello("www.example.com").await.unwrap();
        let mut again = Stream::new(&key(5), false, hello, 1500, None).unwrap();
        std::thread::sleep(ANSWER_EVERY);
        let first = again.opening(&near);
        talk(&mut again, &mut server, first, &mut Vec::new());
        assert!(again.is_open());
        assert_eq!((server.flow.send_next, server.flow.receive_next), before[0], "not before a packet arrives in it");
        let frame = again.seal(&near, b"packet");
        assert!(matches!(server.receive(&far, &frame[34..]), Received::Packets(_)));
        assert_eq!((server.flow.receive_next, again.flow.receive_next), (again.flow.send_next, server.flow.send_next));
    }

    /// A filter can hold what it made of one connection against the next one between two ports.
    #[tokio::test]
    async fn every_connection_has_its_own_port_and_the_old_one_works_until_the_new_one_does() {
        let (mut client, mut server) = pair(9, 9).await;
        let (near, far) = (end(false), end(true));
        let ports = |frame: &[u8]| Segment::read(&frame[34..]).map(|s| (s.from, s.to)).unwrap();
        let takes = |server: &mut Stream, frame: &[u8]| matches!(server.receive(&far, raw_packet::tcp_body(&far, frame).unwrap()), Received::Packets(_));
        let first = client.opening(&near);
        talk(&mut client, &mut server, first, &mut Vec::new());
        assert!(takes(&mut server, &client.seal(&near, b"one")));
        assert_eq!(ports(&server.seal(&far, b"two")), (8443, client.flow.port));
        // Three tries through a filter that drops them: then another port, another hello.
        let mut again = Stream::new(&key(9), false, browser_hello("www.example.com").await.unwrap(), 1500, None).unwrap();
        let blocked: Vec<_> = (0..3).map(|_| ports(&again.opening(&near)[0])).collect();
        assert!(blocked.iter().all(|pair| *pair == blocked[0] && PORTS.contains(&pair.0)));
        let hello = again.hello.clone();
        let syn = again.opening(&near);
        assert_eq!(syn.len(), 1, "nothing was opened, so there is nothing to close");
        assert_ne!(ports(&syn[0]), blocked[0]);
        assert_ne!(again.hello, hello);
        std::thread::sleep(ANSWER_EVERY);
        let mut wire = Vec::new();
        talk(&mut again, &mut server, syn.clone(), &mut wire);
        assert!(again.is_open());
        // Until a packet arrives in it, the one before is in use. Strangers' SYNs change nothing.
        assert_eq!(server.flow.port, client.flow.port);
        for port in 1..5 {
            let stranger = PacketOptions { source_port: port, ..near.clone() };
            server.receive(&far, &tcp_segment(&stranger, 1, (77, 0), SYN, (1, 0), 1460, &[])[34..]);
        }
        assert!(matches!(server.receive(&far, &syn[0][34..]), Received::Nothing), "a late copy of its SYN");
        assert!(takes(&mut server, &again.seal(&near, b"three")));
        assert_eq!(server.flow.port, again.flow.port);
        assert!(!takes(&mut server, &client.seal(&near, b"late")));
        let reply = server.seal(&far, b"four");
        assert!(matches!(again.receive(&near, raw_packet::tcp_body(&near, &reply).unwrap()), Received::Packets(_)));
        assert!(matches!(client.receive(&near, raw_packet::tcp_body(&near, &reply).unwrap()), Received::Nothing));
        // A copy of its hello from another port is not answered.
        std::thread::sleep(ANSWER_EVERY);
        let mut copied = wire.iter().find(|(up, frame)| *up && frame.len() > 200).unwrap().1.clone();
        copied[34..36].copy_from_slice(&50u16.to_be_bytes());
        assert!(matches!(server.receive(&far, &copied[34..]), Received::Nothing));
    }

    #[tokio::test]
    async fn another_key_gets_no_answer_and_no_packet_through() {
        let (mut client, mut server) = pair(3, 4).await;
        let mut wire = Vec::new();
        let first = client.opening(&end(false));
        talk(&mut client, &mut server, first, &mut wire);
        assert!(!client.is_open(), "the hello has no mark of this tunnel");
        let options = end(true);
        let mut frame = client.seal(&end(false), b"packet");
        assert!(matches!(server.receive(&options, raw_packet::tcp_body(&options, &frame).unwrap()), Received::Nothing));
        // Anything else in a segment is no reason to panic.
        for cut in 34..frame.len() {
            let _ = server.receive(&options, &frame[34..cut]);
        }
        for i in 34..frame.len() {
            frame[i] ^= 0xff;
            let _ = server.receive(&options, &frame[34..]);
        }
    }
}
