//! UDP lookalikes for FEC-UDP and KCP: the tunnel's packets go out as those of another, common
//! kind of UDP traffic.
//!
//! * `srtp`: a voice or video call. Each session starts with the connection check calls use
//!   (STUN), repeats it every few seconds, and its packets are SRTP packets.
//! * `dtls`: a DTLS 1.2 connection. Each session starts with a DTLS handshake (pre-shared key,
//!   with the cookie exchange) and its packets are DTLS application data.
//!
//! Every packet is sealed with AES-256-GCM under a key derived from the tunnel key, one for each
//! direction, so nothing of the packet inside shows and a packet from anyone else is dropped
//! without an answer. Only the two servers take part in the opening exchange: its random fields
//! carry a tag under the same key. The tunnel's own encryption inside is unchanged.
use anyhow::{Context, Result, ensure};
use ring::{aead, hkdf, hmac};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    ops::Range,
    sync::Mutex,
    time::{Duration, Instant},
};
use tokio::net::UdpSocket;
use tokio_kcp::batch::{Incoming, Outgoing};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Look {
    /// The carrier's packets as they are.
    #[default]
    None,
    Srtp,
    Dtls,
}
impl Look {
    pub fn is_none(&self) -> bool {
        *self == Self::None
    }
    /// Bytes it adds to every packet.
    pub fn overhead(self) -> usize {
        match self {
            Self::None => 0,
            Self::Srtp => RTP_HEADER + NONCE + TAG,
            Self::Dtls => RECORD_HEADER + NONCE + TAG,
        }
    }
}

const NONCE: usize = 8;
const TAG: usize = 16;
const RTP_HEADER: usize = 12;
const RECORD_HEADER: usize = 13;
/// A payload type calls use for video.
const PAYLOAD_TYPE: u8 = 96;
/// How long the opening exchange may take, and how often an unanswered step is sent again.
const GREETING: Duration = Duration::from_secs(5);
const GREETING_AGAIN: Duration = Duration::from_millis(400);
/// Calls check their connection about this often.
const CHECK_EVERY: Duration = Duration::from_secs(5);
/// Flows one end remembers, and how long a silent one is kept once there are that many.
const FLOWS: usize = 4096;
const FLOW_IDLE: Duration = Duration::from_secs(180);

#[derive(Clone)]
pub struct Key(Zeroizing<[u8; 32]>);
impl Key {
    pub(crate) fn new(bytes: Zeroizing<[u8; 32]>) -> Self {
        Self(bytes)
    }
}
impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UdpLookKey(REDACTED)")
    }
}

/// What one end sends to one address.
struct Flow {
    /// RTP's stream id, and where its sequence and timestamps start.
    ssrc: u32,
    sequence: u16,
    clock: u32,
    /// DTLS: the next record number of epoch 1 (0 was the handshake's last message).
    record: u64,
    /// Every packet has its own number from a random start, so a nonce is never used twice.
    nonce: u64,
    began: Instant,
    checked: Instant,
    used: Instant,
}

/// What a received packet was.
enum Opened {
    /// The carrier's packet, at this place in the received one.
    Packet(Range<usize>),
    /// Part of the opening exchange or a connection check: the answer to send back.
    Answer(Vec<u8>),
    /// An answer to this end.
    Answered(Step),
    Nothing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    Check([u8; 12]),
    Cookie(Vec<u8>),
    Hello,
    Finished,
}

pub struct Disguise {
    look: Look,
    seal: aead::LessSafeKey,
    open: aead::LessSafeKey,
    hello: hmac::Key,
    stun: hmac::Key,
    user: String,
    flows: Mutex<HashMap<SocketAddr, Flow>>,
}

fn random<const N: usize>() -> [u8; N] {
    use ring::rand::SecureRandom;
    let mut bytes = [0; N];
    ring::rand::SystemRandom::new().fill(&mut bytes).expect("system randomness");
    bytes
}

/// A one-to-one mixing of 64-bit numbers: counted nonces that do not look counted.
pub(crate) fn scatter(mut value: u64) -> u64 {
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

struct Length(usize);
impl hkdf::KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

impl Disguise {
    pub fn new(look: Look, key: &Key, listens: bool) -> Result<Self> {
        ensure!(!look.is_none(), "no lookalike chosen");
        let secret = hkdf::Salt::new(hkdf::HKDF_SHA256, b"eztunnel/udp-lookalike/v1").extract(&*key.0);
        let kind: &[u8] = if look == Look::Srtp { b"srtp" } else { b"dtls" };
        let derive = |purpose: &[u8]| -> Result<Zeroizing<[u8; 32]>> {
            let mut out = Zeroizing::new([0; 32]);
            secret
                .expand(&[kind, purpose], Length(32))
                .and_then(|okm| okm.fill(&mut *out))
                .map_err(|_| anyhow::anyhow!("derive the lookalike keys"))?;
            Ok(out)
        };
        let cipher = |purpose: &[u8]| -> Result<aead::LessSafeKey> {
            let key = aead::UnboundKey::new(&aead::AES_256_GCM, &*derive(purpose)?)
                .map_err(|_| anyhow::anyhow!("lookalike key"))?;
            Ok(aead::LessSafeKey::new(key))
        };
        let (to_listener, to_dialer) = (cipher(b"to listener")?, cipher(b"to dialer")?);
        let (seal, open) = if listens { (to_dialer, to_listener) } else { (to_listener, to_dialer) };
        let names = hex::encode(&derive(b"names")?[..6]);
        Ok(Self {
            look,
            seal,
            open,
            hello: hmac::Key::new(hmac::HMAC_SHA256, &*derive(b"hello")?),
            stun: hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &*derive(b"check")?),
            user: format!("{}:{}", &names[..4], &names[4..8]),
            flows: Mutex::new(HashMap::new()),
        })
    }

    /// Runs `with` on the flow to `peer`, which starts now when there is none.
    fn flow<T>(&self, peer: SocketAddr, with: impl FnOnce(&mut Flow) -> T) -> T {
        let mut flows = self.flows.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if flows.len() >= FLOWS && !flows.contains_key(&peer) {
            flows.retain(|_, flow| flow.used.elapsed() < FLOW_IDLE);
            if flows.len() >= FLOWS
                && let Some(oldest) = flows.iter().min_by_key(|(_, flow)| flow.used).map(|(address, _)| *address)
            {
                flows.remove(&oldest);
            }
        }
        let flow = flows.entry(peer).or_insert_with(|| {
            let numbers: [u8; 18] = random();
            Flow {
                ssrc: u32::from_be_bytes(numbers[..4].try_into().unwrap()),
                // Below half, as RTP advises, so it does not wrap right away.
                sequence: u16::from_be_bytes(numbers[4..6].try_into().unwrap()) >> 1,
                clock: u32::from_be_bytes(numbers[6..10].try_into().unwrap()),
                record: 1,
                nonce: u64::from_be_bytes(numbers[10..].try_into().unwrap()),
                began: now,
                checked: now,
                used: now,
            }
        });
        flow.used = now;
        with(flow)
    }

    /// `payload` as a packet of the chosen kind, for `peer`.
    fn wrap(&self, peer: SocketAddr, payload: &[u8]) -> Vec<u8> {
        let mut packet = Vec::with_capacity(payload.len() + self.look.overhead());
        let salt = self.flow(peer, |flow| {
            let number = flow.nonce;
            flow.nonce = flow.nonce.wrapping_add(1);
            if self.look == Look::Srtp {
                // Thirty pictures a second on a 90 kHz clock; a short packet ends a picture.
                let picture = (flow.began.elapsed().as_millis() * 30 / 1000) as u32;
                packet.push(0x80);
                packet.push(PAYLOAD_TYPE | if payload.len() < 1000 { 0x80 } else { 0 });
                packet.extend_from_slice(&flow.sequence.to_be_bytes());
                packet.extend_from_slice(&flow.clock.wrapping_add(picture.wrapping_mul(3000)).to_be_bytes());
                packet.extend_from_slice(&flow.ssrc.to_be_bytes());
                packet.extend_from_slice(&scatter(number).to_be_bytes());
                flow.sequence = flow.sequence.wrapping_add(1);
                flow.ssrc.to_be_bytes()
            } else {
                record_header(&mut packet, 23, 1, flow.record, NONCE + payload.len() + TAG);
                packet.extend_from_slice(&number.to_be_bytes());
                flow.record += 1;
                [0; 4]
            }
        });
        let header = self.look.overhead() - NONCE - TAG;
        packet.extend_from_slice(payload);
        let (head, rest) = packet.split_at_mut(header);
        let (number, body) = rest.split_at_mut(NONCE);
        let tag = self
            .seal
            .seal_in_place_separate_tag(nonce(salt, number), aead::Aad::from(&*head), body)
            .expect("a UDP packet is within the cipher's limits");
        packet.extend_from_slice(tag.as_ref());
        packet
    }

    /// What `packet` from `peer` is. The carrier's packet is opened in place.
    fn unwrap(&self, peer: SocketAddr, packet: &mut [u8]) -> Opened {
        let kind = packet.first().copied().unwrap_or(0xff);
        let header = match (self.look, kind) {
            (Look::Srtp, 0x80) if packet.len() > self.look.overhead() && packet[1] & 0x7f == PAYLOAD_TYPE => RTP_HEADER,
            (Look::Srtp, 0 | 1) => return self.read_check(peer, packet),
            (Look::Dtls, 23) if packet.len() > self.look.overhead() && packet[1..5] == [0xfe, 0xfd, 0, 1] => RECORD_HEADER,
            (Look::Dtls, 20 | 22) => return self.read_handshake(peer, packet),
            _ => return Opened::Nothing,
        };
        let (head, rest) = packet.split_at_mut(header);
        let salt = if self.look == Look::Srtp { head[8..12].try_into().expect("four bytes") } else { [0; 4] };
        let (number, sealed) = rest.split_at_mut(NONCE);
        match self.open.open_in_place(nonce(salt, number), aead::Aad::from(&*head), sealed) {
            Ok(plain) => Opened::Packet(header + NONCE..header + NONCE + plain.len()),
            Err(_) => Opened::Nothing,
        }
    }

    // STUN, the connection check of a call.

    fn check_message(&self, kind: u16, id: &[u8; 12], attributes: &[u8]) -> Vec<u8> {
        let mut message = Vec::with_capacity(128);
        message.extend_from_slice(&kind.to_be_bytes());
        message.extend_from_slice(&[0, 0]);
        message.extend_from_slice(&COOKIE.to_be_bytes());
        message.extend_from_slice(id);
        message.extend_from_slice(attributes);
        // Each of the two closing fields counts itself in the message's length.
        set_length(&mut message, 24);
        let tag = hmac::sign(&self.stun, &message);
        attribute(&mut message, 0x0008, tag.as_ref());
        set_length(&mut message, 8);
        let sum = crc32(&message) ^ 0x5354_554e;
        attribute(&mut message, 0x8028, &sum.to_be_bytes());
        message
    }

    fn check_request(&self, id: &[u8; 12]) -> Vec<u8> {
        let mut attributes = Vec::with_capacity(64);
        attribute(&mut attributes, 0x0006, self.user.as_bytes());
        attribute(&mut attributes, 0x0024, &0x6e7f_1effu32.to_be_bytes());
        attribute(&mut attributes, 0x802a, &random::<8>());
        attribute(&mut attributes, 0x0025, &[]);
        self.check_message(0x0001, id, &attributes)
    }

    fn read_check(&self, peer: SocketAddr, message: &[u8]) -> Opened {
        // The header (20) and the two closing fields (24 and 8).
        if message.len() < 52
            || message[4..8] != COOKIE.to_be_bytes()
            || usize::from(u16::from_be_bytes([message[2], message[3]])) != message.len() - 20
        {
            return Opened::Nothing;
        }
        let end = message.len() - 32;
        let mut signed = message[..end].to_vec();
        set_length(&mut signed, 24);
        if message[end..end + 4] != [0, 8, 0, 20] || hmac::verify(&self.stun, &signed, &message[end + 4..end + 24]).is_err() {
            return Opened::Nothing;
        }
        let id: [u8; 12] = message[8..20].try_into().expect("twelve bytes");
        match u16::from_be_bytes([message[0], message[1]]) {
            0x0001 => {
                let address = match peer.ip() {
                    std::net::IpAddr::V4(ip) => ip.octets().to_vec(),
                    std::net::IpAddr::V6(ip) => ip.octets().to_vec(),
                };
                let mask = COOKIE.to_be_bytes().into_iter().chain(id);
                let mut mapped = vec![0, if peer.is_ipv4() { 1 } else { 2 }];
                mapped.extend_from_slice(&(peer.port() ^ (COOKIE >> 16) as u16).to_be_bytes());
                mapped.extend(address.iter().zip(mask).map(|(a, b)| a ^ b));
                let mut attributes = Vec::with_capacity(32);
                attribute(&mut attributes, 0x0020, &mapped);
                Opened::Answer(self.check_message(0x0101, &id, &attributes))
            }
            0x0101 => Opened::Answered(Step::Check(id)),
            _ => Opened::Nothing,
        }
    }

    /// A call's next connection check, when one is due.
    fn due_check(&self, peer: SocketAddr) -> Option<Vec<u8>> {
        if self.look != Look::Srtp {
            return None;
        }
        let due = self.flow(peer, |flow| {
            let due = flow.checked.elapsed() >= CHECK_EVERY;
            if due {
                flow.checked = Instant::now();
            }
            due
        });
        due.then(|| self.check_request(&random()))
    }

    // DTLS 1.2 with a pre-shared key: the messages an onlooker sees.

    /// 32 bytes that look random to anyone without the key: half random, half a tag over it.
    fn tagged(&self, what: &[u8]) -> [u8; 32] {
        let mut out: [u8; 32] = random();
        let tag = hmac::sign(&self.hello, &[what, &out[..16]].concat());
        out[16..].copy_from_slice(&tag.as_ref()[..16]);
        out
    }
    fn is_tagged(&self, what: &[u8], value: &[u8]) -> bool {
        if value.len() != 32 {
            return false;
        }
        let expected = hmac::sign(&self.hello, &[what, &value[..16]].concat());
        expected.as_ref()[..16].iter().zip(&value[16..]).fold(0, |all, (a, b)| all | (a ^ b)) == 0
    }
    fn cookie(&self, peer: SocketAddr, random: &[u8]) -> Vec<u8> {
        let tag = hmac::sign(&self.hello, &[b"cookie", peer.to_string().as_bytes(), random].concat());
        tag.as_ref()[..20].to_vec()
    }

    fn client_hello(&self, random: &[u8; 32], cookie: &[u8]) -> Vec<u8> {
        let mut body = vec![0xfe, 0xfd];
        body.extend_from_slice(random);
        body.push(0);
        body.push(cookie.len() as u8);
        body.extend_from_slice(cookie);
        // Pre-shared key with AES-GCM or ChaCha20, the renegotiation marker; no compression.
        body.extend_from_slice(&[0, 8, 0x00, 0xa8, 0x00, 0xa9, 0xcc, 0xab, 0x00, 0xff, 1, 0]);
        // Extended master secret and an empty session ticket.
        body.extend_from_slice(&[0, 8, 0, 0x17, 0, 0, 0, 0x23, 0, 0]);
        let number = u16::from(!cookie.is_empty());
        handshake(1, number, u64::from(number), &body)
    }

    /// The dialing end's closing flight: who it is, the switch to encryption and the encrypted
    /// last message.
    fn client_finish(&self) -> Vec<u8> {
        let identity = hex::encode(self.tagged(b"identity"));
        let mut body = (identity.len() as u16).to_be_bytes().to_vec();
        body.extend_from_slice(identity.as_bytes());
        let mut flight = handshake(16, 2, 2, &body);
        switch(&mut flight);
        flight
    }

    fn read_handshake(&self, peer: SocketAddr, packet: &[u8]) -> Opened {
        // The listening end's last flight starts with the switch to encryption.
        if packet[0] == 20 {
            let whole = packet.len() == SWITCH && packet[RECORD_HEADER + 1] == 22;
            return if whole { Opened::Answered(Step::Finished) } else { Opened::Nothing };
        }
        // The record header, then the message's type, length, number and fragment.
        if packet.len() < RECORD_HEADER + 12 || packet[1] != 0xfe {
            return Opened::Nothing;
        }
        let size = usize::from(u16::from_be_bytes([packet[11], packet[12]]));
        let Some(body) = packet.get(RECORD_HEADER + 12..RECORD_HEADER + size) else {
            return Opened::Nothing;
        };
        match packet[RECORD_HEADER] {
            1 => {
                let (Some(random), Some(&length)) = (body.get(2..34), body.get(35)) else {
                    return Opened::Nothing;
                };
                let Some(cookie) = body.get(36..36 + usize::from(length)) else {
                    return Opened::Nothing;
                };
                if !self.is_tagged(b"hello", random) {
                    return Opened::Nothing;
                }
                let expected = self.cookie(peer, random);
                if cookie != expected {
                    let mut answer = vec![0xfe, 0xff, expected.len() as u8];
                    answer.extend_from_slice(&expected);
                    return Opened::Answer(handshake(3, 0, 0, &answer));
                }
                let mut hello = vec![0xfe, 0xfd];
                hello.extend_from_slice(&self.tagged(b"server"));
                hello.extend_from_slice(&[0, 0x00, 0xa8, 0, 0, 4, 0, 0x17, 0, 0]);
                let mut flight = handshake(2, 1, 1, &hello);
                flight.extend(handshake(14, 2, 2, &[]));
                Opened::Answer(flight)
            }
            2 if body.get(2..34).is_some_and(|random| self.is_tagged(b"server", random)) => Opened::Answered(Step::Hello),
            3 if body.len() > 3 && body.len() == 3 + usize::from(body[2]) => Opened::Answered(Step::Cookie(body[3..].to_vec())),
            16 => {
                let identity = body.get(2..).and_then(|text| hex::decode(text).ok());
                if !identity.is_some_and(|identity| self.is_tagged(b"identity", &identity)) {
                    return Opened::Nothing;
                }
                let mut flight = Vec::with_capacity(SWITCH);
                switch(&mut flight);
                Opened::Answer(flight)
            }
            _ => Opened::Nothing,
        }
    }
}

const COOKIE: u32 = 0x2112_a442;

/// `number`: the eight bytes of it a packet carries.
fn nonce(salt: [u8; 4], number: &[u8]) -> aead::Nonce {
    let mut nonce = [0; 12];
    nonce[..4].copy_from_slice(&salt);
    nonce[4..].copy_from_slice(number);
    aead::Nonce::assume_unique_for_key(nonce)
}

fn set_length(message: &mut [u8], more: usize) {
    let size = (message.len() - 20 + more) as u16;
    message[2..4].copy_from_slice(&size.to_be_bytes());
}

fn attribute(message: &mut Vec<u8>, kind: u16, value: &[u8]) {
    message.extend_from_slice(&kind.to_be_bytes());
    message.extend_from_slice(&(value.len() as u16).to_be_bytes());
    message.extend_from_slice(value);
    message.resize(message.len().next_multiple_of(4), 0);
}

fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(!0u32, |mut sum, &byte| {
        sum ^= u32::from(byte);
        for _ in 0..8 {
            sum = (sum >> 1) ^ (0xedb8_8320 & (sum & 1).wrapping_neg());
        }
        sum
    })
}

fn record_header(out: &mut Vec<u8>, kind: u8, epoch: u16, number: u64, length: usize) {
    out.extend_from_slice(&[kind, 0xfe, 0xfd]);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&number.to_be_bytes()[2..]);
    out.extend_from_slice(&(length as u16).to_be_bytes());
}

/// One unfragmented handshake message in a record of its own.
fn handshake(kind: u8, message: u16, record: u64, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(RECORD_HEADER + 12 + body.len());
    record_header(&mut out, 22, 0, record, 12 + body.len());
    let length = (body.len() as u32).to_be_bytes();
    out.push(kind);
    out.extend_from_slice(&length[1..]);
    out.extend_from_slice(&message.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0]);
    out.extend_from_slice(&length[1..]);
    out.extend_from_slice(body);
    out
}

/// The switch to encryption and the encrypted last handshake message (48 bytes) after it.
const SWITCH: usize = RECORD_HEADER + 1 + RECORD_HEADER + 48;
fn switch(flight: &mut Vec<u8>) {
    record_header(flight, 20, 0, 3, 1);
    flight.push(1);
    record_header(flight, 22, 1, 0, 48);
    flight.extend_from_slice(&random::<48>());
}

/// A UDP socket whose packets look like something else.
pub struct Socket {
    socket: UdpSocket,
    disguise: Disguise,
    received: tokio::sync::Mutex<Incoming>,
}
impl Socket {
    fn with(socket: UdpSocket, look: Look, key: &Key, listens: bool) -> Result<Self> {
        Ok(Self { socket, disguise: Disguise::new(look, key, listens)?, received: tokio::sync::Mutex::new(Incoming::new()) })
    }

    pub fn listening(socket: UdpSocket, look: Look, key: &Key) -> Result<Self> {
        Self::with(socket, look, key, true)
    }

    /// The dialing end: opens the session the way the chosen kind of traffic does.
    pub async fn dialing(socket: UdpSocket, look: Look, key: &Key, peer: SocketAddr) -> Result<Self> {
        let this = Self::with(socket, look, key, false)?;
        tokio::time::timeout(GREETING, this.greet(peer)).await.ok().context(
            "the other server did not answer the opening of the lookalike: its UDP port must be open, and both servers need the same tunnel key and lookalike",
        )?;
        Ok(this)
    }

    async fn greet(&self, peer: SocketAddr) {
        let disguise = &self.disguise;
        if disguise.look == Look::Srtp {
            let id = random();
            self.ask(peer, &disguise.check_request(&id), |step| *step == Step::Check(id)).await;
            return;
        }
        let random = disguise.tagged(b"hello");
        let step = self.ask(peer, &disguise.client_hello(&random, &[]), |step| matches!(step, Step::Cookie(_))).await;
        if let Step::Cookie(cookie) = step {
            self.ask(peer, &disguise.client_hello(&random, &cookie), |step| *step == Step::Hello).await;
            self.ask(peer, &disguise.client_finish(), |step| *step == Step::Finished).await;
        }
    }

    /// Sends `message` until the wanted answer comes.
    async fn ask(&self, peer: SocketAddr, message: &[u8], wanted: impl Fn(&Step) -> bool) -> Step {
        let mut received = self.received.lock().await;
        loop {
            // A refusal of an earlier packet (the server restarting) shows up here once.
            let _ = self.socket.send_to(message, peer).await;
            let again = tokio::time::Instant::now() + GREETING_AGAIN;
            while let Ok(result) = tokio::time::timeout_at(again, received.receive(&self.socket)).await {
                let Ok(count) = result else {
                    tokio::time::sleep_until(again).await;
                    break;
                };
                for index in 0..count {
                    if let Opened::Answered(step) = self.disguise.unwrap(peer, received.packet_mut(index))
                        && wanted(&step)
                    {
                        return step;
                    }
                }
            }
        }
    }

    pub async fn send_to(&self, data: &[u8], peer: SocketAddr) -> io::Result<usize> {
        self.check(peer);
        self.socket.send_to(&self.disguise.wrap(peer, data), peer).await?;
        Ok(data.len())
    }

    /// Sends as many of `packets` as the socket takes right now; returns how many.
    pub fn try_send(&self, packets: &Outgoing, peer: SocketAddr) -> io::Result<usize> {
        if packets.is_empty() {
            return Ok(0);
        }
        self.check(peer);
        let mut wrapped = Outgoing::default();
        for packet in packets.iter() {
            wrapped.push(&self.disguise.wrap(peer, packet));
        }
        wrapped.send(&self.socket, Some(peer))
    }

    fn check(&self, peer: SocketAddr) {
        if let Some(check) = self.disguise.due_check(peer) {
            let _ = self.socket.try_send_to(&check, peer);
        }
    }

    /// Receives the waiting packets that belong to the tunnel, and answers the other end's checks.
    pub async fn recv_batch(&self, incoming: &mut Incoming) -> io::Result<usize> {
        let mut received = self.received.lock().await;
        loop {
            let count = received.receive(&self.socket).await?;
            incoming.clear();
            for index in 0..count {
                let Some(source) = received.source(index) else { continue };
                match self.disguise.unwrap(source, received.packet_mut(index)) {
                    Opened::Packet(place) => {
                        incoming.push(&received.packet(index).0[place], Some(source));
                    }
                    Opened::Answer(answer) => {
                        let _ = self.socket.try_send_to(&answer, source);
                    }
                    Opened::Answered(_) | Opened::Nothing => {}
                }
            }
            if !incoming.is_empty() {
                return Ok(incoming.len());
            }
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
    pub fn set_buffers(&self, bytes: usize) -> io::Result<()> {
        crate::fec_carrier::set_udp_buffers(&self.socket, bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(look: Look) -> (Disguise, Disguise) {
        let key = Key::new(Zeroizing::new([7; 32]));
        (Disguise::new(look, &key, false).unwrap(), Disguise::new(look, &key, true).unwrap())
    }
    fn stranger(look: Look, listens: bool) -> Disguise {
        Disguise::new(look, &Key::new(Zeroizing::new([8; 32])), listens).unwrap()
    }
    fn peer() -> SocketAddr {
        "198.51.100.7:40000".parse().unwrap()
    }
    fn answer(opened: Opened) -> Vec<u8> {
        match opened {
            Opened::Answer(answer) => answer,
            _ => panic!("no answer"),
        }
    }

    #[test]
    fn packets_open_only_at_the_other_end_and_unchanged() {
        for look in [Look::Srtp, Look::Dtls] {
            let (dialer, listener) = pair(look);
            for size in [1, 24, 500, 1300] {
                let payload: Vec<u8> = (0..size).map(|i| i as u8).collect();
                let packet = dialer.wrap(peer(), &payload);
                assert_eq!(packet.len(), size + look.overhead());
                let mut copy = packet.clone();
                let Opened::Packet(place) = listener.unwrap(peer(), &mut copy) else { panic!("{look:?} {size}") };
                assert_eq!(copy[place], payload);
                // Its own packet thrown back, and any changed byte, are dropped.
                assert!(matches!(dialer.unwrap(peer(), &mut packet.clone()), Opened::Nothing));
                for at in [1, 5, 11, look.overhead() - TAG - 1, packet.len() - 1] {
                    let mut changed = packet.clone();
                    changed[at] ^= 0x10;
                    assert!(matches!(listener.unwrap(peer(), &mut changed), Opened::Nothing), "{look:?} byte {at}");
                }
            }
            assert!(matches!(stranger(look, true).unwrap(peer(), &mut dialer.wrap(peer(), b"hello")), Opened::Nothing));
        }
    }

    #[test]
    fn a_call_counts_like_rtp_and_dtls_like_records() {
        let (dialer, _) = pair(Look::Srtp);
        let packets: Vec<Vec<u8>> = (0..3).map(|_| dialer.wrap(peer(), &[0; 100])).collect();
        let sequence = |p: &[u8]| u16::from_be_bytes([p[2], p[3]]);
        assert_eq!(sequence(&packets[1]), sequence(&packets[0]) + 1);
        assert_eq!(packets[0][8..12], packets[2][8..12], "one stream id");
        assert_ne!(packets[0][12..20], packets[1][12..20], "a number of its own");
        assert_eq!(packets[0][0], 0x80);
        let (dialer, _) = pair(Look::Dtls);
        let packets: Vec<Vec<u8>> = (0..2).map(|_| dialer.wrap(peer(), &[0; 100])).collect();
        assert_eq!(packets[0][..11], [23, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, 1]);
        assert_eq!(packets[1][10], 2);
        assert_eq!(usize::from(u16::from_be_bytes([packets[0][11], packets[0][12]])), packets[0].len() - RECORD_HEADER);
    }

    #[test]
    fn checks_are_answered_to_the_other_server_only() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        let (dialer, listener) = pair(Look::Srtp);
        let id = random();
        let request = dialer.check_request(&id);
        assert_eq!(usize::from(u16::from_be_bytes([request[2], request[3]])), request.len() - 20);
        let mut reply = answer(listener.unwrap(peer(), &mut request.clone()));
        assert!(reply.len() <= request.len(), "no amplification");
        // XOR-MAPPED-ADDRESS holds the asker's address.
        assert_eq!(reply[20..24], [0, 0x20, 0, 8]);
        assert_eq!(u16::from_be_bytes([reply[26], reply[27]]) ^ 0x2112, 40000);
        assert!(matches!(dialer.unwrap(peer(), &mut reply), Opened::Answered(Step::Check(got)) if got == id));
        let mut changed = request.clone();
        changed[12] ^= 1;
        assert!(matches!(listener.unwrap(peer(), &mut changed), Opened::Nothing));
        assert!(matches!(stranger(Look::Srtp, true).unwrap(peer(), &mut request.clone()), Opened::Nothing));
    }

    #[test]
    fn the_dtls_opening_goes_through_cookie_hello_and_finish() {
        let (dialer, listener) = pair(Look::Dtls);
        let random = dialer.tagged(b"hello");
        let mut retry = answer(listener.unwrap(peer(), &mut dialer.client_hello(&random, &[])));
        let Opened::Answered(Step::Cookie(cookie)) = dialer.unwrap(peer(), &mut retry) else { panic!("cookie") };
        // A cookie belongs to one address.
        let elsewhere = "203.0.113.9:40000".parse().unwrap();
        let other = answer(listener.unwrap(elsewhere, &mut dialer.client_hello(&random, &cookie)));
        assert_eq!(other[RECORD_HEADER], 3);
        let mut hello = answer(listener.unwrap(peer(), &mut dialer.client_hello(&random, &cookie)));
        assert!(matches!(dialer.unwrap(peer(), &mut hello), Opened::Answered(Step::Hello)));
        let mut finished = answer(listener.unwrap(peer(), &mut dialer.client_finish()));
        assert!(matches!(dialer.unwrap(peer(), &mut finished), Opened::Answered(Step::Finished)));
        // Someone without the key gets no answer at all.
        let other = stranger(Look::Dtls, false);
        for mut message in [other.client_hello(&other.tagged(b"hello"), &[]), other.client_finish()] {
            assert!(matches!(listener.unwrap(peer(), &mut message), Opened::Nothing));
        }
    }

    #[test]
    fn broken_packets_are_dropped() {
        for look in [Look::Srtp, Look::Dtls] {
            let (dialer, listener) = pair(look);
            let samples = [
                dialer.wrap(peer(), &[1; 40]),
                dialer.check_request(&random()),
                dialer.client_finish(),
                dialer.client_hello(&dialer.tagged(b"hello"), &[9; 20]),
            ];
            for sample in samples {
                for length in 0..sample.len() {
                    let _ = listener.unwrap(peer(), &mut sample[..length].to_vec());
                    let _ = dialer.unwrap(peer(), &mut sample[..length].to_vec());
                }
            }
            for kind in 0..=255u8 {
                assert!(matches!(listener.unwrap(peer(), &mut [kind; 90]), Opened::Nothing));
            }
        }
    }
}
