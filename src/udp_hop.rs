//! Port hopping for the UDP carriers (FEC-UDP and KCP).
//!
//! The server listens on its tunnel port and on a range of ports beside it. The client sends from
//! a new local port to a new port of the range now and then (a random time between
//! `every_min_sec` and `every_max_sec`), and at once when it hears nothing back for `stall_ms`:
//! a filter that slows or blocks one UDP flow after a while then only ever sees short flows.
//!
//! Every packet ends with a trailer: the client's random session id, a counter and a tag (HMAC-
//! SHA256 under a key derived from the tunnel key, truncated to 8 bytes) over the direction, the
//! session id, the counter and the packet. The server answers each session from the port and to
//! the address of its newest authenticated packet; a replayed packet (an old counter) is dropped
//! and never moves the answers elsewhere. The tunnel's own encryption inside is unchanged.
use anyhow::{Context, Result, ensure};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{net::UdpSocket, sync::mpsc, task::JoinHandle, time::Instant};
use zeroize::Zeroizing;

/// Bytes the trailer adds to every packet.
pub const OVERHEAD: usize = 8 + 8 + 8;
const DOMAIN: &[u8] = b"eztunnel/udp-port-hop/v1\0";
const TO_SERVER: u8 = 1;
const TO_CLIENT: u8 = 2;
/// A client keeps receiving on a port it left for this long (answers already on the way).
const OLD_PORT_GRACE: Duration = Duration::from_secs(10);
/// A server forgets a session it heard nothing from for this long.
const SESSION_IDLE: Duration = Duration::from_secs(180);
/// Packets waiting between the sockets' readers and the carrier.
const QUEUE: usize = 4096;

#[derive(Clone)]
pub struct Key(Zeroizing<[u8; 32]>);
impl Key {
    pub(crate) fn new(bytes: Zeroizing<[u8; 32]>) -> Self {
        Self(bytes)
    }
}
impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UdpHopKey(REDACTED)")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Options {
    pub enabled: bool,
    /// The range of ports the server also listens on. 0 and 0: the 32 ports after the tunnel port.
    pub first_port: u16,
    pub last_port: u16,
    /// Client: moves to new ports after a random time in this range, in seconds. 0 and 0: only
    /// when the path stalls.
    pub every_min_sec: u32,
    pub every_max_sec: u32,
    /// Client: moves at once when nothing came back for this long while sending, in ms.
    pub stall_ms: u64,
    #[serde(skip)]
    pub key: Option<Key>,
}
impl PartialEq for Key {
    fn eq(&self, other: &Self) -> bool {
        *self.0 == *other.0
    }
}
impl Eq for Key {}
impl Default for Options {
    fn default() -> Self {
        Self {
            enabled: false,
            first_port: 0,
            last_port: 0,
            every_min_sec: 30,
            every_max_sec: 120,
            stall_ms: 3000,
            key: None,
        }
    }
}
impl Options {
    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        ensure!(
            (self.first_port == 0) == (self.last_port == 0),
            "hopping first_port and last_port must both be set, or both 0 (the 32 ports after the tunnel port)"
        );
        if self.first_port != 0 {
            ensure!(
                self.first_port >= 1024 && self.last_port >= self.first_port
                    && u32::from(self.last_port) - u32::from(self.first_port) < 256,
                "hopping ports must be 1 to 256 ports from 1024 up (first_port..last_port)"
            );
        }
        ensure!(
            (self.every_min_sec == 0) == (self.every_max_sec == 0),
            "hopping every_min_sec and every_max_sec must both be set, or both 0 (move only when the path stalls)"
        );
        ensure!(
            self.every_min_sec == 0 || (5..=86_400).contains(&self.every_min_sec) && self.every_max_sec >= self.every_min_sec && self.every_max_sec <= 86_400,
            "hopping every_min_sec must be 5..86400 and every_max_sec from it up to 86400"
        );
        ensure!((500..=60_000).contains(&self.stall_ms), "hopping stall_ms must be 500..60000");
        Ok(())
    }
    /// The hopping ports for a tunnel port `base`.
    pub fn ports(&self, base: u16) -> Result<std::ops::RangeInclusive<u16>> {
        if self.first_port != 0 {
            return Ok(self.first_port..=self.last_port);
        }
        ensure!(base <= u16::MAX - 32, "the tunnel port is too high for the default hopping range; set hopping first_port and last_port");
        Ok(base + 1..=base + 32)
    }
}

type Tag = Hmac<Sha256>;
fn tag(key: &Key, direction: u8, session: &[u8; 8], counter: u64, payload: &[u8]) -> [u8; 8] {
    let mut mac = Tag::new_from_slice(&*key.0).expect("32-byte HMAC key");
    mac.update(DOMAIN);
    mac.update(&[direction]);
    mac.update(session);
    mac.update(&counter.to_be_bytes());
    mac.update(payload);
    mac.finalize().into_bytes()[..8].try_into().unwrap()
}
fn seal(key: &Key, direction: u8, session: &[u8; 8], counter: u64, payload: &[u8]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(payload.len() + OVERHEAD);
    packet.extend_from_slice(payload);
    packet.extend_from_slice(session);
    packet.extend_from_slice(&counter.to_be_bytes());
    packet.extend_from_slice(&tag(key, direction, session, counter, payload));
    packet
}
/// The payload, session id and counter of an authentic packet.
fn open<'a>(key: &Key, direction: u8, packet: &'a [u8]) -> Option<(&'a [u8], [u8; 8], u64)> {
    let end = packet.len().checked_sub(OVERHEAD)?;
    let (payload, trailer) = packet.split_at(end);
    let session: [u8; 8] = trailer[..8].try_into().ok()?;
    let counter = u64::from_be_bytes(trailer[8..16].try_into().ok()?);
    let mut mac = Tag::new_from_slice(&*key.0).expect("32-byte HMAC key");
    mac.update(DOMAIN);
    mac.update(&[direction]);
    mac.update(&session);
    mac.update(&counter.to_be_bytes());
    mac.update(payload);
    // verify_truncated_left compares in constant time.
    mac.verify_truncated_left(&trailer[16..]).ok()?;
    Some((payload, session, counter))
}

/// Counters already seen: the highest, and which of the 1024 below it.
#[derive(Default)]
struct Replay {
    high: u64,
    bits: [u64; 16],
    started: bool,
}
impl Replay {
    /// Accepts `value` once; whether it is the newest so far.
    fn accept(&mut self, value: u64) -> Option<bool> {
        if !self.started {
            self.started = true;
            self.high = value;
            self.bits = [0; 16];
            self.bits[0] = 1;
            return Some(true);
        }
        if value > self.high {
            let shift = (value - self.high).min(1024) as usize;
            let mut next = [0u64; 16];
            for bit in 0..1024 - shift {
                if self.bits[bit / 64] & 1 << (bit % 64) != 0 {
                    let moved = bit + shift;
                    next[moved / 64] |= 1 << (moved % 64);
                }
            }
            next[0] |= 1;
            self.bits = next;
            self.high = value;
            return Some(true);
        }
        let distance = (self.high - value) as usize;
        if distance >= 1024 || self.bits[distance / 64] & 1 << (distance % 64) != 0 {
            return None;
        }
        self.bits[distance / 64] |= 1 << (distance % 64);
        Some(false)
    }
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    rustls::crypto::ring::default_provider()
        .secure_random
        .fill(&mut bytes)
        .expect("system randomness");
    bytes
}
fn random_below(limit: u64) -> u64 {
    if limit == 0 { 0 } else { u64::from_le_bytes(random_bytes()) % limit }
}

/// Reads a socket into `queue` until it fails or the reader is dropped.
fn reader(socket: Arc<UdpSocket>, index: usize, queue: mpsc::Sender<(Vec<u8>, SocketAddr, usize)>) -> JoinHandle<()> {
    tokio::spawn(async move {
        // Up to 64 datagrams per system call, as on a plain UDP carrier: handed on together, so
        // the carrier above gets them as one batch too.
        let mut batch = tokio_kcp::batch::Incoming::new();
        loop {
            match batch.receive(&socket).await {
                Ok(count) => {
                    for index_in_batch in 0..count {
                        let (data, from) = batch.packet(index_in_batch);
                        let Some(from) = from else { continue };
                        if queue.send((data.to_vec(), from, index)).await.is_err() {
                            return;
                        }
                    }
                }
                // An ICMP error from an earlier send, or a blip: the next datagram may be fine.
                Err(error) if matches!(error.kind(), io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted) => {}
                Err(error) => {
                    tracing::debug!(%error, "hopping socket reader stopped");
                    break;
                }
            }
        }
    })
}
struct Reader(JoinHandle<()>);
impl Drop for Reader {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The client end.
pub struct Client {
    key: Key,
    options: Options,
    session: [u8; 8],
    counter: AtomicU64,
    peer: IpAddr,
    ports: Vec<u16>,
    local: Option<String>,
    state: Mutex<ClientState>,
    queue: mpsc::Sender<(Vec<u8>, SocketAddr, usize)>,
    incoming: tokio::sync::Mutex<mpsc::Receiver<(Vec<u8>, SocketAddr, usize)>>,
    /// Stands for the server in the carrier above, whatever ports are in use.
    address: SocketAddr,
    /// Socket buffer size for every new socket (0 = the system's).
    buffer: std::sync::atomic::AtomicUsize,
}
struct ClientState {
    socket: Arc<UdpSocket>,
    port: u16,
    /// Sockets left, kept for answers on the way: (socket, until).
    old: Vec<(Reader, Instant)>,
    reader: Reader,
    next_socket: usize,
    moved: Instant,
    due: Option<Instant>,
    heard: Instant,
    sent_since_heard: bool,
    replay: Replay,
}
impl Client {
    pub async fn open(peer: SocketAddr, options: &Options, local: Option<&str>) -> Result<Self> {
        options.validate()?;
        let key = options.key.clone().context("UDP port hopping requires tunnel_key")?;
        let ports: Vec<u16> = options.ports(peer.port())?.collect();
        let port = ports[random_below(ports.len() as u64) as usize];
        let socket = Arc::new(crate::carrier::udp_for_peer(peer, local).await.context("bind hopping UDP socket")?);
        let (queue, incoming) = mpsc::channel(QUEUE);
        let reader = Reader(reader(socket.clone(), 0, queue.clone()));
        let now = Instant::now();
        let client = Self {
            key,
            options: options.clone(),
            session: random_bytes(),
            counter: AtomicU64::new(0),
            peer: peer.ip(),
            ports,
            local: local.map(str::to_string),
            state: Mutex::new(ClientState {
                socket,
                port,
                old: Vec::new(),
                reader,
                next_socket: 1,
                moved: now,
                due: None,
                heard: now,
                sent_since_heard: false,
                replay: Replay::default(),
            }),
            queue,
            incoming: tokio::sync::Mutex::new(incoming),
            address: peer,
            buffer: std::sync::atomic::AtomicUsize::new(0),
        };
        client.schedule(&mut client.state.lock().unwrap_or_else(|e| e.into_inner()));
        Ok(client)
    }
    /// The address the carrier above uses for the server.
    pub fn peer(&self) -> SocketAddr {
        self.address
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).socket.local_addr()
    }
    /// Sets the socket buffers now and for every socket it moves to.
    pub fn set_buffers(&self, bytes: usize) -> io::Result<()> {
        self.buffer.store(bytes, Ordering::Relaxed);
        let socket = self.state.lock().unwrap_or_else(|e| e.into_inner()).socket.clone();
        crate::fec_carrier::set_udp_buffers(&socket, bytes)
    }
    fn schedule(&self, state: &mut ClientState) {
        state.due = (self.options.every_min_sec > 0).then(|| {
            let spread = u64::from(self.options.every_max_sec - self.options.every_min_sec) * 1000;
            Instant::now() + Duration::from_secs(u64::from(self.options.every_min_sec)) + Duration::from_millis(random_below(spread + 1))
        });
    }
    /// Why the client should move to a new port now, if it should.
    fn move_reason(&self) -> Option<&'static str> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let stall = Duration::from_millis(self.options.stall_ms);
        if state.due.is_some_and(|due| Instant::now() >= due) {
            Some("timer")
        } else if state.sent_since_heard && state.heard.elapsed() >= stall && state.moved.elapsed() >= stall {
            Some("stall")
        } else {
            None
        }
    }
    /// Moves to a new local socket and a new server port when it is time or the path stalls.
    async fn maybe_move(&self) {
        let Some(reason) = self.move_reason() else { return };
        let socket = match crate::carrier::udp_for_peer(SocketAddr::new(self.peer, 1), self.local.as_deref()).await {
            Ok(socket) => {
                let buffer = self.buffer.load(Ordering::Relaxed);
                if buffer > 0
                    && let Err(error) = crate::fec_carrier::set_udp_buffers(&socket, buffer)
                {
                    tracing::debug!(%error, "hopping: socket buffers not set");
                }
                Arc::new(socket)
            }
            Err(error) => {
                tracing::debug!(%error, "hopping: no new socket; staying");
                let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                state.moved = Instant::now();
                self.schedule(&mut state);
                return;
            }
        };
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let index = state.next_socket;
        state.next_socket += 1;
        let reader = Reader(reader(socket.clone(), index, self.queue.clone()));
        let old_reader = std::mem::replace(&mut state.reader, reader);
        state.old.retain(|(_, until)| Instant::now() < *until);
        state.old.push((old_reader, Instant::now() + OLD_PORT_GRACE));
        state.socket = socket;
        let mut port = state.port;
        if self.ports.len() > 1 {
            while port == state.port {
                port = self.ports[random_below(self.ports.len() as u64) as usize];
            }
        }
        state.port = port;
        state.moved = Instant::now();
        // A stall restarts its count from the move.
        state.heard = Instant::now();
        state.sent_since_heard = false;
        self.schedule(&mut state);
        crate::transport_metrics::HOP_CHANGES.fetch_add(1, Ordering::Relaxed);
        tracing::debug!(reason, port, "hopping: moved to a new port");
    }
    pub async fn send(&self, payload: &[u8]) -> io::Result<usize> {
        self.maybe_move().await;
        let counter = self.counter.fetch_add(1, Ordering::Relaxed);
        let packet = seal(&self.key, TO_SERVER, &self.session, counter, payload);
        let (socket, port) = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.sent_since_heard = true;
            (state.socket.clone(), state.port)
        };
        socket.send_to(&packet, SocketAddr::new(self.peer, port)).await?;
        Ok(payload.len())
    }
    /// Sends without waiting, when the socket takes the packet now and no move is due; false
    /// otherwise (the caller then uses `send`, which moves and waits).
    pub fn try_send(&self, payload: &[u8]) -> io::Result<bool> {
        if self.move_reason().is_some() {
            return Ok(false);
        }
        let (socket, port) = {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (state.socket.clone(), state.port)
        };
        let counter = self.counter.fetch_add(1, Ordering::Relaxed);
        let packet = seal(&self.key, TO_SERVER, &self.session, counter, payload);
        match socket.try_send_to(&packet, SocketAddr::new(self.peer, port)) {
            Ok(_) => {
                self.state.lock().unwrap_or_else(|e| e.into_inner()).sent_since_heard = true;
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(false),
            Err(error) => Err(error),
        }
    }
    /// The payload of an authentic answer from the server (and notes that the path works).
    fn accept<'a>(&self, packet: &'a [u8], from: SocketAddr) -> Option<&'a [u8]> {
        if from.ip() != self.peer && from.ip().to_canonical() != self.peer.to_canonical() {
            return None;
        }
        let (payload, session, counter) = open(&self.key, TO_CLIENT, packet)?;
        if session != self.session {
            return None;
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.replay.accept(counter)?;
        state.heard = Instant::now();
        state.sent_since_heard = false;
        crate::transport_metrics::HOP_RX.fetch_add(1, Ordering::Relaxed);
        Some(payload)
    }
    pub async fn recv(&self) -> io::Result<(Vec<u8>, SocketAddr)> {
        let mut incoming = self.incoming.lock().await;
        loop {
            let (packet, from, _) = incoming.recv().await.ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
            if let Some(payload) = self.accept(&packet, from) {
                return Ok((payload.to_vec(), self.address));
            }
        }
    }
    /// Waits for one authentic packet, then takes every one already waiting, up to the batch.
    pub async fn recv_batch(&self, batch: &mut tokio_kcp::batch::Incoming) -> io::Result<usize> {
        let mut incoming = self.incoming.lock().await;
        batch.clear();
        while !batch.is_full() {
            let item = if batch.is_empty() {
                let item = incoming.recv().await.ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
                // A reader hands over a whole batch at once: let it finish before taking the rest.
                if incoming.is_empty() {
                    tokio::task::yield_now().await;
                }
                item
            } else {
                match incoming.try_recv() {
                    Ok(item) => item,
                    Err(_) => break,
                }
            };
            let (packet, from, _) = item;
            if let Some(payload) = self.accept(&packet, from) {
                batch.push(payload, Some(self.address));
            }
        }
        Ok(batch.len())
    }
}

/// The server end: the tunnel port and the hopping ports.
pub struct Server {
    key: Key,
    sockets: Vec<Arc<UdpSocket>>,
    _readers: Vec<Reader>,
    incoming: tokio::sync::Mutex<mpsc::Receiver<(Vec<u8>, SocketAddr, usize)>>,
    sessions: Mutex<HashMap<[u8; 8], Session>>,
    /// Session ids by the address that stands for them.
    by_address: Mutex<HashMap<SocketAddr, [u8; 8]>>,
    most_sessions: usize,
    most_per_ip: usize,
    address: SocketAddr,
}
struct Session {
    /// The socket (index) and address of the newest authenticated packet.
    socket: usize,
    from: SocketAddr,
    replay: Replay,
    counter: u64,
    heard: Instant,
    address: SocketAddr,
}
/// The address that stands for a session above (an IPv6 unique-local address, never on the wire).
fn session_address(session: &[u8; 8]) -> SocketAddr {
    let mut octets = [0u8; 16];
    octets[0] = 0xfd;
    octets[1] = 0x68;
    octets[8..].copy_from_slice(session);
    SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), 1)
}
impl Server {
    pub async fn bind(address: &str, options: &Options, most_sessions: usize, most_per_ip: usize) -> Result<Self> {
        options.validate()?;
        let key = options.key.clone().context("UDP port hopping requires tunnel_key")?;
        let base: SocketAddr = tokio::net::lookup_host(address).await?.next().context("hopping listener has no address")?;
        let mut sockets = vec![Arc::new(UdpSocket::bind(base).await.context("bind the tunnel port")?)];
        let base = sockets[0].local_addr()?;
        for port in options.ports(base.port())? {
            if port == base.port() {
                continue;
            }
            let socket = UdpSocket::bind(SocketAddr::new(base.ip(), port))
                .await
                .with_context(|| format!("bind hopping port {port} (is another program using it?)"))?;
            sockets.push(Arc::new(socket));
        }
        let (queue, incoming) = mpsc::channel(QUEUE);
        let readers = sockets.iter().enumerate().map(|(index, socket)| Reader(reader(socket.clone(), index, queue.clone()))).collect();
        Ok(Self {
            key,
            sockets,
            _readers: readers,
            incoming: tokio::sync::Mutex::new(incoming),
            sessions: Mutex::new(HashMap::new()),
            by_address: Mutex::new(HashMap::new()),
            most_sessions: most_sessions.max(1),
            most_per_ip: if most_per_ip == 0 { usize::MAX } else { most_per_ip },
            address: base,
        })
    }
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }
    /// Sets the socket buffers of every port.
    pub fn set_buffers(&self, bytes: usize) -> io::Result<()> {
        for socket in &self.sockets {
            crate::fec_carrier::set_udp_buffers(socket, bytes)?;
        }
        Ok(())
    }
    /// The real address a session was last heard from.
    pub fn real_address(&self, address: SocketAddr) -> Option<SocketAddr> {
        let session = *self.by_address.lock().unwrap_or_else(|e| e.into_inner()).get(&address)?;
        self.sessions.lock().unwrap_or_else(|e| e.into_inner()).get(&session).map(|s| s.from)
    }
    pub async fn recv(&self) -> io::Result<(Vec<u8>, SocketAddr)> {
        let mut incoming = self.incoming.lock().await;
        loop {
            let (packet, from, socket) = incoming.recv().await.ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
            if let Some((payload, address)) = self.accept(&packet, from, socket) {
                return Ok((payload.to_vec(), address));
            }
        }
    }
    /// Waits for one authentic packet, then takes every one already waiting, up to the batch.
    pub async fn recv_batch(&self, batch: &mut tokio_kcp::batch::Incoming) -> io::Result<usize> {
        let mut incoming = self.incoming.lock().await;
        batch.clear();
        while !batch.is_full() {
            let item = if batch.is_empty() {
                let item = incoming.recv().await.ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
                // A reader hands over a whole batch at once: let it finish before taking the rest.
                if incoming.is_empty() {
                    tokio::task::yield_now().await;
                }
                item
            } else {
                match incoming.try_recv() {
                    Ok(item) => item,
                    Err(_) => break,
                }
            };
            let (packet, from, socket) = item;
            if let Some((payload, address)) = self.accept(&packet, from, socket) {
                batch.push(payload, Some(address));
            }
        }
        Ok(batch.len())
    }
    /// The payload of an authentic packet and the address that stands for its session; the
    /// newest one moves the session's answers to its port and address.
    fn accept<'a>(&self, packet: &'a [u8], from: SocketAddr, socket: usize) -> Option<(&'a [u8], SocketAddr)> {
        {
            let (payload, session, counter) = open(&self.key, TO_SERVER, packet)?;
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            if !sessions.contains_key(&session) {
                sessions.retain(|_, s| s.heard.elapsed() < SESSION_IDLE);
                let from_ip = sessions.values().filter(|s| s.from.ip() == from.ip()).count();
                if sessions.len() >= self.most_sessions || from_ip >= self.most_per_ip {
                    return None;
                }
                let address = session_address(&session);
                let mut by_address = self.by_address.lock().unwrap_or_else(|e| e.into_inner());
                by_address.retain(|_, id| sessions.contains_key(id));
                by_address.insert(address, session);
                sessions.insert(session, Session { socket, from, replay: Replay::default(), counter: 0, heard: Instant::now(), address });
            }
            let entry = sessions.get_mut(&session).expect("inserted");
            let newest = entry.replay.accept(counter)?;
            if newest {
                entry.socket = socket;
                entry.from = from;
            }
            entry.heard = Instant::now();
            crate::transport_metrics::HOP_RX.fetch_add(1, Ordering::Relaxed);
            Some((payload, entry.address))
        }
    }
    /// Sends without waiting; false when the socket would have to wait.
    pub fn try_send_to(&self, payload: &[u8], address: SocketAddr) -> io::Result<bool> {
        let (packet, socket, to) = self.sealed(payload, address)?;
        match socket.try_send_to(&packet, to) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(false),
            Err(error) => Err(error),
        }
    }
    /// The packet for a session, with the socket and address to send it from and to.
    fn sealed(&self, payload: &[u8], address: SocketAddr) -> io::Result<(Vec<u8>, Arc<UdpSocket>, SocketAddr)> {
        let session = *self
            .by_address
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&address)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "hopping session not known"))?;
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let entry = sessions.get_mut(&session).ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "hopping session gone"))?;
        let counter = entry.counter;
        entry.counter += 1;
        Ok((seal(&self.key, TO_CLIENT, &session, counter, payload), self.sockets[entry.socket].clone(), entry.from))
    }
    pub async fn send_to(&self, payload: &[u8], address: SocketAddr) -> io::Result<usize> {
        let (packet, socket, to) = self.sealed(payload, address)?;
        socket.send_to(&packet, to).await?;
        Ok(payload.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(first: u16, last: u16) -> Options {
        Options {
            enabled: true,
            first_port: first,
            last_port: last,
            every_min_sec: 5,
            every_max_sec: 5,
            stall_ms: 500,
            key: Some(Key::new(Zeroizing::new([7; 32]))),
        }
    }

    #[test]
    fn a_packet_opens_only_with_its_key_direction_and_bytes() {
        let key = Key::new(Zeroizing::new([1; 32]));
        let packet = seal(&key, TO_SERVER, &[2; 8], 9, b"payload");
        assert_eq!(packet.len(), 7 + OVERHEAD);
        assert_eq!(open(&key, TO_SERVER, &packet), Some((&b"payload"[..], [2; 8], 9)));
        assert_eq!(open(&key, TO_CLIENT, &packet), None, "a reflected packet");
        assert_eq!(open(&Key::new(Zeroizing::new([3; 32])), TO_SERVER, &packet), None);
        for position in 0..packet.len() {
            let mut changed = packet.clone();
            changed[position] ^= 0x40;
            assert_eq!(open(&key, TO_SERVER, &changed), None, "byte {position}");
        }
        assert_eq!(open(&key, TO_SERVER, &packet[..OVERHEAD - 1]), None);
        assert!(!packet.starts_with(b"EZ"), "no marker in front");
    }

    #[test]
    fn counters_are_accepted_once_and_only_the_newest_moves_the_answers() {
        let mut replay = Replay::default();
        assert_eq!(replay.accept(10), Some(true));
        assert_eq!(replay.accept(10), None);
        assert_eq!(replay.accept(8), Some(false), "late but new");
        assert_eq!(replay.accept(8), None);
        assert_eq!(replay.accept(11), Some(true));
        assert_eq!(replay.accept(3000), Some(true));
        assert_eq!(replay.accept(11), None, "too old to tell");
        assert_eq!(replay.accept(2999), Some(false));
    }

    #[test]
    fn options_are_checked() {
        assert!(Options::default().validate().is_ok(), "off");
        assert!(options(0, 0).validate().is_ok());
        assert_eq!(options(0, 0).ports(4000).unwrap(), 4001..=4032);
        assert_eq!(options(40000, 40003).ports(4000).unwrap(), 40000..=40003);
        assert!(options(0, 0).ports(65_530).is_err());
        assert!(options(40000, 0).validate().is_err());
        assert!(options(500, 600).validate().is_err());
        assert!(options(40000, 40300).validate().is_err());
        let mut stall_only = options(0, 0);
        stall_only.every_min_sec = 0;
        stall_only.every_max_sec = 0;
        assert!(stall_only.validate().is_ok());
        stall_only.every_max_sec = 10;
        assert!(stall_only.validate().is_err());
        let mut fast = options(0, 0);
        fast.stall_ms = 100;
        assert!(fast.validate().is_err());
    }

    async fn free_range(count: u16) -> u16 {
        // Ports that are free now (bound and released), in a row.
        loop {
            let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let first = probe.local_addr().unwrap().port();
            drop(probe);
            if first > u16::MAX - count - 1 {
                continue;
            }
            let mut held = Vec::new();
            for port in first..first + count {
                match UdpSocket::bind(("127.0.0.1", port)).await {
                    Ok(socket) => held.push(socket),
                    Err(_) => break,
                }
            }
            if held.len() == usize::from(count) {
                return first;
            }
        }
    }

    #[tokio::test]
    async fn the_client_moves_and_the_server_follows() -> Result<()> {
        let first = free_range(9).await;
        let mut server_options = options(first + 1, first + 8);
        server_options.every_min_sec = 0;
        server_options.every_max_sec = 0;
        let server = Arc::new(Server::bind(&format!("127.0.0.1:{first}"), &server_options, 16, 4).await?);
        let echo = {
            let server = server.clone();
            tokio::spawn(async move {
                while let Ok((packet, address)) = server.recv().await {
                    let _ = server.send_to(&packet, address).await;
                }
            })
        };
        let client = Client::open(server.local_addr(), &options(first + 1, first + 8), None).await?;
        let mut ports = std::collections::HashSet::new();
        for round in 0..6u8 {
            client.send(&[round; 40]).await?;
            let (back, from) = tokio::time::timeout(Duration::from_secs(5), client.recv()).await??;
            assert_eq!(back, vec![round; 40]);
            assert_eq!(from, server.local_addr(), "always the same address above");
            ports.insert(client.local_addr()?.port());
            // Force a move on the next send.
            client.state.lock().unwrap().due = Some(Instant::now());
        }
        assert!(ports.len() >= 5, "a new local port each time: {ports:?}");
        echo.abort();
        Ok(())
    }

    #[tokio::test]
    async fn a_replayed_packet_never_moves_the_answers() -> Result<()> {
        let first = free_range(3).await;
        let mut options = options(first + 1, first + 2);
        options.every_min_sec = 0;
        options.every_max_sec = 0;
        let server = Server::bind(&format!("127.0.0.1:{first}"), &options, 16, 4).await?;
        let key = options.key.clone().unwrap();
        let real = UdpSocket::bind("127.0.0.1:0").await?;
        let attacker = UdpSocket::bind("127.0.0.1:0").await?;
        let packet = seal(&key, TO_SERVER, &[5; 8], 0, b"hello");
        real.send_to(&packet, server.local_addr()).await?;
        let (_, address) = server.recv().await?;
        assert_eq!(server.real_address(address), Some(real.local_addr()?));
        // The same packet again from elsewhere, and a forged one: neither is accepted.
        attacker.send_to(&packet, server.local_addr()).await?;
        let mut forged = seal(&key, TO_SERVER, &[5; 8], 1, b"hello");
        forged[0] ^= 1;
        attacker.send_to(&forged, server.local_addr()).await?;
        // A genuine newer packet still arrives, and stays with the real address.
        real.send_to(&seal(&key, TO_SERVER, &[5; 8], 2, b"again"), server.local_addr()).await?;
        let (payload, _) = tokio::time::timeout(Duration::from_secs(5), server.recv()).await??;
        assert_eq!(payload, b"again");
        assert_eq!(server.real_address(address), Some(real.local_addr()?));
        Ok(())
    }

    #[tokio::test]
    async fn a_client_that_hears_nothing_moves_on_its_own() -> Result<()> {
        let first = free_range(3).await;
        let mut options = options(first + 1, first + 2);
        options.every_min_sec = 0;
        options.every_max_sec = 0;
        // Nothing listens: every send stalls.
        let client = Client::open(format!("127.0.0.1:{first}").parse()?, &options, None).await?;
        let start = client.local_addr()?.port();
        client.send(b"x").await?;
        tokio::time::sleep(Duration::from_millis(600)).await;
        client.send(b"x").await?;
        assert_ne!(client.local_addr()?.port(), start, "moved after the stall");
        Ok(())
    }
}
