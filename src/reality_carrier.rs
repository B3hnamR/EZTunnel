//! The REALITY carrier: the listening side is a reality of a real website that the owner chooses.
//!
//! Whoever connects talks to that website: every byte is passed on to it and back, so a browser, a
//! scanner or a filter that tries the port gets the site's own handshake, certificate and pages.
//! The dialing side does the same: a real TLS 1.3 handshake with the website, through the listening
//! side. Then it sends one record that only a holder of the tunnel key can make, because its key
//! comes from the tunnel key and the two random values of this very handshake. The listening side
//! recognises it, lets go of the website, and the connection is the tunnel's from there on, in
//! records of the same form and sizes as TLS 1.3 application data.
//!
//! A recorded connection is of no use to anybody: the website answers each handshake with a new
//! random value, so an old record opens nothing and goes to the website like any other.
use crate::{
    carrier::{BoxIo, ManagedIo},
    config::{ClientPath, Listener},
    limits::{AcceptBackoff, PendingLimiter},
};
use anyhow::{Context, Result, bail, ensure};
use bytes::{Buf, BytesMut};
use hkdf::Hkdf;
use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::{
    future::poll_fn,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context as TaskContext, Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpSocket, TcpStream},
    sync::mpsc,
    task::{JoinHandle, JoinSet},
    time::timeout,
};
use zeroize::Zeroizing;

const HEADER: usize = 5;
/// The longest record TLS allows: 2^14 bytes and 256 for what encryption adds.
const MAX_RECORD: usize = 16_384 + 256;
const CHUNK: usize = 16_384;
const HANDSHAKE: u8 = 22;
const DATA: u8 = 23;
const ALERT: u8 = 21;
/// The body of the alert that ends a TLS connection.
const CLOSE_NOTIFY: [u8; 2] = [1, 0];
/// Encrypted records looked at before a connection is taken for a visitor's. Ours is the second:
/// the first ends the handshake.
const LOOKS: usize = 8;
/// Records of the website that may still arrive after ours was sent (session tickets).
const LATE_RECORDS: usize = 64;
const SITE_CONNECT: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_secs(60);
const VISIT: Duration = Duration::from_secs(600);
const CONNECTIONS: usize = 4096;
const CONNECTIONS_PER_IP: usize = 1024;
const VISITORS: usize = 512;
/// One address cannot take every place and so make the port stop looking like the website.
const VISITORS_PER_IP: usize = 64;

/// `reality`: the same on both servers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Options {
    /// The website, as `www.example.com` or `www.example.com:443`. It has to speak TLS 1.3, and the
    /// listening server has to reach it.
    pub site: String,
    /// Listening side: the website's IP address, for a server whose name lookups are not to be
    /// trusted. Absent: the name is looked up for every connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<IpAddr>,
}

impl Options {
    /// Connects to the website, from this server's address `from` first: on a server with several,
    /// the one a visitor reached certainly works, and the system's default one may not.
    async fn dial(&self, from: Option<IpAddr>) -> Result<TcpStream> {
        let (host, port) = self.site()?;
        let targets: Vec<SocketAddr> = match self.address {
            Some(address) => vec![(address, port).into()],
            None => tokio::net::lookup_host((host.as_str(), port))
                .await
                .map_err(|error| anyhow::anyhow!("this server cannot look up {host} ({error}); give the website's IP address"))?
                .collect(),
        };
        let mut reason = None;
        for target in targets {
            if let Some(from) = from.filter(|from| from.is_ipv4() == target.is_ipv4()) {
                let socket = if from.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
                if socket.bind((from, 0).into()).is_ok()
                    && let Ok(Ok(stream)) = timeout(SITE_CONNECT / 3, socket.connect(target)).await
                {
                    return Ok(stream);
                }
            }
            match timeout(SITE_CONNECT / 3, TcpStream::connect(target)).await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(error)) => reason = Some(error.to_string()),
                Err(_) => reason = Some("no answer".into()),
            }
        }
        bail!("{host} does not answer this server: {}", reason.unwrap_or_else(|| "it has no address".into()))
    }

    /// The website's name and port.
    pub fn site(&self) -> Result<(String, u16)> {
        let (host, port) = match self.site.rsplit_once(':') {
            Some((host, port)) => (host, port.parse::<u16>().ok().filter(|port| *port != 0).context("the website's port must be 1 to 65535")?),
            None => (self.site.as_str(), 443),
        };
        let label = |l: &str| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') && !l.starts_with('-') && !l.ends_with('-');
        ensure!(
            host.len() <= 253 && host.contains('.') && host.split('.').all(label) && host.parse::<std::net::Ipv4Addr>().is_err(),
            "REALITY needs the name of a real website, such as www.example.com"
        );
        Ok((host.to_ascii_lowercase(), port))
    }
}

/// The secret both ends derive from the tunnel key.
#[derive(Clone)]
pub struct Key(Arc<Zeroizing<[u8; 32]>>);

impl Key {
    pub(crate) fn new(bytes: Zeroizing<[u8; 32]>) -> Self {
        Self(Arc::new(bytes))
    }
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("reality::Key(..)")
    }
}

// ---- records --------------------------------------------------------------------------------

/// Seals or opens the records of one direction.
struct Direction {
    key: LessSafeKey,
    iv: [u8; 12],
    count: u64,
}

/// The two directions of a connection: from the dialing side, and from the listening side.
fn directions(key: &Key, client_random: &[u8; 32], server_random: &[u8; 32]) -> Result<(Direction, Direction)> {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(client_random);
    salt[32..].copy_from_slice(server_random);
    let secret = Hkdf::<Sha256>::new(Some(&salt), &key.0[..]);
    let direction = |label: &[u8]| -> Result<Direction> {
        let mut material = Zeroizing::new([0u8; 28]);
        secret.expand(label, &mut material[..]).map_err(|_| anyhow::anyhow!("derive the record keys"))?;
        let key = UnboundKey::new(&AES_128_GCM, &material[..16]).map_err(|_| anyhow::anyhow!("derive the record keys"))?;
        Ok(Direction { key: LessSafeKey::new(key), iv: material[16..].try_into()?, count: 0 })
    };
    Ok((direction(b"eztunnel twin v1 dialing")?, direction(b"eztunnel twin v1 listening")?))
}

impl Direction {
    fn nonce(&self) -> Nonce {
        let mut nonce = self.iv;
        for (byte, count) in nonce[4..].iter_mut().zip(self.count.to_be_bytes()) {
            *byte ^= count;
        }
        Nonce::assume_unique_for_key(nonce)
    }

    /// One record, built as TLS 1.3 builds it: the data, its type, `padding` zeros, and the tag.
    fn seal(&mut self, kind: u8, data: &[u8], padding: usize) -> Result<Vec<u8>> {
        let inner = data.len() + 1 + padding;
        let length = u16::try_from(inner + AES_128_GCM.tag_len())?;
        let mut record = Vec::with_capacity(HEADER + usize::from(length));
        record.extend_from_slice(&[DATA, 3, 3]);
        record.extend_from_slice(&length.to_be_bytes());
        record.extend_from_slice(data);
        record.push(kind);
        record.resize(HEADER + inner, 0);
        let (header, body) = record.split_at_mut(HEADER);
        let tag = self.key.seal_in_place_separate_tag(self.nonce(), Aad::from(&*header), body).map_err(|_| anyhow::anyhow!("seal a record"))?;
        record.extend_from_slice(tag.as_ref());
        self.count += 1;
        Ok(record)
    }

    /// What a record of ours holds, or `None` when it is not the next one of this direction.
    fn open(&mut self, record: &[u8]) -> Option<(u8, Vec<u8>)> {
        if record.len() < HEADER || record[0] != DATA {
            return None;
        }
        let mut body = record[HEADER..].to_vec();
        let size = self.key.open_in_place(self.nonce(), Aad::from(&record[..HEADER]), &mut body).ok()?.len();
        body.truncate(size);
        let end = body.iter().rposition(|byte| *byte != 0)?;
        let kind = body[end];
        body.truncate(end);
        self.count += 1;
        Some((kind, body))
    }
}

/// What comes next on a connection.
#[derive(Debug)]
enum Next {
    Record(BytesMut),
    /// The connection ended between two records.
    End,
    /// Not TLS, or cut inside a record. The bytes are still in the buffer.
    Other,
}

/// Cuts a byte stream into TLS records. What was read too far stays here for whoever reads next.
#[derive(Default)]
struct Records {
    buffer: BytesMut,
}

impl Records {
    /// The whole record at the front, if it is there. `Err`: this is not TLS.
    fn take(&mut self) -> std::result::Result<Option<BytesMut>, ()> {
        let head = &self.buffer[..self.buffer.len().min(HEADER)];
        if head.first().is_some_and(|kind| !(20..=23).contains(kind)) || head.get(1).is_some_and(|major| *major != 3) {
            return Err(());
        }
        if head.len() < HEADER {
            return Ok(None);
        }
        let length = usize::from(u16::from_be_bytes([head[3], head[4]]));
        if length > MAX_RECORD {
            return Err(());
        }
        Ok((self.buffer.len() >= HEADER + length).then(|| self.buffer.split_to(HEADER + length)))
    }

    fn poll_next<R: AsyncRead + Unpin>(&mut self, input: &mut R, cx: &mut TaskContext<'_>) -> Poll<io::Result<Next>> {
        loop {
            match self.take() {
                Ok(Some(record)) => return Poll::Ready(Ok(Next::Record(record))),
                Err(()) => return Poll::Ready(Ok(Next::Other)),
                Ok(None) => {}
            }
            let mut chunk = [std::mem::MaybeUninit::uninit(); 16_384];
            let mut chunk = ReadBuf::uninit(&mut chunk);
            ready!(Pin::new(&mut *input).poll_read(cx, &mut chunk))?;
            if chunk.filled().is_empty() {
                return Poll::Ready(Ok(if self.buffer.is_empty() { Next::End } else { Next::Other }));
            }
            self.buffer.extend_from_slice(chunk.filled());
        }
    }

    /// May be dropped while it waits: nothing that arrived is lost.
    async fn next<R: AsyncRead + Unpin>(&mut self, input: &mut R) -> io::Result<Next> {
        poll_fn(|cx| self.poll_next(input, cx)).await
    }
}

/// The random value that marks a server's request for another hello; the real answer follows it.
const ANOTHER_HELLO: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb,
    0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Reads the random value out of one side's hello, however it is cut into records.
struct Hello {
    wanted: u8,
    buffer: Vec<u8>,
    random: Option<[u8; 32]>,
}

impl Hello {
    fn client() -> Self {
        Self { wanted: 1, buffer: Vec::new(), random: None }
    }

    fn server() -> Self {
        Self { wanted: 2, ..Self::client() }
    }

    fn see(&mut self, record: &[u8]) {
        if self.random.is_some() || record[0] != HANDSHAKE || self.buffer.len() > 65_536 {
            return;
        }
        self.buffer.extend_from_slice(&record[HEADER..]);
        while self.buffer.len() >= 4 {
            let length = 4 + (usize::from(self.buffer[1]) << 16 | usize::from(self.buffer[2]) << 8 | usize::from(self.buffer[3]));
            if self.buffer[0] == self.wanted {
                let Some(random) = self.buffer.get(6..38) else { return };
                if random != ANOTHER_HELLO {
                    self.random = random.try_into().ok();
                    self.buffer = Vec::new();
                    return;
                }
            }
            if self.buffer.len() < length {
                return;
            }
            self.buffer.drain(..length);
        }
    }
}

/// Carries the tunnel over an opened connection. `first`: data that came with the first record.
/// `late`: records of the website may still arrive before the first one of the other side.
fn tunnel<R, W>(mut input: R, mut records: Records, mut output: W, mut sealing: Direction, mut opening: Direction, first: Vec<u8>, late: bool) -> BoxIo
where
    R: AsyncRead + Send + Unpin + 'static,
    W: AsyncWrite + Send + Unpin + 'static,
{
    let (io, bridge) = tokio::io::duplex(65_536);
    let task = tokio::spawn(async move {
        let (mut from_tunnel, mut to_tunnel) = tokio::io::split(bridge);
        let upload = async {
            let mut buffer = vec![0; CHUNK];
            loop {
                let count = from_tunnel.read(&mut buffer).await?;
                let record = if count == 0 { sealing.seal(ALERT, &CLOSE_NOTIFY, 0)? } else { sealing.seal(DATA, &buffer[..count], 0)? };
                output.write_all(&record).await?;
                output.flush().await?;
                if count == 0 {
                    output.shutdown().await?;
                    return anyhow::Ok(());
                }
            }
        };
        let download = async {
            to_tunnel.write_all(&first).await?;
            let mut late = if late { LATE_RECORDS } else { 0 };
            loop {
                let Next::Record(record) = records.next(&mut input).await? else { break };
                match opening.open(&record) {
                    Some((DATA, data)) => to_tunnel.write_all(&data).await?,
                    Some(_) => break,
                    None if late > 0 => { late -= 1; continue; }
                    None => bail!("a record that is not the other server's"),
                }
                late = 0;
            }
            to_tunnel.shutdown().await?;
            anyhow::Ok(())
        };
        if let Err(error) = tokio::try_join!(upload, download) {
            tracing::debug!(%error, "REALITY carrier ended");
        }
    });
    Box::new(ManagedIo { io, task })
}

// ---- dialing side ---------------------------------------------------------------------------

struct Watched {
    io: BoxIo,
    records: Records,
    /// The part of the current record the TLS client has not read yet.
    handing_out: BytesMut,
    sent: Records,
    client: Hello,
    server: Hello,
}

/// A connection the TLS client works on while the two hellos are read along. The client gets one
/// record at a time, so after its handshake nothing of ours is inside it.
#[derive(Clone)]
struct Watch(Arc<Mutex<Option<Watched>>>);

impl Watch {
    fn with<T>(&self, work: impl FnOnce(&mut Watched) -> Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        let mut inner = self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        match inner.as_mut() {
            Some(watched) => work(watched),
            None => Poll::Ready(Err(io::ErrorKind::NotConnected.into())),
        }
    }
}

impl AsyncRead for Watch {
    fn poll_read(self: Pin<&mut Self>, cx: &mut TaskContext<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.with(|w| {
            if w.handing_out.is_empty() {
                match ready!(w.records.poll_next(&mut w.io, cx))? {
                    Next::Record(record) => {
                        w.server.see(&record);
                        w.handing_out = record;
                    }
                    // The TLS client says what is wrong with it.
                    Next::Other => w.handing_out = std::mem::take(&mut w.records.buffer),
                    Next::End => return Poll::Ready(Ok(())),
                }
            }
            let count = out.remaining().min(w.handing_out.len());
            out.put_slice(&w.handing_out[..count]);
            w.handing_out.advance(count);
            Poll::Ready(Ok(()))
        })
    }
}

impl AsyncWrite for Watch {
    fn poll_write(self: Pin<&mut Self>, cx: &mut TaskContext<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        self.with(|w| {
            let count = ready!(Pin::new(&mut w.io).poll_write(cx, data))?;
            if w.client.random.is_none() {
                w.sent.buffer.extend_from_slice(&data[..count]);
                while let Ok(Some(record)) = w.sent.take() {
                    w.client.see(&record);
                }
            }
            Poll::Ready(Ok(count))
        })
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.with(|w| Pin::new(&mut w.io).poll_flush(cx))
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.with(|w| Pin::new(&mut w.io).poll_shutdown(cx))
    }
}

pub(crate) async fn connect(path: &ClientPath) -> Result<BoxIo> {
    let (host, _) = path.reality.as_ref().context("REALITY needs reality.site")?.site()?;
    let key = path.reality_key.as_ref().context("REALITY needs tunnel_key")?;
    let io = crate::carrier::dial_for_tls(&path.addr, path).await?;
    let watch = Watch(Arc::new(Mutex::new(Some(Watched {
        io,
        records: Records::default(),
        handing_out: BytesMut::new(),
        sent: Records::default(),
        client: Hello::client(),
        server: Hello::server(),
    }))));
    let mut visit = path.clone();
    visit.server_name = Some(host.clone());
    // The website's certificate is checked as a browser checks it: one that accepts any would show
    // that it is not a browser.
    crate::carrier::tls_handshake(&visit, Box::new(watch.clone()))
        .await
        .with_context(|| format!("the handshake with {host} through the other server (can that server reach it, and does it speak TLS 1.3?)"))?;
    let watched = watch.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).take().context("the connection is gone")?;
    let (Some(client), Some(server)) = (watched.client.random, watched.server.random) else {
        bail!("the hellos of the handshake were not seen");
    };
    ensure!(watched.handing_out.is_empty(), "the handshake ended inside a record");
    let (mut sealing, opening) = directions(key, &client, &server)?;
    let (input, mut output) = tokio::io::split(watched.io);
    // The record that makes this connection the tunnel's, as long as a browser's first request.
    let padding = 60 + crate::stealth::random_below(500)? as usize;
    output.write_all(&sealing.seal(DATA, &[], padding)?).await?;
    output.flush().await?;
    Ok(tunnel(input, watched.records, output, sealing, opening, Vec::new(), true))
}

// ---- listening side -------------------------------------------------------------------------

pub struct Acceptor {
    incoming: mpsc::Receiver<(BoxIo, IpAddr)>,
    address: SocketAddr,
    task: JoinHandle<()>,
}

impl Drop for Acceptor {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Door {
    website: Options,
    key: Key,
    calls: mpsc::Sender<(BoxIo, IpAddr)>,
    visitors: Arc<PendingLimiter>,
    congestion: Option<String>,
}

impl Acceptor {
    pub async fn bind(listener: &Listener) -> Result<Self> {
        let website = listener.reality.clone().context("REALITY needs reality.site")?;
        website.site()?;
        let key = listener.reality_key.clone().context("REALITY needs tunnel_key")?;
        let socket = TcpListener::bind(&listener.addr).await.context("bind TCP listener")?;
        let address = socket.local_addr()?;
        let (calls, incoming) = mpsc::channel(256);
        let door = Arc::new(Door { website, key, calls, visitors: PendingLimiter::new(VISITORS, VISITORS_PER_IP), congestion: listener.tcp_congestion.clone() });
        let task = tokio::spawn(async move {
            let slots = PendingLimiter::new(CONNECTIONS, CONNECTIONS_PER_IP);
            let mut backoff = AcceptBackoff::new();
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = socket.accept() => {
                        let (tcp, peer) = match accepted {
                            Ok(accepted) => { backoff.succeeded(); accepted }
                            Err(error) => {
                                if backoff.failed("REALITY accept", error).await.is_err() { break; }
                                continue;
                            }
                        };
                        let Some(slot) = slots.try_enter(Some(peer.ip())) else { continue };
                        let door = door.clone();
                        connections.spawn(async move {
                            let _slot = slot;
                            if let Err(error) = door.answer(tcp, peer.ip()).await {
                                tracing::debug!(%error, "REALITY connection ended");
                            }
                        });
                    }
                    _ = connections.join_next(), if !connections.is_empty() => {}
                }
            }
        });
        Ok(Self { incoming, address, task })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }

    /// The next tunnel connection, with the address it came from.
    pub async fn accept(&mut self) -> Result<(BoxIo, IpAddr)> {
        self.incoming.recv().await.context("REALITY listener stopped")
    }
}

impl Door {
    async fn reach_site(&self, from: Option<IpAddr>) -> Result<TcpStream> {
        let tried = timeout(SITE_CONNECT, self.website.dial(from)).await.unwrap_or_else(|_| Err(anyhow::anyhow!("no answer")));
        let site = match tried {
            Ok(site) => site,
            Err(reason) => {
                tracing::warn!(site = %self.website.site, %reason, "REALITY cannot reach its website, so nobody can connect; choose one this server reaches");
                bail!("the website cannot be reached: {reason}");
            }
        };
        site.set_nodelay(true)?;
        Ok(site)
    }

    /// Passes a connection on to the website until it turns out to be the tunnel's, or for good.
    async fn answer(&self, tcp: TcpStream, ip: IpAddr) -> Result<()> {
        tcp.set_nodelay(true)?;
        crate::carrier::tune_tcp(&tcp, self.congestion.as_deref());
        // Nothing is asked of the website before the visitor says something.
        if timeout(QUIET, tcp.peek(&mut [0; 1])).await.context("a silent connection")?? == 0 {
            return Ok(());
        }
        let site = self.reach_site(tcp.local_addr().ok().map(|own| own.ip().to_canonical())).await?;
        let (mut from_peer, mut to_peer) = tcp.into_split();
        let (mut from_site, mut to_site) = site.into_split();
        let (mut peer, mut answers) = (Records::default(), Records::default());
        let (mut client, mut server) = (Hello::client(), Hello::server());
        let mut keys: Option<(Direction, Direction)> = None;
        let mut looks = 0;
        while looks < LOOKS {
            let quiet = tokio::time::sleep(QUIET);
            tokio::select! {
                next = peer.next(&mut from_peer) => {
                    let Next::Record(record) = next? else { break };
                    client.see(&record);
                    if record[0] == DATA {
                        looks += 1;
                        if keys.is_none() && let (Some(client), Some(server)) = (&client.random, &server.random) {
                            keys = Some(directions(&self.key, client, server)?);
                        }
                        if let Some((DATA, first)) = keys.as_mut().and_then(|(opening, _)| opening.open(&record)) {
                            let (opening, sealing) = keys.take().context("no keys")?;
                            drop((from_site, to_site));
                            let place = self.calls.try_reserve().map_err(|_| anyhow::anyhow!("too many new connections at once"))?;
                            place.send((tunnel(from_peer, peer, to_peer, sealing, opening, first, false), ip));
                            return Ok(());
                        }
                    }
                    to_site.write_all(&record).await?;
                }
                next = answers.next(&mut from_site) => {
                    let Next::Record(record) = next? else { break };
                    server.see(&record);
                    to_peer.write_all(&record).await?;
                }
                _ = quiet => bail!("a silent connection"),
            }
        }
        // A visitor: the website has the rest of the conversation.
        let _visitor = self.visitors.try_enter(Some(ip)).context("too many visitors at once")?;
        to_site.write_all(&peer.buffer).await?;
        to_peer.write_all(&answers.buffer).await?;
        let there = async {
            tokio::io::copy(&mut from_peer, &mut to_site).await?;
            to_site.shutdown().await
        };
        let back = async {
            tokio::io::copy(&mut from_site, &mut to_peer).await?;
            to_peer.shutdown().await
        };
        timeout(VISIT, async { tokio::try_join!(there, back) }).await.context("a long visit")??;
        Ok(())
    }
}

/// Whether this server reaches the website, from any address of its own (`own`), and it speaks TLS
/// 1.3 with a valid certificate. Blocking; works with and without a runtime around it.
pub fn check_site(options: &Options, own: Vec<IpAddr>) -> Result<()> {
    let options = options.clone();
    let check = async move {
        let (host, _) = options.site()?;
        let ways = std::iter::once(None).chain(own.into_iter().map(Some));
        let tries = ways.map(|from| {
            let (options, host) = (&options, host.as_str());
            Box::pin(async move {
                let tcp = timeout(SITE_CONNECT, options.dial(from)).await.unwrap_or_else(|_| bail!("{host} does not answer this server"))?;
                timeout(SITE_CONNECT, crate::carrier::web_handshake(host, tcp))
                    .await
                    .unwrap_or_else(|_| bail!("no answer"))
                    .with_context(|| format!("{host} does not complete a TLS 1.3 handshake"))
            })
        });
        futures_util::future::select_ok(tries).await.map(|_| ())
    };
    std::thread::spawn(move || tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(check))
        .join()
        .unwrap_or_else(|_| bail!("the website could not be tried"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> Key {
        Key::new(Zeroizing::new([byte; 32]))
    }

    #[test]
    fn records_have_the_form_of_tls_and_open_once_in_order() {
        let (mut sealing, _) = directions(&key(1), &[2; 32], &[3; 32]).unwrap();
        let (mut opening, mut other) = directions(&key(1), &[2; 32], &[3; 32]).unwrap();
        let one = sealing.seal(DATA, b"hello", 0).unwrap();
        assert_eq!((&one[..3], one.len()), (&[23u8, 3, 3][..], 5 + 5 + 1 + 16));
        assert_eq!(usize::from(u16::from_be_bytes([one[3], one[4]])), one.len() - 5);
        let padded = sealing.seal(DATA, b"", 300).unwrap();
        assert_eq!(padded.len(), 5 + 301 + 16);
        // The end of a connection is as long as a close_notify of TLS 1.3.
        let end = sealing.seal(ALERT, &CLOSE_NOTIFY, 0).unwrap();
        assert_eq!(end.len(), 5 + 19);
        assert!(other.open(&one).is_none(), "the other direction has its own key");
        assert!(opening.open(&padded).is_none(), "not out of order");
        assert_eq!(opening.open(&one), Some((DATA, b"hello".to_vec())));
        assert!(opening.open(&one).is_none(), "not twice");
        assert_eq!(opening.open(&padded), Some((DATA, Vec::new())));
        // Data that ends in zeros keeps them, and an empty alert body survives.
        assert_eq!(opening.open(&end), Some((ALERT, CLOSE_NOTIFY.to_vec())));
        let zeros = sealing.seal(DATA, &[0; 40], 7).unwrap();
        assert_eq!(opening.open(&zeros), Some((DATA, vec![0; 40])));
        let mut full = sealing.seal(DATA, &[9; CHUNK], 0).unwrap();
        assert!(full.len() - HEADER <= MAX_RECORD);
        full[3000] ^= 1;
        assert!(opening.open(&full).is_none(), "a changed record");
    }

    #[test]
    fn another_key_or_another_handshake_opens_nothing() {
        let record = directions(&key(1), &[2; 32], &[3; 32]).unwrap().0.seal(DATA, b"x", 0).unwrap();
        for (k, client, server) in [(9, 2, 3), (1, 9, 3), (1, 2, 9)] {
            assert!(directions(&key(k), &[client; 32], &[server; 32]).unwrap().0.open(&record).is_none());
        }
    }

    fn hello(kind: u8, random: [u8; 32], rest: usize) -> Vec<u8> {
        let length = 2 + 32 + rest;
        let mut message = vec![kind, 0, (length >> 8) as u8, length as u8, 3, 3];
        message.extend_from_slice(&random);
        message.resize(4 + length, 7);
        message
    }

    fn record(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut record = vec![kind, 3, 3, (body.len() >> 8) as u8, body.len() as u8];
        record.extend_from_slice(body);
        record
    }

    #[test]
    fn the_random_value_is_found_in_split_hellos_and_after_a_second_try() {
        let message = hello(1, [5; 32], 600);
        for cut in [1, 3, 5, 20, 38, 200, message.len()] {
            let mut seen = Hello::client();
            for piece in message.chunks(cut) {
                seen.see(&record(HANDSHAKE, piece));
            }
            assert_eq!(seen.random, Some([5; 32]), "cut every {cut}");
        }
        let mut seen = Hello::server();
        seen.see(&record(HANDSHAKE, &hello(2, ANOTHER_HELLO, 50)));
        assert_eq!(seen.random, None);
        seen.see(&record(20, &[1]));
        seen.see(&record(HANDSHAKE, &hello(2, [6; 32], 80)));
        assert_eq!(seen.random, Some([6; 32]));
    }

    #[tokio::test]
    async fn records_are_cut_from_any_stream_and_other_bytes_are_kept() {
        let mut wire = record(22, &[1; 700]);
        wire.extend(record(23, &[2; 16_000]));
        for cut in [1, 4, 5, 6, 4000, wire.len()] {
            let (mut far, mut near) = tokio::io::duplex(cut);
            let sent = wire.clone();
            tokio::spawn(async move { far.write_all(&sent).await });
            let mut records = Records::default();
            for size in [705, 16_005] {
                let Next::Record(record) = records.next(&mut near).await.unwrap() else { panic!("no record") };
                assert_eq!(record.len(), size);
            }
            assert!(matches!(records.next(&mut near).await.unwrap(), Next::End));
        }
        for other in [&b"GET / HTTP/1.1\r\n\r\n"[..], b"SSH-2.0-x\r\n", &[22, 3, 1, 0xff, 0xff, 0], &[22, 3]] {
            let mut records = Records::default();
            let mut input = other;
            assert!(matches!(records.next(&mut input).await.unwrap(), Next::Other));
            assert_eq!(&records.buffer[..], other, "nothing is lost");
        }
    }

    #[test]
    fn the_website_is_a_name_with_an_optional_port() {
        let site = |text: &str| Options { site: text.into(), address: None }.site();
        assert_eq!(site("WWW.Example.com").unwrap(), ("www.example.com".into(), 443));
        assert_eq!(site("example.com:8443").unwrap(), ("example.com".into(), 8443));
        for bad in ["", "localhost", "203.0.113.5", "https://example.com", "example.com/", "a b.com", "example.com:0", "example.com:x", "-a.com"] {
            assert!(site(bad).is_err(), "{bad}");
        }
    }
}
