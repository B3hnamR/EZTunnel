//! The control link: a small encrypted channel between the two servers that coordinates the cases
//! and carries the live view. It uses a dedicated Noise prologue (keys from the check key)
//! over TCP, pinned TLS, KCP, or a dashboard channel.
//!
//! Both ends listen and dial. After two ping exchanges, Iran selects one
//! validated stream. Only that stream can advance on the foreign server.
use super::{CaseSpec, Report, Side, View};
use crate::config::Mode;
use crate::transport::{self, SecureReader, SecureWriter};
use crate::tunnel_key::TunnelKey;
use crate::wire::{DATA_SIZE, Frame};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{net::TcpListener, sync::mpsc, task::JoinSet, time};

/// A link that sends nothing for this long is gone (each side sends a ping every 5 s).
pub const SILENCE: Duration = Duration::from_secs(20);
const PING_EVERY: Duration = Duration::from_secs(5);
const HANDSHAKE: Duration = crate::control_routes::ATTEMPT;

/// What a key pressed on either server asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Command {
    Pause,
    Resume,
    Skip,
    Stop,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Message {
    Hello {
        side: Side,
        dialed_by: Side,
        version: String,
        #[serde(default)]
        validate: bool,
    },
    Chosen,
    Ping,
    /// Foreign → Iran after pairing: where the test service listens.
    Ready {
        service_port: u16,
    },
    /// Iran → foreign: start your half of a case. `port` is set when the Iran server listens.
    Start {
        spec: CaseSpec,
        port: Option<u16>,
        map_port: u16,
    },
    /// Foreign → Iran: the half is running (`port` when the foreign server listens) or failed.
    Started {
        id: u32,
        port: Option<u16>,
        error: Option<String>,
        /// When the foreign server dials: how long its handshake took, if it is done already.
        #[serde(default)]
        handshake_ms: Option<u64>,
    },
    StopCase {
        id: u32,
    },
    CaseStopped {
        id: u32,
        /// When the foreign server dialed: how long its handshake took.
        #[serde(default)]
        handshake_ms: Option<u64>,
    },
    /// Iran → foreign: start the link test listener for the baseline.
    BaselineListen,
    BaselineReady {
        port: Option<u16>,
        error: Option<String>,
    },
    /// Iran → foreign: the live view.
    View(Box<View>),
    /// Foreign → Iran: a key pressed on the foreign server.
    Command(Command),
    /// Iran → foreign: the final report.
    Done(Box<Report>),
    /// Leaving on purpose (stop, Ctrl+C); the other side cleans up at once.
    Bye,
}

/// An established control link.
pub struct Link {
    pub sender: mpsc::Sender<Message>,
    receiver: mpsc::Receiver<Message>,
    _tasks: JoinSet<()>,
    // Dropping the KCP listener stops its UDP receive loop, including accepted streams.
    _udp: Option<UdpListener>,
    _routes: Option<crate::control_routes::Listeners>,
    pub dialed_by: Side,
    pub(super) path: Selected,
}

impl Link {
    /// The next message; an error when the link is gone.
    pub async fn recv(&mut self) -> Result<Message> {
        self.receiver
            .recv()
            .await
            .context("the connection to the other server was lost")
    }

    pub async fn send(&self, message: Message) -> Result<()> {
        self.sender
            .send(message)
            .await
            .map_err(|_| anyhow::anyhow!("the connection to the other server was lost"))
    }

    fn start(reader: SecureReader, writer: SecureWriter, dialed_by: Side) -> Self {
        let (sender, mut outgoing) = mpsc::channel::<Message>(64);
        let (deliver, receiver) = mpsc::channel::<Message>(64);
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let _ = read_loop(reader, deliver).await;
        });
        tasks.spawn(async move {
            let mut writer = writer;
            let mut ping = time::interval(PING_EVERY);
            loop {
                let message = tokio::select! {
                    message = outgoing.recv() => match message { Some(m) => m, None => return },
                    _ = ping.tick() => Message::Ping,
                };
                if write_message(&mut writer, &message).await.is_err() {
                    return;
                }
            }
        });
        Self {
            sender,
            receiver,
            _tasks: tasks,
            _udp: None,
            _routes: None,
            dialed_by,
            path: Selected(dialed_by, Path::Tcp),
        }
    }
}

async fn write_message(writer: &mut SecureWriter, message: &Message) -> Result<()> {
    let json = serde_json::to_vec(message)?;
    for chunk in json.chunks(DATA_SIZE) {
        time::timeout(
            SILENCE,
            writer.send(&Frame::Data {
                id: 1,
                data: chunk.to_vec(),
            }),
        )
        .await
        .context("control write timed out")??;
    }
    time::timeout(SILENCE, writer.send(&Frame::Eof { id: 1 }))
        .await
        .context("control write timed out")??;
    Ok(())
}

/// Reads one message, or fails after `SILENCE` without a frame.
async fn read_message(reader: &mut SecureReader) -> Result<Message> {
    let mut json = Vec::new();
    loop {
        let frame = time::timeout(SILENCE, reader.recv())
            .await
            .context("the other server went silent")??;
        match frame {
            Frame::Data { id: 1, data } => {
                ensure!(
                    json.len() + data.len() <= 16 << 20,
                    "control message too large"
                );
                json.extend_from_slice(&data);
            }
            Frame::Eof { id: 1 } => {
                return serde_json::from_slice(&json).context("unreadable control message");
            }
            _ => bail!("unexpected control frame"),
        }
    }
}

async fn read_loop(mut reader: SecureReader, deliver: mpsc::Sender<Message>) -> Result<()> {
    loop {
        let message = read_message(&mut reader).await?;
        if matches!(message, Message::Ping) {
            continue;
        }
        if deliver.send(message).await.is_err() {
            return Ok(());
        }
    }
}

/// The identities of the control link: the side that accepts uses the server one.
struct Keys {
    server_private: zeroize::Zeroizing<[u8; 32]>,
    server_public: [u8; 32],
    client_private: zeroize::Zeroizing<[u8; 32]>,
    client_public: [u8; 32],
}

fn keys(code_key: &str) -> Result<Keys> {
    let key = TunnelKey::parse(code_key)?;
    Ok(Keys {
        server_private: key.private_key(Mode::Server),
        server_public: key.public_key(Mode::Server)?,
        client_private: key.private_key(Mode::Client),
        client_public: key.public_key(Mode::Client)?,
    })
}

/// A link that passed the hello: its halves, who dialed it, and the other side's version.
type Accepted = (SecureReader, SecureWriter, Side, String);

/// Exchanges hellos on a fresh connection; returns the halves when the other side is the server
/// we expect.
async fn hello(
    connection: transport::SecureConnection,
    me: Side,
    dialed_by: Side,
    mine: &str,
) -> Result<Accepted> {
    let (mut reader, mut writer) = connection.split();
    write_message(
        &mut writer,
        &Message::Hello {
            side: me,
            dialed_by,
            version: mine.into(),
            validate: true,
        },
    )
    .await?;
    let answer = time::timeout(HANDSHAKE, read_message(&mut reader))
        .await
        .context("no hello")??;
    match answer {
        Message::Hello {
            side,
            dialed_by: theirs,
            version,
            validate,
        } => {
            ensure!(side == me.other(), "both servers chose the same side");
            ensure!(
                theirs == dialed_by,
                "the servers disagree on the connection"
            );
            // Leave version mismatch reporting compatible with older peers.
            if version == mine {
                ensure!(validate, "update both servers to the same checker build");
                time::timeout(HANDSHAKE, async {
                    for _ in 0..crate::control_routes::PROBES {
                        write_message(&mut writer, &Message::Ping).await?;
                        ensure!(matches!(read_message(&mut reader).await?, Message::Ping), "control probe failed");
                    }
                    // Other attempts keep running. Waiting here prevents two
                    // independent elections when packets arrive out of order.
                    if me == Side::Foreign {
                        ensure!(matches!(read_message(&mut reader).await?, Message::Chosen), "missing selection");
                    }
                    anyhow::Ok(())
                }).await.context("control validation timed out")??;
            }
            Ok((reader, writer, dialed_by, version))
        }
        _ => bail!("unexpected first control message"),
    }
}

/// Where the control listener binds: every address of this machine (a server behind NAT does not
/// have its public address locally), except for a loopback address, which tests use to run both
/// sides on one machine.
/// Where this server dials the other one's control port instead of its address: the local end
/// of a forward through a machine both can reach (an SSH port forward from an operator's PC),
/// for two servers that cannot reach each other. The handshake still proves the other server;
/// only the control messages take that way, the test tunnels still go directly.
static CONTROL_VIA: std::sync::Mutex<Option<SocketAddr>> = std::sync::Mutex::new(None);

/// `None` goes back to dialing the other server directly.
pub fn set_control_via(address: Option<SocketAddr>) {
    *CONTROL_VIA.lock().unwrap() = address;
}

fn control_via() -> Option<SocketAddr> {
    *CONTROL_VIA.lock().unwrap()
}

fn bind_address(own: IpAddr, other: IpAddr, port: u16) -> SocketAddr {
    if own.is_loopback() {
        return SocketAddr::new(own, port);
    }
    if other.is_ipv6() {
        SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), port)
    } else {
        SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), port)
    }
}

type UdpListener = std::sync::Arc<tokio::sync::Mutex<tokio_kcp::KcpListener>>;

fn control_kcp() -> crate::config::KcpOptions {
    crate::config::KcpOptions {
        send_window: 128, recv_window: 128, max_sessions: 16, max_sessions_per_ip: 4,
        socket_buf_bytes: 1024 * 1024, ..Default::default()
    }
}

// The dashboard only moves bytes. The peers still prove the check key, roles and version.
async fn authenticate(stream: crate::carrier::BoxIo, keys: &Keys, me: Side, dialer: Side, version: &str) -> Result<Accepted> {
    time::timeout(HANDSHAKE, async {
        let connection = if me == dialer {
            transport::initiate_checker(stream, &keys.client_private, &keys.server_public).await?
        } else {
            transport::respond_checker(stream, &keys.server_private, &[keys.client_public]).await?
        };
        hello(connection, me, dialer, version).await
    }).await.context("checker handshake timed out")?
}

pub(super) async fn pair_with_relay(
    code: &super::code::CheckCode, me: Side, limit: Duration, status: impl Fn(&str),
    relay: Option<tokio::io::DuplexStream>, recovery: &Recovery,
) -> Result<Link> {
    pair_using(code, me, limit, status, env!("CARGO_PKG_VERSION"), relay, recovery).await
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Path {
    Tcp, Tls, Kcp, Forward(SocketAddr), Alternate(crate::config::Transport), Dashboard,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Selected(Side, Path);

/// A recently broken route yields to alternatives, including the same
/// carrier in the other direction. State belongs to this check only.
#[derive(Clone, Default)]
pub(super) struct Recovery(Vec<(Selected, time::Instant)>);

impl Recovery {
    pub fn failed(&mut self, path: Selected) {
        let now = time::Instant::now();
        self.0.retain(|(old, expires)| *old != path && *expires > now);
        self.0.push((path, now + Duration::from_secs(12)));
    }

    fn eligible(&self, path: Selected) -> bool {
        !self.0.iter().any(|(old, expires)| *old == path && *expires > time::Instant::now())
    }
}

// Only an ordering hint. Never retain credentials or reuse an authenticated
// stream across jobs. A fresh CLI invocation starts with the normal order.
static LAST: std::sync::Mutex<Option<(SocketAddr, Path)>> = std::sync::Mutex::new(None);

/// Connects to the other server: listens and dials until a link is agreed on or `limit` passes.
/// `status` is told what is happening (for the waiting screen).
pub async fn pair(
    code: &super::code::CheckCode,
    me: Side,
    limit: Duration,
    status: impl Fn(&str),
) -> Result<Link> {
    pair_as(code, me, limit, status, env!("CARGO_PKG_VERSION")).await
}

/// The two servers must run the same version: a newer one sends values (a new verdict, a new
/// field) that an older one cannot read, which would break its live view in the middle of a run.
pub fn same_version(mine: &str, theirs: &str) -> Result<()> {
    ensure!(
        mine == theirs,
        "the other server runs EZTunnel {theirs}, this one {mine}: update both to the same version first"
    );
    Ok(())
}

/// `pair` claiming to be version `mine` (tests fake an older or newer server).
async fn pair_as(
    code: &super::code::CheckCode,
    me: Side,
    limit: Duration,
    status: impl Fn(&str),
    mine: &str,
) -> Result<Link> {
    pair_using(code, me, limit, status, mine, None, &Recovery::default()).await
}

async fn pair_using(
    code: &super::code::CheckCode, me: Side, limit: Duration, status: impl Fn(&str),
    mine: &str, relay: Option<tokio::io::DuplexStream>, recovery: &Recovery,
) -> Result<Link> {
    let mine = mine.to_string();
    let Keys {
        server_private,
        server_public,
        client_private,
        client_public,
    } = keys(&code.key)?;
    let port = code.options.control_port;
    let other_ip = code.ip(me.other());
    let address = bind_address(code.ip(me), other_ip, port);
    let listener = TcpListener::bind(address).await;
    let udp = match tokio::net::UdpSocket::bind(address).await {
        Ok(socket) => tokio_kcp::KcpListener::from_socket(
            crate::kcp_carrier::configuration(&control_kcp()), socket
        ).await.ok().map(|l| std::sync::Arc::new(tokio::sync::Mutex::new(l))),
        Err(_) => None,
    };
    let deadline = time::Instant::now() + limit;
    let (found, mut links) = mpsc::channel::<(Accepted, Path)>(16);
    let mut tasks = JoinSet::new();
    // A check has its own short-lived key. Reuse the pinned TLS implementation and
    // keep the authenticated checker handshake inside every carrier.
    let tls = TunnelKey::parse(&code.key)?.tls(None)?;
    let acceptor = tokio_rustls::TlsAcceptor::from(tls.server_config()?);
    let connector = tokio_rustls::TlsConnector::from(tls.client_config()?);
    if let Some(stream) = relay {
        let found = found.clone();
        let mine = mine.clone();
        let credentials = keys(&code.key)?;
        tasks.spawn(async move {
            if let Ok(link) = authenticate(Box::new(stream), &credentials, me, Side::Foreign, &mine).await {
                let _ = found.send((link, Path::Dashboard)).await;
            }
        });
    }
    if let Some(incoming) = udp.clone() {
        let found = found.clone();
        let mine = mine.clone();
        let credentials = std::sync::Arc::new(keys(&code.key)?);
        tasks.spawn(async move {
            let mut pending = JoinSet::new();
            let mut listener = incoming.lock().await;
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { return };
                        if pending.len() >= 8 { continue; }
                        let (found, mine, credentials) = (found.clone(), mine.clone(), credentials.clone());
                        pending.spawn(async move {
                            if let Ok(link) = authenticate(Box::new(stream), &credentials, me, me.other(), &mine).await {
                                let _ = found.send((link, Path::Kcp)).await;
                            }
                        });
                    }
                    Some(_) = pending.join_next(), if !pending.is_empty() => {}
                }
            }
        });
    }
    if let Ok(listener) = listener {
        let found = found.clone();
        let mine = mine.clone();
        tasks.spawn(async move {
            let mut handshakes = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        // Any source address: a server with several addresses may not dial from
                        // the one in the code. The handshake proves who it is; strangers are
                        // limited to a few at a time.
                        let Ok((stream, _)) = accepted else { continue };
                        if handshakes.len() >= 8 {
                            continue;
                        }
                        let found = found.clone();
                        let mine = mine.clone();
                        let server_private = server_private.clone();
                        let acceptor = acceptor.clone();
                        handshakes.spawn(async move {
                            let accept = async {
                                let mut first = [0];
                                ensure!(stream.peek(&mut first).await? == 1, "empty checker connection");
                                if first[0] == 22 {
                                    stream.set_nodelay(true)?;
                                    let tls = acceptor.accept(stream).await?;
                                    Ok((transport::respond_checker(Box::new(tls), &server_private, &[client_public]).await?, Path::Tls))
                                } else {
                                    anyhow::Ok((transport::accept_checker(stream, &server_private, &[client_public], HANDSHAKE).await?, Path::Tcp))
                                }
                            };
                            let Ok(Ok((connection, path))) = time::timeout(HANDSHAKE, accept).await else { return };
                            if let Ok(link) = hello(connection, me, me.other(), &mine).await {
                                let _ = found.send((link, path)).await;
                            }
                        });
                    }
                    Some(_) = handshakes.join_next(), if !handshakes.is_empty() => {}
                }
            }
        });
    }
    use crate::control_routes::{self, ROUTES};
    let mut alternates = control_routes::Listeners::start(
        address, TunnelKey::parse(&code.key)?, &ROUTES, Duration::ZERO,
    );
    let mut incoming = alternates.take_incoming();
    {
        let found = found.clone();
        let mine = mine.clone();
        let credentials = std::sync::Arc::new(keys(&code.key)?);
        tasks.spawn(async move {
            let mut pending = JoinSet::new();
            loop {
                tokio::select! {
                    item = incoming.recv() => {
                        let Some((stream, _, route)) = item else { return };
                        if pending.len() >= 12 { continue; }
                        let (found, mine, credentials) = (found.clone(), mine.clone(), credentials.clone());
                        pending.spawn(async move {
                            if let Ok(link) = authenticate(stream, &credentials, me, me.other(), &mine).await {
                                let _ = found.send((link, Path::Alternate(route))).await;
                            }
                        });
                    }
                    Some(_) = pending.join_next(), if !pending.is_empty() => {}
                }
            }
        });
    }
    let peer = SocketAddr::new(other_ip, port);
    {
        use futures_util::StreamExt;
        let found = found.clone();
        let mine = mine.clone();
        let credentials = keys(&code.key)?;
        let key = TunnelKey::parse(&code.key)?;
        let host = other_ip.to_string();
        let mut paths = vec![Path::Tcp, Path::Tls, Path::Kcp];
        if let Some(via) = control_via() { paths.push(Path::Forward(via)); }
        paths.extend(ROUTES.into_iter().map(Path::Alternate));
        if let Some((addr, last)) = *LAST.lock().unwrap()
            && addr == peer && let Some(n) = paths.iter().position(|&p| p == last)
        {
            paths[..=n].rotate_right(1);
        }
        let cooldown = recovery.clone();
        tasks.spawn(async move {
            if me == Side::Iran { time::sleep(Duration::from_millis(120)).await; }
            loop {
                let (client_private, server_public, mine, connector, host, key, credentials) =
                    (&client_private, &server_public, &mine, &connector, &host, &key, &credentials);
                let dial = |path| time::timeout(HANDSHAKE, async move {
                    let stream: crate::carrier::BoxIo = match path {
                        Path::Tcp | Path::Forward(_) => {
                            let target = if let Path::Forward(via) = path { via } else { peer };
                            let conn = transport::connect_checker(&target.to_string(), client_private, server_public, HANDSHAKE).await?;
                            return hello(conn, me, me, mine).await;
                        }
                        Path::Tls => {
                            let socket = tokio::net::TcpStream::connect(peer).await?;
                            socket.set_nodelay(true)?;
                            let name = rustls::pki_types::ServerName::IpAddress(other_ip.into());
                            Box::new(connector.connect(name, socket).await?)
                        }
                        Path::Kcp => Box::new(crate::kcp_carrier::connect(&peer.to_string(), &control_kcp(), None).await?),
                        Path::Alternate(route) => control_routes::connect(host, port, route, Some(key)).await?,
                        Path::Dashboard => unreachable!(),
                    };
                    authenticate(stream, credentials, me, me, mine).await
                });
                let routes = paths.iter().copied().filter(|&p| cooldown.eligible(Selected(me, p))).collect();
                let attempts = control_routes::attempts(routes, dial);
                tokio::pin!(attempts);
                while let Some((path, result)) = attempts.next().await {
                    if let Ok(Ok(link)) = result && found.send((link, path)).await.is_err() { return; }
                }
                time::sleep(Duration::from_millis(600)).await;
            }
        });
    }
    drop(found);
    let mut cooldown = recovery.clone();
    status(&format!(
        "waiting for the other server ({}, control port {port} and alternate carriers)",
        match control_via() {
            Some(via) => format!("{other_ip} through {via}"),
            None => other_ip.to_string(),
        }
    ));
    loop {
        let first = time::timeout_at(deadline, links.recv())
            .await
            .map_err(|_| {
                anyhow::anyhow!(
                    "checker handshake timed out on the primary and alternate paths. Verify the check code, versions and allowed ports on both servers"
                )
            })?
            .context("pairing stopped")?;
        let ((mut reader, mut writer, dialed_by, theirs), path) = first;
        let selected = Selected(dialed_by, path);
        if !cooldown.eligible(selected) { continue; }
        let agree = async {
            write_message(&mut writer, &Message::Chosen).await?;
            // Foreign already received Chosen inside hello. Wait for the
            // coordinator's acknowledgement before starting a test.
            if me == Side::Foreign && mine == theirs {
                ensure!(matches!(read_message(&mut reader).await?, Message::Ping), "selection unconfirmed");
            } else {
                ensure!(matches!(read_message(&mut reader).await?, Message::Chosen), "selection refused");
                if mine == theirs { write_message(&mut writer, &Message::Ping).await?; }
            }
            anyhow::Ok(())
        };
        let until = deadline.min(time::Instant::now() + Duration::from_secs(3));
        if let Ok(Ok(())) = time::timeout_at(until, agree).await {
            tasks.abort_all();
            if let Err(error) = same_version(&mine, &theirs) {
                // Agreed on the link first: an older version (0.8.0 to 0.8.3) only checks the
                // version in its log, and stops cleanly on a `Bye` once paired; during pairing it
                // would keep retrying instead.
                let _ = write_message(&mut writer, &Message::Bye).await;
                return Err(error);
            }
            let mut link = Link::start(reader, writer, dialed_by);
            link.path = selected;
            if path != Path::Dashboard && me == dialed_by {
                *LAST.lock().unwrap() = Some((peer, path));
            }
            match path {
                Path::Dashboard => status("connected through the dashboard agent"),
                Path::Alternate(route) => {
                    status(&format!("connected via {route:?} on port {}", control_routes::port(port, route)));
                    if dialed_by != me {
                        alternates.retain(route);
                        link._routes = Some(alternates);
                    }
                }
                _ => {
                    status(&format!("connected via {path:?}"));
                    if path == Path::Kcp && dialed_by != me { link._udp = udp; }
                }
            }
            return Ok(link);
        }
        cooldown.failed(selected);
        status("control connection stopped responding during confirmation, trying the next route");
        ensure!(
            time::Instant::now() < deadline,
            "could not agree on a connection with the other server"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Options, code::CheckCode};
    use super::*;

    /// A check code for the two sides on this machine, with a free control port.
    fn local_code() -> Result<CheckCode> {
        let free = std::net::TcpListener::bind("127.0.0.1:0")?
            .local_addr()?
            .port();
        let options = Options {
            control_port: free,
            ..Options::default()
        };
        CheckCode::new(
            Side::Iran,
            "127.0.0.2".parse()?,
            "127.0.0.1".parse()?,
            options,
        )
    }

    /// The foreign side's first dial and hello, claiming to be `version`. One machine cannot
    /// listen twice on the control port, so in tests the Iran side runs `pair` and the foreign
    /// side only dials (from 127.0.0.1, its address in the code), as it does first.
    async fn foreign_dials(code: &CheckCode, version: &str) -> Result<Accepted> {
        let free = code.options.control_port;
        let Keys {
            server_public,
            client_private,
            ..
        } = keys(&code.key)?;
        let mut tries = 0;
        let connection = loop {
            match transport::connect_checker(
                &format!("127.0.0.2:{free}"),
                &client_private,
                &server_public,
                HANDSHAKE,
            )
            .await
            {
                Ok(connection) => break connection,
                Err(_) if tries < 50 => {
                    tries += 1;
                    time::sleep(Duration::from_millis(100)).await;
                }
                Err(error) => return Err(error),
            }
        };
        hello(connection, Side::Foreign, Side::Foreign, version).await
    }

    #[tokio::test(start_paused = true)]
    async fn cooldown_is_per_check_per_direction_and_expires() {
        let mut recovery = Recovery::default();
        let failed = Selected(Side::Foreign, Path::Tcp);
        recovery.failed(failed);
        assert!(!recovery.eligible(failed));
        assert!(recovery.eligible(Selected(Side::Iran, Path::Tcp)));
        assert!(recovery.eligible(Selected(Side::Foreign, Path::Tls)));
        assert!(Recovery::default().eligible(failed));
        time::advance(Duration::from_secs(13)).await;
        assert!(recovery.eligible(failed));
    }

    #[tokio::test]
    async fn stalled_dashboard_channel_does_not_delay_direct_pairing() -> Result<()> {
        let code = local_code()?;
        let (left, _idle) = tokio::io::duplex(8192);
        let (right, _idle2) = tokio::io::duplex(8192);
        let recovery = Recovery::default();
        let limit = Duration::from_secs(4);
        let (a, mut b) = time::timeout(limit, async {
            tokio::try_join!(
                pair_with_relay(&code, Side::Iran, limit, |_| {}, Some(left), &recovery),
                pair_with_relay(&code, Side::Foreign, limit, |_| {}, Some(right), &recovery)
            )
        }).await??;
        assert_eq!(a.dialed_by, b.dialed_by);
        assert_ne!(a.path.1, Path::Dashboard);
        a.send(Message::Ready { service_port: 44 }).await?;
        assert!(matches!(time::timeout(limit, b.recv()).await??, Message::Ready { service_port: 44 }));
        Ok(())
    }

    #[tokio::test]
    async fn a_broken_winner_cannot_win_the_next_repair() -> Result<()> {
        let code = local_code()?;
        let limit = Duration::from_secs(6);
        let (a, b) = tokio::try_join!(pair(&code, Side::Iran, limit, |_| {}), pair(&code, Side::Foreign, limit, |_| {}))?;
        let failed = a.path;
        drop((a,b));
        let mut recovery = Recovery::default();
        recovery.failed(failed);
        let (a, b) = tokio::try_join!(
            pair_with_relay(&code, Side::Iran, limit, |_| {}, None, &recovery),
            pair_with_relay(&code, Side::Foreign, limit, |_| {}, None, &recovery)
        )?;
        assert_ne!(a.path, failed);
        assert_eq!(a.dialed_by, b.dialed_by);
        Ok(())
    }

    #[tokio::test]
    async fn tls_pairs_when_plain_tcp_stalls_and_udp_is_unavailable() -> Result<()> {
        let code = local_code()?;
        let port = code.options.control_port;
        let _udp = tokio::net::UdpSocket::bind(("0.0.0.0", port)).await?;
        let listener = TcpListener::bind(("127.0.0.2", port)).await?;
        let acceptor = tokio_rustls::TlsAcceptor::from(TunnelKey::parse(&code.key)?.tls(None)?.server_config()?);
        let remote = async {
            let (_silent, _) = listener.accept().await?;
            let (socket, _) = listener.accept().await?;
            let tls = acceptor.accept(socket).await?;
            let (mut reader, mut writer, _, _) = authenticate(Box::new(tls), &keys(&code.key)?,
                Side::Iran, Side::Foreign, env!("CARGO_PKG_VERSION")).await?;
            write_message(&mut writer, &Message::Chosen).await?;
            ensure!(matches!(read_message(&mut reader).await?, Message::Chosen));
            write_message(&mut writer, &Message::Ping).await?;
            Ok::<_, anyhow::Error>(Link::start(reader, writer, Side::Foreign))
        };
        let limit = Duration::from_secs(8);
        let (iran, mut foreign) = time::timeout(limit, async {
            tokio::try_join!(remote, pair(&code, Side::Foreign, limit, |_| {}))
        }).await??;
        iran.send(Message::Ready { service_port: 42 }).await?;
        assert!(matches!(time::timeout(limit, foreign.recv()).await??, Message::Ready { service_port: 42 }));
        Ok(())
    }

    #[tokio::test]
    async fn stalled_tcp_falls_back_to_kcp_and_keeps_receiving() -> Result<()> {
        let code = local_code()?;
        let port = code.options.control_port;
        let _blocked = TcpListener::bind(("127.0.0.2", port)).await?;
        let _also_blocked = TcpListener::bind(("127.0.0.1", port)).await?;
        let limit = Duration::from_secs(8);
        let (mut iran, mut foreign) = tokio::try_join!(
            pair(&code, Side::Iran, limit, |_| {}),
            pair(&code, Side::Foreign, limit, |_| {}),
        )?;
        for port in 1..4 {
            foreign.send(Message::Ready { service_port: port }).await?;
            assert!(matches!(time::timeout(limit, iran.recv()).await??, Message::Ready { service_port } if service_port == port));
            iran.send(Message::Ready { service_port: port }).await?;
            assert!(matches!(time::timeout(limit, foreign.recv()).await??, Message::Ready { service_port } if service_port == port));
        }
        Ok(())
    }

    #[tokio::test]
    async fn busy_primary_ports_use_an_alternate_carrier() -> Result<()> {
        let code = local_code()?;
        let port = code.options.control_port;
        let _tcp = TcpListener::bind(("0.0.0.0",port)).await?;
        let _udp = tokio::net::UdpSocket::bind(("0.0.0.0",port)).await?;
        let limit = Duration::from_secs(16);
        let (a,mut b) = tokio::try_join!(
            pair(&code, Side::Iran, limit, |_| {}),
            pair(&code, Side::Foreign, limit, |_| {}),
        )?;
        assert!(a._routes.is_some() || b._routes.is_some());
        a.send(Message::Ready {service_port: 42}).await?;
        assert!(matches!(time::timeout(limit,b.recv()).await??,Message::Ready {service_port:42}));
        Ok(())
    }

    #[tokio::test]
    async fn two_sides_pair_and_exchange_messages() -> Result<()> {
        let code = local_code()?;
        let iran_code = code.clone();
        let iran = tokio::spawn(async move {
            pair(&iran_code, Side::Iran, Duration::from_secs(15), |_| {}).await
        });
        let (mut reader, mut writer, _, _) =
            foreign_dials(&code, env!("CARGO_PKG_VERSION")).await?;
        write_message(&mut writer, &Message::Chosen).await?;
        assert!(matches!(read_message(&mut reader).await?, Message::Ping));
        let mut foreign = Link::start(reader, writer, Side::Foreign);
        let mut iran = iran.await??;
        assert_eq!(iran.dialed_by, Side::Foreign);
        foreign.send(Message::Ready { service_port: 7 }).await?;
        assert!(matches!(
            iran.recv().await?,
            Message::Ready { service_port: 7 }
        ));
        // A large message is split into frames and put back together.
        let big = Report {
            version: "x".repeat(100_000),
            started: 0,
            seconds: 0,
            iran_ip: String::new(),
            foreign_ip: String::new(),
            iran_ip6: None,
            foreign_ip6: None,
            options: Options::default(),
            baseline: None,
            cases: Vec::new(),
            stopped: None,
        };
        iran.send(Message::Done(Box::new(big))).await?;
        match foreign.recv().await? {
            Message::Done(report) => assert_eq!(report.version.len(), 100_000),
            other => panic!("unexpected {other:?}"),
        }
        Ok(())
    }

    #[tokio::test]
    async fn different_versions_end_the_pairing_with_a_clear_message() -> Result<()> {
        let ours = env!("CARGO_PKG_VERSION");
        // The other side is older (it only reads `Bye` once paired) or newer than this one.
        for (iran_version, foreign_version) in [(ours, "0.8.1"), ("0.8.1", ours)] {
            let code = local_code()?;
            let iran_code = code.clone();
            let claimed = iran_version.to_string();
            let iran = tokio::spawn(async move {
                pair_as(
                    &iran_code,
                    Side::Iran,
                    Duration::from_secs(15),
                    |_| {},
                    &claimed,
                )
                .await
            });
            let (mut reader, mut writer, _, theirs) = foreign_dials(&code, foreign_version).await?;
            assert_eq!(theirs, iran_version);
            write_message(&mut writer, &Message::Chosen).await?;
            assert!(matches!(read_message(&mut reader).await?, Message::Chosen));
            // The Iran side leaves before anything runs.
            assert!(matches!(read_message(&mut reader).await?, Message::Bye));
            let error = iran.await?.err().expect("pairing must fail").to_string();
            assert_eq!(
                error,
                format!(
                    "the other server runs EZTunnel {foreign_version}, this one {iran_version}: update both to the same version first"
                )
            );
            // The foreign side's own check says the same, from its side.
            let error = same_version(foreign_version, &theirs)
                .unwrap_err()
                .to_string();
            assert!(error.contains(&format!(
                "runs EZTunnel {iran_version}, this one {foreign_version}"
            )));
        }
        assert!(same_version(ours, ours).is_ok());
        Ok(())
    }
}
