//! The agent on a server managed by another server's dashboard. `eztunnel agent join CODE` admits
//! this server once and installs the `eztunnel-agent` service; `eztunnel agent run` (the service)
//! keeps a link to the dashboard open: it sends a snapshot of this server every few seconds and
//! does what the dashboard asks from a fixed list (list tunnels, start/stop/restart, read a log).
use super::{
    data::{LocalSource, Source},
    link::{self, JoinCode, LinkReader, LinkWriter},
    ops::{self, LocalOps, Ops},
};
use anyhow::{Context, Result, bail, ensure};
use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
};

pub const CONFIG_DIR: &str = "/etc/eztunnel-agent";
const CONFIG_FILE: &str = "agent.json";
/// What the last connection attempts did, for `eztunnel agent status`.
const LINK_FILE: &str = "link.json";
/// One step of one attempt (open the connection, TLS, the HTTP switch, the link's handshake).
const STEP: Duration = Duration::from_secs(10);
pub(crate) const UNIT: &str = "eztunnel-agent.service";
const SNAPSHOT_EVERY: Duration = Duration::from_secs(2);
/// Logs the dashboard may follow on this server at once.
const MAX_FOLLOWS: usize = 8;

#[derive(Serialize, Deserialize, Clone)]
struct AgentConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    carrier: Option<String>,
    host: String,
    port: u16,
    hub_key: String,
    private: String,
    name: String,
    /// The way that reached the dashboard last time; it is tried first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    route: Option<Route>,
    /// Not connecting to this dashboard for now (`eztunnel agent pause`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    paused: bool,
}

/// A way to carry the agent link to the dashboard. The link is protected by its own handshake,
/// so every way is equally safe; they differ in what a filter on the route sees.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Route {
    /// HTTPS on the dashboard's port (the normal way).
    Tls,
    /// The link alone over TCP, on the same port.
    Tcp,
    /// The link over KCP, on the same port number for UDP.
    Kcp,
    Alternate(crate::config::Transport),
}

impl Route {
    pub const ALL: [Route; 3] = [Route::Tls, Route::Tcp, Route::Kcp];

    pub fn word(self) -> &'static str {
        match self {
            Route::Tls => "tls",
            Route::Tcp => "tcp",
            Route::Kcp => "kcp",
            Route::Alternate(route) => {
                use crate::config::Transport::*;
                match route {
                    Wss => "wss", Kcp => "kcp-alt", Https => "https", Xhttps => "xhttps",
                    Grpc => "grpc", Http2 => "http2", FecUdp => "fec-udp", Parallax => "parallax",
                    Ws => "ws", Http => "http", Xhttp => "xhttp", Tcp => "tcp-alt",
                    _ => "unsupported",
                }
            }
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            Route::Tls => "HTTPS (the normal way)",
            Route::Tcp => "plain TCP on the same port",
            Route::Kcp => "UDP (KCP) on the same port number",
            Route::Alternate(_) => self.word(),
        }
    }
}

/// One way that did not reach the dashboard, and where it stopped.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Failure {
    pub route: Route,
    /// `connect`, `tls`, `upgrade` or `handshake`.
    pub stage: String,
    pub error: String,
    pub at: u64,
}

impl Failure {
    /// What happened, in words a server owner can act on.
    pub fn explain(&self, address: &str) -> String {
        let timed_out = self.error.contains("timed out");
        let refused = self.error.contains("refused");
        let what = match (self.route, self.stage.as_str()) {
            (Route::Kcp, _) => format!(
                "no answer from {address} over UDP: the dashboard's firewall does not allow this UDP port, the route blocks it, or the dashboard is an older version"
            ),
            (_, "connect") if refused => {
                format!("{address} refused the connection: nothing listens there (is the dashboard running, is the port right?)")
            }
            (_, "connect") if timed_out => format!(
                "no answer from {address}: the dashboard's firewall does not allow this port, or the route between the two servers blocks it"
            ),
            (_, "connect") => format!("no connection to {address}"),
            (Route::Tls, "tls") => {
                "TCP connected but TLS did not finish. Check the HTTPS listener, proxy and route".to_string()
            }
            (Route::Tls, "upgrade") => "the server at this address answered, but not as a dashboard that accepts servers".to_string(),
            (Route::Tcp, _) => "TCP connected but the agent handshake failed. Check the dashboard identity, version and route".to_string(),
            _ => "the connection opened but the dashboard did not complete the agent handshake".to_string(),
        };
        format!("{}: {what} (stage {}) [{}]", self.route.describe(), self.stage, self.error)
    }
}

/// The state of the link, kept in `link.json` beside the settings.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct LinkState {
    pub connected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<Route>,
    /// When the state last changed.
    pub since: u64,
    /// The ways that failed in the latest search, in the order tried.
    #[serde(default)]
    pub failures: Vec<Failure>,
    /// Why the last link ended, while not connected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<String>,
    /// The way that worked last, tried first next time. Kept here and not in the settings file, so
    /// the running agent never writes over a change made there (a pause, a new join).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub way: Option<Route>,
    /// The dashboard said it removed this server: joining it again replaces this registration.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub removed: bool,
}

/// Any byte stream can carry the link.
pub trait LinkIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> LinkIo for T {}

/// TLS only carries the link; who is at the other end is proved by the link's own handshake with
/// the hub key from the join code (a Let's Encrypt key changes every few days, so it cannot be
/// pinned). Signatures are still checked, so the TLS session itself is sound.
#[derive(Debug)]
struct AnyCertificate(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

type Stream = Box<dyn LinkIo>;
type Link = (LinkReader<Stream>, LinkWriter<Stream>);

/// Where an attempt stopped.
struct Stopped {
    stage: &'static str,
    error: anyhow::Error,
}

fn stopped(stage: &'static str) -> impl Fn(anyhow::Error) -> Stopped {
    move |error| Stopped { stage, error }
}

async fn tcp_to(host: &str, port: u16) -> Result<TcpStream, Stopped> {
    let tcp = tokio::time::timeout(STEP, TcpStream::connect((host.trim_matches(['[', ']']), port)))
        .await
        .map_err(|_| anyhow::anyhow!("timed out"))
        .and_then(|connected| connected.map_err(anyhow::Error::from))
        .map_err(stopped("connect"))?;
    let _ = tcp.set_nodelay(true);
    Ok(tcp)
}

/// HTTPS to the dashboard's port, then the HTTP switch to the agent link.
async fn open_tls(host: &str, port: u16) -> Result<Stream, Stopped> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| stopped("tls")(e.into()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
        .with_no_client_auth();
    let tcp = tcp_to(host, port).await?;
    let name = ServerName::try_from(host.trim_matches(['[', ']']).to_string())
        .context("dashboard address")
        .map_err(stopped("tls"))?;
    let mut tls = tokio::time::timeout(STEP, tokio_rustls::TlsConnector::from(Arc::new(config)).connect(name, tcp))
        .await
        .map_err(|_| anyhow::anyhow!("timed out"))
        .and_then(|connected| connected.map_err(anyhow::Error::from))
        .map_err(stopped("tls"))?;
    tokio::time::timeout(STEP, async {
        tls.write_all(
            format!(
                "GET /agent HTTP/1.1\r\nhost: {host}:{port}\r\nconnection: upgrade\r\nupgrade: {}\r\n\r\n",
                link::UPGRADE
            )
            .as_bytes(),
        )
        .await?;
        // Read byte by byte so none of the Noise handshake after the header is consumed.
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            ensure!(header.len() < 4096, "the dashboard sent an unexpected answer");
            header.push(tls.read_u8().await.context("the dashboard closed the connection")?);
        }
        let text = String::from_utf8_lossy(&header);
        ensure!(
            text.starts_with("HTTP/1.1 101"),
            "the dashboard refused the agent connection ({}); is it a dashboard with server support?",
            text.lines().next().unwrap_or("")
        );
        Ok::<(), anyhow::Error>(())
    })
    .await
    .map_err(|_| anyhow::anyhow!("timed out"))
    .and_then(|done| done)
    .map_err(stopped("upgrade"))?;
    Ok(Box::new(tls))
}

/// Opens one way to the dashboard and runs the link's handshake over it.
async fn open(route: Route, host: &str, port: u16, private: &[u8; 32], hub_key: &[u8; 32]) -> Result<Link, Stopped> {
    let stream: Stream = match route {
        Route::Alternate(_) => return Err(stopped("route")(anyhow::anyhow!("missing carrier settings"))),
        Route::Tls => open_tls(host, port).await?,
        Route::Tcp => Box::new(tcp_to(host, port).await?),
        Route::Kcp => {
            let address = if host.contains(':') && !host.starts_with('[') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
            Box::new(
                crate::kcp_carrier::connect(&address, &link_kcp(), None)
                    .await
                    .map_err(stopped("connect"))?,
            )
        }
    };
    // KCP has no handshake of its own: the link's first answer is also the first sign of life.
    let stage = if route == Route::Kcp { "connect" } else { "handshake" };
    tokio::time::timeout(STEP, link::connect(stream, private, hub_key))
        .await
        .map_err(|_| anyhow::anyhow!("timed out"))
        .and_then(|done| done)
        .map_err(stopped(stage))
}

/// KCP for the link: a few small messages a second, so small windows and little memory.
pub(super) fn link_kcp() -> crate::config::KcpOptions {
    crate::config::KcpOptions {
        send_window: 128,
        recv_window: 128,
        max_sessions: 512,
        max_sessions_per_ip: 16,
        socket_buf_bytes: 1024 * 1024,
        ..Default::default()
    }
}

/// The order to try: the way that worked last time, then the others.
fn order(first: Option<Route>) -> Vec<Route> {
    let mut order: Vec<Route> = first.into_iter().collect();
    order.extend(Route::ALL.into_iter().filter(|route| Some(*route) != first));
    order
}

/// Start the next route after a short head start, or immediately on failure. `failures` receives each way that did not work; `trying` hears about
/// each attempt before it starts.
async fn open_any(
    host: &str,
    port: u16,
    private: &[u8; 32],
    hub_key: &[u8; 32],
    first: Option<Route>,
    carrier: Option<&str>,
    failures: &mut Vec<Failure>,
    mut trying: impl FnMut(Route, Option<&Failure>),
) -> Option<(Link, Route)> {
    use futures_util::{stream::FuturesUnordered, StreamExt};
    let key = carrier.and_then(|s| crate::tunnel_key::TunnelKey::parse(s).ok());
    // Pre-upgrade registrations have no outer carrier key yet. They can still
    // use every carrier that needs only the existing authenticated agent link.
    let available = |t: crate::config::Transport| {
        use crate::config::Transport::*;
        crate::control_routes::ROUTES.contains(&t)
            && (key.is_some() || matches!(t, Tcp | Ws | Http | Kcp | FecUdp))
    };
    let first = first.filter(|route| match route {
        Route::Alternate(t) => available(*t),
        _ => true,
    });
    let mut choices = order(first);
    choices.extend(crate::control_routes::ROUTES.into_iter()
        .filter(|t| available(*t)).map(Route::Alternate).filter(|r| Some(*r) != first));
    let key = key.as_ref();
    let mut routes = choices.into_iter().peekable();
    let mut attempts = FuturesUnordered::new();
    let mut next = tokio::time::Instant::now();
    loop {
        tokio::select! {
            biased;
            Some((route, result)) = attempts.next(), if !attempts.is_empty() => match result {
                // Cancel the other futures before any join token is sent.
                Ok(link) => return Some((link, route)),
                Err(stop) => {
                    let stop: Stopped = stop;
                    let failure = Failure { route, stage: stop.stage.to_string(), error: format!("{:#}", stop.error), at: super::now() };
                    trying(route, Some(&failure));
                    failures.push(failure);
                    next = tokio::time::Instant::now();
                }
            },
            _ = tokio::time::sleep_until(next), if routes.peek().is_some() && attempts.len() < 5 => {
                let route = routes.next().unwrap();
                trying(route, None);
                attempts.push(async move {
                    let attempt = async {
                        if let Route::Alternate(t) = route {
                            let port_number = crate::control_routes::port(port, t);
                            let stream = crate::control_routes::connect(host, port, t, key).await
                                .with_context(|| format!("alternate port {port_number}")).map_err(stopped("connect"))?;
                            let io: Stream = Box::new(stream);
                            link::connect(io, private, hub_key).await
                                .with_context(|| format!("alternate port {port_number}")).map_err(stopped("handshake"))
                        } else {
                            open(route, host, port, private, hub_key).await
                        }
                    };
                    let limit = if matches!(route, Route::Alternate(_)) { 8 } else { 18 };
                    let result = tokio::time::timeout(Duration::from_secs(limit), attempt).await
                        .unwrap_or_else(|_| Err(stopped("route")(anyhow::anyhow!("route timed out"))));
                    (route, result)
                });
                next = tokio::time::Instant::now() + Duration::from_millis(900);
            }
            else => return None,
        }
    }
}

fn shown(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }
}

/// Writes the agent's files on a thread of its own, in order. A slow disk then never stands
/// between connecting and the first message, which the dashboard waits only 15 seconds for.
struct Files(std::sync::mpsc::Sender<(std::path::PathBuf, Vec<u8>)>);

impl Files {
    fn start() -> Self {
        let (sender, receiver) = std::sync::mpsc::channel::<(std::path::PathBuf, Vec<u8>)>();
        std::thread::spawn(move || {
            while let Ok((mut path, mut bytes)) = receiver.recv() {
                // Only the newest state of a file matters: skip what was replaced while waiting.
                let mut later = Vec::new();
                while let Ok(next) = receiver.try_recv() {
                    later.push(next);
                }
                for (next_path, next_bytes) in later {
                    if next_path != path {
                        let _ = super::write_private(&path, &bytes);
                    }
                    (path, bytes) = (next_path, next_bytes);
                }
                let _ = super::write_private(&path, &bytes);
            }
        });
        Self(sender)
    }

    fn put(&self, path: std::path::PathBuf, value: &impl Serialize) {
        if let Ok(bytes) = serde_json::to_vec_pretty(value) {
            let _ = self.0.send((path, bytes));
        }
    }

    #[cfg(test)]
    fn state(&self, dir: &Path, state: &LinkState) {
        self.put(dir.join(LINK_FILE), state);
    }
}

#[cfg(test)]
fn write_state(dir: &Path, state: &LinkState) {
    if let Ok(bytes) = serde_json::to_vec_pretty(state) {
        let _ = super::write_private(&dir.join(LINK_FILE), &bytes);
    }
}

/// What the agent's last attempts did for the first dashboard (`None` before the agent has run
/// with this version).
#[cfg(test)]
pub fn link_state(dir: &Path) -> Option<LinkState> {
    read_state(&dir.join(LINK_FILE))
}

fn read_state(path: &Path) -> Option<LinkState> {
    serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
}

/// Extra dashboards (after the first, which stays in `agent.json`) live in this folder, one file
/// each, named by the dashboard's id; an agent from before 0.16.0 does not look here.
const EXTRA_DIR: &str = "dashboards";
/// Most dashboards one server may be joined to.
pub const MOST_DASHBOARDS: usize = 8;

/// One dashboard this server is joined to.
#[derive(Clone)]
struct Registration {
    /// Short id from the dashboard's key: the same dashboard always has the same id.
    id: String,
    config: AgentConfig,
    /// Its settings file and its connection-state file.
    path: std::path::PathBuf,
    state: std::path::PathBuf,
    /// The first dashboard (`agent.json`), the one every version reads.
    first: bool,
}

/// The id of the dashboard with this key (hex), shown and typed as `--id`.
fn dashboard_id(hub_key: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::new().chain_update(b"eztunnel dashboard id\0").chain_update(hub_key.trim().to_ascii_lowercase().as_bytes()).finalize();
    digest[..5].iter().map(|b| format!("{b:02x}")).collect()
}

fn extra_dir(dir: &Path) -> std::path::PathBuf {
    dir.join(EXTRA_DIR)
}

/// Every dashboard this server is joined to: the first one, then the others by id. A file that
/// cannot be read is skipped (and said so): the other dashboards keep working.
fn registrations(dir: &Path) -> Vec<Registration> {
    let read = |path: &Path| -> Option<AgentConfig> {
        let text = std::fs::read_to_string(path).ok()?;
        match serde_json::from_str::<AgentConfig>(&text) {
            Ok(config) => Some(config),
            Err(error) => {
                eprintln!("agent: {} is unreadable ({error}); that dashboard is left out", path.display());
                None
            }
        }
    };
    let mut all = Vec::new();
    if let Some(config) = read(&config_path(dir)) {
        all.push(Registration { id: dashboard_id(&config.hub_key), config, path: config_path(dir), state: dir.join(LINK_FILE), first: true });
    }
    let mut extra: Vec<std::path::PathBuf> = std::fs::read_dir(extra_dir(dir))
        .map(|entries| entries.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "json") && !p.to_string_lossy().ends_with(".link.json")).collect())
        .unwrap_or_default();
    extra.sort();
    for path in extra {
        if let Some(config) = read(&path) {
            let id = dashboard_id(&config.hub_key);
            if all.iter().any(|r: &Registration| r.id == id) {
                continue;
            }
            let state = path.with_extension("link.json");
            all.push(Registration { id, config, path, state, first: false });
        }
    }
    all
}

/// A dashboard this server is joined to, for status screens.
#[derive(Clone, Debug)]
pub struct Joined {
    pub id: String,
    /// `host:port` of the dashboard.
    pub address: String,
    pub paused: bool,
    pub state: Option<LinkState>,
}

fn address_of(config: &AgentConfig) -> String {
    let host = if config.host.contains(':') { format!("[{}]", config.host) } else { config.host.clone() };
    format!("{host}:{}", config.port)
}

/// Every dashboard this server is joined to, with its connection state.
pub fn joined_all(dir: &Path) -> Vec<Joined> {
    registrations(dir)
        .into_iter()
        .map(|r| Joined { id: r.id, address: address_of(&r.config), paused: r.config.paused, state: read_state(&r.state) })
        .collect()
}

/// One line for the state, and one per way that failed.
pub fn joined_lines(joined: &Joined) -> Vec<String> {
    if joined.paused {
        return vec!["paused (eztunnel agent resume --id ".to_string() + &joined.id + " to connect again)"];
    }
    let Some(state) = &joined.state else { return Vec::new() };
    let mut lines = Vec::new();
    match (state.connected, state.route) {
        (true, Some(route)) => lines.push(format!("connected over {} since {}", route.describe(), super::acme::utc_text(state.since))),
        _ => lines.push(format!(
            "not connected since {}{}",
            super::acme::utc_text(state.since),
            state.ended.as_ref().map(|why| format!(" ({why})")).unwrap_or_default()
        )),
    }
    lines.extend(state.failures.iter().map(|failure| format!("did not work: {}", failure.explain(&joined.address))));
    lines
}

/// The first dashboard's state in words (kept for callers from before several dashboards).
pub fn state_lines(dir: &Path) -> Vec<String> {
    joined_all(dir).first().map(joined_lines).unwrap_or_default()
}

/// `eztunnel agent status` (`id`: one dashboard only).
pub fn status(dir: &Path, id: Option<&str>) -> Result<()> {
    let all = joined_all(dir);
    if all.is_empty() {
        println!("This server is not joined to a dashboard.");
        return Ok(());
    }
    let shown: Vec<&Joined> = match id {
        Some(id) => vec![find(&all, id)?],
        None => all.iter().collect(),
    };
    if all.len() > 1 && id.is_none() {
        println!("Joined to {} dashboards.", all.len());
    }
    for joined in shown {
        println!("Dashboard {} at {}:", joined.id, joined.address);
        let lines = joined_lines(joined);
        if lines.is_empty() {
            println!("  The agent has not reported this connection yet (is the {UNIT} service running?).");
        }
        for line in lines {
            println!("  {line}");
        }
    }
    Ok(())
}

/// `eztunnel agent list`: one line per dashboard.
pub fn list(dir: &Path) -> Result<()> {
    let all = joined_all(dir);
    if all.is_empty() {
        println!("This server is not joined to a dashboard. Join one with: eztunnel agent join CODE");
        return Ok(());
    }
    println!("{:<12} {:<28} STATE", "ID", "DASHBOARD");
    for joined in &all {
        let state = if joined.paused {
            "paused".to_string()
        } else {
            match &joined.state {
                Some(s) if s.connected => format!("connected ({})", s.route.map_or("?", Route::word)),
                Some(_) => "not connected".to_string(),
                None => "waiting for the agent".to_string(),
            }
        };
        println!("{:<12} {:<28} {state}", joined.id, joined.address);
    }
    Ok(())
}

/// The dashboard `id` names (its full id, or a beginning only one id has).
fn find<'a>(all: &'a [Joined], id: &str) -> Result<&'a Joined> {
    let id = id.trim().to_ascii_lowercase();
    let matching: Vec<&Joined> = all.iter().filter(|j| !id.is_empty() && j.id.starts_with(&id)).collect();
    match matching.as_slice() {
        [one] => Ok(one),
        [] => bail!("no dashboard with the id {id}; see `eztunnel agent list`"),
        _ => bail!("more than one dashboard starts with {id}; type more of its id"),
    }
}

fn config_path(dir: &Path) -> std::path::PathBuf {
    dir.join(CONFIG_FILE)
}

/// The first dashboard this server is joined to (`host:port`), if it is joined to one.
#[cfg(test)]
pub fn joined(dir: &Path) -> Option<String> {
    registrations(dir).first().map(|r| address_of(&r.config))
}

/// `route` and `failures` tell the dashboard how this server reached it and which ways did not
/// work; `dashboards` how many dashboards manage this server. A dashboard from before them
/// ignores them.
fn hello(route: Route, failures: &[Failure], address: &str, dashboards: usize) -> Value {
    json!({
        "type": "hello",
        "version": env!("CARGO_PKG_VERSION"),
        "arch": std::env::consts::ARCH,
        "host": super::host::hostname(),
        "route": route.word(),
        "route_failed": failures.iter().map(|failure| json!({"route": failure.route.word(), "stage": failure.stage, "why": failure.explain(address)})).collect::<Vec<_>>(),
        "dashboards": dashboards,
    })
}

/// Admits this server to a dashboard with a join code, then installs and starts the agent service.
/// A server already joined to other dashboards stays joined to them: this one is added.
pub async fn join(code: &str, dir: &Path, install_service: bool) -> Result<()> {
    ensure!(crate::manager::store::is_root(), "the agent manages system services; run it as root");
    let code = JoinCode::decode(code)?;
    let added = add(&code, dir, |line| println!("{line}")).await?;
    if added.others == 0 {
        println!("This server joined the dashboard (id {}).", added.id);
    } else {
        println!("This server joined the dashboard (id {}). It stays joined to its other {} dashboard(s).", added.id, added.others);
    }
    if install_service {
        let running_before = super::service::active(UNIT);
        install(dir)?;
        if running_before {
            // A running agent picks the new dashboard up by itself within seconds; one from before
            // this version does not, and is restarted (its other links reconnect at once).
            let picked_up = (0..30).any(|_| {
                std::thread::sleep(Duration::from_millis(500));
                added.state.exists()
            });
            if !picked_up {
                let _ = std::process::Command::new("systemctl").args(["restart", UNIT]).status();
                println!("The agent restarted to connect to the new dashboard.");
            }
        }
        println!("The agent service runs and starts with the server ({UNIT}).");
    } else {
        println!("Start it with: eztunnel agent run --config-dir {}", dir.display());
    }
    Ok(())
}

/// What `add` did.
#[derive(Debug)]
struct Added {
    id: String,
    /// The new dashboard's connection-state file (written once the agent connects to it).
    state: std::path::PathBuf,
    /// Dashboards this server was already joined to.
    others: usize,
}

/// The join itself: checks the code against the dashboards already joined, admits this server
/// with a key of its own for this dashboard, and saves it beside the others. `say` hears progress.
async fn add(code: &JoinCode, dir: &Path, say: impl Fn(String)) -> Result<Added> {
    let existing = registrations(dir);
    let id = dashboard_id(&hex::encode(code.hub_key));
    let same = existing.iter().find(|r| r.id == id);
    // A dashboard that removed this server does not know its key any more: a new code starts over.
    let replaced = same.filter(|r| read_state(&r.state).is_some_and(|s| s.removed));
    if let Some(same) = same.filter(|_| replaced.is_none()) {
        bail!(
            "this server is already joined to this dashboard ({}, id {id}). To join it again, first run `eztunnel agent leave --id {id}`",
            address_of(&same.config)
        );
    }
    ensure!(
        replaced.is_some() || existing.len() < MOST_DASHBOARDS,
        "this server is already joined to {MOST_DASHBOARDS} dashboards, the most it can be; leave one first (`eztunnel agent list`)"
    );
    let (private, _) = link::generate_keypair()?;
    let address = code.address();
    say(format!("Connecting to the dashboard at {address} …"));
    let mut failures = Vec::new();
    let opened = open_any(&code.host, code.port, &private, &code.hub_key, None, code.carrier.as_deref(), &mut failures, |route, failed| match failed {
        None if matches!(route, Route::Alternate(_)) => {
            if let Route::Alternate(t) = route {
                say(format!("Trying {} on port {} …", route.word(), crate::control_routes::port(code.port, t)));
            }
        }
        None if route != Route::Tls => say(format!("Trying {} …", route.describe())),
        Some(failure) => say(format!("  {}", failure.explain(&address))),
        None => {}
    })
    .await;
    let Some(((mut reader, mut writer), route)) = opened else {
        let stages = failures.iter().map(|f| format!("{} ({})", f.route.word(), f.stage)).collect::<Vec<_>>().join(", ");
        bail!(
            "no authenticated route to {address} worked. Failed stages: {stages}. Check the dashboard and alternate TCP/UDP ports, then \
             verify the dashboard address and use a current join code"
        );
    };
    if route != Route::Tls {
        say(format!("Connected over {}.", route.describe()));
    }
    let others = existing.len() - usize::from(replaced.is_some());
    let name = super::host::hostname();
    let answer = tokio::time::timeout(Duration::from_secs(15), async {
        writer.send(&json!({"type": "join", "token": hex::encode(code.token), "name": name, "hello": hello(route, &failures, &address, others + 1)})).await?;
        reader.recv().await.context("the dashboard closed the connection")
    }).await.context("dashboard authenticated but its join response timed out; check the dashboard's server list before using another code")??;
    match answer["type"].as_str() {
        Some("welcome") => {}
        Some("refused") => bail!("the dashboard refused this server: {}", answer["reason"].as_str().unwrap_or("no reason")),
        _ => bail!("the dashboard sent an unexpected answer"),
    }
    super::create_private_dir(dir)?;
    let config = AgentConfig {
        carrier: answer["carrier"].as_str().map(str::to_owned).or_else(|| code.carrier.clone()),
        host: code.host.clone(),
        port: code.port,
        hub_key: hex::encode(code.hub_key),
        private: hex::encode(private),
        name,
        route: Some(route),
        paused: false,
    };
    // The first dashboard goes where every version reads it; the others beside it.
    let (path, state) = if let Some(old) = replaced {
        // The old state goes first: the new one shows that the agent picked this join up.
        let _ = std::fs::remove_file(&old.state);
        (old.path.clone(), old.state.clone())
    } else if existing.is_empty() {
        (config_path(dir), dir.join(LINK_FILE))
    } else {
        super::create_private_dir(&extra_dir(dir))?;
        let path = extra_dir(dir).join(format!("{id}.json"));
        (path.clone(), path.with_extension("link.json"))
    };
    super::write_private(&path, &serde_json::to_vec_pretty(&config)?)?;
    Ok(Added { id, state, others })
}

fn install(dir: &Path) -> Result<()> {
    let binary = std::env::current_exe()?.canonicalize()?;
    let unit = format!(
        "[Unit]\nDescription=EZTunnel agent (managed by a dashboard)\nAfter=network-online.target\nWants=network-online.target\n\n\
         [Service]\nExecStart=\"{}\" agent run --config-dir {}\nRestart=always\nRestartSec=5\n\n[Install]\nWantedBy=multi-user.target\n",
        binary.display(),
        dir.display()
    );
    std::fs::write(format!("/etc/systemd/system/{UNIT}"), unit).context("write the agent service")?;
    for args in [vec!["daemon-reload"], vec!["enable", "--now", UNIT]] {
        let status = std::process::Command::new("systemctl").args(&args).status()?;
        ensure!(status.success(), "systemctl {} failed", args.join(" "));
    }
    Ok(())
}

/// Stops the agent service and forgets every dashboard. Tunnels on this server keep running.
fn leave_everything(dir: &Path) {
    let _ = std::process::Command::new("systemctl").args(["disable", "--now", "--quiet", UNIT]).status();
    let _ = std::fs::remove_file(format!("/etc/systemd/system/{UNIT}"));
    let _ = std::process::Command::new("systemctl").arg("daemon-reload").status();
    for registration in registrations(dir) {
        let _ = std::fs::remove_file(&registration.path);
        let _ = std::fs::remove_file(&registration.state);
    }
    let _ = std::fs::remove_file(dir.join(LINK_FILE));
    // What a write interrupted by the stop above leaves behind.
    let _ = std::fs::remove_file(dir.join(LINK_FILE).with_extension("tmp"));
    let _ = std::fs::remove_dir_all(extra_dir(dir));
}

/// What leaving does.
#[derive(Debug, PartialEq)]
enum Left {
    /// Every dashboard goes (and the agent with them).
    Everything { count: usize },
    /// One went; `remaining` stay.
    One { id: String, address: String, remaining: usize },
}

/// The files part of leaving: forgets one dashboard (`id`) and keeps the others; when that is all
/// of them, or `all`, says so and leaves the rest to the caller (which also stops the agent).
fn forget(dir: &Path, id: Option<&str>, all: bool) -> Result<Left> {
    let registrations = registrations(dir);
    if all || registrations.len() <= 1 && (id.is_none() || registrations.is_empty()) {
        return Ok(Left::Everything { count: registrations.len() });
    }
    let Some(id) = id else {
        bail!(
            "this server is joined to {} dashboards; say which one to leave: eztunnel agent leave --id ID (see `eztunnel agent list`), or --all",
            registrations.len()
        )
    };
    let joined: Vec<Joined> = registrations.iter().map(|r| Joined { id: r.id.clone(), address: address_of(&r.config), paused: r.config.paused, state: None }).collect();
    let chosen = find(&joined, id)?.id.clone();
    if registrations.len() == 1 {
        return Ok(Left::Everything { count: 1 });
    }
    let gone = registrations.iter().find(|r| r.id == chosen).expect("found above");
    std::fs::remove_file(&gone.path).with_context(|| format!("remove {}", gone.path.display()))?;
    let _ = std::fs::remove_file(&gone.state);
    if gone.first {
        // Another dashboard becomes the first, where every version of the agent looks.
        if let Some(next) = registrations.iter().find(|r| !r.first) {
            std::fs::rename(&next.path, config_path(dir)).context("move the next dashboard into place")?;
            let _ = std::fs::rename(&next.state, dir.join(LINK_FILE));
        }
    }
    Ok(Left::One { id: chosen, address: address_of(&gone.config), remaining: registrations.len() - 1 })
}

/// Forgets one dashboard (`id`), or the only one, or (`all`) every one. The agent keeps the
/// others and notices within seconds; with none left it stops. Tunnels on this server keep running.
pub fn leave(dir: &Path, id: Option<&str>, all: bool) -> Result<()> {
    ensure!(crate::manager::store::is_root(), "run it as root");
    match forget(dir, id, all)? {
        Left::Everything { count } => {
            // Settings that cannot be read still go, as before.
            let had = count > 0 || config_path(dir).exists();
            leave_everything(dir);
            println!(
                "{}",
                match count {
                    _ if !had => "This server was not joined to a dashboard.".to_string(),
                    0 | 1 => "This server left its dashboard. Its tunnels keep running.".to_string(),
                    many => format!("This server left all {many} dashboards. Its tunnels keep running."),
                }
            );
        }
        Left::One { id, address, remaining } => {
            println!("This server left the dashboard at {address} ({id}). It stays joined to the other {remaining}. Its tunnels keep running.");
        }
    }
    Ok(())
}

/// `eztunnel agent pause/resume --id ID`: stops or starts connecting to one dashboard.
pub fn set_paused(dir: &Path, id: &str, paused: bool) -> Result<()> {
    ensure!(crate::manager::store::is_root(), "run it as root");
    mark_paused(dir, id, paused)
}

fn mark_paused(dir: &Path, id: &str, paused: bool) -> Result<()> {
    let registrations = registrations(dir);
    let joined: Vec<Joined> = registrations.iter().map(|r| Joined { id: r.id.clone(), address: address_of(&r.config), paused: r.config.paused, state: None }).collect();
    let chosen = find(&joined, id)?.id.clone();
    let registration = registrations.iter().find(|r| r.id == chosen).expect("found above");
    let mut config = registration.config.clone();
    config.paused = paused;
    super::write_private(&registration.path, &serde_json::to_vec_pretty(&config)?)?;
    println!(
        "{} the dashboard {} ({chosen}). The agent {} within seconds.",
        if paused { "Paused" } else { "Resumed" },
        address_of(&config),
        if paused { "disconnects from it" } else { "connects to it again" }
    );
    Ok(())
}

/// Server snapshots, sampled once for every dashboard: each link sends the newest one, and
/// `connected` counts the links up now. Nothing is sampled while none is.
#[derive(Clone)]
struct Snapshots {
    latest: tokio::sync::watch::Receiver<Option<Arc<Value>>>,
    connected: Arc<std::sync::atomic::AtomicUsize>,
    /// How many dashboards this server is joined to now (a link tells its dashboard when it changes).
    dashboards: Arc<std::sync::atomic::AtomicUsize>,
}

/// Counts one connected link while it lives.
struct Connected(Arc<std::sync::atomic::AtomicUsize>);
impl Connected {
    fn new(count: &Arc<std::sync::atomic::AtomicUsize>) -> Self {
        count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Self(count.clone())
    }
}
impl Drop for Connected {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

fn sample_for_all<S: Source + 'static>(make: fn() -> Result<S>) -> Snapshots {
    let (sender, latest) = tokio::sync::watch::channel::<Option<Arc<Value>>>(None);
    let connected = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let links = connected.clone();
    tokio::spawn(async move {
        let mut source: Option<S> = None;
        loop {
            if sender.is_closed() {
                return;
            }
            if links.load(std::sync::atomic::Ordering::Relaxed) > 0 {
                let current = match source.take() {
                    Some(source) => Ok(source),
                    None => tokio::task::spawn_blocking(make).await.map_err(anyhow::Error::from).and_then(|r| r),
                };
                if let Ok(mut current) = current {
                    if let Ok((back, snapshot)) = tokio::task::spawn_blocking(move || {
                        let snapshot = current.sample();
                        (current, snapshot)
                    })
                    .await
                    {
                        source = Some(back);
                        sender.send_replace(Some(Arc::new(json!({"type": "snapshot", "snapshot": snapshot}))));
                    }
                }
            } else if sender.borrow().is_some() {
                // Old by the time a dashboard is back: its link waits for the next one.
                sender.send_replace(None);
            }
            tokio::time::sleep(SNAPSHOT_EVERY).await;
        }
    });
    Snapshots { latest, connected, dashboards: Arc::new(std::sync::atomic::AtomicUsize::new(0)) }
}

/// The agent service: keeps a link open to every dashboard this server is joined to, each on
/// its own (one slow or unreachable dashboard never holds another up). The list of dashboards
/// is read again every few seconds, so joining, leaving, pausing and resuming one takes effect
/// without touching the others.
pub async fn run(dir: &Path) -> Result<()> {
    run_with(dir, LocalSource::new).await
}

async fn run_with<S: Source + 'static>(dir: &Path, make: fn() -> Result<S>) -> Result<()> {
    ensure!(
        !registrations(dir).is_empty() || config_path(dir).exists(),
        "this server has not joined a dashboard; run `eztunnel agent join CODE`"
    );
    let files = Arc::new(Files::start());
    let snapshots = sample_for_all(make);
    // id → (what the link was started with, its task, where its state goes).
    let mut links: std::collections::HashMap<String, (String, tokio::task::JoinHandle<()>, StatePath)> = Default::default();
    loop {
        let registrations = registrations(dir);
        let count = registrations.len();
        snapshots.dashboards.store(count, std::sync::atomic::Ordering::Relaxed);
        let mut wanted: std::collections::HashMap<String, (String, Registration)> = Default::default();
        for registration in registrations.into_iter().filter(|r| !r.config.paused) {
            // Not the file's place: it moves when the first dashboard is left, and the link stays.
            let key = format!("{}|{}|{}|{}", registration.config.host, registration.config.port, registration.config.hub_key, registration.config.private);
            wanted.insert(registration.id.clone(), (key, registration));
        }
        links.retain(|id, (key, task, _)| {
            let keep = wanted.get(id).is_some_and(|(wanted_key, _)| wanted_key == key) && !task.is_finished();
            if !keep {
                task.abort();
            }
            keep
        });
        for (id, (key, registration)) in wanted {
            if let Some((_, _, place)) = links.get(&id) {
                let mut place = place.lock().unwrap();
                if *place != registration.state {
                    // A state written since the move is newer than the one that moved.
                    let _ = std::fs::rename(&*place, &registration.state);
                    *place = registration.state;
                }
                continue;
            }
            let place: StatePath = Arc::new(std::sync::Mutex::new(registration.state.clone()));
            let task = tokio::spawn(keep_linked(registration, place.clone(), files.clone(), snapshots.clone()));
            links.insert(id, (key, task, place));
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

/// Where a link writes its state: it changes when its dashboard becomes the first one.
type StatePath = Arc<std::sync::Mutex<std::path::PathBuf>>;

/// One dashboard's link, reconnecting with a growing wait (1 s to 60 s). Every reconnect tries
/// the way that worked last time first and then the others, so a route that a filter starts
/// blocking moves to another way by itself. A dashboard that removed this server is asked again
/// only every 30 minutes.
async fn keep_linked(registration: Registration, place: StatePath, files: Arc<Files>, snapshots: Snapshots) {
    let Registration { id, config, path, state, .. } = registration;
    let before = read_state(&state).unwrap_or_default();
    // Settings written by a version that kept the way there still say it.
    let mut way = before.way.or(config.route);
    let mut removed = before.removed;
    let tell = |state: LinkState| files.put(place.lock().unwrap().clone(), &state);
    let keys = (|| -> Result<([u8; 32], [u8; 32])> {
        let private: [u8; 32] = hex::decode(&config.private)?.try_into().map_err(|_| anyhow::anyhow!("key size"))?;
        let hub_key: [u8; 32] = hex::decode(&config.hub_key)?.try_into().map_err(|_| anyhow::anyhow!("key size"))?;
        Ok((private, hub_key))
    })();
    let Ok((private, hub_key)) = keys else {
        eprintln!("agent: the keys in {} are unreadable; that dashboard is left out", path.display());
        return;
    };
    // A linked agent learns new outer carrier settings over its authenticated
    // connection. Do not overwrite the owner's settings on a reconnect.
    let cache = path.with_file_name(format!("{id}.carrier"));
    let mut carrier = std::fs::read(&cache).ok().and_then(|b| serde_json::from_slice::<String>(&b).ok())
        .filter(|s| crate::tunnel_key::TunnelKey::parse(s).is_ok()).or(config.carrier.clone());
    let address = shown(&config.host, config.port);
    let mut wait = Duration::from_secs(1);
    loop {
        let started = std::time::Instant::now();
        let mut failures = Vec::new();
        let opened = open_any(&config.host, config.port, &private, &hub_key, way, carrier.as_deref(), &mut failures, |_, failed| {
            if let Some(failure) = failed {
                eprintln!("agent: {}", failure.explain(&address));
            }
        })
        .await;
        match opened {
            Some(((reader, writer), route)) => {
                way = Some(route);
                let dashboards = snapshots.dashboards.load(std::sync::atomic::Ordering::Relaxed).max(1);
                let ended = serve(reader, writer, hello(route, &failures, &address, dashboards), snapshots.clone(), |settings| {
                    if let Some(key) = settings && carrier.as_deref() != Some(key) && crate::tunnel_key::TunnelKey::parse(key).is_ok() {
                        carrier = Some(key.to_owned());
                        files.put(cache.clone(), &carrier);
                    }
                    removed = false;
                    eprintln!("agent: connected to {address} over {}", route.describe());
                    tell(LinkState { connected: true, route: Some(route), since: super::now(), failures: failures.clone(), ended: None, way, removed });
                }).await;
                let why = match ended {
                    Ok(()) => "closed".to_string(),
                    Err(error) if error.downcast_ref::<Removed>().is_some() => {
                        removed = true;
                        format!("{error:#}; join it again with a new code, or leave it: eztunnel agent leave --id {id}")
                    }
                    Err(error) => format!("{error:#}"),
                };
                eprintln!("agent link to {address} ended: {why}");
                // A route that authenticates but then stalls must not win every reconnect.
                if !removed && started.elapsed() < Duration::from_secs(60) {
                    way = Some(match route {
                        Route::Tls => Route::Kcp,
                        Route::Kcp => Route::Tcp,
                        Route::Tcp | Route::Alternate(_) => Route::Tls,
                    });
                }
                tell(LinkState { connected: false, route: Some(route), since: super::now(), failures, ended: Some(why), way, removed });
            }
            None => tell(LinkState { connected: false, route: None, since: super::now(), failures, ended: None, way, removed }),
        }
        if started.elapsed() > Duration::from_secs(60) {
            wait = Duration::from_secs(1);
        }
        if removed {
            tokio::time::sleep(Duration::from_secs(1800)).await;
            continue;
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(Duration::from_secs(60));
    }
}

/// Ends the tasks a link started when the link ends, including when the link itself is stopped
/// from outside (leaving or pausing its dashboard): a writer left behind would keep the old link
/// open and the dashboard would still see the server.
#[derive(Default)]
struct EndWithLink(Vec<tokio::task::AbortHandle>);
impl Drop for EndWithLink {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

/// The dashboard no longer knows this server: it was removed there.
#[derive(Debug)]
struct Removed;
impl std::fmt::Display for Removed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the dashboard removed this server")
    }
}
impl std::error::Error for Removed {}

async fn serve(mut reader: LinkReader<Stream>, mut writer: LinkWriter<Stream>, hello: Value, snapshots: Snapshots, connected: impl FnOnce(Option<&str>)) -> Result<()> {
    let welcome = tokio::time::timeout(Duration::from_secs(15), async {
        writer.send(&hello).await?;
        reader.recv().await
    }).await.context("the dashboard welcome timed out")??;
    if welcome["type"] == "refused" && welcome["code"] == "removed" {
        return Err(Removed.into());
    }
    ensure!(welcome["type"] == "welcome", "the dashboard did not accept this server: {}", welcome["reason"]);
    connected(welcome["carrier"].as_str());
    // A dashboard that promises a heartbeat is silent only when the route stopped carrying the
    // link: end it after three missed ones so the next search can find another way.
    let quiet = welcome["heartbeat"].as_u64().map(|every| Duration::from_secs(every.clamp(5, 300) * 3 + 5));
    let (out_tx, mut out_rx) = mpsc::channel::<Value>(32);
    let mut writing = tokio::spawn(async move {
        while let Some(message) = out_rx.recv().await {
            tokio::time::timeout(Duration::from_secs(30), writer.send(&message))
                .await.context("agent write timed out")??;
        }
        Ok::<(), anyhow::Error>(())
    });
    let mut ends = EndWithLink(vec![writing.abort_handle()]);
    let snapshots = {
        let out = out_tx.clone();
        // The snapshots sampled for every dashboard: the newest one goes out, an older one that a
        // slow link did not take yet is skipped.
        let Snapshots { mut latest, connected, dashboards } = snapshots;
        let mut told = hello.clone();
        tokio::spawn(async move {
            let _counted = Connected::new(&connected);
            loop {
                // Joined to more or fewer dashboards since this link said hello: say it again
                // (a dashboard keeps the newest hello it heard).
                let now = dashboards.load(std::sync::atomic::Ordering::Relaxed);
                if now > 0 && told["dashboards"] != now {
                    told["dashboards"] = json!(now);
                    if out.send(told.clone()).await.is_err() {
                        return;
                    }
                }
                let newest = latest.borrow_and_update().clone();
                if let Some(message) = newest
                    && out.send((*message).clone()).await.is_err()
                {
                    return;
                }
                if latest.changed().await.is_err() {
                    return;
                }
            }
        })
    };
    ends.0.push(snapshots.abort_handle());
    let mut follows: std::collections::HashMap<u64, tokio::task::JoinHandle<()>> = Default::default();
    let result = loop {
        let incoming = tokio::select! {
            incoming = async {
                match quiet {
                    Some(quiet) => tokio::time::timeout(quiet, reader.recv())
                        .await
                        .unwrap_or_else(|_| Err(anyhow::anyhow!("nothing came from the dashboard for {} s", quiet.as_secs()))),
                    None => reader.recv().await,
                }
            } => incoming,
            _ = &mut writing => break Err(anyhow::anyhow!("the dashboard writer ended")),
        };
        let request = match incoming {
            Ok(request) => request,
            Err(error) => break Err(error),
        };
        if request["type"] != "request" {
            continue;
        }
        match request["op"].as_str() {
            Some("follow") => {
                follows.retain(|_, task| !task.is_finished());
                let stream = request["stream"].as_u64().unwrap_or(0);
                let started = if follows.len() >= MAX_FOLLOWS {
                    Err(anyhow::anyhow!("too many logs followed on this server"))
                } else {
                    LocalOps.follow(request["name"].as_str().unwrap_or(""), request["after"].as_str().map(str::to_string))
                };
                let answer = match started {
                    Ok(mut log) => {
                        let out = out_tx.clone();
                        ends.0.retain(|task| !task.is_finished());
                        follows.insert(stream, tokio::spawn(async move {
                            while let Some((line, cursor)) = log.next_line().await {
                                if out.send(json!({"type": "log_line", "stream": stream, "line": line, "cursor": cursor})).await.is_err() {
                                    return;
                                }
                            }
                        }));
                        if let Some(task) = follows.get(&stream) {
                            ends.0.push(task.abort_handle());
                        }
                        json!({"type": "response", "id": request["id"], "ok": true, "result": null})
                    }
                    Err(error) => json!({"type": "response", "id": request["id"], "ok": false, "error": format!("{error:#}")}),
                };
                let _ = out_tx.send(answer).await;
                continue;
            }
            Some("unfollow") => {
                if let Some(task) = request["stream"].as_u64().and_then(|s| follows.remove(&s)) {
                    // Dropping the log ends its journalctl.
                    task.abort();
                }
                continue;
            }
            _ => {}
        }
        let out = out_tx.clone();
        tokio::spawn(async move {
            let id = request["id"].clone();
            let answer = match tokio::task::spawn_blocking(move || answer(&request)).await {
                Ok(Ok(result)) => json!({"type": "response", "id": id, "ok": true, "result": result}),
                // The code is extra: a dashboard from before codes reads the words alone.
                Ok(Err(error)) => json!({"type": "response", "id": id, "ok": false, "error": format!("{error:#}"), "code": ops::code_of(&error)}),
                Err(_) => json!({"type": "response", "id": id, "ok": false, "error": "the agent failed"}),
            };
            let _ = out.send(answer).await;
        });
    };
    snapshots.abort();
    for (_, task) in follows {
        task.abort();
    }
    drop(out_tx);
    // In-flight operations may still hold senders; they must not keep a dead link alive.
    writing.abort();
    result
}

/// One request from the dashboard, from the fixed list.
fn answer(request: &Value) -> Result<Value> {
    ops::answer(&LocalOps, request)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_way_that_worked_last_is_tried_first_and_every_way_once() {
        assert_eq!(order(None), [Route::Tls, Route::Tcp, Route::Kcp]);
        assert_eq!(order(Some(Route::Kcp)), [Route::Kcp, Route::Tls, Route::Tcp]);
        assert_eq!(order(Some(Route::Tls)), [Route::Tls, Route::Tcp, Route::Kcp]);
    }

    #[test]
    fn settings_from_before_routes_still_load_and_failures_are_explained() {
        let old: AgentConfig = serde_json::from_str(r#"{"host":"203.0.113.10","port":38471,"hub_key":"00","private":"00","name":"a"}"#).unwrap();
        assert_eq!(old.route, None);
        assert!(!serde_json::to_string(&old).unwrap().contains("route"));
        let fail = |route, stage: &str, error: &str| Failure { route, stage: stage.into(), error: error.into(), at: 1 }.explain("203.0.113.10:38471");
        assert!(fail(Route::Tls, "connect", "timed out").contains("firewall"));
        assert!(fail(Route::Tls, "connect", "Connection refused (os error 111)").contains("nothing listens"));
        assert!(fail(Route::Tls, "tls", "Connection reset by peer").contains("TLS did not finish"));
        assert!(fail(Route::Tcp, "handshake", "timed out").contains("agent handshake failed"));
        assert!(fail(Route::Kcp, "connect", "timed out").starts_with("UDP (KCP)"));
        // The raw error stays visible for support.
        assert!(fail(Route::Tls, "tls", "Connection reset by peer").ends_with("[Connection reset by peer]"));
    }

    #[tokio::test]
    async fn the_link_runs_over_plain_tcp_and_never_starts_like_tls() {
        let (hub_private, hub_public) = link::generate_keypair().unwrap();
        let (agent_private, agent_public) = link::generate_keypair().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hub = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut first = [0u8; 1];
            stream.peek(&mut first).await.unwrap();
            // The dashboard tells this link from HTTPS by this byte (22 starts every TLS session).
            assert_ne!(first[0], 22);
            let (mut reader, _writer, key) = link::accept(stream, &hub_private).await.unwrap();
            (reader.recv().await.unwrap(), key)
        });
        let Ok((_reader, mut writer)) = open(Route::Tcp, "127.0.0.1", port, &agent_private, &hub_public).await else {
            panic!("the plain TCP way did not connect");
        };
        writer.send(&hello(Route::Tcp, &[], "127.0.0.1", 1)).await.unwrap();
        let (message, key) = hub.await.unwrap();
        assert_eq!((message["route"].as_str(), key), (Some("tcp"), agent_public));
    }

    #[tokio::test]
    async fn alternate_join_and_reconnect_with_primary_sockets_unavailable() -> Result<()> {
        alternate_registration(crate::config::Transport::Wss, false).await?;
        alternate_registration(crate::config::Transport::Ws, true).await
    }

    async fn alternate_registration(transport: crate::config::Transport, legacy: bool) -> Result<()> {
        let home = tempfile::tempdir()?;
        let dir = tempfile::tempdir()?;
        let fleet = super::super::fleet::Fleet::open(home.path())?;
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = tcp.local_addr()?;
        let _udp = tokio::net::UdpSocket::bind(addr).await?;
        // Match dashboard startup. The setup scope ends before pairing begins.
        let server = {
            let mut listeners = crate::control_routes::Listeners::start(addr, fleet.enable_carriers()?,
                &[transport], Duration::ZERO);
            let hub = fleet.clone();
            tokio::spawn(async move {
                while let Some((stream, _, _)) = listeners.accept().await {
                    let hub = hub.clone();
                    tokio::spawn(async move { let _ = hub.serve(stream, |_,_| {}).await; });
                }
            })
        };
        let text = fleet.join_code("127.0.0.1", addr.port())?.0;
        let mut code = JoinCode::decode(&text)?;
        if legacy { code.carrier = None; }
        add(&code, dir.path(), |_| {}).await?;
        assert!(registrations(dir.path())[0].config.carrier.is_some());
        assert!(fleet.code_used(&text));
        let path = dir.path().to_path_buf();
        let running = tokio::spawn(async move { run_with(&path, || Ok(super::super::data::DemoSource::new())).await });
        until("alternate agent", || online(&fleet)).await;
        assert_eq!(fleet.servers()[0]["hello"]["route"], Route::Alternate(transport).word());
        fleet.request(fleet.servers()[0]["id"].as_str().unwrap(), json!({"op":"names"}), Duration::from_secs(5)).await?;
        running.abort();
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn stalled_tcp_does_not_hold_up_agent_pairing() {
        let (hub_private, hub_public) = link::generate_keypair().unwrap();
        let (private, _) = link::generate_keypair().unwrap();
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap();
        // Keep both TCP connections open in the accept queue, without answering.
        let udp = tokio::net::UdpSocket::bind(address).await.unwrap();
        let mut listener = tokio_kcp::KcpListener::from_socket(crate::kcp_carrier::configuration(&link_kcp()), udp).await.unwrap();
        let hub = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (mut reader, _writer, _) = link::accept(stream, &hub_private).await.unwrap();
            reader.recv().await.unwrap()
        });
        let mut failures = Vec::new();
        let ((_, mut writer), route) = tokio::time::timeout(Duration::from_secs(6),
            open_any("127.0.0.1", address.port(), &private, &hub_public, None, None, &mut failures, |_,_| {})
        ).await.unwrap().unwrap();
        assert_eq!(route, Route::Kcp);
        writer.send(&json!({"test":true})).await.unwrap();
        assert_eq!(hub.await.unwrap()["test"], true);
    }

    #[tokio::test]
    async fn the_link_runs_over_kcp() {
        let (hub_private, hub_public) = link::generate_keypair().unwrap();
        let (agent_private, agent_public) = link::generate_keypair().unwrap();
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        let mut listener = tokio_kcp::KcpListener::from_socket(crate::kcp_carrier::configuration(&link_kcp()), socket).await.unwrap();
        let hub = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (mut reader, _writer, key) = link::accept(stream, &hub_private).await.unwrap();
            (reader.recv().await.unwrap(), key)
        });
        let Ok((_reader, mut writer)) = open(Route::Kcp, "127.0.0.1", port, &agent_private, &hub_public).await else {
            panic!("the KCP way did not connect");
        };
        writer.send(&hello(Route::Kcp, &[], "127.0.0.1", 1)).await.unwrap();
        let (message, key) = hub.await.unwrap();
        assert_eq!((message["route"].as_str(), key), (Some("kcp"), agent_public));
    }

    #[tokio::test]
    async fn a_closed_port_fails_at_the_connect_stage_and_the_search_tries_every_way() {
        // A port nothing listens on: bound once to find a free number, then released.
        let port = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
        let (private, _) = link::generate_keypair().unwrap();
        let (_, hub_public) = link::generate_keypair().unwrap();
        let Err(stop) = open(Route::Tls, "127.0.0.1", port, &private, &hub_public).await else { panic!("connected to nothing") };
        assert_eq!(stop.stage, "connect");
        let Err(stop) = open(Route::Tcp, "127.0.0.1", port, &private, &hub_public).await else { panic!("connected to nothing") };
        assert_eq!(stop.stage, "connect");
    }

    #[test]
    fn files_are_written_in_the_background_and_the_newest_state_wins() {
        let dir = tempfile::tempdir().unwrap();
        let files = Files::start();
        for since in 1..=50 {
            files.state(dir.path(), &LinkState { connected: since % 2 == 0, since, ..Default::default() });
        }
        files.put(dir.path().join("other.json"), &json!({"kept": true}));
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while link_state(dir.path()).map(|state| state.since) != Some(50) || !dir.path().join("other.json").exists() {
            assert!(std::time::Instant::now() < deadline, "the files were not written");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(link_state(dir.path()).unwrap().connected, true);
    }

    #[test]
    fn the_link_state_is_kept_beside_the_settings() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(link_state(dir.path()), None);
        let state = LinkState {
            connected: true,
            route: Some(Route::Tcp),
            since: 1_700_000_000,
            failures: vec![Failure { route: Route::Tls, stage: "tls".into(), error: "Connection reset by peer".into(), at: 1_700_000_000 }],
            ended: None,
            way: Some(Route::Tcp),
            removed: false,
        };
        write_state(dir.path(), &state);
        assert_eq!(link_state(dir.path()), Some(state));
    }

    #[test]
    fn only_the_fixed_requests_are_answered() {
        for request in [json!({"op": "shell", "cmd": "id"}), json!({"op": "act", "name": "x", "action": "delete"}), json!({})] {
            assert!(answer(&request).is_err(), "{request}");
        }
    }

    fn joined_config(dir: &Path, hub: u8, first: bool) -> String {
        let config = AgentConfig {
            carrier: None,
            host: format!("198.51.100.{hub}"),
            port: 40_000,
            hub_key: hex::encode([hub; 32]),
            private: hex::encode([7u8; 32]),
            name: "frankfurt".into(),
            route: None,
            paused: false,
        };
        let path = if first {
            config_path(dir)
        } else {
            std::fs::create_dir_all(extra_dir(dir)).unwrap();
            extra_dir(dir).join(format!("{}.json", dashboard_id(&config.hub_key)))
        };
        std::fs::write(path, serde_json::to_vec(&config).unwrap()).unwrap();
        dashboard_id(&config.hub_key)
    }

    #[test]
    fn several_dashboards_are_kept_and_left_one_at_a_time() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        assert_eq!(forget(dir, None, false).unwrap(), Left::Everything { count: 0 });
        let a = joined_config(dir, 10, true);
        let b = joined_config(dir, 20, false);
        let c = joined_config(dir, 30, false);
        assert_eq!(a, dashboard_id(&hex::encode([10u8; 32])), "the id comes from the dashboard's key");
        let all = joined_all(dir);
        assert_eq!(all.iter().map(|j| j.id.clone()).collect::<Vec<_>>()[0], a, "the first dashboard comes first");
        assert_eq!(all.len(), 3);
        assert_eq!(joined(dir).as_deref(), Some("198.51.100.10:40000"));
        // A damaged file leaves only its own dashboard out.
        std::fs::write(extra_dir(dir).join("broken.json"), b"{not json").unwrap();
        assert_eq!(joined_all(dir).len(), 3);
        // The same dashboard twice (a copied file) counts once.
        std::fs::copy(extra_dir(dir).join(format!("{b}.json")), extra_dir(dir).join("copy.json")).unwrap();
        assert_eq!(joined_all(dir).len(), 3);
        std::fs::remove_file(extra_dir(dir).join("copy.json")).unwrap();
        // With several, leaving needs an id (or all).
        assert!(forget(dir, None, false).unwrap_err().to_string().contains("--id"));
        assert!(forget(dir, Some("zz"), false).is_err(), "an id no dashboard has");
        assert_eq!(forget(dir, None, true).unwrap(), Left::Everything { count: 3 }, "all: the caller removes everything");
        // Leaving one by the start of its id keeps the others untouched.
        let left = forget(dir, Some(&b[..4]), false).unwrap();
        assert_eq!(left, Left::One { id: b.clone(), address: "198.51.100.20:40000".into(), remaining: 2 });
        assert_eq!(joined_all(dir).iter().map(|j| j.id.clone()).collect::<Vec<_>>(), [a.clone(), c.clone()]);
        // Leaving the first moves the next one into its place, where every version looks.
        std::fs::write(dir.join(LINK_FILE), b"{}").unwrap();
        assert!(matches!(forget(dir, Some(&a), false).unwrap(), Left::One { remaining: 1, .. }));
        assert_eq!(joined_all(dir).iter().map(|j| j.id.clone()).collect::<Vec<_>>(), [c.clone()]);
        assert_eq!(joined(dir).as_deref(), Some("198.51.100.30:40000"));
        assert!(!extra_dir(dir).join(format!("{c}.json")).exists());
        // The last one: everything goes, and the agent with it.
        assert_eq!(forget(dir, None, false).unwrap(), Left::Everything { count: 1 });
        assert_eq!(forget(dir, Some(&c), false).unwrap(), Left::Everything { count: 1 });
    }

    #[test]
    fn a_dashboard_can_be_paused_and_resumed_without_touching_the_others() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let a = joined_config(dir, 10, true);
        let b = joined_config(dir, 20, false);
        mark_paused(dir, &b, true).unwrap();
        let all = joined_all(dir);
        assert_eq!(all.iter().map(|j| (j.id.clone(), j.paused)).collect::<Vec<_>>(), [(a.clone(), false), (b.clone(), true)]);
        assert!(joined_lines(&all[1])[0].starts_with("paused"));
        mark_paused(dir, &b, false).unwrap();
        assert!(joined_all(dir).iter().all(|j| !j.paused));
        // Settings from before pausing existed still load (no `paused` field).
        let old: AgentConfig = serde_json::from_str(r#"{"host":"h","port":1,"hub_key":"00","private":"00","name":"a"}"#).unwrap();
        assert!(!old.paused);
        assert!(!serde_json::to_string(&old).unwrap().contains("paused"), "not written unless set");
    }

    /// A dashboard on a local TCP port: every connection is an agent link.
    async fn dashboard_at(dir: &Path) -> (Arc<super::super::fleet::Fleet>, u16) {
        let fleet = super::super::fleet::Fleet::open(dir).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hub = fleet.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let hub = hub.clone();
                tokio::spawn(async move {
                    let _ = hub.serve(stream, |_, _| {}).await;
                });
            }
        });
        (fleet, port)
    }

    fn online(fleet: &super::super::fleet::Fleet) -> bool {
        fleet.servers().first().is_some_and(|s| s["online"] == true)
    }

    async fn until(what: &str, check: impl Fn() -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !check() {
            assert!(std::time::Instant::now() < deadline, "timed out waiting: {what}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn one_agent_stays_linked_to_two_dashboards_and_leaves_one_alone() {
        let (hub_a, hub_b, agent) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (a, port_a) = dashboard_at(hub_a.path()).await;
        let (b, port_b) = dashboard_at(hub_b.path()).await;
        let dir = agent.path().to_path_buf();
        // Join both: the second is added beside the first, with a key of its own.
        let code_a = JoinCode::decode(&a.join_code("127.0.0.1", port_a).unwrap().0).unwrap();
        let added_a = add(&code_a, &dir, |_| {}).await.unwrap();
        assert_eq!(added_a.others, 0);
        assert!(add(&code_a, &dir, |_| {}).await.unwrap_err().to_string().contains("already joined to this dashboard"));
        let code_b = JoinCode::decode(&b.join_code("127.0.0.1", port_b).unwrap().0).unwrap();
        let added_b = add(&code_b, &dir, |_| {}).await.unwrap();
        assert_eq!(added_b.others, 1);
        let registrations = registrations(&dir);
        assert_eq!(registrations.len(), 2);
        assert_ne!(registrations[0].config.private, registrations[1].config.private, "a key of its own for each dashboard");
        assert!(config_path(&dir).exists() && extra_dir(&dir).join(format!("{}.json", added_b.id)).exists());

        // One agent, linked to both at once.
        // The demo monitor stands in for this machine's (no tunnel store in a test).
        let running = {
            let dir = dir.clone();
            tokio::spawn(async move { run_with(&dir, || Ok(super::super::data::DemoSource::new())).await })
        };
        until("both dashboards see the server", || online(&a) && online(&b)).await;
        until("both get snapshots", || {
            a.servers()[0]["snapshot"].is_object() && b.servers()[0]["snapshot"].is_object()
        })
        .await;
        assert_eq!(a.servers()[0]["hello"]["dashboards"], 2, "each dashboard hears how many manage the server");
        // Requests on each link are answered on that link.
        assert!(a.request(a.servers()[0]["id"].as_str().unwrap(), json!({"op": "names"}), Duration::from_secs(10)).await.is_ok());
        assert!(b.request(b.servers()[0]["id"].as_str().unwrap(), json!({"op": "names"}), Duration::from_secs(10)).await.is_ok());

        // Leaving B: its link ends within seconds; A's link stays up the whole time.
        let watch_a = {
            let a = a.clone();
            tokio::spawn(async move {
                for _ in 0..80 {
                    if !online(&a) {
                        return false;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                true
            })
        };
        assert!(matches!(forget(&dir, Some(&added_b.id), false).unwrap(), Left::One { remaining: 1, .. }));
        until("B sees the server go", || !online(&b)).await;
        assert!(watch_a.await.unwrap(), "A's link never dropped while B was left");
        until("A hears it is the only dashboard now", || a.servers()[0]["hello"]["dashboards"] == 1).await;

        // The agent never writes the settings file: a pause or a new join there cannot be lost.
        let settings = std::fs::read(config_path(&dir)).unwrap();

        // A dashboard that removes the server tells the agent, which stops asking often.
        let id_a = a.servers()[0]["id"].as_str().unwrap().to_string();
        a.remove(&id_a).unwrap();
        until("the agent hears it was removed", || {
            read_state(&dir.join(LINK_FILE)).is_some_and(|s| s.removed && s.ended.is_some_and(|why| why.contains("removed this server")))
        })
        .await;
        assert_eq!(std::fs::read(config_path(&dir)).unwrap(), settings);

        // A new code from that dashboard then works at once, in the place of the old one, and the
        // running agent connects with it.
        let again = JoinCode::decode(&a.join_code("127.0.0.1", port_a).unwrap().0).unwrap();
        let added = add(&again, &dir, |_| {}).await.unwrap();
        assert_eq!((added.others, &added.id), (0, &added_a.id));
        assert_ne!(std::fs::read(config_path(&dir)).unwrap(), settings, "a new key");
        until("A sees the server again", || online(&a)).await;
        until("the state says so", || read_state(&dir.join(LINK_FILE)).is_some_and(|s| s.connected && !s.removed)).await;
        let third = JoinCode::decode(&a.join_code("127.0.0.1", port_a).unwrap().0).unwrap();
        assert!(add(&third, &dir, |_| {}).await.unwrap_err().to_string().contains("already joined"), "only a removed one is replaced");
        running.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn leaving_the_first_dashboard_keeps_the_next_one_connected() {
        let (hub_a, hub_b, agent) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (a, port_a) = dashboard_at(hub_a.path()).await;
        let (b, port_b) = dashboard_at(hub_b.path()).await;
        let dir = agent.path().to_path_buf();
        let first = add(&JoinCode::decode(&a.join_code("127.0.0.1", port_a).unwrap().0).unwrap(), &dir, |_| {}).await.unwrap();
        let second = add(&JoinCode::decode(&b.join_code("127.0.0.1", port_b).unwrap().0).unwrap(), &dir, |_| {}).await.unwrap();
        let running = {
            let dir = dir.clone();
            tokio::spawn(async move { run_with(&dir, || Ok(super::super::data::DemoSource::new())).await })
        };
        until("both dashboards see the server", || online(&a) && online(&b)).await;
        until("the second one's state is written", || read_state(&second.state).is_some_and(|s| s.connected)).await;
        let since = read_state(&second.state).unwrap().since;
        let watch_b = {
            let b = b.clone();
            tokio::spawn(async move {
                for _ in 0..80 {
                    if !online(&b) {
                        return false;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                true
            })
        };
        assert!(matches!(forget(&dir, Some(&first.id), false).unwrap(), Left::One { remaining: 1, .. }));
        until("A sees the server go", || !online(&a)).await;
        assert!(watch_b.await.unwrap(), "B's link never dropped");
        // B is the first one now, with the same link: its state moved along.
        let state = read_state(&dir.join(LINK_FILE)).unwrap();
        assert!(state.connected && state.since == since, "the same connection");
        assert!(!second.state.exists());
        // Its next state goes to the new place: B removes the server.
        b.remove(b.servers()[0]["id"].as_str().unwrap()).unwrap();
        until("the state is written where it is read", || read_state(&dir.join(LINK_FILE)).is_some_and(|s| !s.connected)).await;
        running.abort();
    }
}
