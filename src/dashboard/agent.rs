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
    host: String,
    port: u16,
    hub_key: String,
    private: String,
    name: String,
    /// The way that reached the dashboard last time; it is tried first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    route: Option<Route>,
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
}

impl Route {
    pub const ALL: [Route; 3] = [Route::Tls, Route::Tcp, Route::Kcp];

    pub fn word(self) -> &'static str {
        match self {
            Route::Tls => "tls",
            Route::Tcp => "tcp",
            Route::Kcp => "kcp",
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            Route::Tls => "HTTPS (the normal way)",
            Route::Tcp => "plain TCP on the same port",
            Route::Kcp => "UDP (KCP) on the same port number",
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
                "the connection opened but was cut during the TLS handshake: something on the route blocks HTTPS to this address".to_string()
            }
            (Route::Tls, "upgrade") => "the server at this address answered, but not as a dashboard that accepts servers".to_string(),
            (Route::Tcp, _) => "the connection opened but the dashboard did not answer: the route drops the data, or the dashboard is an older version".to_string(),
            _ => "the connection opened but the dashboard did not complete the agent handshake".to_string(),
        };
        format!("{}: {what} [{}]", self.route.describe(), self.error)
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

/// Tries every way in turn. `failures` receives each way that did not work; `trying` hears about
/// each attempt before it starts.
async fn open_any(
    host: &str,
    port: u16,
    private: &[u8; 32],
    hub_key: &[u8; 32],
    first: Option<Route>,
    failures: &mut Vec<Failure>,
    mut trying: impl FnMut(Route, Option<&Failure>),
) -> Option<(Link, Route)> {
    for route in order(first) {
        trying(route, None);
        match open(route, host, port, private, hub_key).await {
            Ok(link) => return Some((link, route)),
            Err(stop) => {
                let failure = Failure { route, stage: stop.stage.to_string(), error: format!("{:#}", stop.error), at: super::now() };
                trying(route, Some(&failure));
                failures.push(failure);
            }
        }
    }
    None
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

/// What the agent's last attempts did (`None` before the agent has run with this version).
pub fn link_state(dir: &Path) -> Option<LinkState> {
    serde_json::from_str(&std::fs::read_to_string(dir.join(LINK_FILE)).ok()?).ok()
}

/// One line for the state, and one per way that failed.
pub fn state_lines(dir: &Path) -> Vec<String> {
    let Some(state) = link_state(dir) else { return Vec::new() };
    let address = joined(dir).unwrap_or_default();
    let mut lines = Vec::new();
    match (state.connected, state.route) {
        (true, Some(route)) => lines.push(format!("connected over {} since {}", route.describe(), super::acme::utc_text(state.since))),
        _ => lines.push(format!(
            "not connected since {}{}",
            super::acme::utc_text(state.since),
            state.ended.as_ref().map(|why| format!(" ({why})")).unwrap_or_default()
        )),
    }
    lines.extend(state.failures.iter().map(|failure| format!("did not work: {}", failure.explain(&address))));
    lines
}

/// `eztunnel agent status`.
pub fn status(dir: &Path) -> Result<()> {
    match joined(dir) {
        None => println!("This server is not joined to a dashboard."),
        Some(hub) => {
            println!("Joined to the dashboard at {hub}.");
            let lines = state_lines(dir);
            if lines.is_empty() {
                println!("The agent has not reported its connection yet (is the {UNIT} service running?).");
            }
            for line in lines {
                println!("{line}");
            }
        }
    }
    Ok(())
}

fn config_path(dir: &Path) -> std::path::PathBuf {
    dir.join(CONFIG_FILE)
}

/// The dashboard this server is joined to (`host:port`), if it is joined to one.
pub fn joined(dir: &Path) -> Option<String> {
    let config: AgentConfig = serde_json::from_str(&std::fs::read_to_string(config_path(dir)).ok()?).ok()?;
    let host = if config.host.contains(':') { format!("[{}]", config.host) } else { config.host };
    Some(format!("{host}:{}", config.port))
}

/// `route` and `failures` tell the dashboard how this server reached it and which ways did not
/// work; a dashboard from before them ignores both.
fn hello(route: Route, failures: &[Failure], address: &str) -> Value {
    json!({
        "type": "hello",
        "version": env!("CARGO_PKG_VERSION"),
        "arch": std::env::consts::ARCH,
        "host": super::host::hostname(),
        "route": route.word(),
        "route_failed": failures.iter().map(|failure| json!({"route": failure.route.word(), "stage": failure.stage, "why": failure.explain(address)})).collect::<Vec<_>>(),
    })
}

/// Admits this server to a dashboard with a join code, then installs and starts the agent service.
pub async fn join(code: &str, dir: &Path, install_service: bool) -> Result<()> {
    ensure!(crate::manager::store::is_root(), "the agent manages system services; run it as root");
    let code = JoinCode::decode(code)?;
    ensure!(
        !config_path(dir).exists(),
        "this server is already joined to a dashboard; run `eztunnel agent leave` first"
    );
    let (private, _) = link::generate_keypair()?;
    let address = code.address();
    println!("Connecting to the dashboard at {address} …");
    let mut failures = Vec::new();
    let opened = open_any(&code.host, code.port, &private, &code.hub_key, None, &mut failures, |route, failed| match failed {
        None if route != Route::Tls => println!("Trying {} …", route.describe()),
        Some(failure) => println!("  {}", failure.explain(&address)),
        None => {}
    })
    .await;
    let Some(((mut reader, mut writer), route)) = opened else {
        bail!(
            "no way to the dashboard at {address} worked. On the dashboard's server, allow its port for TCP and for UDP in the firewall; \
             if every way stays blocked, the route between these two servers does not carry this traffic"
        );
    };
    if route != Route::Tls {
        println!("Connected over {}.", route.describe());
    }
    let name = super::host::hostname();
    writer
        .send(&json!({"type": "join", "token": hex::encode(code.token), "name": name, "hello": hello(route, &failures, &address)}))
        .await?;
    let answer = reader.recv().await.context("the dashboard closed the connection")?;
    match answer["type"].as_str() {
        Some("welcome") => {}
        Some("refused") => bail!("the dashboard refused this server: {}", answer["reason"].as_str().unwrap_or("no reason")),
        _ => bail!("the dashboard sent an unexpected answer"),
    }
    super::create_private_dir(dir)?;
    let config = AgentConfig {
        host: code.host.clone(),
        port: code.port,
        hub_key: hex::encode(code.hub_key),
        private: hex::encode(private),
        name,
        route: Some(route),
    };
    super::write_private(&config_path(dir), &serde_json::to_vec_pretty(&config)?)?;
    println!("This server joined the dashboard.");
    if install_service {
        install(dir)?;
        println!("The agent service runs now and starts with the server ({UNIT}).");
    } else {
        println!("Start it with: eztunnel agent run --config-dir {}", dir.display());
    }
    Ok(())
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

/// Stops the agent service and forgets the dashboard. Tunnels on this server keep running.
pub fn leave(dir: &Path) -> Result<()> {
    ensure!(crate::manager::store::is_root(), "run it as root");
    let _ = std::process::Command::new("systemctl").args(["disable", "--now", "--quiet", UNIT]).status();
    let _ = std::fs::remove_file(format!("/etc/systemd/system/{UNIT}"));
    let _ = std::process::Command::new("systemctl").arg("daemon-reload").status();
    let _ = std::fs::remove_file(dir.join(LINK_FILE));
    // What a write interrupted by the stop above leaves behind.
    let _ = std::fs::remove_file(dir.join(LINK_FILE).with_extension("tmp"));
    match std::fs::remove_file(config_path(dir)) {
        Ok(()) => println!("This server left its dashboard. Its tunnels keep running."),
        Err(_) => println!("This server was not joined to a dashboard."),
    }
    Ok(())
}

/// The agent service: keeps the link open, reconnecting with a growing wait (1 s to 60 s). Every
/// reconnect tries the way that worked last time first and then the others, so a route that
/// starts blocking one kind of traffic is left by itself.
pub async fn run(dir: &Path) -> Result<()> {
    let text = std::fs::read_to_string(config_path(dir)).context("this server has not joined a dashboard; run `eztunnel agent join CODE`")?;
    let mut config: AgentConfig = serde_json::from_str(&text).context("unreadable agent configuration")?;
    let private: [u8; 32] = hex::decode(&config.private)?.try_into().map_err(|_| anyhow::anyhow!("key size"))?;
    let hub_key: [u8; 32] = hex::decode(&config.hub_key)?.try_into().map_err(|_| anyhow::anyhow!("key size"))?;
    let address = shown(&config.host, config.port);
    let files = Files::start();
    let mut wait = Duration::from_secs(1);
    loop {
        let started = std::time::Instant::now();
        let mut failures = Vec::new();
        let opened = open_any(&config.host, config.port, &private, &hub_key, config.route, &mut failures, |_, failed| {
            if let Some(failure) = failed {
                eprintln!("agent: {}", failure.explain(&address));
            }
        })
        .await;
        match opened {
            Some(((reader, writer), route)) => {
                eprintln!("agent: connected over {}", route.describe());
                if config.route != Some(route) {
                    config.route = Some(route);
                    // Only the remembered way changes; a failed write costs one search next time.
                    files.put(config_path(dir), &config);
                }
                files.state(dir, &LinkState { connected: true, route: Some(route), since: super::now(), failures: failures.clone(), ended: None });
                let ended = serve(reader, writer, hello(route, &failures, &address)).await;
                let why = ended.err().map_or("closed".into(), |e| format!("{e:#}"));
                eprintln!("agent link ended: {why}");
                files.state(dir, &LinkState { connected: false, route: Some(route), since: super::now(), failures, ended: Some(why) });
            }
            None => files.state(dir, &LinkState { connected: false, route: None, since: super::now(), failures, ended: None }),
        }
        if started.elapsed() > Duration::from_secs(60) {
            wait = Duration::from_secs(1);
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(Duration::from_secs(60));
    }
}

async fn serve(mut reader: LinkReader<Stream>, mut writer: LinkWriter<Stream>, hello: Value) -> Result<()> {
    let welcome = tokio::time::timeout(Duration::from_secs(15), async {
        writer.send(&hello).await?;
        reader.recv().await
    }).await.context("the dashboard welcome timed out")??;
    ensure!(welcome["type"] == "welcome", "the dashboard did not accept this server: {}", welcome["reason"]);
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
    let snapshots = {
        let out = out_tx.clone();
        tokio::spawn(async move {
            let mut source = match tokio::task::spawn_blocking(LocalSource::new).await {
                Ok(Ok(source)) => source,
                _ => return,
            };
            loop {
                let (back, snapshot) = match tokio::task::spawn_blocking(move || {
                    let snapshot = source.sample();
                    (source, snapshot)
                })
                .await
                {
                    Ok(pair) => pair,
                    Err(_) => return,
                };
                source = back;
                if out.send(json!({"type": "snapshot", "snapshot": snapshot})).await.is_err() {
                    return;
                }
                tokio::time::sleep(SNAPSHOT_EVERY).await;
            }
        })
    };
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
                        follows.insert(stream, tokio::spawn(async move {
                            while let Some((line, cursor)) = log.next_line().await {
                                if out.send(json!({"type": "log_line", "stream": stream, "line": line, "cursor": cursor})).await.is_err() {
                                    return;
                                }
                            }
                        }));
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
        assert!(fail(Route::Tls, "tls", "Connection reset by peer").contains("blocks HTTPS"));
        assert!(fail(Route::Tcp, "handshake", "timed out").contains("older version"));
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
        writer.send(&hello(Route::Tcp, &[], "127.0.0.1")).await.unwrap();
        let (message, key) = hub.await.unwrap();
        assert_eq!((message["route"].as_str(), key), (Some("tcp"), agent_public));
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
        writer.send(&hello(Route::Kcp, &[], "127.0.0.1")).await.unwrap();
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
}
