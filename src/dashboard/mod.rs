//! The web dashboard: an HTTPS server that shows the tunnels on this server.
//!
//! `eztunnel dashboard setup` creates the state directory (random port, a random password shown
//! once, a self-signed certificate); `eztunnel dashboard serve` runs the server; `eztunnel
//! dashboard demo` serves the same interface with sample data on the loopback address only.
mod acme;
mod agent;
pub use agent::{Joined as JoinedDashboard, MOST_DASHBOARDS};
/// Where the agent keeps the dashboards this server is joined to.
pub const AGENT_DIR: &str = agent::CONFIG_DIR;
mod alerts;
mod assets;
mod audit;
mod auth;
mod data;
mod edit;
mod fleet;
mod history;
mod host;
mod http;
mod link;
mod ops;
mod conntest;
/// Also used by the manager's Update (`eztunnel upgrade`) to download and check a release.
pub(crate) mod maintain;
mod prefs;
mod relay;
mod service;
mod spoofcheck;
mod sshadd;
mod tls;
mod tools;
mod wizard;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
};

/// Where the dashboard keeps its settings, certificate and audit log.
pub const DEFAULT_STATE_DIR: &str = "/var/lib/eztunnel-dashboard";
const SETTINGS_FILE: &str = "settings.json";
const PASSWORD_LENGTH: usize = 20;
/// Letters and digits that cannot be mistaken for each other when read from a screen.
const PASSWORD_ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789";
/// The random port is chosen from this range.
const PORT_RANGE: std::ops::RangeInclusive<u16> = 20_000..=60_999;

#[derive(Serialize, Deserialize, Clone)]
struct Settings {
    version: u32,
    port: u16,
    password_hash: String,
    created: u64,
    /// A Let's Encrypt certificate for this address instead of the self-signed one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    acme: Option<acme::AcmeSettings>,
    /// The address other servers use to reach this one, when it was chosen (a server with
    /// several addresses may be reachable from abroad on one of them only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    address: Option<String>,
}

/// The address join codes and new tunnels use for this server: the one chosen, else the
/// certificate's, else the address this server's traffic leaves from.
fn reach_address(settings: &Settings) -> String {
    settings
        .address
        .clone()
        .or_else(|| settings.acme.as_ref().map(|a| a.address.clone()))
        .unwrap_or_else(shown_address)
}

/// The address used when none is chosen: the certificate's, else the one found by itself.
pub(crate) fn automatic_address(state_dir: &Path) -> String {
    load_settings(state_dir).ok().and_then(|s| s.acme.map(|a| a.address)).unwrap_or_else(shown_address)
}

/// The address chosen in Settings, if any.
pub(crate) fn chosen_address(state_dir: &Path) -> Option<String> {
    load_settings(state_dir).ok()?.address
}

/// An address other servers can be given: an IP address or a host name.
fn valid_address(address: &str) -> Result<String> {
    let address = address.trim().trim_matches(['[', ']']);
    ensure!(!address.is_empty() && address.len() <= 253, "give an IP address or a host name");
    if address.parse::<std::net::IpAddr>().is_ok() {
        return Ok(address.to_string());
    }
    ensure!(
        address.chars().all(|c| c.is_ascii_alphanumeric() || ".-".contains(c)) && !address.starts_with(['.', '-']),
        "{address} is not an IP address or a host name"
    );
    Ok(address.to_ascii_lowercase())
}

/// Saves the address other servers use to reach this one (`None`: found by itself again) and
/// returns the address now in use.
pub(crate) fn save_address(state_dir: &Path, address: Option<&str>) -> Result<String> {
    let address = address.map(valid_address).transpose()?;
    update_settings(state_dir, |settings| {
        settings.address = address;
        Ok(reach_address(settings))
    })
}

/// For a server with several IPv4 addresses: which one other servers are given, and how to choose
/// another (some providers route only one of them abroad).
fn several_addresses_note(using: &str, addresses: &[String]) -> Option<String> {
    let v4: Vec<&String> = addresses.iter().filter(|a| !a.contains(':')).collect();
    (v4.len() > 1).then(|| {
        let list: Vec<&str> = v4.iter().map(|a| a.as_str()).collect();
        format!(
            "This server has several addresses ({}). Other servers are told to reach it at {using}; \
             if they cannot, choose the one they can reach: eztunnel dashboard address IP",
            list.join(", ")
        )
    })
}

/// Shows or sets the address other servers use to reach this dashboard (`auto`: found by
/// itself again). A running dashboard uses a new address after a restart.
pub fn address(state_dir: &Path, wanted: Option<&str>) -> Result<()> {
    let settings = load_settings(state_dir)?;
    let addresses = server_addresses();
    match wanted {
        None => {
            let how = if settings.address.is_some() { "chosen" } else { "found by itself" };
            println!("Other servers reach this dashboard at {} ({how}).", reach_address(&settings));
            if !addresses.is_empty() {
                println!("This server's addresses: {}", addresses.join(", "));
            }
        }
        Some(wanted) => {
            require_root()?;
            let chosen = (!wanted.eq_ignore_ascii_case("auto")).then_some(wanted);
            let now = save_address(state_dir, chosen)?;
            println!("Other servers are now told to reach this dashboard at {now}.");
            service::apply("the new address")?;
        }
    }
    Ok(())
}

/// This server's own global addresses, IPv4 first, without those of containers and tunnels.
/// Read again at most once a minute: the page and every snapshot ask for them.
pub(crate) fn server_addresses() -> Vec<String> {
    static CACHE: std::sync::Mutex<Option<(std::time::Instant, Vec<String>)>> = std::sync::Mutex::new(None);
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, list)) = cache.as_ref()
        && at.elapsed() < std::time::Duration::from_secs(60)
    {
        return list.clone();
    }
    let text = std::process::Command::new("ip")
        .args(["-o", "addr", "show", "scope", "global"])
        .stdin(std::process::Stdio::null())
        .output()
        .map(|out| String::from_utf8_lossy(&out.stdout).into_owned())
        .unwrap_or_default();
    let (v4, v6) = tools::global_addresses(&text);
    let list: Vec<String> = v4.into_iter().chain(v6).collect();
    *cache = Some((std::time::Instant::now(), list.clone()));
    list
}

fn settings_path(state_dir: &Path) -> PathBuf {
    state_dir.join(SETTINGS_FILE)
}

fn load_settings(state_dir: &Path) -> Result<Settings> {
    let path = settings_path(state_dir);
    let text = std::fs::read_to_string(&path).with_context(|| {
        format!(
            "read {}; run `eztunnel dashboard setup` first",
            path.display()
        )
    })?;
    let settings: Settings = serde_json::from_str(&text).context("unreadable dashboard settings")?;
    ensure!(settings.version == 1, "unknown dashboard settings version");
    Ok(settings)
}

/// Changes the settings file: under an exclusive lock (between processes too: the dashboard and
/// the terminal commands), on the settings as they are now. A change prepared earlier (before a
/// minute-long certificate order) cannot put back a password changed meanwhile.
fn update_settings<T>(state_dir: &Path, change: impl FnOnce(&mut Settings) -> Result<T>) -> Result<T> {
    let path = state_dir.join("settings.lock");
    let mut options = std::fs::OpenOptions::new();
    options.create(true).truncate(false).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let lock = options.open(&path).with_context(|| format!("open {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: flock on a descriptor owned here; released when `lock` is dropped.
        ensure!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } == 0, "lock the dashboard settings");
    }
    let mut settings = load_settings(state_dir)?;
    let result = change(&mut settings)?;
    save_settings(state_dir, &settings)?;
    drop(lock);
    Ok(result)
}

/// Saves a new password hash (changed from the Settings screen).
pub(crate) fn save_password_hash(state_dir: &Path, hash: &str) -> Result<()> {
    update_settings(state_dir, |settings| {
        settings.password_hash = hash.to_string();
        Ok(())
    })
}

fn save_settings(state_dir: &Path, settings: &Settings) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(settings)?;
    write_private(&settings_path(state_dir), &bytes)
}

/// Fills `bytes` from the operating system's random source.
pub(crate) fn random_bytes(bytes: &mut [u8]) -> Result<()> {
    rustls::crypto::ring::default_provider()
        .secure_random
        .fill(bytes)
        .map_err(|_| anyhow::anyhow!("no random source"))
}

fn random_password() -> Result<String> {
    // Rejection sampling keeps every letter equally likely.
    let limit = 256 - 256 % PASSWORD_ALPHABET.len();
    let mut password = String::with_capacity(PASSWORD_LENGTH);
    let mut buffer = [0u8; 64];
    while password.len() < PASSWORD_LENGTH {
        random_bytes(&mut buffer)?;
        for byte in buffer {
            if (byte as usize) < limit && password.len() < PASSWORD_LENGTH {
                password.push(PASSWORD_ALPHABET[byte as usize % PASSWORD_ALPHABET.len()] as char);
            }
        }
    }
    Ok(password)
}

fn random_free_port() -> Result<u16> {
    let span = (*PORT_RANGE.end() - *PORT_RANGE.start()) as u32 + 1;
    for _ in 0..200 {
        let mut bytes = [0u8; 4];
        random_bytes(&mut bytes)?;
        let port = *PORT_RANGE.start() + (u32::from_le_bytes(bytes) % span) as u16;
        if std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).is_ok() {
            return Ok(port);
        }
    }
    bail!("no free port found")
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn create_private_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("protect {}", dir.display()))?;
    }
    Ok(())
}

/// Writes a file readable only by its owner, through a temporary file so a crash never leaves
/// half a file behind.
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let temporary = path.with_extension("tmp");
    let _ = std::fs::remove_file(&temporary);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&temporary)
        .with_context(|| format!("create {}", temporary.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    std::fs::rename(&temporary, path).with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

fn require_root() -> Result<()> {
    ensure!(
        crate::manager::store::is_root(),
        "the dashboard manages system services; run it as root"
    );
    Ok(())
}

/// The address to print for this server: its outgoing IPv4 address, or a placeholder.
fn shown_address() -> String {
    crate::manager::local_ip().unwrap_or_else(|| "SERVER-IP".to_string())
}

/// Creates the dashboard's settings: a random port, a random password (printed once) and a
/// self-signed certificate; with `service`, installs and starts its system service. A dashboard
/// that was removed but kept its settings only gets its service back.
pub fn setup(state_dir: &Path, port: Option<u16>, service: bool) -> Result<()> {
    require_root()?;
    if settings_path(state_dir).exists() {
        ensure!(
            service && !service::installed(),
            "the dashboard is already set up; use `eztunnel dashboard reset-password` for a new password"
        );
        load_settings(state_dir)?;
        service::install(state_dir)?;
        println!("The dashboard runs again with its earlier settings and password ({}).", service::UNIT);
        return Ok(());
    }
    create_private_dir(state_dir)?;
    let port = match port {
        Some(port) => port,
        None => random_free_port()?,
    };
    let password = random_password()?;
    let settings = Settings {
        version: 1,
        port,
        password_hash: auth::hash_password(&password)?,
        created: now(),
        acme: None,
        address: None,
    };
    let address = shown_address();
    tls::load_or_create(state_dir, &address)?;
    save_settings(state_dir, &settings)?;
    println!("Dashboard is set up.");
    println!();
    println!("  Address:   https://{address}:{port}");
    println!("  Password:  {password}");
    println!();
    println!("The password is shown only this once. Keep it somewhere safe.");
    println!("The certificate is self-signed, so the browser warns once before it opens the page.");
    if let Some(note) = several_addresses_note(&address, &server_addresses()) {
        println!("{note}");
    }
    if service {
        service::install(state_dir)?;
        println!("The dashboard runs now and starts with the server ({}).", service::UNIT);
    } else {
        println!("Start it with: eztunnel dashboard serve");
    }
    Ok(())
}

/// Moves the dashboard to another port.
pub fn set_port(state_dir: &Path, port: u16) -> Result<()> {
    require_root()?;
    ensure!(port >= 1024, "use a port from 1024 to 65535");
    if load_settings(state_dir)?.port == port {
        println!("The dashboard already uses port {port}.");
        return Ok(());
    }
    std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, port))
        .with_context(|| format!("port {port} is in use by another program"))?;
    update_settings(state_dir, |settings| {
        settings.port = port;
        Ok(())
    })?;
    println!("The dashboard's port is {port} now. Open it in the firewall if one is in use.");
    service::apply("the new port")
}

/// Stops the dashboard and removes its service. Its settings, history and backups stay unless
/// `delete_data` is set. Joined servers keep their tunnels; they lose the dashboard.
pub fn remove(state_dir: &Path, delete_data: bool) -> Result<()> {
    require_root()?;
    service::remove();
    if delete_data {
        if state_dir.exists() {
            std::fs::remove_dir_all(state_dir).with_context(|| format!("delete {}", state_dir.display()))?;
        }
        println!("The dashboard is removed with its settings, history and backups.");
    } else {
        println!("The dashboard is stopped and its service removed.");
        println!("Its settings, history and backups stay in {}; set it up again to run it with them.", state_dir.display());
    }
    println!("Tunnels on this server and on joined servers keep running.");
    Ok(())
}

/// The dashboard's system service.
pub const DASHBOARD_UNIT: &str = service::UNIT;

pub fn service_start() -> Result<()> {
    require_root()?;
    service::start()
}

pub fn service_stop() -> Result<()> {
    require_root()?;
    service::stop()
}

pub fn service_restart() -> Result<()> {
    require_root()?;
    service::restart()
}

/// Restarts the agent service, for example after an update so it runs the new program.
pub fn agent_restart() -> Result<()> {
    require_root()?;
    let status = std::process::Command::new("systemctl").args(["restart", agent::UNIT]).status()?;
    ensure!(status.success(), "systemctl restart {} failed", agent::UNIT);
    Ok(())
}

/// What `eztunnel dashboard status` and the manager's Web dashboard screen show.
pub struct Summary {
    pub set_up: bool,
    pub service_installed: bool,
    pub running: bool,
    pub url: String,
    pub certificate: String,
    /// The dashboards this server is joined to as an agent (the first is the oldest).
    pub dashboards: Vec<agent::Joined>,
    pub agent_running: bool,
}

pub fn summary(state_dir: &Path) -> Summary {
    let settings = load_settings(state_dir).ok();
    let certificate = match settings.as_ref().and_then(|s| s.acme.as_ref()) {
        None => "self-signed".to_string(),
        Some(wanted) => {
            let staging = if wanted.staging { ", staging" } else { "" };
            match acme::load(state_dir).and_then(|issued| issued.validity().ok()) {
                Some((_, until)) => format!("Let's Encrypt for {}{staging}, valid until {}", wanted.address, acme::utc_text(until)),
                None => format!("Let's Encrypt for {}{staging}, not issued yet", wanted.address),
            }
        }
    };
    let url = settings.as_ref().map_or_else(String::new, |s| {
        let host = s.acme.as_ref().map_or_else(shown_address, |a| a.address.clone());
        let host = if host.contains(':') { format!("[{host}]") } else { host };
        format!("https://{host}:{}", s.port)
    });
    Summary {
        set_up: settings.is_some(),
        service_installed: service::installed(),
        running: service::active(service::UNIT),
        url,
        certificate,
        dashboards: agent::joined_all(Path::new(agent::CONFIG_DIR)),
        agent_running: service::active(agent::UNIT),
    }
}

/// Why the last Let's Encrypt order or renewal failed; removed when one succeeds.
const CERTIFICATE_ERROR: &str = "certificate-error.txt";

/// For the health check: the dashboard's Let's Encrypt certificate on this server, when it uses
/// one. `bad` when there is none or it has expired (the dashboard then serves its self-signed
/// certificate), `warn` when the last renewal failed or it ends within a day.
pub fn certificate_check(state_dir: &Path) -> Option<(&'static str, serde_json::Value)> {
    let wanted = load_settings(state_dir).ok()?.acme?;
    let until = acme::load(state_dir).and_then(|issued| issued.validity().ok()).map(|(_, until)| until);
    let error = std::fs::read_to_string(state_dir.join(CERTIFICATE_ERROR)).ok().map(|text| text.trim().chars().take(300).collect::<String>());
    Some((certificate_level(until, error.is_some(), now()), serde_json::json!({"address": wanted.address, "until": until, "error": error})))
}

fn certificate_level(until: Option<u64>, failed: bool, now: u64) -> &'static str {
    match until {
        Some(until) if until > now + 86_400 && !failed => "ok",
        Some(until) if until > now => "warn",
        _ => "bad",
    }
}

/// `eztunnel dashboard status`.
pub fn status(state_dir: &Path) -> Result<()> {
    let s = summary(state_dir);
    if s.set_up {
        let state = match (s.service_installed, s.running) {
            (_, true) => "running",
            (true, false) => "stopped",
            (false, false) => "no service (run `eztunnel dashboard setup` to add it)",
        };
        println!("Dashboard:    {state}");
        println!("Address:      {}", s.url);
        println!("Certificate:  {}", s.certificate);
    } else {
        println!("Dashboard:    not set up on this server");
    }
    if s.dashboards.is_empty() {
        println!("Agent:        not joined to a dashboard");
    } else {
        println!("Agent:        {} ({})", agent_title(&s.dashboards), if s.agent_running { "running" } else { "stopped" });
        for joined in &s.dashboards {
            if s.dashboards.len() > 1 {
                println!("              {} ({}):", joined.address, joined.id);
            }
            for line in agent::joined_lines(joined) {
                println!("              {line}");
            }
        }
    }
    Ok(())
}

/// Replaces the password with a new random one, printed once. Signed-in browsers are signed out
/// when the dashboard restarts.
pub fn reset_password(state_dir: &Path) -> Result<()> {
    require_root()?;
    let password = random_password()?;
    let hash = auth::hash_password(&password)?;
    update_settings(state_dir, |settings| {
        settings.password_hash = hash;
        Ok(())
    })?;
    println!("New password (shown only this once): {password}");
    service::apply("the new password; every browser signed in with the old one is signed out")
}

/// Runs the dashboard over HTTPS with the settings made by `setup`.
pub async fn serve(state_dir: &Path, listen: Option<IpAddr>) -> Result<()> {
    require_root()?;
    let settings = load_settings(state_dir)?;
    let swap = Arc::new(tls::Swap::self_signed(state_dir, &shown_address())?);
    let tls = tls::server_config(swap.clone())?;
    let audit = audit::Audit::open(&state_dir.join("audit.log"))?;
    let history = Arc::new(history::History::new(Box::new(history::FileStore::open(
        &state_dir.join("history"),
    )?)));
    let live = data::Live::start(Box::new(data::LocalSource::new()?), Some(history.clone()));
    let reach = (reach_address(&settings), settings.port);
    let state = Arc::new(http::AppState {
        history,
        auth: auth::Auth::new(settings.password_hash),
        audit,
        live,
        ops: Arc::new(ops::LocalOps),
        busy: Default::default(),
        followers: Arc::new(tokio::sync::Semaphore::new(http::MAX_FOLLOWERS)),
        fleet: Some(fleet::Fleet::open(state_dir)?),
        public: std::sync::RwLock::new(reach),
        agent_slots: Arc::new(tokio::sync::Semaphore::new(256)),
        cert: Some(swap.clone()),
        demo: false,
        secure: true,
        state_dir: state_dir.to_path_buf(),
        alerts: Default::default(),
    });
    tokio::spawn(http::backup_loop(state.clone()));
    tokio::spawn(http::alert_loop(state.clone()));
    let address = SocketAddr::new(listen.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), settings.port);
    audit_start(&state, address);
    if let Some(acme_settings) = settings.acme.clone() {
        let reporter = state.clone();
        tokio::spawn(acme::keep_renewed(
            state_dir.to_path_buf(),
            acme_settings,
            swap,
            move |result| match result {
                Ok(next) => {
                    let _ = std::fs::remove_file(reporter.state_dir.join(CERTIFICATE_ERROR));
                    reporter.audit.record(
                        None,
                        "certificate",
                        &format!("Let's Encrypt certificate in use; next renewal {}", acme::utc_text(next)),
                    )
                }
                Err(error) => {
                    eprintln!("Let's Encrypt certificate: {error}");
                    reporter.audit.record(None, "certificate_failed", &error);
                    // For the health check, which runs in another process.
                    let _ = std::fs::write(reporter.state_dir.join(CERTIFICATE_ERROR), &error);
                }
            },
        ));
    }
    http::serve(state, address, Some(tls)).await
}

/// Switches the dashboard to a Let's Encrypt certificate for `address` (this server's address
/// when not given), ordering the first one now so a problem shows at once; or back to the
/// self-signed certificate. The running dashboard uses the change after a restart.
pub async fn certificate(state_dir: &Path, lets_encrypt: bool, staging: bool, address: Option<String>) -> Result<()> {
    require_root()?;
    load_settings(state_dir)?;
    if !lets_encrypt {
        update_settings(state_dir, |settings| {
            settings.acme = None;
            Ok(())
        })?;
        acme::forget(state_dir);
        let _ = std::fs::remove_file(state_dir.join(CERTIFICATE_ERROR));
        println!("The dashboard uses its self-signed certificate again.");
        return service::apply("the self-signed certificate");
    }
    let address = address.unwrap_or_else(shown_address);
    ensure!(address != "SERVER-IP", "this server's address was not found; give it with --address");
    let wanted = acme::AcmeSettings { address: address.clone(), staging };
    println!("Asking Let's Encrypt for a certificate for {address}.");
    println!("It checks this server over port 80, which must be open, and free for about a minute (or see \"Certificate\" in docs/dashboard.md for a server with a website).");
    let issued = acme::issue(state_dir, &wanted, 80).await?;
    let (_, until) = issued.validity()?;
    // The order took a while: change only the certificate choice, on the settings of now.
    update_settings(state_dir, |settings| {
        settings.acme = Some(wanted);
        Ok(())
    })?;
    // What failed before is over; the health check reads it.
    let _ = std::fs::remove_file(state_dir.join(CERTIFICATE_ERROR));
    let kind = if staging { " (staging, not trusted by browsers)" } else { "" };
    println!("Certificate ready{kind}, valid until {}.", acme::utc_text(until));
    println!("The dashboard renews it by itself from now on.");
    service::apply("the new certificate")
}

/// Serves the interface with sample data on the loopback address, over plain HTTP. Nothing on
/// the machine is read or changed; the password is printed at start.
pub async fn demo(port: u16, empty: bool) -> Result<()> {
    let password = random_password()?;
    let now_minute = now() / 60;
    let demo_tunnels = if empty {
        Vec::new()
    } else {
        vec![("game-fec", 3.2e6, true), ("web-wss", 11.0e6, true), ("cdn-xhttps", 0.9e6, true), ("backup-tcp", 1.5e6, false)]
    };
    let names: Vec<&str> = demo_tunnels.iter().map(|t| t.0).collect();
    let demo_ops = ops::DemoOps::new(&names);
    // The sample history writes nothing; fed the demo's snapshots, it also has a live view.
    let demo_history = Arc::new(history::History::new(Box::new(history::DemoStore {
        tunnels: demo_tunnels,
        started_minute: now_minute,
    })));
    let state = Arc::new(http::AppState {
        history: demo_history.clone(),
        auth: auth::Auth::new(auth::hash_password(&password)?),
        audit: audit::Audit::disabled().with_samples(),
        live: data::Live::start(Box::new(data::DemoSource::with_ops(!empty, demo_ops.clone())), Some(demo_history)),
        ops: Arc::new(demo_ops),
        busy: Default::default(),
        followers: Arc::new(tokio::sync::Semaphore::new(http::MAX_FOLLOWERS)),
        fleet: None,
        public: std::sync::RwLock::new(("203.0.113.10".into(), port)),
        agent_slots: Arc::new(tokio::sync::Semaphore::new(4)),
        cert: None,
        demo: true,
        secure: false,
        state_dir: std::env::temp_dir().join(format!("eztunnel-demo-{}", std::process::id())),
        alerts: Default::default(),
    });
    tokio::spawn(http::alert_loop(state.clone()));
    let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    println!("Dashboard demo with sample data: http://{address}");
    println!("Password: {password}");
    http::serve(state, address, None).await
}

/// `eztunnel agent join CODE`: admits this server to a dashboard and installs the agent service.
pub async fn agent_join(code: &str, config_dir: &Path, service: bool) -> Result<()> {
    agent::join(code, config_dir, service).await
}

/// `eztunnel agent run`: the agent service.
pub async fn agent_run(config_dir: &Path) -> Result<()> {
    agent::run(config_dir).await
}

/// The agent's connection in words: how it reaches the dashboard and which ways did not work.
pub fn agent_link_lines() -> Vec<String> {
    agent::state_lines(Path::new(agent::CONFIG_DIR))
}

/// "joined to the dashboard at …", or how many.
pub fn agent_title(dashboards: &[agent::Joined]) -> String {
    match dashboards {
        [] => "not joined to a dashboard".to_string(),
        [one] => format!("joined to the dashboard at {}", one.address),
        many => format!("joined to {} dashboards", many.len()),
    }
}

/// One dashboard's connection in words.
pub fn agent_joined_lines(joined: &agent::Joined) -> Vec<String> {
    agent::joined_lines(joined)
}

/// `eztunnel agent status`: whether this server reaches its dashboards (or one), and which ways
/// did not work.
pub fn agent_status(config_dir: &Path, id: Option<&str>) -> Result<()> {
    agent::status(config_dir, id)
}

pub use agent::watch as agent_watch;

/// Show the destination and listener before running the join command.
pub(crate) fn join_preview(text: &str) -> Result<String> {
    let code = link::JoinCode::decode(text)?;
    let mode = match code.reverse {
        None => "outbound".to_string(),
        Some(r) => format!("{} · agent TCP port {}", if r.only { "reverse" } else { "auto" }, r.endpoint.port()),
    };
    Ok(format!("{} · {mode}", code.address()))
}

/// `eztunnel agent list`.
pub fn agent_list(config_dir: &Path) -> Result<()> {
    agent::list(config_dir)
}

/// `eztunnel agent leave`: forgets one dashboard (`id`), the only one, or (`all`) every one.
pub fn agent_leave(config_dir: &Path, id: Option<&str>, all: bool) -> Result<()> {
    agent::leave(config_dir, id, all)
}

/// `eztunnel agent pause/resume`.
pub fn agent_pause(config_dir: &Path, id: &str, paused: bool) -> Result<()> {
    agent::set_paused(config_dir, id, paused)
}

fn audit_start(state: &http::AppState, address: SocketAddr) {
    state
        .audit
        .record(None, "start", &format!("listening on {address}"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_certificate_check_tells_expired_failing_and_healthy_apart() {
        let now = 1_800_000_000;
        assert_eq!(certificate_level(Some(now + 5 * 86_400), false, now), "ok");
        assert_eq!(certificate_level(Some(now + 5 * 86_400), true, now), "warn", "valid, but the last renewal failed");
        assert_eq!(certificate_level(Some(now + 3_600), false, now), "warn", "ends within a day");
        assert_eq!(certificate_level(Some(now - 1), true, now), "bad", "expired");
        assert_eq!(certificate_level(None, false, now), "bad", "never issued");
    }

    #[test]
    fn passwords_are_long_and_use_only_unambiguous_letters() {
        let password = random_password().unwrap();
        assert_eq!(password.len(), PASSWORD_LENGTH);
        assert!(password.bytes().all(|b| PASSWORD_ALPHABET.contains(&b)));
        assert_ne!(password, random_password().unwrap());
    }

    #[test]
    fn the_address_for_other_servers_can_be_chosen() {
        let dir = tempfile::tempdir().unwrap();
        let mut settings = Settings { version: 1, port: 31_000, password_hash: "x".into(), created: 1, acme: None, address: None };
        save_settings(dir.path(), &settings).unwrap();
        assert_eq!(chosen_address(dir.path()), None);
        // Chosen beats the certificate's, which beats the one found by itself.
        settings.acme = Some(acme::AcmeSettings { address: "198.51.100.7".into(), staging: false });
        assert_eq!(reach_address(&settings), "198.51.100.7");
        save_settings(dir.path(), &settings).unwrap();
        assert_eq!(save_address(dir.path(), Some(" 198.51.100.8 ")).unwrap(), "198.51.100.8");
        assert_eq!(chosen_address(dir.path()).as_deref(), Some("198.51.100.8"));
        assert_eq!(reach_address(&load_settings(dir.path()).unwrap()), "198.51.100.8");
        assert_eq!(load_settings(dir.path()).unwrap().port, 31_000, "nothing else changes");
        assert_eq!(save_address(dir.path(), Some("[2001:db8::5]")).unwrap(), "2001:db8::5");
        assert_eq!(save_address(dir.path(), Some("Edge.Example.com")).unwrap(), "edge.example.com");
        // Back to automatic: the certificate's address again.
        assert_eq!(save_address(dir.path(), None).unwrap(), "198.51.100.7");
        assert_eq!(chosen_address(dir.path()), None);
        for bad in ["", "a b", "x;rm", "-x.example", "http://x", &"a".repeat(254)] {
            assert!(save_address(dir.path(), Some(bad)).is_err(), "{bad}");
        }
        // Settings written before the address existed still load.
        write_private(&settings_path(dir.path()), br#"{"version":1,"port":1,"password_hash":"x","created":1}"#).unwrap();
        assert_eq!(chosen_address(dir.path()), None);
    }

    #[test]
    fn setup_tells_a_server_with_several_addresses_which_one_is_used() {
        let several = ["203.0.113.20".to_string(), "198.51.100.7".to_string(), "2001:db8::1".to_string()];
        let note = several_addresses_note("203.0.113.20", &several).unwrap();
        assert!(note.contains("203.0.113.20, 198.51.100.7") && note.contains("eztunnel dashboard address"), "{note}");
        // One IPv4 address (an IPv6 one beside it) needs no choice.
        assert!(several_addresses_note("198.51.100.1", &["198.51.100.1".into(), "2001:db8::1".into()]).is_none());
    }

    #[test]
    fn settings_are_written_privately_and_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let settings = Settings {
            version: 1,
            port: 31_000,
            password_hash: "x".into(),
            created: 1,
            acme: Some(acme::AcmeSettings { address: "203.0.113.10".into(), staging: true }),
            address: None,
        };
        save_settings(dir.path(), &settings).unwrap();
        let back = load_settings(dir.path()).unwrap();
        assert_eq!(back.port, 31_000);
        assert_eq!(back.acme, settings.acme);
        // Settings written before certificates existed still load.
        write_private(&settings_path(dir.path()), br#"{"version":1,"port":1,"password_hash":"x","created":1}"#).unwrap();
        assert_eq!(load_settings(dir.path()).unwrap().acme, None);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(settings_path(dir.path()))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}
