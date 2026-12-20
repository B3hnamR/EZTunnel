//! REALITY: what the tunnel, a visitor, a replay and somebody with another key get.
use anyhow::{Context, Result, ensure};
use eztunnel::{config::Config, engine};
use rustls::pki_types::pem::PemObject;
use serde_json::{Value, json};
use std::{
    net::SocketAddr,
    path::Path,
    sync::{Arc, Mutex, atomic::{AtomicUsize, Ordering}},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};

const WAIT: Duration = Duration::from_secs(20);
const NAME: &str = "www.example.com";
const PAGE: &str = "HTTP/1.1 200 OK\r\nServer: website\r\nContent-Length: 11\r\nConnection: close\r\n\r\nthe website";

/// A real TLS 1.3 website on the loopback interface.
struct Website {
    address: SocketAddr,
    ca: std::path::PathBuf,
    /// Connections, and how many of them finished a handshake.
    seen: Arc<(AtomicUsize, AtomicUsize)>,
    _directory: tempfile::TempDir,
}

async fn website() -> Result<Website> {
    let directory = tempfile::tempdir()?;
    let (cert, key) = eztunnel::config::generate_certificate(&directory.path().join("tls"), vec![NAME.into()])?;
    let certificates = rustls::pki_types::CertificateDer::pem_file_iter(&cert)?.collect::<std::result::Result<Vec<_>, _>>()?;
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certificates, rustls::pki_types::PrivateKeyDer::from_pem_file(&key)?)?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let seen = Arc::new((AtomicUsize::new(0), AtomicUsize::new(0)));
    let counted = seen.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            counted.0.fetch_add(1, Ordering::SeqCst);
            let (acceptor, counted) = (acceptor.clone(), counted.clone());
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else { return };
                counted.1.fetch_add(1, Ordering::SeqCst);
                let mut request = [0u8; 1024];
                if tls.read(&mut request).await.is_ok_and(|n| n > 0) {
                    let _ = tls.write_all(PAGE.as_bytes()).await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });
    Ok(Website { address, ca: cert, seen, _directory: directory })
}

fn config(directory: &Path, name: &str, value: Value) -> Result<Config> {
    use std::os::unix::fs::PermissionsExt;
    let path = directory.join(name);
    std::fs::write(&path, serde_json::to_vec(&value)?)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    Config::load(&path)
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

async fn echo() -> Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = socket.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    Ok(address)
}

/// A relay that keeps what each side of every connection sent.
type Recorded = Arc<Mutex<Vec<[Arc<Mutex<Vec<u8>>>; 2]>>>;
async fn recorder(target: u16) -> Result<(u16, Recorded)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let all: Recorded = Default::default();
    let kept = all.clone();
    tokio::spawn(async move {
        while let Ok((near, _)) = listener.accept().await {
            let Ok(far) = TcpStream::connect(("127.0.0.1", target)).await else { continue };
            let pair: [Arc<Mutex<Vec<u8>>>; 2] = Default::default();
            kept.lock().unwrap().push(pair.clone());
            let (near_read, near_write) = near.into_split();
            let (far_read, far_write) = far.into_split();
            for (mut read, mut write, log) in [(near_read, far_write, pair[0].clone()), (far_read, near_write, pair[1].clone())] {
                tokio::spawn(async move {
                    let mut buffer = vec![0; 16_384];
                    while let Ok(count) = read.read(&mut buffer).await {
                        if count == 0 { break; }
                        log.lock().unwrap().extend_from_slice(&buffer[..count]);
                        if write.write_all(&buffer[..count]).await.is_err() { break; }
                    }
                });
            }
        }
    });
    Ok((port, all))
}

struct Tunnel {
    user: u16,
    tasks: Vec<tokio::task::JoinHandle<Result<()>>>,
    recorded: Recorded,
    listening: u16,
    _directory: tempfile::TempDir,
}
impl Drop for Tunnel {
    fn drop(&mut self) {
        self.tasks.iter().for_each(|task| task.abort());
    }
}

/// A whole tunnel. `server_dials`: the direct direction. `keys`: of the server and the client.
async fn tunnel(website: &Website, server_dials: bool, profile: &str, keys: [&str; 2]) -> Result<Tunnel> {
    let directory = tempfile::tempdir()?;
    let target = echo().await?;
    let (listening, user) = (free_port(), free_port());
    let (dialed, recorded) = recorder(listening).await?;
    let site = format!("{NAME}:{}", website.address.port());
    let listen = json!({"addr": format!("127.0.0.1:{listening}"), "transport": "reality", "reality": {"site": site, "address": "127.0.0.1"}});
    let dial = json!({"addr": format!("127.0.0.1:{dialed}"), "transport": "reality", "reality": {"site": site}, "tls_profile": profile, "ca_file": website.ca, "connection_pool": 2});
    let (mut listener, mut path) = if server_dials { (dial, listen) } else { (listen, dial) };
    listener["maps"] = json!([{"type": "tcp", "bind": format!("127.0.0.1:{user}"), "target": target.to_string()}]);
    path["retry_interval"] = json!(1);
    path["dial_timeout"] = json!(5);
    let server = config(directory.path(), "server.json", json!({"mode": "server", "server_dials": server_dials, "tunnel_key": keys[0], "wire_version": 3, "listeners": [listener]}))?;
    let client = config(directory.path(), "client.json", json!({"mode": "client", "server_dials": server_dials, "tunnel_key": keys[1], "wire_version": 3, "paths": [path], "allowed_targets": ["127.0.0.1:*"]}))?;
    let tasks = vec![tokio::spawn(engine::run(server)), tokio::spawn(engine::run(client))];
    Ok(Tunnel { user, tasks, recorded, listening, _directory: directory })
}

async fn echoes(port: u16, size: usize) -> Result<()> {
    let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    let (mut read, mut write) = TcpStream::connect(("127.0.0.1", port)).await?.into_split();
    let sent = data.clone();
    let sending = tokio::spawn(async move { write.write_all(&sent).await?; write.shutdown().await });
    let mut got = Vec::new();
    read.read_to_end(&mut got).await?;
    sending.await??;
    ensure!(got == data, "{} of {size} bytes came back", got.len());
    Ok(())
}

async fn comes_up(port: u16) -> Result<()> {
    timeout(WAIT, async { while !matches!(timeout(Duration::from_secs(1), echoes(port, 5)).await, Ok(Ok(()))) { sleep(Duration::from_millis(100)).await } })
        .await
        .context("the tunnel did not come up")
}

/// The TLS records of a byte stream, as (type, length); the rest of a cut one is left out.
fn records(bytes: &[u8]) -> Vec<(u8, usize)> {
    let (mut at, mut found) = (0, Vec::new());
    while let Some(head) = bytes.get(at..at + 5) {
        assert_eq!(head[1], 3, "not a TLS record at byte {at}");
        let length = usize::from(u16::from_be_bytes([head[3], head[4]]));
        assert!(length <= 16_384 + 256);
        found.push((head[0], length));
        at += 5 + length;
    }
    found
}

fn key() -> String {
    eztunnel::tunnel_key::TunnelKey::generate().unwrap().display()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_tunnel_works_both_ways_and_looks_like_a_visit_to_the_website() -> Result<()> {
    let profiles: &[&str] = if cfg!(feature = "browser-tls") { &["classic", "chrome"] } else { &["classic"] };
    for profile in profiles {
        for server_dials in [false, true] {
            let website = website().await?;
            let key = key();
            let tunnel = tunnel(&website, server_dials, profile, [&key, &key]).await?;
            let what = format!("{profile}, server dials: {server_dials}");
            comes_up(tunnel.user).await.context(what.clone())?;
            timeout(WAIT, echoes(tunnel.user, 3_000_000)).await.context("slow")?.context(what.clone())?;
            // The pool's other connections may still be opening while the first one carries the data.
            let visits = async { while website.seen.1.load(Ordering::SeqCst) < 2 { sleep(Duration::from_millis(20)).await } };
            timeout(WAIT, visits).await.with_context(|| format!("{what}: every connection begins with a handshake with the website"))?;
            let recorded = tunnel.recorded.lock().unwrap().clone();
            let mut big = 0;
            for side in recorded.iter().flatten() {
                let records = records(&side.lock().unwrap());
                // Hello, change of cipher (20), and application data; nothing else in the clear.
                ensure!(records.first().is_some_and(|r| r.0 == 22), "{what}: {:?}", &records[..records.len().min(4)]);
                let data = records.iter().position(|r| r.0 == 23).context("no data")?;
                ensure!(records[data..].iter().all(|r| r.0 == 23), "{what}");
                big += records.iter().filter(|r| r.1 == 16_384 + 17).count();
            }
            ensure!(big > 50, "{what}: full records have the length TLS gives them");
        }
    }
    Ok(())
}

async fn visit(port: u16, ca: &Path) -> Result<String> {
    let mut roots = rustls::RootCertStore::empty();
    for certificate in rustls::pki_types::CertificateDer::pem_file_iter(ca)? { roots.add(certificate?)?; }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config)).connect(rustls::pki_types::ServerName::try_from(NAME)?, tcp).await?;
    tls.write_all(b"GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n").await?;
    let mut page = String::new();
    tls.read_to_string(&mut page).await?;
    Ok(page)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_visitor_gets_the_website_and_a_replay_gets_nothing_more() -> Result<()> {
    let website = website().await?;
    let key = key();
    let tunnel = tunnel(&website, false, "classic", [&key, &key]).await?;
    comes_up(tunnel.user).await?;
    for _ in 0..3 {
        ensure!(timeout(WAIT, visit(tunnel.listening, &website.ca)).await?? == PAGE, "the website's own page, under its own certificate");
    }
    // Not TLS at all: the website answers that too, the same way it does without us.
    for request in [&b"GET / HTTP/1.1\r\n\r\n"[..], b"\x16\x03\x01\xff\xff\x00\x00", b"hello"] {
        let mut answers = Vec::new();
        for port in [website.address.port(), tunnel.listening] {
            let mut tcp = TcpStream::connect(("127.0.0.1", port)).await?;
            tcp.write_all(request).await?;
            tcp.shutdown().await?;
            let mut answer = Vec::new();
            let _ = timeout(WAIT, tcp.read_to_end(&mut answer)).await?;
            answers.push(answer);
        }
        ensure!(answers[0] == answers[1], "{request:?}: {answers:?}");
    }
    // Everything a tunnel connection ever sent, once more.
    let before = website.seen.0.load(Ordering::SeqCst);
    let recording = tunnel.recorded.lock().unwrap()[0][0].lock().unwrap().clone();
    ensure!(records(&recording).len() > 3);
    let mut tcp = TcpStream::connect(("127.0.0.1", tunnel.listening)).await?;
    tcp.write_all(&recording).await?;
    let mut answer = Vec::new();
    let _ = timeout(WAIT, tcp.read_to_end(&mut answer)).await?;
    ensure!(website.seen.0.load(Ordering::SeqCst) == before + 1, "the replay went to the website");
    // The website's hello and its refusal (an alert, or the end), as it answers any broken visit.
    let kinds: Vec<u8> = records(&answer).iter().map(|r| r.0).collect();
    ensure!(kinds.first() == Some(&22) && kinds.len() < 12, "{kinds:?}");
    ensure!(echoes(tunnel.user, 100).await.is_ok(), "and the tunnel goes on");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_key_only_ever_reaches_the_website() -> Result<()> {
    let website = website().await?;
    let tunnel = tunnel(&website, false, "classic", [&key(), &key()]).await?;
    // Connections, not finished handshakes: the website reads the end of the handshake and the record
    // it cannot open in one go.
    timeout(WAIT, async { while website.seen.0.load(Ordering::SeqCst) < 4 { sleep(Duration::from_millis(50)).await } }).await.context("it keeps trying")?;
    sleep(Duration::from_secs(1)).await;
    ensure!(!matches!(timeout(Duration::from_secs(2), echoes(tunnel.user, 5)).await, Ok(Ok(()))), "no tunnel with another key");
    // The website got our record and, as it does with any record it cannot read, ended the visit.
    for side in tunnel.recorded.lock().unwrap().iter() {
        ensure!(records(&side[1].lock().unwrap()).iter().map(|r| r.1).sum::<usize>() < 10_000, "nothing of the tunnel came back");
    }
    Ok(())
}

#[test]
fn wrong_settings_are_refused_with_a_reason() {
    let directory = tempfile::tempdir().unwrap();
    let key = key();
    let path = |extra: Value| {
        let mut path = json!({"addr": "203.0.113.7:443", "transport": "reality", "reality": {"site": NAME}});
        path.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        json!({"mode": "client", "tunnel_key": key, "allowed_targets": ["127.0.0.1:*"], "paths": [path]})
    };
    config(directory.path(), "good.json", path(json!({}))).unwrap();
    for (bad, reason) in [
        (json!({"reality": null}), "reality.site"),
        (json!({"reality": {"site": "localhost"}}), "real website"),
        (json!({"tls_auto": true}), "tls_auto"),
        (json!({"server_name": "www.example.org"}), "server_name"),
        (json!({"transport": "wss", "tls_auto": true}), "reality transport"),
    ] {
        let error = format!("{:#}", config(directory.path(), "bad.json", path(bad.clone())).unwrap_err());
        assert!(error.contains(reason), "{bad}: {error}");
    }
}
