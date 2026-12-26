//! The `tcp-plain` transport: user data on connections of its own, with sessions beside them.
use anyhow::{Context, Result, ensure};
use eztunnel::{config::Config, engine, stats::Stats};
use serde_json::{Value, json};
use std::{
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU16, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::{JoinHandle, JoinSet},
    time::{Instant, sleep, timeout},
};

const MARKER: &[u8] = b"these-bytes-cross-as-they-are-0123456789";

struct Task(JoinHandle<()>);
impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}
fn task(work: impl Future<Output = ()> + Send + 'static) -> Task {
    Task(tokio::spawn(work))
}

/// A port nothing uses. Below the ports the system hands out by itself, so no outgoing connection
/// can take it before the tunnel listens on it.
fn free_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let first = 10_000 + (std::process::id() % 200) as u16 * 100;
    loop {
        let port = first + NEXT.fetch_add(1, Ordering::Relaxed) % 100;
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() && std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

fn config(directory: &Path, name: &str, value: Value) -> Result<Config> {
    let path = directory.join(name);
    std::fs::write(&path, serde_json::to_vec(&value)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    Config::load(&path)
}

/// What the network between the servers sees, and how to cut it.
#[derive(Default)]
struct Between {
    seen_marker: AtomicUsize,
    connections: AtomicUsize,
    relays: Mutex<Vec<tokio::task::AbortHandle>>,
}

impl Between {
    fn cut(&self) {
        for relay in self.relays.lock().unwrap().drain(..) {
            relay.abort();
        }
    }
}

async fn relay_between(listener: TcpListener, to: u16, between: Arc<Between>) {
    let mut relays = JoinSet::new();
    loop {
        let Ok((near, _)) = listener.accept().await else { return };
        between.connections.fetch_add(1, Ordering::Relaxed);
        let seen = between.clone();
        let handle = relays.spawn(async move {
            let Ok(far) = TcpStream::connect(("127.0.0.1", to)).await else { return };
            let (near_read, near_write) = near.into_split();
            let (far_read, far_write) = far.into_split();
            tokio::join!(watch(near_read, far_write, &seen), watch(far_read, near_write, &seen));
        });
        between.relays.lock().unwrap().push(handle);
    }
}

async fn watch(mut from: tokio::net::tcp::OwnedReadHalf, mut to: tokio::net::tcp::OwnedWriteHalf, seen: &Between) {
    let mut buffer = vec![0; 64 * 1024];
    while let Ok(count) = from.read(&mut buffer).await {
        if count == 0 {
            break;
        }
        if buffer[..count].windows(MARKER.len()).any(|part| part == MARKER) {
            seen.seen_marker.fetch_add(1, Ordering::Relaxed);
        }
        if to.write_all(&buffer[..count]).await.is_err() {
            break;
        }
    }
    let _ = to.shutdown().await;
}

struct Tunnel {
    user: u16,
    udp: u16,
    socks: u16,
    refused: u16,
    between: Arc<Between>,
    server: Arc<Stats>,
    client: Arc<Stats>,
    _tasks: Vec<Task>,
    _directory: tempfile::TempDir,
}

/// Users -> server -> `Between` -> client -> an echo service.
async fn tunnel(server_dials: bool, client_transport: &str, edit: impl Fn(&mut Value, &mut Value)) -> Result<Tunnel> {
    let directory = tempfile::tempdir()?;
    let mut tasks = Vec::new();
    let echo = TcpListener::bind("127.0.0.1:0").await?;
    let echo_port = echo.local_addr()?.port();
    tasks.push(task(async move {
        let mut sockets = JoinSet::new();
        while let Ok((mut socket, _)) = echo.accept().await {
            sockets.spawn(async move {
                let (mut read, mut write) = socket.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
                let _ = write.shutdown().await;
            });
        }
    }));
    let udp_echo = UdpSocket::bind("127.0.0.1:0").await?;
    let udp_target = udp_echo.local_addr()?.port();
    tasks.push(task(async move {
        let mut buffer = [0; 2048];
        while let Ok((count, from)) = udp_echo.recv_from(&mut buffer).await {
            let _ = udp_echo.send_to(&buffer[..count], from).await;
        }
    }));
    let (listens, user, udp, socks, refused) = (free_port(), free_port(), free_port(), free_port(), free_port());
    let middle = TcpListener::bind("127.0.0.1:0").await?;
    let dialed = middle.local_addr()?.port();
    let between = Arc::new(Between::default());
    tasks.push(task(relay_between(middle, listens, between.clone())));
    let (server_port, client_port) = if server_dials { (dialed, listens) } else { (listens, dialed) };
    let key = eztunnel::tunnel_key::TunnelKey::generate()?.display();
    let mut server = json!({
        "mode": "server", "tunnel_key": key, "wire_version": 3, "server_dials": server_dials, "heartbeat_sec": 1, "dead_timeout_sec": 5,
        "socks5": format!("127.0.0.1:{socks}"),
        "listeners": [{"addr": format!("127.0.0.1:{server_port}"), "transport": "tcp-plain", "maps": [
            {"type": "tcp", "bind": format!("127.0.0.1:{user}"), "target": format!("127.0.0.1:{echo_port}")},
            {"type": "tcp", "bind": format!("127.0.0.1:{refused}"), "target": "127.0.0.2:9"},
            {"type": "udp", "bind": format!("127.0.0.1:{udp}"), "target": format!("127.0.0.1:{udp_target}")}]}]
    });
    let mut client = json!({
        "mode": "client", "tunnel_key": key, "wire_version": 3, "server_dials": server_dials, "heartbeat_sec": 1, "dead_timeout_sec": 5,
        "allowed_targets": ["127.0.0.1:*"],
        "paths": [{"addr": format!("127.0.0.1:{client_port}"), "transport": client_transport}]
    });
    edit(&mut server, &mut client);
    let server = config(directory.path(), "server.json", server)?;
    let client = config(directory.path(), "client.json", client)?;
    let (server_stats, client_stats) = (Arc::new(Stats::default()), Arc::new(Stats::default()));
    // The listening side first: a side that dials into nothing waits before it tries again, and
    // the first users would find no ready connection.
    let mut ends = [(server, server_stats.clone()), (client, client_stats.clone())];
    if server_dials {
        ends.reverse();
    }
    for (config, stats) in ends {
        tasks.push(task(async move {
            let _ = engine::run_with_stats(config, stats).await;
        }));
        timeout(Duration::from_secs(10), async {
            while TcpStream::connect(("127.0.0.1", listens)).await.is_err() {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .context("the listening side did not start")?;
    }
    let tunnel = Tunnel { user, udp, socks, refused, between, server: server_stats, client: client_stats, _tasks: tasks, _directory: directory };
    timeout(Duration::from_secs(15), async {
        while echoes(user, b"ready?").await.is_err() {
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .context("the tunnel did not come up")?;
    // The stock of ready connections fills right after the first session.
    sleep(Duration::from_millis(700)).await;
    Ok(tunnel)
}

async fn echo_on(mut socket: TcpStream, data: &[u8]) -> Result<()> {
    let (mut read, mut write) = socket.split();
    let mut back = Vec::new();
    timeout(Duration::from_secs(20), async {
        tokio::try_join!(
            async {
                write.write_all(data).await?;
                // The end of one direction must reach the service, and its answer must still come back.
                write.shutdown().await
            },
            read.read_to_end(&mut back)
        )
    })
    .await??;
    ensure!(back == data, "{} of {} bytes came back", back.len(), data.len());
    Ok(())
}

async fn echoes(port: u16, data: &[u8]) -> Result<()> {
    echo_on(TcpStream::connect(("127.0.0.1", port)).await?, data).await
}

fn payload(size: usize) -> Vec<u8> {
    (0..size).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect()
}

async fn carries_everything(server_dials: bool) -> Result<()> {
    let tunnel = tunnel(server_dials, "tcp-plain", |_, _| {}).await?;
    // User data is on the wire as it is: the lanes carry it.
    echoes(tunnel.user, MARKER).await?;
    ensure!(tunnel.between.seen_marker.load(Ordering::Relaxed) >= 2, "the marker did not cross in both directions");
    echoes(tunnel.user, &payload(9_000_000)).await?;
    // More users at once than connections are ready.
    let data = Arc::new(payload(200_000));
    let mut users = JoinSet::new();
    for _ in 0..80 {
        let (port, data) = (tunnel.user, data.clone());
        users.spawn(async move { echoes(port, &data).await });
    }
    while let Some(user) = users.join_next().await {
        user??;
    }
    // SOCKS5.
    let mut socks = TcpStream::connect(("127.0.0.1", tunnel.socks)).await?;
    socks.write_all(&[5, 1, 0]).await?;
    socks.read_exact(&mut [0; 2]).await?;
    let target = tunnel_echo_port(&tunnel)?;
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&target.to_be_bytes());
    socks.write_all(&request).await?;
    let mut answer = [0; 10];
    socks.read_exact(&mut answer).await?;
    ensure!(answer[1] == 0, "SOCKS5 answered {}", answer[1]);
    echo_on(socks, &payload(300_000)).await?;
    // UDP stays on the encrypted sessions.
    let seen = tunnel.between.seen_marker.load(Ordering::Relaxed);
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    udp.connect(("127.0.0.1", tunnel.udp)).await?;
    udp.send(MARKER).await?;
    let mut back = [0; 100];
    let count = timeout(Duration::from_secs(5), udp.recv(&mut back)).await??;
    ensure!(&back[..count] == MARKER);
    ensure!(tunnel.between.seen_marker.load(Ordering::Relaxed) == seen, "a datagram crossed unencrypted");
    // Counted like any user connection, on both sides, and nobody is left behind.
    for stats in [&tunnel.server, &tunnel.client] {
        ensure!(stats.streams_total.load(Ordering::Relaxed) >= 84);
        ensure!(stats.bytes_to_peer.load(Ordering::Relaxed) >= 9_000_000 && stats.bytes_from_peer.load(Ordering::Relaxed) >= 9_000_000);
    }
    timeout(Duration::from_secs(5), async {
        while tunnel.server.streams.load(Ordering::Relaxed) > 1 || tunnel.client.streams.load(Ordering::Relaxed) > 1 {
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .context("finished connections are still counted")?;
    Ok(())
}

fn tunnel_echo_port(tunnel: &Tunnel) -> Result<u16> {
    let config: Value = serde_json::from_slice(&std::fs::read(tunnel._directory.path().join("server.json"))?)?;
    let target = config["listeners"][0]["maps"][0]["target"].as_str().context("target")?;
    Ok(target.rsplit(':').next().context("port")?.parse()?)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn users_cross_on_plain_connections_when_the_client_dials() -> Result<()> {
    carries_everything(false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn users_cross_on_plain_connections_when_the_server_dials() -> Result<()> {
    carries_everything(true).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_early_data_the_destination_is_confirmed_first() -> Result<()> {
    let tunnel = tunnel(false, "tcp-plain", |server, _| server["stream_early_data"] = json!(false)).await?;
    echoes(tunnel.user, &payload(500_000)).await?;
    echoes(tunnel.user, MARKER).await?;
    ensure!(tunnel.between.seen_marker.load(Ordering::Relaxed) >= 2);
    Ok(())
}

/// The other server on `tcp`: an answer to a lane never looks right, and users go through sessions.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tcp_peer_still_carries_users_encrypted() -> Result<()> {
    for server_dials in [false, true] {
        let tunnel = tunnel(server_dials, "tcp", |_, _| {}).await?;
        for _ in 0..5 {
            echoes(tunnel.user, MARKER).await?;
            sleep(Duration::from_millis(200)).await;
        }
        ensure!(tunnel.between.seen_marker.load(Ordering::Relaxed) == 0, "nothing may cross unencrypted");
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_destination_that_is_not_allowed_is_refused() -> Result<()> {
    let tunnel = tunnel(false, "tcp-plain", |_, _| {}).await?;
    let mut socket = TcpStream::connect(("127.0.0.1", tunnel.refused)).await?;
    socket.write_all(b"hello").await?;
    let mut back = Vec::new();
    // Closed or reset at once, with no data.
    let _ = timeout(Duration::from_secs(3), socket.read_to_end(&mut back)).await.context("the user was left waiting")?;
    ensure!(back.is_empty());
    ensure!(tunnel.client.targets_denied.load(Ordering::Relaxed) == 1);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn users_come_back_after_every_connection_was_cut() -> Result<()> {
    for server_dials in [false, true] {
        let tunnel = tunnel(server_dials, "tcp-plain", |_, _| {}).await?;
        tunnel.between.cut();
        let started = Instant::now();
        timeout(Duration::from_secs(20), async {
            while echoes(tunnel.user, MARKER).await.is_err() {
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .context("no user got through again")?;
        println!("back after {:?}", started.elapsed());
        // And on plain connections again, not only on sessions.
        sleep(Duration::from_secs(4)).await;
        let seen = tunnel.between.seen_marker.load(Ordering::Relaxed);
        echoes(tunnel.user, MARKER).await?;
        ensure!(tunnel.between.seen_marker.load(Ordering::Relaxed) > seen, "the ready connections did not come back");
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_stock_is_as_large_as_asked_for_and_stays_steady() -> Result<()> {
    let tunnel = tunnel(false, "tcp-plain", |_, client| {
        client["paths"][0]["ready_connections"] = json!(4);
        client["paths"][0]["connection_pool"] = json!(1);
        client["paths"][0]["connection_pool_max"] = json!(1);
    })
    .await?;
    sleep(Duration::from_secs(1)).await;
    let before = tunnel.between.connections.load(Ordering::Relaxed);
    // One session, four ready connections, and one or two more for the users at the start.
    ensure!((5..=8).contains(&before), "{before} connections");
    // Longer than the dead timeout: heartbeats keep the waiting connections alive.
    sleep(Duration::from_secs(7)).await;
    ensure!(tunnel.between.connections.load(Ordering::Relaxed) == before, "waiting connections were replaced");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_speed_limit_holds_on_plain_connections() -> Result<()> {
    // 8 Mbit/s up: 2 MB take about 2 seconds, less what the limit lets through at once.
    let tunnel = tunnel(false, "tcp-plain", |server, _| server["speed_limit"] = json!({"upload_mbps": 8.0})).await?;
    let started = Instant::now();
    echoes(tunnel.user, &payload(2_000_000)).await?;
    ensure!(started.elapsed() > Duration::from_millis(1200), "2 MB in {:?}", started.elapsed());
    Ok(())
}

/// Without `Between`, which would turn a reset into an ordinary end.
fn directly(server: &mut Value, client: &mut Value) {
    client["paths"][0]["addr"] = server["listeners"][0]["addr"].clone();
}

/// Every user connection ends within `most`.
async fn nobody_left(stats: &Stats, most: Duration) -> Result<()> {
    timeout(most, async {
        while stats.streams.load(Ordering::Relaxed) > 0 {
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .with_context(|| format!("{} connections are still held", stats.streams.load(Ordering::Relaxed)))
}

/// A destination that never ends a connection by itself, and a user who disappears: neither
/// server may hold the connection until the idle limit (an hour).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_destination_is_let_go_when_the_user_is_gone() -> Result<()> {
    silent_destination("tcp-plain").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_destination_is_let_go_on_a_session_too() -> Result<()> {
    silent_destination("tcp").await
}

async fn silent_destination(transport: &str) -> Result<()> {
    for ends_first in [false, true] {
        let silent = TcpListener::bind("127.0.0.1:0").await?;
        let target = silent.local_addr()?.port();
        let _silent = task(async move {
            let mut held = Vec::new();
            while let Ok((socket, _)) = silent.accept().await {
                held.push(socket);
            }
        });
        let port = free_port();
        let tunnel = tunnel(false, transport, |server, client| {
            directly(server, client);
            server["listeners"][0]["transport"] = json!(transport);
            server["listeners"][0]["maps"].as_array_mut().unwrap().push(json!({"type": "tcp", "bind": format!("127.0.0.1:{port}"), "target": format!("127.0.0.1:{target}")}));
        })
        .await?;
        nobody_left(&tunnel.client, Duration::from_secs(5)).await?;
        let mut user = TcpStream::connect(("127.0.0.1", port)).await?;
        user.write_all(b"hello").await?;
        sleep(Duration::from_millis(500)).await;
        ensure!(tunnel.client.streams.load(Ordering::Relaxed) == 1);
        if ends_first {
            user.shutdown().await?;
            sleep(Duration::from_millis(500)).await;
            ensure!(tunnel.client.streams.load(Ordering::Relaxed) == 1, "a half-closed connection was cut");
        }
        // Closed with a reset, as when the user's program is killed.
        user.set_zero_linger()?;
        drop(user);
        nobody_left(&tunnel.server, Duration::from_secs(15)).await.context("server")?;
        nobody_left(&tunnel.client, Duration::from_secs(15)).await.context("client")?;
    }
    Ok(())
}

/// The destination answers and closes while the user still uploads (a web server refusing a large
/// request): the whole answer reaches the user.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_early_answer_to_an_upload_arrives_complete() -> Result<()> {
    early_answer("tcp-plain").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_early_answer_arrives_complete_on_a_session_too() -> Result<()> {
    early_answer("tcp").await
}

async fn early_answer(transport: &str) -> Result<()> {
    const ANSWER: usize = 300_000;
    let hasty = TcpListener::bind("127.0.0.1:0").await?;
    let target = hasty.local_addr()?.port();
    let _hasty = task(async move {
        let mut answers = JoinSet::new();
        while let Ok((mut socket, _)) = hasty.accept().await {
            answers.spawn(async move {
                let _ = socket.read(&mut [0; 1000]).await;
                let _ = socket.write_all(&payload(ANSWER)).await;
                sleep(Duration::from_millis(500)).await;
            });
        }
    });
    let port = free_port();
    let tunnel = tunnel(false, transport, |server, client| {
        directly(server, client);
        server["listeners"][0]["transport"] = json!(transport);
        server["listeners"][0]["maps"].as_array_mut().unwrap().push(json!({"type": "tcp", "bind": format!("127.0.0.1:{port}"), "target": format!("127.0.0.1:{target}")}));
    })
    .await?;
    for number in 0..5 {
        let (mut read, mut write) = TcpStream::connect(("127.0.0.1", port)).await?.into_split();
        let _upload = task(async move {
            let chunk = payload(64 * 1024);
            while write.write_all(&chunk).await.is_ok() {}
        });
        let mut answer = Vec::new();
        let ended = timeout(Duration::from_secs(10), async {
            while answer.len() < ANSWER {
                if read.read_buf(&mut answer).await? == 0 {
                    anyhow::bail!("closed");
                }
            }
            Ok(())
        })
        .await?;
        ended.with_context(|| format!("connection {number}: {} of {ANSWER} bytes arrived", answer.len()))?;
        ensure!(answer == payload(ANSWER));
    }
    nobody_left(&tunnel.server, Duration::from_secs(20)).await.context("server")?;
    nobody_left(&tunnel.client, Duration::from_secs(20)).await.context("client")
}

/// `max_streams` of the client: users beyond it go through sessions, which have their own limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn users_beyond_the_plain_connections_limit_use_sessions() -> Result<()> {
    let tunnel = tunnel(false, "tcp-plain", |_, client| client["max_streams"] = json!(4)).await?;
    let mut users = Vec::new();
    for number in 0..20 {
        let mut user = TcpStream::connect(("127.0.0.1", tunnel.user)).await?;
        user.write_all(MARKER).await?;
        let mut back = [0; MARKER.len()];
        timeout(Duration::from_secs(5), user.read_exact(&mut back)).await?.with_context(|| format!("user {number} was refused"))?;
        users.push(user);
    }
    Ok(())
}

/// The destination ends its answer and then closes, while the user still uploads: neither server
/// keeps a connection that nobody reads any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_nobody_takes_ends() -> Result<()> {
    refused_upload("tcp-plain").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_nobody_takes_ends_on_a_session_too() -> Result<()> {
    refused_upload("tcp").await
}

async fn refused_upload(transport: &str) -> Result<()> {
    let hasty = TcpListener::bind("127.0.0.1:0").await?;
    let target = hasty.local_addr()?.port();
    let _hasty = task(async move {
        while let Ok((mut socket, _)) = hasty.accept().await {
            let _ = socket.read(&mut [0; 1000]).await;
            let _ = socket.write_all(b"too large").await;
            let _ = socket.shutdown().await;
            sleep(Duration::from_millis(300)).await;
        }
    });
    let port = free_port();
    let tunnel = tunnel(false, transport, |server, client| {
        directly(server, client);
        server["listeners"][0]["transport"] = json!(transport);
        server["listeners"][0]["maps"].as_array_mut().unwrap().push(json!({"type": "tcp", "bind": format!("127.0.0.1:{port}"), "target": format!("127.0.0.1:{target}")}));
    })
    .await?;
    let (mut read, mut write) = TcpStream::connect(("127.0.0.1", port)).await?.into_split();
    let upload = task(async move {
        let chunk = payload(64 * 1024);
        while write.write_all(&chunk).await.is_ok() {}
    });
    let mut answer = Vec::new();
    // The answer, and then the end or a reset.
    let _ = timeout(Duration::from_secs(10), read.read_to_end(&mut answer)).await.context("the answer did not end")?;
    ensure!(answer == b"too large", "{} bytes arrived", answer.len());
    nobody_left(&tunnel.server, Duration::from_secs(25)).await.context("server")?;
    nobody_left(&tunnel.client, Duration::from_secs(25)).await.context("client")?;
    drop(upload);
    Ok(())
}

/// A user who cancels a download: the destination is let go at once. What it still sends would only
/// cost traffic.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_download_stops() -> Result<()> {
    cancelled_download("tcp-plain").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_download_stops_on_a_session_too() -> Result<()> {
    cancelled_download("tcp").await
}

async fn cancelled_download(transport: &str) -> Result<()> {
    for ends_first in [false, true] {
        let endless = TcpListener::bind("127.0.0.1:0").await?;
        let target = endless.local_addr()?.port();
        let (ended, mut end) = tokio::sync::mpsc::unbounded_channel();
        let _endless = task(async move {
            while let Ok((mut socket, _)) = endless.accept().await {
                let chunk = payload(64 * 1024);
                while socket.write_all(&chunk).await.is_ok() {}
                let _ = ended.send(());
            }
        });
        let port = free_port();
        let _tunnel = tunnel(false, transport, |server, client| {
            directly(server, client);
            server["listeners"][0]["transport"] = json!(transport);
            server["listeners"][0]["maps"].as_array_mut().unwrap().push(json!({"type": "tcp", "bind": format!("127.0.0.1:{port}"), "target": format!("127.0.0.1:{target}")}));
        })
        .await?;
        while end.try_recv().is_ok() {}
        let mut user = TcpStream::connect(("127.0.0.1", port)).await?;
        timeout(Duration::from_secs(10), user.read_exact(&mut vec![0; 1 << 20])).await??;
        ensure!(end.try_recv().is_err());
        if ends_first {
            user.shutdown().await?;
        }
        user.set_zero_linger()?;
        drop(user);
        timeout(Duration::from_secs(3), end.recv())
            .await
            .with_context(|| format!("the destination still sends (half-closed first: {ends_first})"))?;
    }
    Ok(())
}

/// What a user sent before disappearing still reaches a destination that takes it slowly.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_arrives_although_its_user_is_gone() -> Result<()> {
    const SENT: usize = 1 << 20;
    let slow = TcpListener::bind("127.0.0.1:0").await?;
    let target = slow.local_addr()?.port();
    let (count, mut counts) = tokio::sync::mpsc::unbounded_channel();
    let _slow = task(async move {
        while let Ok((mut socket, _)) = slow.accept().await {
            let count = count.clone();
            tokio::spawn(async move {
                let _ = socket.write_all(b"unread").await;
                sleep(Duration::from_millis(1500)).await;
                let mut data = Vec::new();
                let _ = socket.read_to_end(&mut data).await;
                let _ = count.send(data.len());
            });
        }
    });
    let port = free_port();
    let _tunnel = tunnel(false, "tcp-plain", |server, client| {
        directly(server, client);
        server["listeners"][0]["maps"].as_array_mut().unwrap().push(json!({"type": "tcp", "bind": format!("127.0.0.1:{port}"), "target": format!("127.0.0.1:{target}")}));
    })
    .await?;
    let mut user = TcpStream::connect(("127.0.0.1", port)).await?;
    user.write_all(&payload(SENT)).await?;
    sleep(Duration::from_millis(700)).await;
    // The unread answer makes this a reset.
    drop(user);
    let arrived = timeout(Duration::from_secs(10), async {
        loop {
            match counts.recv().await {
                Some(0) => {}
                other => return other,
            }
        }
    })
    .await?;
    ensure!(arrived == Some(SENT), "{arrived:?} of {SENT} bytes arrived");
    Ok(())
}
