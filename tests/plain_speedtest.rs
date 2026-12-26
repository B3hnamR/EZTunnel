//! The speed test of a `tcp-plain` tunnel takes the way the users' data takes.
#![cfg(unix)]
use anyhow::{Context, Result, ensure};
use eztunnel::{config::Config, engine};
use serde_json::{Value, json};
use std::{
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UnixStream, tcp::{OwnedReadHalf, OwnedWriteHalf}},
    time::{sleep, timeout},
};

const WAIT: Duration = Duration::from_secs(20);

fn config(directory: &Path, name: &str, value: Value) -> Result<Config> {
    let path = directory.join(name);
    std::fs::write(&path, serde_json::to_vec(&value)?)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    Config::load(&path)
}

async fn control(socket: &Path, request: Value) -> Result<Value> {
    let mut stream = UnixStream::connect(socket).await?;
    stream.write_all(format!("{request}\n").as_bytes()).await?;
    let mut line = String::new();
    timeout(WAIT, BufReader::new(stream).read_line(&mut line)).await??;
    Ok(serde_json::from_str(&line)?)
}

/// Passes one direction on and counts the bytes that are zero: the test sends zeros, and encrypted
/// they would be about one in 256.
async fn watch(mut from: OwnedReadHalf, mut to: OwnedWriteHalf, zeros: Arc<AtomicU64>) {
    let mut buffer = vec![0; 64 * 1024];
    while let Ok(count) = from.read(&mut buffer).await {
        if count == 0 || to.write_all(&buffer[..count]).await.is_err() {
            break;
        }
        zeros.fetch_add(buffer[..count].iter().filter(|byte| **byte == 0).count() as u64, Ordering::Relaxed);
    }
    let _ = to.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_speed_test_runs_on_plain_connections() -> Result<()> {
    const BYTES: u64 = 8 << 20;
    let directory = tempfile::tempdir()?;
    let socket = directory.path().join("control.sock");
    let listens = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
    let between = TcpListener::bind("127.0.0.1:0").await?;
    let dialed = between.local_addr()?.port();
    let zeros = Arc::new(AtomicU64::new(0));
    let counter = zeros.clone();
    tokio::spawn(async move {
        while let Ok((near, _)) = between.accept().await {
            let Ok(far) = TcpStream::connect(("127.0.0.1", listens)).await else { continue };
            let (near_read, near_write) = near.into_split();
            let (far_read, far_write) = far.into_split();
            tokio::spawn(watch(near_read, far_write, counter.clone()));
            tokio::spawn(watch(far_read, near_write, counter.clone()));
        }
    });
    let key = eztunnel::tunnel_key::TunnelKey::generate()?.display();
    let server = config(directory.path(), "server.json", json!({
        "mode": "server", "tunnel_key": key, "wire_version": 3,
        "listeners": [{"addr": format!("127.0.0.1:{listens}"), "transport": "tcp-plain", "maps": []}]
    }))?;
    let client = config(directory.path(), "client.json", json!({
        "mode": "client", "tunnel_key": key, "wire_version": 3, "allowed_targets": ["127.0.0.1:*"],
        "paths": [{"addr": format!("127.0.0.1:{dialed}"), "transport": "tcp-plain"}]
    }))?;
    // Only the server opens the control socket: it reads the variable when it starts.
    // SAFETY: this is the only test of this program, and nothing else reads the environment now.
    unsafe { std::env::set_var("EZTUNNEL_CONTROL", &socket) };
    tokio::spawn(async move { engine::run(server).await });
    timeout(WAIT, async { while !socket.exists() { sleep(Duration::from_millis(20)).await } }).await?;
    unsafe { std::env::remove_var("EZTUNNEL_CONTROL") };
    tokio::spawn(async move { engine::run(client).await });
    let ask = |direction: &str, bytes: u64| control(&socket, json!({"cmd": "speedtest", "direction": direction, "bytes": bytes, "streams": 4}));
    timeout(WAIT, async {
        while !matches!(ask("down", 4096).await, Ok(answer) if answer["ok"] == true) { sleep(Duration::from_millis(100)).await }
    }).await.context("the tunnel did not come up")?;
    sleep(Duration::from_millis(700)).await;
    for direction in ["down", "up"] {
        let before = zeros.load(Ordering::Relaxed);
        let answer = ask(direction, BYTES).await?;
        ensure!(answer["ok"] == true && answer["bytes"] == BYTES, "{direction}: {answer}");
        let crossed = zeros.load(Ordering::Relaxed) - before;
        ensure!(crossed >= BYTES, "{direction}: only {crossed} bytes crossed as they are");
    }
    Ok(())
}
