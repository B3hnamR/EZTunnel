//! Forwarded ports that change while the tunnel runs: opened, closed, pointed elsewhere and
//! refused, with the connections that were open going on undisturbed.
#![cfg(unix)]
use anyhow::{Context, Result, ensure};
use eztunnel::{config::Config, engine};
use serde_json::{Value, json};
use std::{net::SocketAddr, path::Path, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UdpSocket, UnixStream},
    time::{sleep, timeout},
};

const WAIT: Duration = Duration::from_secs(10);

fn config(directory: &Path, name: &str, value: Value) -> Result<Config> {
    use std::os::unix::fs::PermissionsExt;
    let path = directory.join(name);
    std::fs::write(&path, serde_json::to_vec(&value)?)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    Config::load(&path)
}

/// A destination that answers every byte with its own `tag`, over TCP and UDP on one port.
async fn destination(tag: u8) -> Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let udp = UdpSocket::bind(address).await?;
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut byte = [0u8; 1];
                while socket.read_exact(&mut byte).await.is_ok() && socket.write_all(&[tag]).await.is_ok() {}
            });
        }
    });
    tokio::spawn(async move {
        let mut buffer = [0u8; 64];
        while let Ok((_, from)) = udp.recv_from(&mut buffer).await {
            let _ = udp.send_to(&[tag], from).await;
        }
    });
    Ok(address)
}

async fn ask(stream: &mut TcpStream) -> Result<u8> {
    stream.write_all(&[1]).await?;
    let mut answer = [0u8; 1];
    timeout(WAIT, stream.read_exact(&mut answer)).await??;
    Ok(answer[0])
}

async fn ask_new(port: u16) -> Result<u8> {
    ask(&mut TcpStream::connect(("127.0.0.1", port)).await?).await
}

async fn ask_udp(socket: &UdpSocket) -> Result<u8> {
    let mut answer = [0u8; 8];
    for _ in 0..20 {
        socket.send(&[1]).await?;
        if let Ok(got) = timeout(Duration::from_millis(500), socket.recv(&mut answer)).await {
            got?;
            return Ok(answer[0]);
        }
    }
    anyhow::bail!("no UDP answer")
}

async fn control(path: &Path, request: Value) -> Result<Value> {
    let mut stream = UnixStream::connect(path).await?;
    stream.write_all(format!("{request}\n").as_bytes()).await?;
    let mut line = String::new();
    timeout(WAIT, BufReader::new(stream).read_line(&mut line)).await??;
    Ok(serde_json::from_str(&line)?)
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn map(kind: &str, port: u16, target: SocketAddr) -> Value {
    json!({"type": kind, "bind": format!("127.0.0.1:{port}"), "target": target.to_string()})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forwarded_ports_change_without_disconnecting_anyone() -> Result<()> {
    let (one, two) = (destination(1).await?, destination(2).await?);
    let directory = tempfile::tempdir()?;
    let socket = directory.path().join("control.sock");
    let key = eztunnel::tunnel_key::TunnelKey::generate()?.display();
    let (tunnel, a, b, c) = (free_port(), free_port(), free_port(), free_port());
    let server = config(directory.path(), "server.json", json!({
        "mode": "server", "tunnel_key": key,
        "listeners": [{"addr": format!("127.0.0.1:{tunnel}"), "maps": [map("tcp", a, one), map("udp", a, one)]}]
    }))?;
    let client = config(directory.path(), "client.json", json!({
        "mode": "client", "tunnel_key": key,
        "paths": [{"addr": format!("127.0.0.1:{tunnel}"), "retry_interval": 1, "dial_timeout": 2}],
        "allowed_targets": ["127.0.0.1:*"]
    }))?;
    // Only the server opens the control socket: it reads the variable when it starts.
    // SAFETY: this is the only test of this program, and nothing else reads the environment now.
    unsafe { std::env::set_var("EZTUNNEL_CONTROL", &socket) };
    let server = tokio::spawn(async move { engine::run(server).await });
    timeout(WAIT, async { while !socket.exists() { sleep(Duration::from_millis(20)).await } }).await?;
    unsafe { std::env::remove_var("EZTUNNEL_CONTROL") };
    let client = tokio::spawn(async move { engine::run(client).await });
    timeout(Duration::from_secs(20), async {
        while ask_new(a).await.ok() != Some(1) { sleep(Duration::from_millis(100)).await }
    }).await.context("the tunnel did not come up")?;

    // Someone is connected while everything below happens.
    let mut user = TcpStream::connect(("127.0.0.1", a)).await?;
    ensure!(ask(&mut user).await? == 1);
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    udp.connect(("127.0.0.1", a)).await?;
    ensure!(ask_udp(&udp).await? == 1);

    // A new port opens, and the old one gets another destination: for new connections only.
    let answer = control(&socket, json!({"cmd": "ports", "maps": [map("tcp", a, two), map("udp", a, two), map("tcp", b, one)]})).await?;
    assert_eq!(answer, json!({"ok": true, "opened": 1, "closed": 0, "changed": 2}));
    ensure!(ask_new(b).await? == 1, "the new port works");
    ensure!(ask_new(a).await? == 2, "new connections go to the new destination");
    ensure!(ask(&mut user).await? == 1, "the open connection stays where it was");
    let moved = async { loop { if ask_udp(&udp).await? == 2 { return anyhow::Ok(()) } } };
    timeout(WAIT, moved).await.context("UDP goes to the new destination")??;

    // A port in use: nothing of the change happens, not even the part that could.
    let taken = TcpListener::bind("127.0.0.1:0").await?;
    let busy = taken.local_addr()?.port();
    let answer = control(&socket, json!({"cmd": "ports", "maps": [map("tcp", c, one), map("tcp", busy, one)]})).await?;
    ensure!(answer["ok"] == false && answer["refused"] == true && answer["error"].as_str().unwrap().contains(&busy.to_string()), "{answer}");
    ensure!(ask_new(c).await.is_err(), "the free port of a refused change stays closed");
    ensure!(ask_new(a).await? == 2 && ask_new(b).await? == 1, "the ports from before are still open");
    // The same port twice is not a valid list.
    let answer = control(&socket, json!({"cmd": "ports", "maps": [map("tcp", c, one), map("tcp", c, two)]})).await?;
    ensure!(answer["refused"] == true, "{answer}");
    let answer = control(&socket, json!({"cmd": "ports", "maps": "all"})).await?;
    ensure!(answer["ok"] == false && answer["refused"].is_null(), "{answer}");

    // The port closes: nobody new, while the connected user goes on.
    let answer = control(&socket, json!({"cmd": "ports", "maps": [map("tcp", b, one)]})).await?;
    assert_eq!(answer, json!({"ok": true, "opened": 0, "closed": 2, "changed": 0}));
    ensure!(TcpStream::connect(("127.0.0.1", a)).await.is_err(), "closed means closed when the answer comes");
    ensure!(ask(&mut user).await? == 1, "a closed port lets its users finish");
    ensure!(ask_new(b).await? == 1);

    // And it can open again, with that user still there.
    let answer = control(&socket, json!({"cmd": "ports", "maps": [map("tcp", b, one), map("tcp", a, two)]})).await?;
    assert_eq!(answer, json!({"ok": true, "opened": 1, "closed": 0, "changed": 0}));
    ensure!(ask_new(a).await? == 2 && ask(&mut user).await? == 1);
    // Out and in again at once, many times: the port is free as soon as the answer says so.
    for round in 0..100 {
        let out = control(&socket, json!({"cmd": "ports", "maps": [map("tcp", b, one)]})).await?;
        ensure!(out["ok"] == true && TcpStream::connect(("127.0.0.1", a)).await.is_err(), "round {round}: {out}");
        let back = control(&socket, json!({"cmd": "ports", "maps": [map("tcp", b, one), map("tcp", a, two), map("udp", a, two)]})).await?;
        ensure!(back["ok"] == true, "round {round}: {back}");
    }
    ensure!(ask_new(a).await? == 2 && ask(&mut user).await? == 1);
    // All of it in one run of the tunnel.
    ensure!(!server.is_finished() && !client.is_finished());
    server.abort();
    client.abort();
    Ok(())
}
