//! Speed limits through a real tunnel: a forwarded port's own cap, and the tunnel's cap on a port
//! without one.
use anyhow::{Context, Result, ensure};
use eztunnel::{config::Config, engine};
use serde_json::json;
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{Instant, sleep, timeout},
};

fn config(directory: &tempfile::TempDir, name: &str, value: serde_json::Value) -> Result<Config> {
    let path = directory.path().join(name);
    std::fs::write(&path, serde_json::to_vec(&value)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    Config::load(&path)
}

/// A destination: after "D" it sends `size` bytes and closes; after "U" it reads to the end and
/// answers with how many bytes came.
async fn destination(size: usize) -> Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut command = [0u8; 1];
                socket.read_exact(&mut command).await?;
                if command[0] == b'D' {
                    socket.write_all(&vec![7u8; size]).await?;
                    socket.shutdown().await?;
                } else {
                    let mut all = Vec::new();
                    socket.read_to_end(&mut all).await?;
                    socket.write_all(&(all.len() as u64).to_be_bytes()).await?;
                }
                anyhow::Ok(())
            });
        }
    });
    Ok(address)
}

async fn download(port: SocketAddr, size: usize) -> Result<Duration> {
    let mut stream = TcpStream::connect(port).await?;
    stream.write_all(b"D").await?;
    let started = Instant::now();
    let mut all = Vec::new();
    timeout(Duration::from_secs(30), stream.read_to_end(&mut all)).await??;
    ensure!(all.len() == size, "got {} of {size} bytes", all.len());
    Ok(started.elapsed())
}

async fn upload(port: SocketAddr, size: usize) -> Result<Duration> {
    let mut stream = TcpStream::connect(port).await?;
    stream.write_all(b"U").await?;
    let started = Instant::now();
    for piece in vec![3u8; size].chunks(64 * 1024) {
        stream.write_all(piece).await?;
    }
    stream.shutdown().await?;
    let mut count = [0u8; 8];
    timeout(Duration::from_secs(30), stream.read_exact(&mut count)).await??;
    ensure!(u64::from_be_bytes(count) as usize == size, "the destination got {} bytes", u64::from_be_bytes(count));
    Ok(started.elapsed())
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ports_and_the_tunnel_keep_to_their_speed_limits() -> Result<()> {
    const SIZE: usize = 2_000_000;
    let target = destination(SIZE).await?;
    let directory = tempfile::tempdir()?;
    let key = eztunnel::tunnel_key::TunnelKey::generate()?.display();
    let (tunnel, capped, open) = (free_port(), free_port(), free_port());
    let server = config(&directory, "server.json", json!({
        "mode": "server", "tunnel_key": key,
        // The tunnel: 16 Mbit/s down (2 MB/s). The capped port: 8 Mbit/s (1 MB/s) both ways.
        "speed_limit": {"download_mbps": 16.0},
        "listeners": [{"addr": format!("127.0.0.1:{tunnel}"), "maps": [
            {"type": "tcp", "bind": format!("127.0.0.1:{capped}"), "target": target.to_string(),
             "speed_limit": {"download_mbps": 8.0, "upload_mbps": 8.0}},
            {"type": "tcp", "bind": format!("127.0.0.1:{open}"), "target": target.to_string()}
        ]}]
    }))?;
    let client = config(&directory, "client.json", json!({
        "mode": "client", "tunnel_key": key,
        "paths": [{"addr": format!("127.0.0.1:{tunnel}"), "retry_interval": 1, "dial_timeout": 2}],
        "allowed_targets": [target.to_string()]
    }))?;
    let server = tokio::spawn(async move { engine::run(server).await });
    let client = tokio::spawn(async move { engine::run(client).await });
    // Wait until the tunnel carries data.
    timeout(Duration::from_secs(20), async {
        loop {
            if let Ok(Ok(_)) = timeout(Duration::from_secs(10), download(SocketAddr::from(([127, 0, 0, 1], open)), SIZE)).await {
                break;
            }
            sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .context("the tunnel did not come up")?;
    sleep(Duration::from_millis(500)).await;

    // 2 MB at 1 MB/s, less the quarter second saved up: about 1.75 s.
    let took = download(SocketAddr::from(([127, 0, 0, 1], capped)), SIZE).await?;
    ensure!((1.5..6.0).contains(&took.as_secs_f64()), "capped download took {took:?}");
    let took = upload(SocketAddr::from(([127, 0, 0, 1], capped)), SIZE).await?;
    ensure!((1.5..6.0).contains(&took.as_secs_f64()), "capped upload took {took:?}");
    // No cap of its own: the tunnel's 2 MB/s, less its saved half megabyte: about 0.75 s.
    sleep(Duration::from_millis(500)).await;
    let took = download(SocketAddr::from(([127, 0, 0, 1], open)), SIZE).await?;
    ensure!((0.6..4.0).contains(&took.as_secs_f64()), "tunnel-capped download took {took:?}");
    // The tunnel has no upload cap.
    let took = upload(SocketAddr::from(([127, 0, 0, 1], open)), SIZE).await?;
    ensure!(took.as_secs_f64() < 1.0, "uncapped upload took {took:?}");
    server.abort();
    client.abort();
    Ok(())
}

#[test]
fn speed_limits_are_checked() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let key = eztunnel::tunnel_key::TunnelKey::generate()?.display();
    let bad = config(&directory, "bad.json", json!({
        "mode": "server", "tunnel_key": key, "speed_limit": {"download_mbps": -2.0},
        "listeners": [{"addr": "127.0.0.1:1"}]
    }));
    ensure!(bad.is_err(), "a negative cap is refused");
    let bad = config(&directory, "bad2.json", json!({
        "mode": "server", "tunnel_key": key,
        "listeners": [{"addr": "127.0.0.1:1", "maps": [
            {"type": "tcp", "bind": "127.0.0.1:2", "target": "127.0.0.1:3", "speed_limit": {"upload_mbps": 0.01}}
        ]}]
    }));
    ensure!(bad.is_err(), "a port cap under 0.1 Mbit/s is refused");
    Ok(())
}
