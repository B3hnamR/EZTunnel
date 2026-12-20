//! The HTTP/2 listener seen from outside: by a proxy that puts several calls on one connection, and
//! by somebody who is not ours.
use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use eztunnel::{config::Listener, h2_carrier::Acceptor, stealth::WireOptions};
use http::{Method, Request, Response};
use rustls::pki_types::pem::PemObject;
use serde_json::json;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::client::TlsStream;

struct Origin {
    acceptor: Acceptor,
    roots: rustls::RootCertStore,
    _directory: tempfile::TempDir,
}

async fn origin(transport: &str) -> Result<Origin> {
    let directory = tempfile::tempdir()?;
    let (cert, key) = eztunnel::config::generate_certificate(&directory.path().join("tls"), vec!["localhost".into()])?;
    let mut roots = rustls::RootCertStore::empty();
    for certificate in rustls::pki_types::CertificateDer::pem_file_iter(&cert)? {
        roots.add(certificate?)?;
    }
    let mut listener: Listener = serde_json::from_value(
        json!({"addr": "127.0.0.1:0", "transport": transport, "http_path": "/shop", "cert_file": cert, "key_file": key, "maps": []}),
    )?;
    listener.wire = WireOptions { version: 2, ..WireOptions::default() };
    Ok(Origin { acceptor: Acceptor::bind(&listener).await?, roots, _directory: directory })
}

async fn tls(to: SocketAddr, roots: &rustls::RootCertStore, alpn: &[&str]) -> Result<TlsStream<TcpStream>> {
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    let name = rustls::pki_types::ServerName::try_from("localhost")?;
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config)).connect(name, TcpStream::connect(to).await?).await?)
}

async fn http2(origin: &Origin) -> Result<h2::client::SendRequest<Bytes>> {
    let stream = tls(origin.acceptor.local_addr(), &origin.roots, &["h2"]).await?;
    let (requests, connection) = h2::client::handshake(stream).await?;
    tokio::spawn(connection);
    Ok(requests)
}

fn request(method: Method, path: &str, kind: &str) -> Request<()> {
    Request::builder().method(method).uri(format!("https://localhost{path}")).header("content-type", kind).body(()).unwrap()
}

/// A gRPC message as the carrier writes it, for payloads under 128 bytes.
fn message(payload: &[u8]) -> Bytes {
    let mut out = vec![0, 0, 0, 0, payload.len() as u8 + 2, 0x0a, payload.len() as u8];
    out.extend_from_slice(payload);
    out.into()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn calls_that_share_a_connection_are_separate_tunnel_connections() -> Result<()> {
    let mut origin = origin("grpc").await?;
    let requests = http2(&origin).await?;
    let mut calls = Vec::new();
    for i in 0..5u8 {
        let mut ready = requests.clone().ready().await?;
        let (response, mut up) = ready.send_request(request(Method::POST, "/shop/Stream", "application/grpc+proto"), false)?;
        let (mut io, ip) = timeout(Duration::from_secs(5), origin.acceptor.accept()).await??;
        ensure!(ip.is_loopback());
        let response = response.await?;
        ensure!(response.status() == 200 && response.headers()["content-type"] == "application/grpc");
        // Cut in the middle, as a proxy may.
        let mut hello = message(&[i; 100]);
        up.send_data(hello.split_to(6), false)?;
        up.send_data(hello, false)?;
        let mut got = [0u8; 100];
        timeout(Duration::from_secs(5), io.read_exact(&mut got)).await??;
        ensure!(got == [i; 100]);
        calls.push((io, up, response.into_body()));
    }
    // Every call answers on its own, also after another one has ended.
    let (gone, _, mut ended) = calls.remove(2);
    drop(gone);
    ensure!(timeout(Duration::from_secs(5), ended.data()).await?.is_none_or(|data| data.is_err()), "a dropped tunnel connection ends its call");
    for (i, (io, _, down)) in calls.iter_mut().enumerate() {
        io.write_all(&[i as u8 + 50; 9]).await?;
        let data = timeout(Duration::from_secs(5), down.data()).await?.context("no data")??;
        ensure!(data == message(&[i as u8 + 50; 9]), "{data:?}");
    }
    // The end of a call has the trailer every gRPC client waits for.
    let (mut io, mut up, mut down) = calls.remove(0);
    io.shutdown().await?;
    up.send_data(Bytes::new(), true)?;
    ensure!(timeout(Duration::from_secs(5), down.data()).await?.is_none());
    ensure!(down.trailers().await?.context("no trailers")?["grpc-status"] == "0");
    Ok(())
}

async fn page(response: Response<h2::RecvStream>) -> Result<(u16, String, String)> {
    let status = response.status().as_u16();
    let server = response.headers().get("server").map(|v| v.to_str().unwrap().to_string()).unwrap_or_default();
    let mut body = response.into_body();
    let mut text = Vec::new();
    while let Some(data) = timeout(Duration::from_secs(5), body.data()).await? {
        text.extend_from_slice(&data?);
    }
    Ok((status, server, String::from_utf8(text)?))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stranger_sees_an_ordinary_web_server() -> Result<()> {
    for transport in ["grpc", "http2"] {
        let mut origin = origin(transport).await?;
        let requests = http2(&origin).await?;
        for (method, path, kind) in [
            (Method::GET, "/", "text/html"),
            (Method::GET, "/shop/Stream", "application/grpc"),
            (Method::POST, "/shop/Other", "application/grpc"),
            (Method::POST, "/grpc.health.v1.Health/Check", "application/grpc"),
        ] {
            let mut ready = requests.clone().ready().await?;
            let (response, _) = ready.send_request(request(method.clone(), path, kind), true)?;
            let (status, server, body) = page(timeout(Duration::from_secs(5), response).await??).await?;
            ensure!((status, server.as_str()) == (404, "nginx") && body.contains("<center>nginx</center>"), "{transport} {method} {path}: {status} {server} {body}");
        }
        // HTTP/1.1, by choice or because the client names no protocol.
        for alpn in [&["http/1.1"][..], &[]] {
            let mut stream = tls(origin.acceptor.local_addr(), &origin.roots, alpn).await?;
            stream.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await?;
            let mut answer = Vec::new();
            let _ = timeout(Duration::from_secs(5), stream.read_to_end(&mut answer)).await?;
            let answer = String::from_utf8_lossy(&answer);
            ensure!(answer.starts_with("HTTP/1.1 404 Not Found\r\nServer: nginx"), "{transport}: {answer}");
        }
        // Plain HTTP to the TLS port, and noise.
        let mut plain = TcpStream::connect(origin.acceptor.local_addr()).await?;
        plain.write_all(b"GET / HTTP/1.1\r\n\r\n").await?;
        let mut answer = String::new();
        timeout(Duration::from_secs(5), plain.read_to_string(&mut answer)).await??;
        ensure!(answer.contains("The plain HTTP request was sent to HTTPS port"), "{answer}");
        ensure!(timeout(Duration::from_millis(200), origin.acceptor.accept()).await.is_err(), "none of this is a tunnel connection");
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_cannot_make_the_listener_keep_what_the_tunnel_does_not_read() -> Result<()> {
    let mut origin = origin("http2").await?;
    let mut requests = http2(&origin).await?.ready().await?;
    let (response, mut up) = requests.send_request(request(Method::POST, "/shop", "application/octet-stream"), false)?;
    let (io, _) = timeout(Duration::from_secs(5), origin.acceptor.accept()).await??;
    let _response = response.await?;
    // Nobody reads `io`: the peer is stopped after the first window and the bridge's buffer.
    let mut sent = 0usize;
    let flood = async {
        loop {
            up.reserve_capacity(16_384);
            let room = std::future::poll_fn(|cx| up.poll_capacity(cx)).await.context("closed")??.min(16_384);
            up.send_data(Bytes::from(vec![0; room]), false)?;
            sent += room;
        }
        #[allow(unreachable_code)]
        anyhow::Ok(())
    };
    ensure!(timeout(Duration::from_secs(2), flood).await.is_err(), "the flood should be stopped, not refused");
    ensure!(sent > 200_000 && sent <= 256 * 1024 + 3 * 65_536, "{sent} bytes were taken in");
    drop(io);
    Ok(())
}
