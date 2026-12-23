//! The HTTP/2 carriers. `grpc`: one tunnel connection is one gRPC call that streams both ways, so
//! a CDN or proxy that forwards gRPC carries it. `http2`: one HTTP/2 request whose bodies stream
//! both ways, without gRPC's framing.
//!
//! The dialing side opens an HTTP/2 connection for each tunnel connection. The listening side takes
//! any number of calls on one connection, because a CDN puts several on the one it keeps to the
//! origin. Everything else that arrives gets the page of an ordinary web server.
use crate::{
    carrier::{BoxIo, ManagedIo},
    config::{ClientPath, Listener, Transport},
    limits::{AcceptBackoff, PendingLimiter},
    stealth::{decoy_response, http_date},
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use bytes::{BufMut, Bytes, BytesMut};
use h2::{RecvStream, SendStream};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use std::{
    future::poll_fn,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    net::{TcpListener, TcpStream},
    sync::{Notify, mpsc},
    task::{JoinHandle, JoinSet},
    time::{Instant, timeout},
};

/// What a peer may send before the tunnel has read it: little until the handshake is through, then
/// enough for a fast long link.
const FIRST_WINDOW: u32 = 256 * 1024;
const FULL_WINDOW: u32 = 32 * 1024 * 1024;
const SEND_BUFFER: usize = 64 * 1024;
/// Tunnel bytes per DATA frame or gRPC message.
const CHUNK: usize = 16 * 1024;
/// A gRPC message larger than this is not one of ours (a proxy may join messages, not merge them).
const MAX_MESSAGE: usize = 1024 * 1024;
/// Calls at once on one connection, as common web servers allow.
const MAX_CALLS: u32 = 128;
/// A connection without a call is closed after this long.
const IDLE: Duration = Duration::from_secs(20);
const CONNECTIONS: usize = 4096;
const CONNECTIONS_PER_IP: usize = 1024;

fn grpc(transport: Transport) -> bool {
    transport == Transport::Grpc
}

/// The request path. gRPC's has two parts, `/service/method`: one is added to a shorter path.
fn request_path(transport: Transport, path: &str) -> String {
    if grpc(transport) && path.split('/').filter(|part| !part.is_empty()).count() < 2 {
        format!("{}/Stream", path.trim_end_matches('/'))
    } else {
        path.to_string()
    }
}

/// The name the request is for: the one shown in TLS, or the address.
fn authority(path: &ClientPath) -> String {
    let Some(name) = &path.server_name else { return path.addr.clone() };
    match path.addr.rsplit_once(':') {
        Some((_, port)) if port != "443" => format!("{name}:{port}"),
        _ => name.clone(),
    }
}

// ---- message framing ------------------------------------------------------------------------

/// One gRPC message: flag, length, and a protobuf message whose field 1 holds the bytes.
fn frame_message(payload: &[u8]) -> Bytes {
    let mut varint = [0u8; 5];
    let (mut rest, mut digits) = (payload.len(), 0);
    loop {
        varint[digits] = (rest & 0x7f) as u8 | if rest > 0x7f { 0x80 } else { 0 };
        digits += 1;
        rest >>= 7;
        if rest == 0 { break; }
    }
    let message = 1 + digits + payload.len();
    let mut out = BytesMut::with_capacity(5 + message);
    out.put_u8(0);
    out.put_u32(message as u32);
    out.put_u8(0x0a);
    out.put_slice(&varint[..digits]);
    out.put_slice(payload);
    out.freeze()
}

/// Takes the payloads out of a stream of messages, however the proxies on the way cut it.
#[derive(Default)]
struct Unframer {
    head: Vec<u8>,
    payload_left: usize,
}

impl Unframer {
    /// The next piece of payload in `data`, or `None` when more has to arrive.
    fn next(&mut self, data: &mut Bytes) -> Result<Option<Bytes>> {
        loop {
            if data.is_empty() { return Ok(None); }
            if self.payload_left > 0 {
                let piece = data.split_to(self.payload_left.min(data.len()));
                self.payload_left -= piece.len();
                return Ok(Some(piece));
            }
            self.head.push(data.split_to(1)[0]);
            let head = &self.head;
            if head.len() < 5 { continue; }
            ensure!(head[0] == 0, "a compressed gRPC message");
            let message = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
            ensure!(message <= MAX_MESSAGE, "a gRPC message of {message} bytes");
            // An empty message holds nothing.
            if message == 0 { self.head.clear(); continue; }
            if head.len() < 7 { ensure!(message >= 2, "not one of our gRPC messages"); }
            if head.len() == 6 { ensure!(head[5] == 0x0a, "not one of our gRPC messages"); }
            if head.len() < 7 || head[head.len() - 1] & 0x80 != 0 {
                ensure!(head.len() < 11, "a wrong length in a gRPC message");
                continue;
            }
            let digits = &head[6..];
            let length = digits.iter().enumerate().fold(0usize, |sum, (i, byte)| sum | usize::from(byte & 0x7f) << (7 * i));
            ensure!(length + 1 + digits.len() == message, "a wrong length in a gRPC message");
            self.payload_left = length;
            self.head.clear();
        }
    }

    /// Whether the stream may end here.
    fn at_boundary(&self) -> bool {
        self.head.is_empty() && self.payload_left == 0
    }
}

// ---- both directions of one call ------------------------------------------------------------

async fn send_all(stream: &mut SendStream<Bytes>, mut data: Bytes) -> Result<()> {
    while !data.is_empty() {
        stream.reserve_capacity(data.len());
        let room = poll_fn(|cx| stream.poll_capacity(cx)).await.context("the call was closed")??;
        if room > 0 {
            stream.send_data(data.split_to(room.min(data.len())), false)?;
        }
    }
    Ok(())
}

/// Tunnel to network, until the tunnel closes its side.
async fn upload(mut input: tokio::io::ReadHalf<DuplexStream>, mut stream: SendStream<Bytes>, framed: bool, trailers: bool) -> Result<()> {
    let mut buffer = vec![0; CHUNK];
    loop {
        let count = input.read(&mut buffer).await?;
        if count == 0 { break; }
        let data = if framed { frame_message(&buffer[..count]) } else { Bytes::copy_from_slice(&buffer[..count]) };
        send_all(&mut stream, data).await?;
    }
    if trailers {
        let mut end = HeaderMap::new();
        end.insert("grpc-status", HeaderValue::from_static("0"));
        stream.send_trailers(end)?;
    } else {
        stream.send_data(Bytes::new(), true)?;
    }
    Ok(())
}

/// Network to tunnel. `grow` is told once the tunnel reads more than a handshake.
async fn download(mut stream: RecvStream, mut output: tokio::io::WriteHalf<DuplexStream>, framed: bool, grow: &Notify) -> Result<()> {
    let mut unframer = Unframer::default();
    let (mut seen, mut grown) = (0usize, false);
    while let Some(data) = stream.data().await {
        let mut data = data?;
        let size = data.len();
        if framed {
            while let Some(piece) = unframer.next(&mut data)? { output.write_all(&piece).await?; }
        } else {
            output.write_all(&data).await?;
        }
        // Only now may the peer send as much again: what the tunnel does not read stays with it.
        stream.flow_control().release_capacity(size)?;
        seen += size;
        if !grown && seen > FIRST_WINDOW as usize {
            grown = true;
            grow.notify_one();
        }
    }
    ensure!(unframer.at_boundary(), "the call ended inside a message");
    if let Some(end) = stream.trailers().await?
        && let Some(status) = end.get("grpc-status").filter(|status| *status != "0")
    {
        bail!("the call ended with gRPC status {}", status.to_str().unwrap_or("?"));
    }
    output.shutdown().await?;
    Ok(())
}

// ---- dialing side ---------------------------------------------------------------------------

pub(crate) async fn connect(path: &ClientPath) -> Result<BoxIo> {
    let framed = grpc(path.transport);
    let stream = crate::carrier::connect_http(path).await?;
    let mut builder = h2::client::Builder::new();
    builder
        .enable_push(false)
        .header_table_size(65_536)
        .max_header_list_size(262_144)
        .initial_window_size(FIRST_WINDOW)
        .initial_connection_window_size(FIRST_WINDOW)
        .max_send_buffer_size(SEND_BUFFER);
    let (requests, mut connection) = builder.handshake::<_, Bytes>(stream).await.context("start HTTP/2")?;
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(format!("https://{}{}", authority(path), request_path(path.transport, &path.http_path)));
    request = if framed {
        request
            .header(header::CONTENT_TYPE, "application/grpc")
            .header(header::TE, "trailers")
            .header(header::USER_AGENT, "grpc-go/1.71.0")
    } else {
        request.header(header::CONTENT_TYPE, "application/octet-stream")
    };
    let request = request.body(()).context("build the HTTP/2 request")?;
    let open = async {
        let mut requests = requests.ready().await?;
        let (response, up) = requests.send_request(request, false)?;
        let response = response.await?;
        accepted(&response, framed)?;
        anyhow::Ok((up, response.into_body(), requests))
    };
    let (up, down, requests) = tokio::select! {
        opened = open => opened.context("open the HTTP/2 call")?,
        ended = &mut connection => {
            ended.context("HTTP/2 connection")?;
            bail!("the other server closed the HTTP/2 connection");
        }
    };
    let (io, bridge) = tokio::io::duplex(65_536);
    let task = tokio::spawn(async move {
        let (input, output) = tokio::io::split(bridge);
        let grow = Notify::new();
        let call = async {
            let result = tokio::try_join!(upload(input, up, framed, false), download(down, output, framed, &grow));
            drop(requests);
            result
        };
        tokio::pin!(call);
        let mut finished = false;
        let result = loop {
            tokio::select! {
                result = &mut call, if !finished => match result {
                    // The connection ends by itself once everything is sent.
                    Ok(_) => finished = true,
                    Err(error) => break Err(error),
                },
                ended = &mut connection => break ended.map_err(Into::into),
                _ = grow.notified() => {
                    connection.set_target_window_size(FULL_WINDOW);
                    let _ = connection.set_initial_window_size(FULL_WINDOW);
                }
                _ = tokio::time::sleep(Duration::from_secs(2)), if finished => break Ok(()),
            }
        };
        if let Err(error) = result {
            tracing::debug!(%error, "HTTP/2 carrier ended");
        }
    });
    Ok(Box::new(ManagedIo { io, task }))
}

/// Whether the answer is our server's, with a reason that helps when it is a proxy's.
fn accepted(response: &Response<RecvStream>, framed: bool) -> Result<()> {
    let status = response.status();
    ensure!(status == StatusCode::OK, "the other server (or a proxy on the way) answered HTTP {}", status.as_u16());
    if framed {
        if let Some(code) = response.headers().get("grpc-status").and_then(|v| v.to_str().ok()).filter(|code| *code != "0") {
            bail!("a proxy on the way answered with gRPC status {code}");
        }
        let kind = response.headers().get(header::CONTENT_TYPE).map_or(&b""[..], |v| v.as_bytes());
        ensure!(kind.starts_with(b"application/grpc"), "the answer is not a gRPC one (does the proxy or CDN have gRPC switched on?)");
    }
    Ok(())
}

// ---- listening side -------------------------------------------------------------------------

pub struct Acceptor {
    incoming: mpsc::Receiver<(BoxIo, IpAddr)>,
    address: SocketAddr,
    task: JoinHandle<()>,
}

impl Drop for Acceptor {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Acceptor {
    pub async fn bind(listener: &Listener) -> Result<Self> {
        let socket = TcpListener::bind(&listener.addr).await.context("bind TCP listener")?;
        let address = socket.local_addr()?;
        let (calls, incoming) = mpsc::channel(256);
        let listener = Arc::new(listener.clone());
        let task = tokio::spawn(async move {
            let slots = PendingLimiter::new(CONNECTIONS, CONNECTIONS_PER_IP);
            let mut backoff = AcceptBackoff::new();
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = socket.accept() => {
                        let (tcp, peer) = match accepted {
                            Ok(accepted) => { backoff.succeeded(); accepted }
                            Err(error) => {
                                if backoff.failed("HTTP/2 accept", error).await.is_err() { break; }
                                continue;
                            }
                        };
                        let Some(slot) = slots.try_enter(Some(peer.ip())) else { continue };
                        let (listener, calls) = (listener.clone(), calls.clone());
                        connections.spawn(async move {
                            let _slot = slot;
                            if let Err(error) = serve(tcp, peer.ip(), &listener, calls).await {
                                tracing::debug!(%error, "HTTP/2 connection ended");
                            }
                        });
                    }
                    _ = connections.join_next(), if !connections.is_empty() => {}
                }
            }
        });
        Ok(Self { incoming, address, task })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }

    /// The next call, with the address its connection came from.
    pub async fn accept(&mut self) -> Result<(BoxIo, IpAddr)> {
        self.incoming.recv().await.context("HTTP/2 listener stopped")
    }
}

/// Counts the calls of a connection; the last one to end wakes it.
struct CallGuard(Arc<(AtomicUsize, Notify)>);

impl CallGuard {
    fn new(calls: &Arc<(AtomicUsize, Notify)>) -> Self {
        calls.0.fetch_add(1, Ordering::AcqRel);
        Self(calls.clone())
    }
}

impl Drop for CallGuard {
    fn drop(&mut self) {
        if self.0.0.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.1.notify_one();
        }
    }
}

async fn serve(tcp: TcpStream, ip: IpAddr, listener: &Listener, calls: mpsc::Sender<(BoxIo, IpAddr)>) -> Result<()> {
    let opening = async {
        let Some(stream) = crate::carrier::accept_http2(tcp, listener).await? else { return Ok(None) };
        let mut builder = h2::server::Builder::new();
        builder
            .max_concurrent_streams(MAX_CALLS)
            .max_header_list_size(16_384)
            .initial_window_size(FIRST_WINDOW)
            .initial_connection_window_size(FIRST_WINDOW)
            .max_send_buffer_size(SEND_BUFFER);
        builder.handshake::<_, Bytes>(stream).await.map(Some).map_err(anyhow::Error::from)
    };
    let Some(mut connection) = timeout(IDLE, opening).await.context("no HTTP/2 handshake in time")?? else { return Ok(()) };
    let wanted = request_path(listener.transport, &listener.http_path);
    let framed = grpc(listener.transport);
    let active = Arc::new((AtomicUsize::new(0), Notify::new()));
    let grow = Arc::new(Notify::new());
    let mut idle_since = Instant::now();
    loop {
        let idle = active.0.load(Ordering::Acquire) == 0;
        tokio::select! {
            request = connection.accept() => {
                let Some(request) = request else { return Ok(()) };
                let (request, mut respond) = request?;
                let ours = request.method() == Method::POST
                    && request.uri().path() == wanted
                    && (!framed || request.headers().get(header::CONTENT_TYPE).is_some_and(|v| v.as_bytes().starts_with(b"application/grpc")));
                if !ours {
                    decoy(&mut respond, listener.wire.stealth.decoy_status)?;
                    continue;
                }
                // Reserve the place first, so nobody is told yes and then dropped.
                let Ok(place) = calls.try_reserve() else {
                    decoy(&mut respond, 503)?;
                    continue;
                };
                let response = Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, if framed { "application/grpc" } else { "application/octet-stream" })
                    .header(header::CACHE_CONTROL, "no-store")
                    .body(())?;
                let up = respond.send_response(response, false)?;
                let down = request.into_body();
                let (io, bridge) = tokio::io::duplex(65_536);
                let (guard, grow) = (CallGuard::new(&active), grow.clone());
                let task = tokio::spawn(async move {
                    let _guard = guard;
                    let (input, output) = tokio::io::split(bridge);
                    if let Err(error) = tokio::try_join!(upload(input, up, framed, framed), download(down, output, framed, &grow)) {
                        tracing::debug!(%error, "HTTP/2 call ended");
                    }
                });
                place.send((Box::new(ManagedIo { io, task }), ip));
            }
            _ = grow.notified() => {
                connection.set_target_window_size(FULL_WINDOW);
                let _ = connection.set_initial_window_size(FULL_WINDOW);
            }
            _ = active.1.notified() => idle_since = Instant::now(),
            _ = tokio::time::sleep_until(idle_since + IDLE), if idle => {
                connection.graceful_shutdown();
                return timeout(Duration::from_secs(2), poll_fn(|cx| connection.poll_closed(cx))).await.map_or(Ok(()), |r| r.map_err(Into::into));
            }
        }
    }
}

/// The page a request that is not ours gets, over HTTP/2.
fn decoy(respond: &mut h2::server::SendResponse<Bytes>, status: u16) -> Result<()> {
    let page = decoy_response(status);
    let body = page.windows(4).position(|w| w == b"\r\n\r\n").map_or(&[][..], |at| &page[at + 4..]).to_vec();
    let response = Response::builder()
        .status(status)
        .header(header::SERVER, "nginx")
        .header(header::DATE, http_date(std::time::SystemTime::now()))
        .header(header::CONTENT_TYPE, "text/html")
        .header(header::CONTENT_LENGTH, body.len())
        .body(())
        .map_err(|error| anyhow!("build the page: {error}"))?;
    respond.send_response(response, false)?.send_data(Bytes::from(body), true)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_survive_any_cut_on_the_way() {
        let payloads: Vec<Vec<u8>> = [0usize, 1, 127, 128, 300, 16_384, 70_000].iter().map(|n| (0..*n).map(|i| (i * 7) as u8).collect()).collect();
        let wire: Vec<u8> = payloads.iter().flat_map(|p| frame_message(p).to_vec()).collect();
        let expected = payloads.concat();
        for cut in [1, 2, 3, 5, 6, 7, 11, 1000, 16_389, wire.len()] {
            let (mut unframer, mut got) = (Unframer::default(), Vec::new());
            for piece in wire.chunks(cut) {
                let mut data = Bytes::copy_from_slice(piece);
                while let Some(part) = unframer.next(&mut data).unwrap() { got.extend_from_slice(&part); }
                assert!(data.is_empty());
            }
            assert!(got == expected, "cut every {cut} bytes");
            assert!(unframer.at_boundary());
        }
    }

    #[test]
    fn a_message_is_what_grpc_tools_expect() {
        // Flag 0, length 5, field 1 (bytes) of length 3.
        assert_eq!(&frame_message(b"abc")[..], b"\x00\x00\x00\x00\x05\x0a\x03abc");
    }

    #[test]
    fn foreign_and_oversized_messages_are_refused() {
        for bad in [&b"\x01\x00\x00\x00\x05\x0a\x03abc"[..], b"\x00\x7f\x00\x00\x00", b"\x00\x00\x00\x00\x05\x12\x03abc",
            b"\x00\x00\x00\x00\x01\x0a", b"\x00\x00\x00\x00\x05\x0a\x04abc", b"\x00\x00\x0f\x00\x05\x0a\xff\xff\xff\xff\xff\xff"] {
            let mut data = Bytes::copy_from_slice(bad);
            let mut unframer = Unframer::default();
            let refused = loop {
                match unframer.next(&mut data) {
                    Err(_) => break true,
                    Ok(None) => break false,
                    Ok(Some(_)) => {}
                }
            };
            assert!(refused, "{bad:?}");
        }
    }

    #[test]
    fn a_grpc_path_has_a_service_and_a_method() {
        assert_eq!(request_path(Transport::Grpc, "/tunnel"), "/tunnel/Stream");
        assert_eq!(request_path(Transport::Grpc, "/"), "/Stream");
        assert_eq!(request_path(Transport::Grpc, "/shop.Orders/Watch"), "/shop.Orders/Watch");
        assert_eq!(request_path(Transport::Http2, "/tunnel"), "/tunnel");
    }
}
