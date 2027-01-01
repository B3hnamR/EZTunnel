//! Alternate authenticated control paths. A port has one specific carrier per
//! socket type. No tunnel engine, public maps or system network changes.
use crate::{
    carrier::{self, BoxIo},
    config::{Listener, Transport},
    tunnel_key::TunnelKey,
};
use anyhow::Result;
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{net::TcpListener, sync::mpsc, task::JoinSet};

/// Keep the fast path cheap while ensuring a silent socket cannot serialize
/// discovery. Dropping this stream cancels all unfinished attempts.
pub(crate) const PROBES: usize = 2;
pub(crate) const ATTEMPT: Duration = Duration::from_secs(8);
pub(crate) fn attempts<R: Copy, T, F: FnMut(R) -> Fut, Fut: std::future::Future<Output = T>>(
    routes: Vec<R>, mut dial: F,
) -> impl futures_util::Stream<Item = (R, T)> {
    use futures_util::{stream, StreamExt};
    let start = tokio::time::Instant::now();
    stream::iter(routes.into_iter().enumerate()).map(move |(index, route)| {
        let attempt = dial(route);
        async move {
            if index != 0 {
                tokio::time::sleep_until(start + Duration::from_millis(100 * index as u64)).await;
            }
            (route, attempt.await)
        }
    }).buffer_unordered(5)
}

pub(crate) const ROUTES: [Transport; 12] = [
    Transport::Wss,
    Transport::Kcp,
    Transport::Https,
    Transport::Xhttps,
    Transport::Grpc,
    Transport::Http2,
    Transport::FecUdp,
    Transport::Parallax,
    Transport::Ws,
    Transport::Http,
    Transport::Xhttp,
    Transport::Tcp,
];

pub(crate) fn port(base: u16, route: Transport) -> u16 {
    // Stay outside privileged ports. Spacing keeps adjacent dashboard ports distinct.
    let index = ROUTES
        .iter()
        .position(|&r| r == route)
        .expect("control carrier");
    let candidate = 20000 + ((base as usize + 997 * (index + 1)) % 12000) as u16;
    if candidate == base {
        candidate + 1
    } else {
        candidate
    }
}

fn settings(addr: String, route: Transport, key: Option<&TunnelKey>) -> Result<Listener> {
    let mut l: Listener =
        serde_json::from_value(serde_json::json!({"addr":addr,"transport":route}))?;
    if let Some(key) = key {
        if route.uses_tls() {
            l.tls_auto = true;
            l.auto_tls = Some(key.tls(None)?);
        }
        l.xhttp.access_token = Some(key.xhttp_token());
        l.parallax_key = Some(crate::parallax_carrier::Key::new(key.parallax_key()));
    } else {
        use Transport::*;
        anyhow::ensure!(
            matches!(route, Tcp | Ws | Http | Kcp | FecUdp),
            "carrier settings required"
        );
    }
    l.fec.knock = false;
    l.fec.max_peers = 32;
    l.fec.max_peers_per_ip = 4;
    l.kcp.send_window = 128;
    l.kcp.recv_window = 128;
    l.kcp.max_sessions = 32;
    l.kcp.max_sessions_per_ip = 4;
    l.kcp.socket_buf_bytes = 1024 * 1024;
    Ok(l)
}

pub(crate) async fn connect(
    host: &str,
    base: u16,
    route: Transport,
    key: Option<&TunnelKey>,
) -> Result<BoxIo> {
    let port = port(base, route);
    let addr = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let path = settings(addr, route, key)?.dial_path(6);
    carrier::client_carrier(&path).await
}

pub(crate) type Incoming = (BoxIo, Option<IpAddr>, Transport);
pub(crate) struct Listeners {
    _tasks: JoinSet<()>,
    handles: Vec<(Transport, tokio::task::AbortHandle)>,
    incoming: mpsc::Receiver<Incoming>,
}

impl Listeners {
    pub(crate) fn start(
        address: SocketAddr,
        key: TunnelKey,
        routes: &[Transport],
        delay: Duration,
    ) -> Self {
        let (tx, incoming) = mpsc::channel(16);
        let mut tasks = JoinSet::new();
        let mut handles = Vec::new();
        for &route in routes {
            let tx = tx.clone();
            let addr = SocketAddr::new(address.ip(), port(address.port(), route));
            let Ok(listener) = settings(addr.to_string(), route, Some(&key)) else {
                continue;
            };
            let handle = tasks.spawn(async move {
                tokio::time::sleep(delay).await;
                if let Err(error) = listen(listener, tx).await {
                    tracing::debug!(%addr,?route,%error,"control carrier unavailable");
                }
            });
            handles.push((route, handle));
        }
        Self {
            _tasks: tasks,
            handles,
            incoming,
        }
    }
    // Borrow the owner so a spawned accept loop also captures the listener tasks.
    pub(crate) async fn accept(&mut self) -> Option<Incoming> {
        self.incoming.recv().await
    }

    // The checker keeps the tasks in the selected link after pairing.
    pub(crate) fn take_incoming(&mut self) -> mpsc::Receiver<Incoming> {
        std::mem::replace(&mut self.incoming, mpsc::channel(1).1)
    }

    pub(crate) fn retain(&mut self, selected: Transport) {
        for (r, handle) in &self.handles {
            if *r != selected {
                handle.abort();
            }
        }
        self.incoming.close();
        while self.incoming.try_recv().is_ok() {}
    }
}

async fn listen(l: Listener, tx: mpsc::Sender<Incoming>) -> Result<()> {
    let route = l.transport;
    macro_rules! forward {
        ($listener:expr,$next:ident,$item:expr) => {{
            let mut socket = $listener;
            loop {
                let $next = socket.accept().await?;
                let (stream, ip): (BoxIo, Option<IpAddr>) = $item;
                if tx.send((stream, ip, route)).await.is_err() {
                    // Multiplexed carriers need their listener alive during the session.
                    std::future::pending::<()>().await;
                }
            }
        }};
    }
    match route {
        Transport::Grpc | Transport::Http2 => forward!(
            crate::h2_carrier::Acceptor::bind(&l).await?,
            pair,
            (pair.0, Some(pair.1))
        ),
        Transport::Xhttp | Transport::Xhttps => forward!(
            crate::xhttp_carrier::Acceptor::bind(&l).await?,
            io,
            (io, None)
        ),
        Transport::Parallax => forward!(
            crate::parallax_carrier::Acceptor::bind(&l).await?,
            pair,
            (pair.0, Some(pair.1))
        ),
        Transport::FecUdp => forward!(
            crate::fec_carrier::FecListener::bind(&l).await?,
            io,
            (io, None)
        ),
        Transport::Kcp => {
            let socket = tokio::net::UdpSocket::bind(&l.addr).await?;
            forward!(
                tokio_kcp::KcpListener::from_socket(
                    crate::kcp_carrier::configuration(&l.kcp),
                    socket
                )
                .await?,
                pair,
                (Box::new(pair.0), Some(pair.1.ip()))
            )
        }
        _ => {
            let socket = TcpListener::bind(&l.addr).await?;
            let mut active = JoinSet::new();
            let listener = std::sync::Arc::new(l);
            loop {
                tokio::select! {
                    _=tx.closed()=>return Ok(()),
                    Some(_)=active.join_next(), if !active.is_empty()=>{},
                    result=socket.accept()=>{
                        let (tcp,peer)=result?;
                        if active.len()>=8 {continue;}
                        let (l,tx)=(listener.clone(),tx.clone());
                        active.spawn(async move {
                            if let Ok(Ok(stream))=tokio::time::timeout(Duration::from_secs(8),carrier::server_carrier(tcp,&l)).await {
                                let _=tx.try_send((stream,Some(peer.ip()),route));
                            }
                        });
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn every_control_carrier_exchanges_data() -> Result<()> {
        let key = TunnelKey::generate()?;
        let base = 47090;
        let mut listeners = Listeners::start(
            ([127, 0, 0, 1], base).into(),
            TunnelKey::parse(&key.display())?,
            &ROUTES,
            Duration::ZERO,
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
        for route in ROUTES {
            eprintln!("checking {route:?}");
            tokio::time::timeout(Duration::from_secs(10), async {
                let mut client = connect("127.0.0.1", base, route, Some(&key)).await?;
                client.write_all(b"ping").await?;
                client.flush().await?;
                let (mut server, _, accepted) = listeners.accept().await.unwrap();
                assert_eq!(route, accepted);
                let mut buf = [0; 4];
                server.read_exact(&mut buf).await?;
                assert_eq!(&buf, b"ping");
                server.write_all(b"pong").await?;
                server.flush().await?;
                client.read_exact(&mut buf).await?;
                assert_eq!(&buf, b"pong");
                Ok::<_, anyhow::Error>(())
            })
            .await??;
        }
        Ok(())
    }
}
