//! The forwarded ports of a running tunnel, which can change while it runs.
//!
//! Every port is a task of its own. A change compares the new list with the open ports: a new port
//! starts listening, a port that left stops listening (connections already on it finish), a port
//! with another destination or limit uses it for the connections that come next, and the others
//! are not touched. All new ports are opened first, so a change that cannot be done changes nothing.
use super::{Sessions, Tuning, tcp_map, udp_map};
use crate::{
    config::{Config, MapKind, PortMap},
    limits::PendingLimiter,
    rate::{Caps, Limit},
    stats::Stats,
};
use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::{io::ErrorKind, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::{mpsc, oneshot, watch},
    task::JoinSet,
};

/// What a port does with the connections that come next. Dropping the sender closes the port.
#[derive(Clone)]
pub(super) struct Rules {
    pub target: String,
    pub proxy_protocol: Option<u8>,
    pub rate: Limit,
}

/// A wanted list of ports, with the way to answer.
pub(super) struct Change {
    pub maps: Vec<PortMap>,
    pub answer: oneshot::Sender<Value>,
}
pub(super) type Changes = mpsc::Sender<Change>;

/// Asks the running tunnel for these ports; the answer says what was done, or why nothing was.
pub(super) async fn ask(changes: &Changes, request: &Value) -> Value {
    let maps: Vec<PortMap> = match serde_json::from_value(request["maps"].clone()) {
        Ok(maps) => maps,
        Err(error) => return json!({"ok": false, "error": format!("unreadable ports: {error}")}),
    };
    let (answer, answered) = oneshot::channel();
    if changes.send(Change { maps, answer }).await.is_err() {
        return json!({"ok": false, "error": "the tunnel is stopping"});
    }
    answered.await.unwrap_or_else(|_| json!({"ok": false, "error": "the tunnel is stopping"}))
}

/// What every port of a listener shares.
pub(super) struct Shared {
    pub sessions: Sessions,
    pub users: Arc<PendingLimiter>,
    pub max_streams: usize,
    pub tuning: Tuning,
    pub stats: Arc<Stats>,
    pub gaming: Option<Arc<crate::gaming::Hub>>,
    /// The tunnel's own cap; a port's comes on top.
    pub speed: Arc<Caps>,
}

enum Socket {
    Tcp(TcpListener),
    Udp(UdpSocket),
}

/// A port's socket; `gone` tells when it is closed (fields drop in this order).
pub(super) struct Held<T> {
    socket: T,
    _gone: oneshot::Sender<()>,
}

impl<T> std::ops::Deref for Held<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.socket
    }
}

struct Open {
    map: PortMap,
    rules: watch::Sender<Rules>,
    gone: oneshot::Receiver<()>,
}

pub(super) struct Ports {
    shared: Shared,
    open: Vec<Open>,
    tasks: JoinSet<Result<()>>,
}

fn same_port(a: &PortMap, b: &PortMap) -> bool {
    a.kind == b.kind && a.bind == b.bind
}

fn number(bind: &str) -> &str {
    bind.rsplit_once(':').map_or(bind, |(_, port)| port)
}

async fn listen(map: &PortMap) -> std::io::Result<Socket> {
    Ok(match map.kind {
        MapKind::Tcp => Socket::Tcp(TcpListener::bind(&map.bind).await?),
        MapKind::Udp => Socket::Udp(UdpSocket::bind(&map.bind).await?),
    })
}

fn kind(map: &PortMap) -> &'static str {
    match map.kind {
        MapKind::Tcp => "TCP",
        MapKind::Udp => "UDP",
    }
}

impl Ports {
    /// Opens the configured ports; one that cannot be opened stops the tunnel with its reason.
    pub async fn open(shared: Shared, maps: &[PortMap]) -> Result<Self> {
        let mut ports = Self { shared, open: Vec::new(), tasks: JoinSet::new() };
        for map in maps {
            let socket = listen(map).await.with_context(|| format!("bind {} map {}", kind(map), map.bind))?;
            ports.start(map.clone(), socket);
        }
        Ok(ports)
    }

    fn rules(&self, map: &PortMap) -> Rules {
        Rules {
            target: map.target.clone(),
            proxy_protocol: map.proxy_protocol,
            rate: Limit::of(&[&self.shared.speed, &Caps::new(&map.speed_limit.unwrap_or_default())]),
        }
    }

    fn start(&mut self, map: PortMap, socket: Socket) {
        let (rules, current) = watch::channel(self.rules(&map));
        let (held, gone) = oneshot::channel();
        let s = &self.shared;
        match socket {
            Socket::Tcp(listener) => {
                self.tasks.spawn(tcp_map(Held { socket: listener, _gone: held }, map.bind.clone(), current, s.sessions.clone(), s.users.clone(), s.max_streams, s.tuning, s.stats.clone()));
            }
            Socket::Udp(socket) => {
                self.tasks.spawn(udp_map(Held { socket, _gone: held }, map.bind.clone(), current, s.sessions.clone(), s.users.clone(), s.max_streams, s.tuning, s.stats.clone(), s.gaming.clone()));
            }
        }
        self.open.push(Open { map, rules, gone });
    }

    /// Waits for a port that failed. A closed port that ended is not a failure.
    pub async fn failed(&mut self) -> Result<()> {
        loop {
            match self.tasks.join_next().await {
                None => std::future::pending().await,
                Some(ended) => ended.context("map task panicked")??,
            }
        }
    }

    /// Makes the open ports these ones. `config` is the tunnel's, with the new list already in it.
    pub async fn change(&mut self, config: &Config, wanted: Vec<PortMap>) -> Value {
        if let Err(error) = config.validate() {
            return json!({"ok": false, "refused": true, "error": format!("{error:#}")});
        }
        let mut opened = Vec::new();
        for map in wanted.iter().filter(|map| !self.open.iter().any(|open| same_port(&open.map, map))) {
            match listen(map).await {
                Ok(socket) => opened.push((map.clone(), socket)),
                Err(error) => {
                    // The address is still held by a port that is leaving (the same number on
                    // another address), or needs a right this process does not have: a restart
                    // can do both.
                    let leaving = self.open.iter().any(|open| {
                        open.map.kind == map.kind
                            && number(&open.map.bind) == number(&map.bind)
                            && !wanted.iter().any(|w| same_port(w, &open.map))
                    });
                    let restart = leaving || error.kind() == ErrorKind::PermissionDenied;
                    return json!({"ok": false, "refused": !restart, "restart": restart,
                        "error": format!("{} port {} cannot be opened: {error}", kind(map), number(&map.bind))});
                }
            }
        }
        let before = self.open.len();
        let (staying, leaving): (Vec<_>, Vec<_>) =
            std::mem::take(&mut self.open).into_iter().partition(|open| wanted.iter().any(|map| same_port(map, &open.map)));
        self.open = staying;
        // The answer comes when the ports are really closed, so one can be opened again at once.
        let closing: Vec<_> = leaving.into_iter().map(|open| open.gone).collect();
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            for gone in closing {
                let _ = gone.await;
            }
        })
        .await;
        let closed = before - self.open.len();
        let mut changed = 0;
        for i in 0..self.open.len() {
            let Some(map) = wanted.iter().find(|map| same_port(map, &self.open[i].map)) else { continue };
            if *map != self.open[i].map {
                let rules = self.rules(map);
                self.open[i].rules.send_replace(rules);
                self.open[i].map = map.clone();
                changed += 1;
            }
        }
        let new = opened.len();
        for (map, socket) in opened {
            self.start(map, socket);
        }
        tracing::info!(opened = new, closed, changed, "forwarded ports changed while running");
        json!({"ok": true, "opened": new, "closed": closed, "changed": changed})
    }
}
