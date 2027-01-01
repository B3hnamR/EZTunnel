//! FEC family: KCP with a 10-data/1-parity FEC envelope.
//! FEC-UDP uses UDP and an optional P/A knock. Identity and payload encryption
//! are provided by Noise; no shared-secret header cipher is used.
use crate::{
    carrier::BoxIo,
    config::{ClientPath, Listener, Transport},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::UdpSocket,
    sync::mpsc,
    task::JoinHandle,
    time::{Instant, Sleep, timeout},
};
use tokio_kcp::{
    KcpConfig, KcpNoDelayConfig, KcpRecovery, KcpSession, KcpSocket, KcpStream, PacketSink,
    batch::{Incoming, Outgoing},
};

#[path = "fec_tuning.rs"]
mod tuning;
pub use tuning::{FecTunerMode, FecTunerOptions};

const DATA: usize = 10;
const SHARDS: u32 = 11;
const TYPE_DATA: u16 = 0xf1;
const TYPE_PARITY: u16 = 0xf2;
/// Parity of a group that was cut short (nothing more to send for `partial_flush_ms`). The low
/// byte is the kind, the high byte how many data shards (1..9) it covers. Versions before 0.8.4
/// ignore it (they accept only 0xf1 and 0xf2), so they simply get no repair for those groups.
const KIND_PARTIAL: u8 = 0xf3;
/// Extra parity of a group (adaptive FEC): sent beside the group's own parity when the peer
/// reports losses that one parity cannot repair. The low byte is the kind, the high byte the row
/// (1..=3) in its upper four bits and how many data shards it covers (1..=10) in the lower four.
/// It travels at the group's parity sequence number. Versions before 0.15.0 ignore it.
const KIND_EXTRA: u8 = 0xf4;
/// A loss report (adaptive FEC): how many groups the receiver saw lose 0, 1, 2, 3 or more of
/// their shards. The low byte is the kind, the high byte the report's version. Versions before
/// 0.15.0 ignore it, and a sender that never hears one never sends extra parity.
const KIND_REPORT: u8 = 0xf5;
const REPORT_VERSION: u8 = 1;
/// In the first spare byte of a loss report: this end repairs with wide parities, so the other may
/// send them. Versions before that leave the byte zero and do not look at it.
const FEATURE_WIDE: u8 = 1;
/// Data of a group that has no parity of its own (while hardly anything is lost). Sent only to a
/// peer that reported `FEATURE_WIDE`.
const TYPE_DATA_BARE: u16 = 0x01f1;
/// The parity of several whole groups together: the plain sum of all their data shards, which
/// repairs one lost packet among them. The low byte is the kind, the high byte how many groups
/// (the one it is numbered in is the last). Sent only to a peer that reported `FEATURE_WIDE`.
const KIND_WIDE: u8 = 0xf7;
/// Most groups a wide parity covers. Below `MAX_GROUPS`, so the receiver
/// still has them all.
const WIDE_GROUPS: usize = 4;
/// Sequence number, kind, two spare bytes, conversation, groups and five loss counts.
const REPORT_LEN: usize = 4 + 2 + 2 + 4 + 4 + 5 * 4;
/// Most extra parity rows a group can have.
const MAX_EXTRA: usize = 3;
const PAWS: u32 = u32::MAX / SHARDS * SHARDS;
// Row ten of V(11,10) * inverse(V(10,10)), GF(256), polynomial 0x11d.
const PARITY_COEFFICIENTS: [u8; DATA] = [129, 150, 175, 184, 210, 196, 254, 232, 3, 2];
// Rows eleven to thirteen of V(14,10) * inverse(V(10,10)) (the same construction, so row ten is
// the parity above). Every square submatrix of rows ten to thirteen is invertible, so any
// `n` lost data shards of a group, full or partial, are repaired by any `n` of its parities.
const EXTRA_COEFFICIENTS: [[u8; DATA]; MAX_EXTRA] = [
    [150, 129, 184, 175, 196, 210, 232, 254, 2, 3],
    [191, 214, 98, 10, 6, 111, 223, 183, 5, 4],
    [214, 191, 10, 98, 111, 6, 183, 223, 4, 5],
];
/// The coefficients of parity row `row`: 0 is the group's own parity, 1..=3 the extra ones.
fn parity_row(row: usize) -> &'static [u8; DATA] {
    if row == 0 { &PARITY_COEFFICIENTS } else { &EXTRA_COEFFICIENTS[row - 1] }
}
/// Groups the decoder keeps open. A shard delayed behind a few later groups must still find
/// its group, or a repair it would allow is lost.
const MAX_GROUPS: usize = 8;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FecProfile {
    #[default]
    Default,
    Gaming,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct FecOptions {
    pub mtu: usize,
    pub peer_mtu: Option<usize>,
    pub profile: FecProfile,
    pub knock: bool,
    pub knock_timeout_ms: u64,
    pub max_peers: usize,
    /// Server: most conversations (one per client connection) one source address may have at once
    /// (0 = no limit), so one address cannot take every peer slot.
    pub max_peers_per_ip: usize,
    pub sndwnd: u16,
    pub rcvwnd: u16,
    pub socket_buf_bytes: usize,
    pub tuner: FecTunerOptions,
    pub nodelay: Option<bool>,
    pub interval_ms: Option<u32>,
    pub resend: Option<u16>,
    pub congestion_control: Option<bool>,
    pub write_delay: Option<bool>,
    pub ack_no_delay: Option<bool>,
    /// Server: a peer with no traffic for this long is forgotten.
    pub peer_idle_sec: u64,
    /// Server: how long a knock keeps its source address admitted.
    pub knock_ttl_sec: u64,
    /// Inactive KCP sessions are closed after this long.
    pub session_expire_sec: u64,
    /// When fewer than 10 packets were sent and nothing follows for this long, a parity packet
    /// for those few is sent, so a loss among them is repaired at once instead of waiting for a
    /// retransmission (the end of every transfer, and short requests and answers). 0 = off.
    pub partial_flush_ms: u64,
    /// Most parity packets per group of 10 (1..=4). With more than 1, extra parity is added as
    /// the peer reports losses that one parity cannot repair, and removed again once the losses
    /// stop. Both ends need 0.15.0 or later for any extra parity to be sent; 1 = never.
    pub parity_max: u8,
    /// FEC-UDP: while the peer reports (almost) no losses, one repair packet covers this many
    /// groups of 10 (1..=4); back to one per group with the first report of real losses. 1 = always
    /// one per group. Needs a peer that knows it; not with `parity_max` 1 or the gaming profile.
    pub parity_span: u8,
    /// FEC-UDP: resends a packet when packets sent after it arrived, instead of by timers and
    /// repeated acknowledgements; a gap no longer stops the sender, and one packet acknowledges
    /// several. Not with `congestion_control`. The other end may be any version. 1 = on, 0 = off.
    pub smart_resend: u8,
    /// FEC-UDP with `smart_resend`: `sndwnd` may grow by itself up to this many packets while the
    /// round-trip time stays near its minimum (0 = `sndwnd` stays as it is).
    pub max_window: u16,
    /// Most packets resent at once (per interval) because their retransmission timer expired
    /// (0 = no limit). Without a limit a timeout resends the whole window in one burst.
    pub resend_burst: u32,
    /// Paces how fast data is handed to KCP by its own measured round-trip time, instead of only
    /// by `sndwnd`/`congestion_control`: the rate grows while RTT stays near its observed minimum
    /// and shrinks once it grows past that (a queue building somewhere on the path), independent
    /// of loss (loss here is as likely to be ordinary path noise as congestion). Off by default:
    /// `sndwnd` and the resend-burst limit already bound how much is in flight; this is an
    /// additional, optional layer on top, not a replacement.
    pub pacer: bool,
    pub adaptive: crate::adaptive::AdaptiveOptions,
    pub tcp_fallback: crate::packet_lane::Options,
    /// FEC-UDP: moves between a range of ports now and then (see `udp_hop`). Both ends must have
    /// it, with the same ports.
    pub hopping: crate::udp_hop::Options,
    /// FEC-UDP: before each session, finds the largest packet that gets through both ways (up to
    /// `mtu`) and uses it, instead of losing every full-size packet on a path that carries less.
    /// A server before 0.15.0 does not answer, and `mtu` is used as it is.
    pub mtu_discovery: bool,
    /// FEC-UDP: makes the packets look like other UDP traffic (see `udp_look`). Both ends must have
    /// the same; needs tunnel_key.
    #[serde(skip_serializing_if = "crate::udp_look::Look::is_none")]
    pub lookalike: crate::udp_look::Look,
    #[serde(skip)]
    pub lookalike_key: Option<crate::udp_look::Key>,
    /// Plain KCP (the `kcp` carrier on this path): its settings, and no FEC envelope.
    #[serde(skip)]
    pub plain: Option<crate::config::KcpOptions>,
    #[serde(skip)]
    pub packet_lane_key: Option<crate::packet_lane::Key>,
    #[serde(skip)]
    pub parallax_lanes_key: Option<crate::parallax_lanes::Key>,
    /// Parallax packet lanes: how long a lane may hear nothing (from the tunnel's probe time).
    #[serde(skip)]
    pub lane_silence: Option<Duration>,
    #[serde(skip)]
    pub packet_hopping_enabled: bool,
    /// Set by the carrier: this is FEC-UDP itself (not raw, lanes or plain KCP), where
    /// `parity_span` and `smart_resend` apply.
    #[serde(skip)]
    pub over_udp: bool,
}
impl Default for FecOptions {
    fn default() -> Self {
        Self {
            mtu: 1350,
            peer_mtu: None,
            profile: FecProfile::Default,
            knock: true,
            knock_timeout_ms: 3000,
            max_peers: 256,
            max_peers_per_ip: 64,
            sndwnd: 1024,
            rcvwnd: 1024,
            socket_buf_bytes: 4 * 1024 * 1024,
            tuner: FecTunerOptions::default(),
            nodelay: None,
            interval_ms: None,
            resend: None,
            congestion_control: None,
            write_delay: None,
            ack_no_delay: None,
            peer_idle_sec: 60,
            knock_ttl_sec: 30,
            session_expire_sec: 60,
            partial_flush_ms: 10,
            parity_max: 4,
            parity_span: 4,
            smart_resend: 1,
            max_window: 4096,
            resend_burst: 128,
            pacer: false,
            adaptive: crate::adaptive::AdaptiveOptions::default(),
            tcp_fallback: crate::packet_lane::Options::default(),
            hopping: crate::udp_hop::Options::default(),
            mtu_discovery: true,
            lookalike: crate::udp_look::Look::None,
            lookalike_key: None,
            plain: None,
            packet_lane_key: None,
            parallax_lanes_key: None,
            lane_silence: None,
            packet_hopping_enabled: false,
            over_udp: false,
        }
    }
}
impl FecOptions {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (512..=9000).contains(&self.mtu),
            "fec mtu must be 512..9000"
        );
        ensure!(
            self.peer_mtu.is_none_or(|mtu| (512..=9000).contains(&mtu)),
            "fec peer_mtu must be 512..9000 when set"
        );
        ensure!(
            (500..=30_000).contains(&self.knock_timeout_ms),
            "fec knock_timeout_ms must be 500..30000"
        );
        ensure!(
            (1..=4096).contains(&self.max_peers),
            "fec max_peers must be 1..4096"
        );
        ensure!(
            self.max_peers_per_ip <= 4096,
            "fec max_peers_per_ip must be 0..4096 (0 = no limit)"
        );
        ensure!(
            (128..=8192).contains(&self.sndwnd) && (128..=8192).contains(&self.rcvwnd),
            "fec sndwnd/rcvwnd must be 128..8192"
        );
        ensure!(
            (256 * 1024..=64 * 1024 * 1024).contains(&self.socket_buf_bytes),
            "fec socket_buf_bytes must be 256 KiB..64 MiB"
        );
        self.tuner.validate()?;
        self.adaptive.validate()?;
        self.tcp_fallback.validate()?;
        self.hopping.validate()?;
        ensure!(!self.adaptive.enabled || (!self.pacer && self.tuner.mode == FecTunerMode::Off && self.congestion_control != Some(true)), "adaptive controller owns pacing/windows; disable fec.pacer, auto tuner and legacy congestion_control");
        ensure!(
            (5..=3600).contains(&self.peer_idle_sec)
                && (5..=3600).contains(&self.knock_ttl_sec)
                && (5..=3600).contains(&self.session_expire_sec),
            "fec peer_idle_sec, knock_ttl_sec and session_expire_sec must be 5..3600"
        );
        ensure!(
            self.interval_ms
                .is_none_or(|interval| (10..=5000).contains(&interval)),
            "fec interval_ms must be 10..5000 when set"
        );
        ensure!(
            self.resend.is_none_or(|resend| resend <= 255),
            "fec resend must be 0..255 when set"
        );
        ensure!(
            self.partial_flush_ms <= 1000,
            "fec partial_flush_ms must be 0..1000"
        );
        ensure!(
            (1..=1 + MAX_EXTRA as u8).contains(&self.parity_max),
            "fec parity_max must be 1..4"
        );
        ensure!(
            (1..=WIDE_GROUPS as u8).contains(&self.parity_span),
            "fec parity_span must be 1..4"
        );
        ensure!(self.smart_resend <= 1, "fec smart_resend must be 0 or 1");
        ensure!(self.max_window <= 8192, "fec max_window must be 0..8192");
        ensure!(
            self.resend_burst <= 8192,
            "fec resend_burst must be 0..8192"
        );
        if self.tuner.mode == FecTunerMode::Auto {
            ensure!(
                self.tuner.memory_budget_mb * 1024 * 1024 >= 4 * self.minimum_allocation(),
                "fec tuner memory budget must cover one conversation's minimum allocation"
            );
            ensure!(
                self.tuner.max_window_bytes >= 256 * (self.envelope_mtu(false) - 8).max(512),
                "fec tuner max_window_bytes must cover the 256-segment minimum at the configured MTU"
            );
        }
        Ok(())
    }
    /// Packets one conversation may have waiting for the socket: twice its largest window (KCP
    /// sends at most a window at a time, plus retransmissions), at least 256 and at most
    /// `DELAYED_PACKETS`. On raw carriers every packet waits here, so this bounds the memory a
    /// slow socket can tie up per peer.
    fn send_queue(&self, raw: bool) -> usize {
        let segment = (self.envelope_mtu(raw) - 8).max(1);
        let window = if self.tuner.mode == FecTunerMode::Auto {
            self.tuner.max_window_bytes / segment
        } else {
            usize::from(self.sndwnd.max(self.window_ceiling()))
        };
        (2 * window).clamp(256, DELAYED_PACKETS)
    }
    /// Whether KCP resends by evidence on this carrier (`smart_resend`).
    fn resends_smartly(&self) -> bool {
        self.smart_resend == 1 && self.over_udp && self.plain.is_none() && self.congestion_control != Some(true)
    }
    /// How far the send window may grow by itself (0 = not at all). The controllers set windows
    /// of their own.
    fn window_ceiling(&self) -> u16 {
        if self.resends_smartly() && !self.adaptive.enabled && self.tuner.mode == FecTunerMode::Off {
            self.max_window
        } else {
            0
        }
    }
    /// How many groups may share a repair packet while nothing is lost (1 = never).
    fn shared_groups(&self) -> usize {
        if self.over_udp && self.plain.is_none() && self.parity_max > 1 && self.profile != FecProfile::Gaming {
            usize::from(self.parity_span)
        } else {
            1
        }
    }
    fn partial_flush(&self) -> Option<Duration> {
        (self.partial_flush_ms > 0).then(|| Duration::from_millis(self.partial_flush_ms))
    }
    fn envelope_mtu(&self, raw: bool) -> usize {
        let mtu=if raw {
            (self.mtu.min(self.peer_mtu.unwrap_or(self.mtu)) - 100).clamp(512, 1500)
        } else {
            self.mtu.min(1500)
        };
        // Reserve room for the optional authenticated hopping envelope before
        // constructing KCP/FEC shards. Never rely on a too-large raw send failing.
        if raw && self.packet_hopping_enabled {mtu.saturating_sub(crate::port_hop::OVERHEAD).max(256)}
        else if !raw && self.hopping.enabled {mtu.saturating_sub(crate::udp_hop::OVERHEAD).max(256)}
        else if !raw {mtu.saturating_sub(self.lookalike.overhead()).max(256)}
        else{mtu}
    }
    /// Bytes the envelope puts in front of each KCP packet: none for plain KCP.
    fn envelope_room(&self) -> usize {
        if self.plain.is_some() { 0 } else { 8 }
    }
    /// The settings that carry a plain KCP tunnel on this path (port hopping or MTU discovery).
    pub fn for_kcp(kcp: &crate::config::KcpOptions) -> Self {
        Self {
            mtu: kcp.mtu,
            knock: false,
            max_peers: kcp.max_sessions.clamp(1, 4096),
            max_peers_per_ip: kcp.max_sessions_per_ip.min(4096),
            socket_buf_bytes: kcp.socket_buf_bytes.clamp(256 * 1024, 64 * 1024 * 1024),
            session_expire_sec: kcp.session_expire_sec,
            peer_idle_sec: kcp.session_expire_sec.max(60),
            partial_flush_ms: 0,
            parity_max: 1,
            hopping: kcp.hopping.clone(),
            mtu_discovery: kcp.mtu_discovery,
            lookalike: kcp.lookalike,
            lookalike_key: kcp.lookalike_key.clone(),
            plain: Some(kcp.clone()),
            ..Self::default()
        }
    }
    fn kcp(&self, raw: bool) -> KcpConfig {
        if let Some(plain) = &self.plain {
            let mut config = crate::kcp_carrier::configuration(plain);
            config.mtu = self.envelope_mtu(false);
            return config;
        }
        let gaming = self.profile == FecProfile::Gaming;
        let cap = if gaming { 1024 } else { 8192 };
        let wnd_size = if self.tuner.mode == FecTunerMode::Auto {
            let budget = tuning::window_budget(
                self.tuner.min_window_bytes,
                self.envelope_mtu(raw) - 8,
                gaming,
            );
            (budget, budget)
        } else {
            (self.sndwnd.min(cap), self.rcvwnd.min(cap))
        };
        // With smart resends the window counts packets in flight, and the receiver keeps what
        // arrives behind a missing packet: it needs room for more than one window of it.
        let wnd_size = if self.resends_smartly() && self.tuner.mode != FecTunerMode::Auto {
            (wnd_size.0, wnd_size.1.saturating_mul(8).min(8192))
        } else {
            wnd_size
        };
        let wnd_size = if self.adaptive.enabled { (self.adaptive.min_window, self.adaptive.max_window.max(1024)) } else { wnd_size };
        // KCP's nodelay timer resends a packet one round trip plus 10 ms after it was sent, which
        // on a steady link is before its acknowledgement can arrive. Measured on FEC-UDP over an
        // 88 ms link, 100 MB: 27,000 packets resent with 16 lost, and the same transfer time with
        // the ordinary timer, with and without 15% loss. Parity and fast resend repair a real loss
        // sooner than either timer. The same holds above Parallax packet lanes: 100 MB over the
        // same link, three runs each, cost 53-68% extra traffic with nodelay and 30-36% without,
        // in the same time; with 2% of the lanes' packets dropped the ordinary timer was no
        // slower. Gaming keeps nodelay.
        let nodelay = gaming;
        KcpConfig {
            mtu: self.envelope_mtu(raw) - 8,
            stream: true,
            wnd_size,
            nodelay: KcpNoDelayConfig {
                nodelay: self.nodelay.unwrap_or(nodelay),
                interval: self.interval_ms.unwrap_or(10) as i32,
                resend: self.resend.unwrap_or(2) as i32,
                nc: !self.congestion_control.unwrap_or(false),
            },
            session_expire: Duration::from_secs(self.session_expire_sec),
            // The tunnel flushes after every record, so smart resends need no flush per write.
            flush_write: !self.write_delay.unwrap_or(raw && !gaming || self.resends_smartly()),
            flush_acks_input: self.ack_no_delay.unwrap_or(!raw),
            resend_burst: self.resend_burst,
            recovery: self.resends_smartly().then(|| KcpRecovery {
                hold: if gaming { 0 } else { 3 },
                max_window: self.window_ceiling(),
            }),
            ..KcpConfig::default()
        }
    }
    fn minimum_allocation(&self) -> usize {
        // Reserve enough for the 256-segment floor at either raw/UDP MTU.
        self.tuner
            .min_buffer_bytes
            .max(self.tuner.min_window_bytes)
            .max(256 * (self.envelope_mtu(false) - 8).max(512))
    }
    fn peer_limit(&self) -> usize {
        if self.tuner.mode == FecTunerMode::Auto {
            self.max_peers
                .min(self.tuner.memory_budget_mb * 1024 * 1024 / (4 * self.minimum_allocation()))
        } else {
            self.max_peers
        }
    }
    fn initial_buffer(&self) -> usize {
        if self.tuner.mode == FecTunerMode::Auto {
            self.socket_buf_bytes
                .clamp(self.tuner.min_buffer_bytes, self.tuner.max_buffer_bytes)
                .min(self.tuner.memory_budget_mb * 1024 * 1024 / 4)
        } else {
            self.socket_buf_bytes
        }
    }
}

enum NetworkSocket {
    Udp(UdpSocket),
    #[cfg(target_os = "linux")]
    Raw(crate::raw_socket::RawSocket),
    Multipath {
        raw: Box<NetworkSocket>,
        lane: Arc<crate::packet_lane::Lane>,
        peer: SocketAddr,
        last_raw: Mutex<Instant>,
        last_probe: Mutex<Instant>,
        idle: Duration,
    },
    /// Parallax packet mode: packets over authenticated TCP lanes.
    Lanes(crate::parallax_lanes::Lanes),
    /// FEC-UDP or KCP with port hopping.
    HopClient(crate::udp_hop::Client),
    HopServer(crate::udp_hop::Server),
    /// FEC-UDP or KCP whose packets look like other UDP traffic.
    Look(crate::udp_look::Socket),
}
impl NetworkSocket {
    /// Parallax packet lanes: whether the session behind `peer` was heard (padding too) within
    /// `within`. Other networks keep no such mark.
    fn heard_within(&self, peer: SocketAddr, within: Duration) -> bool {
        match self {
            Self::Lanes(lanes) => lanes.heard_within(peer, within),
            _ => false,
        }
    }
    fn payload_limit(&self)->Option<usize>{match self{Self::Udp(_)=>None,Self::Raw(socket)=>Some(socket.max_payload()),Self::Multipath{raw,..}=>raw.payload_limit(),Self::Lanes(_)=>Some(crate::parallax_lanes::MAX_PACKET),Self::HopClient(_)|Self::HopServer(_)|Self::Look(_)=>None}}
    fn lane_active(&self)->bool {
        match self {Self::Multipath{lane,last_raw,idle,..}=>lane.connected()&&last_raw.lock().unwrap_or_else(|e|e.into_inner()).elapsed()>=*idle,_=>false}
    }
    async fn send_to(&self, data: &[u8], peer: SocketAddr) -> io::Result<usize> {
        match self {
            Self::Udp(socket) => socket.send_to(data, peer).await,
            #[cfg(target_os = "linux")]
            Self::Raw(socket) => socket.send_to(data, peer).await,
            Self::Multipath { raw, lane, last_raw, last_probe, idle, .. } => {
                if lane.connected() && last_raw.lock().unwrap_or_else(|e|e.into_inner()).elapsed() >= *idle {
                    let probe={let mut last=last_probe.lock().unwrap_or_else(|e|e.into_inner()); if last.elapsed()>=Duration::from_secs(2){*last=Instant::now();true}else{false}};
                    if probe {let _=Box::pin(raw.send_to(data,peer)).await;}
                    lane.send(data).await
                } else {Box::pin(raw.send_to(data,peer)).await}
            }
            Self::Lanes(lanes) => lanes.send_to(data, peer).await,
            Self::HopClient(client) => client.send(data).await,
            Self::HopServer(server) => server.send_to(data, peer).await,
            Self::Look(socket) => socket.send_to(data, peer).await,
        }
    }
    /// Receives the datagrams that are waiting: up to 64 from a UDP socket in one system call,
    /// one from a raw socket. Returns how many; read them from `incoming`.
    async fn recv_batch(&self, incoming: &mut Incoming) -> io::Result<usize> {
        match self {
            Self::Udp(socket) => incoming.receive(socket).await,
            #[cfg(target_os = "linux")]
            Self::Raw(socket) => {
                let (size, source) = socket.recv_from(incoming.slot_mut()).await?;
                Ok(incoming.finish_one(size, Some(source)))
            }
            Self::Multipath {raw,lane,peer,last_raw,..} => {
                tokio::select! {
                    result=Box::pin(raw.recv_batch(incoming))=>{
                        let count=result?;
                        *last_raw.lock().unwrap_or_else(|e|e.into_inner())=Instant::now();
                        Ok(count)
                    }
                    result=lane.recv()=>{
                        let packet=result?;
                        incoming.slot_mut()[..packet.len()].copy_from_slice(&packet);
                        Ok(incoming.finish_one(packet.len(),Some(*peer)))
                    }
                }
            }
            Self::Lanes(lanes) => {
                let (packet, source) = lanes.recv().await?;
                let size = packet.len().min(incoming.slot_mut().len());
                incoming.slot_mut()[..size].copy_from_slice(&packet[..size]);
                Ok(incoming.finish_one(size, Some(source)))
            }
            Self::HopClient(client) => client.recv_batch(incoming).await,
            Self::HopServer(server) => server.recv_batch(incoming).await,
            Self::Look(socket) => socket.recv_batch(incoming).await,
        }
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Udp(socket) => socket.local_addr(),
            #[cfg(target_os = "linux")]
            Self::Raw(socket) => Ok(socket.local_addr()),
            Self::Multipath {raw,..}=>raw.local_addr(),
            Self::Lanes(lanes) => Ok(lanes.local_addr()),
            Self::HopClient(client) => client.local_addr(),
            Self::HopServer(server) => Ok(server.local_addr()),
            Self::Look(socket) => socket.local_addr(),
        }
    }
    fn set_socket_buffer_bytes(&self, bytes: usize) -> io::Result<()> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Raw(socket) => socket.set_socket_buffer_bytes(bytes),
            Self::Udp(socket) => set_udp_buffers(socket, bytes),
            Self::Multipath {raw,..}=>raw.set_socket_buffer_bytes(bytes),
            // Lanes are TCP connections with their own kernel buffers.
            Self::Lanes(_) => Ok(()),
            Self::HopClient(client) => client.set_buffers(bytes),
            Self::HopServer(server) => server.set_buffers(bytes),
            Self::Look(socket) => socket.set_buffers(bytes),
        }
    }

    async fn fallback(self, options:&FecOptions, server:bool, peer:SocketAddr)->Result<Self> {
        if options.tcp_fallback.address.is_none(){return Ok(self);}
        ensure!(!matches!(self,Self::Udp(_)),"packet TCP fallback currently requires a raw FEC carrier");
        let key=options.packet_lane_key.clone().context("TCP fallback requires tunnel_key")?;
        let lane=crate::packet_lane::Lane::open(&options.tcp_fallback,key,server).await?;
        Ok(Self::Multipath {raw:Box::new(self),lane,peer,last_raw:Mutex::new(Instant::now()),last_probe:Mutex::new(Instant::now()),idle:Duration::from_millis(options.tcp_fallback.idle_ms)})
    }
}

async fn raw_network(
    raw: Option<&crate::raw_packet::RawOptions>,
    server: bool,
    mtu: usize,
    socket_buf: usize,
) -> Result<NetworkSocket> {
    #[cfg(target_os = "linux")]
    {
        let mut options = raw.context("raw carrier options required")?.clone();
        options.sock_buf = socket_buf;
        if options.hopping.enabled {
            // Hopping authentication adds an outer envelope; do not exceed the
            // configured interface's single-frame payload budget.
            ensure!(options.hopping.key.is_some(),"raw port hopping requires tunnel_key");
        }
        let socket = crate::raw_socket::RawSocket::bind_fec(&options, server).await?;
        ensure!(
            mtu <= socket.max_payload(),
            "fec mtu exceeds raw interface capacity"
        );
        Ok(NetworkSocket::Raw(socket))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (raw, server, mtu, socket_buf);
        anyhow::bail!("fec raw carrier requires Linux")
    }
}

fn gf_multiply(mut a: u8, mut b: u8) -> u8 {
    let mut out = 0;
    while b != 0 {
        if b & 1 != 0 {
            out ^= a;
        }
        let high = a & 0x80 != 0;
        a <<= 1;
        if high {
            a ^= 0x1d;
        }
        b >>= 1;
    }
    out
}
/// `table()[a][b]` is `gf_multiply(a, b)`. Multiplying a whole shard by one coefficient then
/// costs one table lookup per byte instead of up to eight shift-and-xor rounds.
fn multiplication_table() -> &'static [[u8; 256]; 256] {
    static TABLE: std::sync::OnceLock<Box<[[u8; 256]; 256]>> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = Box::new([[0u8; 256]; 256]);
        for (a, row) in table.iter_mut().enumerate() {
            for (b, cell) in row.iter_mut().enumerate() {
                *cell = gf_multiply(a as u8, b as u8);
            }
        }
        table
    })
}

/// `target[i] ^= coefficient * source[i]` for every byte of `source`.
fn multiply_add(target: &mut [u8], source: &[u8], coefficient: u8) {
    let row = &multiplication_table()[usize::from(coefficient)];
    for (out, &byte) in target.iter_mut().zip(source) {
        *out ^= row[usize::from(byte)];
    }
}

fn gf_inverse(a: u8) -> u8 {
    let mut out = 1;
    for _ in 0..254 {
        out = gf_multiply(out, a);
    }
    out
}

#[derive(Default)]
struct FecEncoder {
    next: u32,
    shards: Vec<Vec<u8>>,
    /// Extra parity rows to add to each group from now on (0..=3; adaptive FEC sets it).
    extra: usize,
    /// New groups get no parity of their own, only a share of a wide one (`parity_span`).
    /// How many such groups share it; 0 = every group has its own.
    saving: usize,
    /// The same for the open group, decided at its first packet.
    bare: bool,
    /// The open group holds something besides bare acknowledgements.
    worth_repair: bool,
    /// Sum of the data shards of the bare groups that wait for their wide parity, how many groups
    /// those are, and the sequence number of the last one's parity.
    wide: Vec<u8>,
    wide_groups: usize,
    wide_at: u32,
    wide_conversation: Vec<u8>,
}
/// Whether a KCP packet holds nothing but acknowledgements. The next one says the same again, so
/// losing one is no harm.
fn only_acknowledges(packet: &[u8]) -> bool {
    const HEADER: usize = 24;
    const ACK: u8 = 82;
    !packet.is_empty() && packet.len().is_multiple_of(HEADER) && packet.chunks(HEADER).all(|segment| segment[4] == ACK)
}
impl FecEncoder {
    fn encode(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        let mut output = Vec::with_capacity(2);
        if self.shards.is_empty() {
            self.bare = self.saving > 0;
            self.worth_repair = false;
            if !self.bare {
                output.extend(self.take_wide());
            }
        }
        self.worth_repair |= !only_acknowledges(data);
        let size = (data.len() + 2) as u16;
        let mut shard = Vec::with_capacity(data.len() + 2);
        shard.extend(size.to_le_bytes());
        shard.extend_from_slice(data);
        output.push(self.envelope(if self.bare { TYPE_DATA_BARE } else { TYPE_DATA }, &shard));
        self.shards.push(shard);
        if self.shards.len() == DATA && self.bare {
            for shard in &self.shards {
                if self.wide.len() < shard.len() {
                    self.wide.resize(shard.len(), 0);
                }
                for (sum, byte) in self.wide.iter_mut().zip(shard) {
                    *sum ^= byte;
                }
            }
            self.wide_groups += 1;
            self.wide_conversation = self.shards[0].get(2..6).unwrap_or_default().to_vec();
            // The parity's own number stays unused unless the wide parity takes it.
            self.wide_at = self.next;
            self.next += 1;
            if self.next == PAWS {
                self.next = 0;
            }
            // The numbers of the covered groups must follow each other.
            if self.wide_groups >= self.saving.clamp(1, WIDE_GROUPS) || self.next == 0 {
                output.extend(self.take_wide());
            }
            self.shards.clear();
        } else if self.shards.len() == DATA {
            let base = self.next - DATA as u32;
            let extra = self.extra_parities(base);
            output.push(self.envelope(TYPE_PARITY, &self.parity(0)));
            output.extend(extra);
            self.shards.clear();
        }
        output
    }
    /// The wide parity of the bare groups that wait for one.
    fn take_wide(&mut self) -> Option<Vec<u8>> {
        if self.wide_groups == 0 {
            return None;
        }
        let mut sum = std::mem::take(&mut self.wide);
        let groups = std::mem::take(&mut self.wide_groups);
        if self.wide_conversation.len() != 4 || sum.len() < 6 {
            return None;
        }
        // The conversation where a data shard has it, as in a partial parity.
        sum[2..6].copy_from_slice(&self.wide_conversation);
        let mut packet = Vec::with_capacity(sum.len() + 6);
        packet.extend(self.wide_at.to_le_bytes());
        packet.extend([KIND_WIDE, groups as u8]);
        packet.extend_from_slice(&sum);
        Some(packet)
    }
    /// Whether packets wait that a parity should cover once nothing more follows.
    fn unprotected(&self) -> bool {
        self.wide_groups > 0 || !self.shards.is_empty() && self.worth_repair
    }
    /// The parity of the group's shards for parity row `row`.
    fn parity(&self, row: usize) -> Vec<u8> {
        let mut parity = vec![0; self.shards.iter().map(Vec::len).max().unwrap_or(0)];
        let coefficients = parity_row(row);
        for (index, shard) in self.shards.iter().enumerate() {
            multiply_add(&mut parity, shard, coefficients[index]);
        }
        parity
    }
    /// The extra parity packets of the group that starts at `base` (its shards so far).
    fn extra_parities(&self, base: u32) -> Vec<Vec<u8>> {
        let count = self.shards.len();
        if count == 0 || self.shards[0].len() < 6 {
            return Vec::new();
        }
        (1..=self.extra.min(MAX_EXTRA))
            .map(|row| {
                let mut parity = self.parity(row);
                // These rows do not sum to one, so the conversation is put where a data shard
                // has it, for demultiplexing; the repair restores it (it is the same in every
                // shard of a session).
                parity[2..6].copy_from_slice(&self.shards[0][2..6]);
                let mut packet = Vec::with_capacity(parity.len() + 6);
                packet.extend((base + DATA as u32).to_le_bytes());
                packet.extend([KIND_EXTRA, (row as u8) << 4 | count as u8]);
                packet.extend_from_slice(&parity);
                packet
            })
            .collect()
    }
    /// Ends a group that is not full with a parity packet for the shards it has (and its extra
    /// parities), or nothing when there are none. The next data packet starts a new group (the
    /// unused slots are skipped).
    fn flush(&mut self) -> Vec<Vec<u8>> {
        let wide = self.take_wide();
        let count = self.shards.len();
        // Every KCP packet has its 24-byte header; the conversation is at shard bytes 2..6.
        // Lone acknowledgements wait for company: the group stays open.
        if count == 0 || self.shards[0].len() < 6 || !self.worth_repair {
            return wide.into_iter().collect();
        }
        let mut parity = self.parity(0);
        // A full row of coefficients sums to one, so a full group's parity carries the
        // conversation where a data shard has it; a partial row does not. The conversation is
        // the same in every shard (one KCP session per sink), so those four bytes are not needed
        // for the repair: they carry the conversation itself, for demultiplexing.
        parity[2..6].copy_from_slice(&self.shards[0][2..6]);
        let base = self.next - count as u32;
        let mut packet = Vec::with_capacity(parity.len() + 6);
        packet.extend((base + DATA as u32).to_le_bytes());
        packet.extend([KIND_PARTIAL, count as u8]);
        packet.extend_from_slice(&parity);
        let mut output: Vec<Vec<u8>> = wide.into_iter().collect();
        output.push(packet);
        output.extend(self.extra_parities(base));
        // A group never crosses PAWS (a multiple of SHARDS), so `base + SHARDS` is at most PAWS.
        self.next = base + SHARDS;
        if self.next == PAWS {
            self.next = 0;
        }
        self.shards.clear();
        output
    }
    fn envelope(&mut self, kind: u16, shard: &[u8]) -> Vec<u8> {
        let mut packet = Vec::with_capacity(shard.len() + 6);
        packet.extend(self.next.to_le_bytes());
        packet.extend(kind.to_le_bytes());
        packet.extend_from_slice(shard);
        self.next += 1;
        if self.next == PAWS {
            self.next = 0;
        }
        packet
    }
}
struct FecGroup {
    id: u32,
    /// Data shards 0..10, then the group's own parity.
    shards: [Option<Vec<u8>>; 11],
    /// Extra parities, rows 1..=3.
    extra: [Option<Vec<u8>>; MAX_EXTRA],
    delivered: [bool; 10],
    /// Which of the data shards and the group's own parity arrived (not repaired), bit per slot.
    arrived: u16,
    /// How many data shards the parities cover: 10, or fewer for a partial group; `None` until
    /// a parity said so.
    covered: Option<usize>,
    /// The sender gave this group no parity of its own.
    bare: bool,
    /// The wide parity numbered in this group: how many groups it covers, and its bytes.
    wide: Option<(usize, Vec<u8>)>,
}
impl FecGroup {
    fn new(id: u32) -> Self {
        Self {
            id,
            shards: std::array::from_fn(|_| None),
            extra: std::array::from_fn(|_| None),
            delivered: [false; 10],
            arrived: 0,
            covered: None,
            bare: false,
            wide: None,
        }
    }
    /// How many of this group's data shards and own parity were lost on the way, as far as the
    /// receiver can tell (a partial group whose parities were all lost counts up to the last data
    /// shard that arrived).
    fn losses(&self) -> usize {
        let covered = self.covered.unwrap_or_else(|| {
            (0..DATA).rev().find(|&slot| self.arrived & 1 << slot != 0).map_or(0, |slot| slot + 1)
        });
        let data = (0..covered).filter(|&slot| self.arrived & 1 << slot == 0).count();
        data + usize::from(!self.bare && self.arrived & 1 << DATA == 0)
    }
}
/// What an envelope is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Envelope {
    Data,
    /// Data of a group without a parity of its own.
    Bare,
    /// The parity of this many whole groups, the last of them the one it is numbered in.
    Wide(usize),
    /// The group's own parity, covering its first `n` data shards.
    Parity(usize),
    /// Extra parity row `row` (1..=3), covering the first `covered` data shards.
    Extra { row: usize, covered: usize },
    Report,
}
/// What an envelope is, or `None` for nothing this version reads.
fn envelope_kind(seq: u32, kind: u16) -> Option<Envelope> {
    let slot = (seq % SHARDS) as usize;
    let [low, high] = kind.to_le_bytes();
    if low == KIND_REPORT && high == REPORT_VERSION {
        Some(Envelope::Report)
    } else if seq >= PAWS {
        None
    } else if slot < DATA && kind == TYPE_DATA {
        Some(Envelope::Data)
    } else if slot < DATA && kind == TYPE_DATA_BARE {
        Some(Envelope::Bare)
    } else if slot == DATA && low == KIND_WIDE && (1..=WIDE_GROUPS).contains(&usize::from(high)) {
        Some(Envelope::Wide(usize::from(high)))
    } else if slot == DATA && kind == TYPE_PARITY {
        Some(Envelope::Parity(DATA))
    } else if slot == DATA && low == KIND_PARTIAL && (1..DATA).contains(&usize::from(high)) {
        Some(Envelope::Parity(usize::from(high)))
    } else if slot == DATA && low == KIND_EXTRA {
        let (row, covered) = (usize::from(high >> 4), usize::from(high & 0x0f));
        ((1..=MAX_EXTRA).contains(&row) && (1..=DATA).contains(&covered))
            .then_some(Envelope::Extra { row, covered })
    } else {
        None
    }
}

/// Losses per group seen by a receiver: how many groups lost 0, 1, 2, 3, or 4 and more of their
/// data shards and own parity.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct LossCounts([u32; 5]);
impl LossCounts {
    fn groups(&self) -> u32 {
        self.0.iter().sum()
    }
    fn add(&mut self, losses: usize) {
        let bucket = &mut self.0[losses.min(4)];
        *bucket = bucket.saturating_add(1);
    }
}

/// A loss report for the conversation `conversation`.
fn report_packet(conversation: u32, counts: &LossCounts) -> Vec<u8> {
    let mut packet = Vec::with_capacity(REPORT_LEN);
    packet.extend(0u32.to_le_bytes());
    packet.extend([KIND_REPORT, REPORT_VERSION, FEATURE_WIDE, 0]);
    packet.extend(conversation.to_le_bytes());
    packet.extend(counts.groups().to_le_bytes());
    for count in counts.0 {
        packet.extend(count.to_le_bytes());
    }
    packet
}

/// The loss counts in a report packet (already matched to its conversation), and whether its sender
/// repairs with wide parities.
fn read_report(packet: &[u8]) -> Option<(LossCounts, bool)> {
    if packet.len() < REPORT_LEN {
        return None;
    }
    let word = |at: usize| u32::from_le_bytes(packet[at..at + 4].try_into().unwrap());
    let counts = LossCounts(std::array::from_fn(|index| word(16 + 4 * index)));
    (counts.groups() == word(12)).then_some((counts, packet[6] & FEATURE_WIDE != 0))
}

#[derive(Default)]
struct FecDecoder {
    groups: VecDeque<FecGroup>,
    /// Losses of the groups that left the window since the last report.
    losses: LossCounts,
    /// Plain KCP: packets are KCP packets as they are.
    plain: bool,
}
impl FecDecoder {
    fn new(plain: bool) -> Self {
        Self { plain, ..Self::default() }
    }
    fn decode(&mut self, packet: &[u8], mtu: usize) -> Vec<Vec<u8>> {
        if self.plain {
            return if plain_conversation(packet, mtu).is_some() { vec![packet.to_vec()] } else { vec![] };
        }
        if packet.len() < 8 || packet.len() > mtu {
            return vec![];
        }
        let seq = u32::from_le_bytes(packet[0..4].try_into().unwrap());
        let kind = u16::from_le_bytes(packet[4..6].try_into().unwrap());
        let slot = (seq % SHARDS) as usize;
        let Some(envelope) = envelope_kind(seq, kind) else {
            return vec![];
        };
        match envelope {
            Envelope::Report => return vec![],
            Envelope::Data | Envelope::Bare if shard_payload(&packet[6..]).is_none() => return vec![],
            Envelope::Parity(covered) if covered < DATA && packet.len() < 12 => return vec![],
            Envelope::Extra { .. } | Envelope::Wide(_) if packet.len() < 12 => return vec![],
            _ => {}
        }
        let id = seq / SHARDS;
        let index = if let Some(index) = self.groups.iter().position(|g| g.id == id) {
            index
        } else {
            if self.groups.len() == MAX_GROUPS
                && let Some(old) = self.groups.pop_front()
            {
                self.losses.add(old.losses());
            }
            self.groups.push_back(FecGroup::new(id));
            self.groups.len() - 1
        };
        if let Envelope::Wide(groups) = envelope {
            if self.groups[index].wide.is_some() {
                return vec![];
            }
            self.groups[index].wide = Some((groups, packet[6..].to_vec()));
            // Whole groups, whatever of them arrived.
            for group in &mut self.groups {
                if group.id <= id && id - group.id < groups as u32 {
                    group.bare = true;
                    group.covered = Some(DATA);
                }
            }
            let mut output = Vec::new();
            self.repair_wide(id, &mut output);
            return output;
        }
        let group = &mut self.groups[index];
        let place = match envelope {
            Envelope::Extra { row, .. } => &mut group.extra[row - 1],
            _ => &mut group.shards[slot],
        };
        if place.is_some() {
            return vec![];
        }
        *place = Some(packet[6..].to_vec());
        match envelope {
            Envelope::Parity(covered) | Envelope::Extra { covered, .. } => {
                if group.covered.is_some_and(|known| known != covered) {
                    // Parities that disagree on the group: repair nothing from this one.
                    match envelope {
                        Envelope::Extra { row, .. } => group.extra[row - 1] = None,
                        _ => group.shards[slot] = None,
                    }
                    return vec![];
                }
                group.covered = Some(covered);
            }
            _ => {}
        }
        if !matches!(envelope, Envelope::Extra { .. }) {
            group.arrived |= 1 << slot;
        }
        let mut output = Vec::new();
        if matches!(envelope, Envelope::Data | Envelope::Bare) {
            group.bare = envelope == Envelope::Bare;
            output.push(
                shard_payload(group.shards[slot].as_ref().unwrap())
                    .unwrap()
                    .to_vec(),
            );
            group.delivered[slot] = true;
        }
        repair(group, &mut output);
        if group.bare {
            // A packet that arrives after its wide parity may leave just one missing.
            for last in id..id + WIDE_GROUPS as u32 {
                self.repair_wide(last, &mut output);
            }
        }
        output
    }
    /// Repairs the one data shard missing among the groups of the wide parity numbered in group
    /// `last`, if there is such a parity and just one is missing.
    fn repair_wide(&mut self, last: u32, output: &mut Vec<Vec<u8>>) {
        let Some((count, parity)) = self.groups.iter().find(|group| group.id == last).and_then(|group| group.wide.as_ref()) else {
            return;
        };
        let covered = |id: u32| id <= last && last - id < *count as u32;
        let (mut present, mut missing) = (0, None);
        for (index, group) in self.groups.iter().enumerate().filter(|(_, group)| covered(group.id)) {
            present += 1;
            for slot in (0..DATA).filter(|&slot| group.shards[slot].is_none()) {
                if missing.replace((index, slot)).is_some() {
                    return;
                }
            }
        }
        // A group nothing arrived of is not here at all.
        let (true, Some((index, slot))) = (present == *count, missing) else {
            return;
        };
        let mut recovered = parity.clone();
        for shard in self.groups.iter().filter(|group| covered(group.id)).flat_map(|group| group.shards[..DATA].iter().flatten()) {
            if shard.len() > recovered.len() {
                return;
            }
            for (sum, byte) in recovered.iter_mut().zip(shard) {
                *sum ^= byte;
            }
        }
        // Every shard of a session has the same conversation there, and so has the parity.
        recovered[2..6].copy_from_slice(&parity[2..6]);
        if let Some(payload) = shard_payload(&recovered) {
            output.push(payload.to_vec());
            let group = &mut self.groups[index];
            group.delivered[slot] = true;
            group.shards[slot] = Some(recovered);
        }
    }
    /// The losses counted since the last call, and starts counting again.
    fn take_losses(&mut self) -> LossCounts {
        std::mem::take(&mut self.losses)
    }
}

/// Repairs the lost data shards of `group` when it has as many parities as lost shards, and adds
/// those not yet delivered to `output`.
fn repair(group: &mut FecGroup, output: &mut Vec<Vec<u8>>) {
    let covered = group.covered.unwrap_or(DATA);
    let missing: Vec<usize> = (0..covered).filter(|&i| group.shards[i].is_none()).collect();
    if missing.is_empty() {
        return;
    }
    // The parities at hand, as (row, bytes).
    let parities: Vec<(usize, &Vec<u8>)> = group.shards[DATA]
        .iter()
        .map(|parity| (0, parity))
        .chain(group.extra.iter().enumerate().filter_map(|(index, parity)| parity.as_ref().map(|p| (index + 1, p))))
        .take(missing.len())
        .collect();
    if parities.len() < missing.len() {
        return;
    }
    let length = parities[0].1.len();
    if length < 6
        || parities.iter().any(|(_, parity)| parity.len() != length)
        || group.shards[..covered].iter().flatten().any(|shard| shard.len() > length)
    {
        return;
    }
    // Every shard of a session carries the same conversation at bytes 2..6. A partial or extra
    // parity has it put there instead of its own bytes, so a repair with one of them restores
    // those bytes from it; a full group's own parity is the true sum there.
    let substituted = covered < DATA || parities.iter().any(|(row, _)| *row > 0);
    let conversation: [u8; 4] = parities[0].1[2..6].try_into().unwrap();
    // What each parity holds of the lost shards alone: the parity minus the shards at hand.
    let mut residuals: Vec<Vec<u8>> = parities
        .iter()
        .map(|(row, parity)| {
            let mut residual = (*parity).clone();
            let coefficients = parity_row(*row);
            for (index, shard) in group.shards[..covered].iter().enumerate() {
                if let Some(shard) = shard {
                    multiply_add(&mut residual, shard, coefficients[index]);
                }
            }
            residual
        })
        .collect();
    // residual[r] = sum over lost k of coefficient(row r, lost k) * shard k: solve for the shards.
    let matrix: Vec<Vec<u8>> = parities
        .iter()
        .map(|(row, _)| missing.iter().map(|&lost| parity_row(*row)[lost]).collect())
        .collect();
    let Some(inverse) = invert(matrix) else {
        return;
    };
    for (k, &lost) in missing.iter().enumerate() {
        let mut recovered = vec![0; length];
        for (r, residual) in residuals.iter_mut().enumerate() {
            multiply_add(&mut recovered, residual, inverse[k][r]);
        }
        if substituted {
            recovered[2..6].copy_from_slice(&conversation);
        }
        if let Some(payload) = shard_payload(&recovered) {
            if !group.delivered[lost] {
                output.push(payload.to_vec());
                group.delivered[lost] = true;
            }
            group.shards[lost] = Some(recovered);
        }
    }
}

/// The inverse of a square matrix over GF(256), or `None` when it has none.
fn invert(mut matrix: Vec<Vec<u8>>) -> Option<Vec<Vec<u8>>> {
    let size = matrix.len();
    let mut inverse: Vec<Vec<u8>> = (0..size).map(|i| (0..size).map(|j| u8::from(i == j)).collect()).collect();
    for column in 0..size {
        let pivot = (column..size).find(|&row| matrix[row][column] != 0)?;
        matrix.swap(column, pivot);
        inverse.swap(column, pivot);
        let scale = gf_inverse(matrix[column][column]);
        for value in matrix[column].iter_mut().chain(inverse[column].iter_mut()) {
            *value = gf_multiply(*value, scale);
        }
        for row in 0..size {
            let factor = matrix[row][column];
            if row != column && factor != 0 {
                for j in 0..size {
                    matrix[row][j] ^= gf_multiply(factor, matrix[column][j]);
                    inverse[row][j] ^= gf_multiply(factor, inverse[column][j]);
                }
            }
        }
    }
    Some(inverse)
}

fn shard_payload(shard: &[u8]) -> Option<&[u8]> {
    if shard.len() < 2 {
        return None;
    }
    let size = u16::from_le_bytes(shard[..2].try_into().ok()?) as usize;
    (size >= 2 && size <= shard.len()).then(|| &shard[2..size])
}

fn fec_conversation(packet: &[u8], mtu: usize) -> Option<u32> {
    if packet.len() < 32 || packet.len() > mtu {
        return None;
    }
    let seq = u32::from_le_bytes(packet[..4].try_into().ok()?);
    let kind = u16::from_le_bytes(packet[4..6].try_into().ok()?);
    let envelope = envelope_kind(seq, kind)?;
    if matches!(envelope, Envelope::Data | Envelope::Bare) && shard_payload(&packet[6..])?.len() < 24 {
        return None;
    }
    // All KCP packets in a FEC group share a conversation. The parity row
    // sums to one in GF(256), so these four bytes are preserved in parity;
    // a partial, extra or wide parity and a report carry them as they are.
    let conversation = u32::from_le_bytes(packet[8..12].try_into().ok()?);
    (conversation != 0).then_some(conversation)
}

/// Whether `packet` is a loss report.
fn is_report(packet: &[u8]) -> bool {
    packet.len() >= 6 && packet[4] == KIND_REPORT && packet[5] == REPORT_VERSION
}

/// The conversation of a plain KCP packet (no FEC envelope): its first four bytes, when the
/// command byte after them is one of KCP's (push, ack, window ask, window tell).
fn plain_conversation(packet: &[u8], mtu: usize) -> Option<u32> {
    if packet.len() < 24 || packet.len() > mtu || !(81..=84).contains(&packet[4]) {
        return None;
    }
    let conversation = u32::from_le_bytes(packet[..4].try_into().ok()?);
    (conversation != 0).then_some(conversation)
}
/// The conversation of a packet, with or without the FEC envelope.
fn conversation_of(packet: &[u8], mtu: usize, plain: bool) -> Option<u32> {
    if plain { plain_conversation(packet, mtu) } else { fec_conversation(packet, mtu) }
}

/// MTU discovery: a probe. Its fifth byte is neither a FEC kind nor a KCP command, so earlier
/// FEC-UDP versions ignore it; a plain KCP server before 0.15.0 would not, which is why plain
/// KCP probes only where both ends turned discovery on.
const PROBE: u8 = 0xf6;
/// The client asks: answer me with a packet of this size.
const PROBE_ASK: u8 = 1;
/// The server's answer, as large as the question.
const PROBE_ANSWER: u8 = 2;
/// The client tells the size it settled on, which the server then uses for its session too.
const PROBE_SETTLE: u8 = 3;
/// Id, marker, type, length, settled size and two spare bytes.
const PROBE_HEADER: usize = 12;
/// How long a client trusts what it found for a server, and a server what a client settled on.
const PROBE_KEEP: Duration = Duration::from_secs(600);
/// How long a client waits for answers before it keeps the configured size.
const PROBE_WAIT: Duration = Duration::from_millis(1500);
/// After the first answer, how long a client waits for answers to larger probes.
const PROBE_LINGER: Duration = Duration::from_millis(400);
/// Sizes tried below the configured one (whole UDP payloads).
const PROBE_SIZES: [usize; 15] = [1472, 1450, 1400, 1350, 1300, 1280, 1240, 1200, 1150, 1100, 1000, 900, 800, 700, 600];

/// A probe packet of `size` bytes. The bytes after the header are not all zero, like any other
/// encrypted traffic.
fn probe_packet(id: u32, kind: u8, size: usize, settled: u16) -> Vec<u8> {
    let size = size.max(PROBE_HEADER);
    let mut packet = Vec::with_capacity(size);
    packet.extend(id.to_le_bytes());
    packet.extend([PROBE, kind]);
    packet.extend((size as u16).to_le_bytes());
    packet.extend(settled.to_le_bytes());
    packet.extend([0, 0]);
    let mut state = u64::from(id) | 1;
    while packet.len() < size {
        // xorshift: filler only, nothing depends on it.
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        packet.push(state as u8);
    }
    packet
}
/// The id, type and settled size of a probe packet.
fn read_probe(packet: &[u8]) -> Option<(u32, u8, u16)> {
    if packet.len() < PROBE_HEADER || packet[4] != PROBE || !(PROBE_ASK..=PROBE_SETTLE).contains(&packet[5]) {
        return None;
    }
    if usize::from(u16::from_le_bytes(packet[6..8].try_into().ok()?)) != packet.len() {
        return None;
    }
    let id = u32::from_le_bytes(packet[..4].try_into().ok()?);
    (id != 0).then(|| (id, packet[5], u16::from_le_bytes(packet[8..10].try_into().unwrap())))
}
/// The sizes a client tries: the configured one, then smaller ones down to 600.
fn probe_sizes(configured: usize) -> Vec<usize> {
    std::iter::once(configured).chain(PROBE_SIZES.iter().copied().filter(|&size| size < configured)).collect()
}
type FoundSizes = Mutex<HashMap<SocketAddr, (Option<usize>, Instant)>>;
fn found_sizes() -> &'static FoundSizes {
    static FOUND: OnceLock<FoundSizes> = OnceLock::new();
    FOUND.get_or_init(|| Mutex::new(HashMap::new()))
}
/// MTU discovery: the largest packet (up to `configured`) that reaches `peer` and comes back the
/// same size, or `None` when no probe was answered (a server before 0.15.0, or probes blocked):
/// the configured size is then used as before. What was found is kept for ten minutes, and told
/// to the server each time. On plain UDP the probes leave from a socket of their own, so a server
/// that takes them for something else (a plain KCP server before 0.15.0 starts a session for any
/// new address) never mixes them up with the tunnel's own packets.
async fn discover_mtu(network: &NetworkSocket, peer: SocketAddr, configured: usize, local: Option<&str>) -> Option<usize> {
    let own;
    let network = match network {
        NetworkSocket::Udp(_) => {
            let socket = crate::carrier::udp_for_peer(peer, local).await.ok()?;
            socket.connect(peer).await.ok()?;
            own = NetworkSocket::Udp(socket);
            &own
        }
        other => other,
    };
    let known = {
        let mut found = found_sizes().lock().unwrap_or_else(|e| e.into_inner());
        found.retain(|_, (_, when)| when.elapsed() < PROBE_KEEP);
        found.get(&peer).map(|(size, _)| *size)
    };
    let size = match known {
        Some(size) => size,
        None => {
            let size = probe(network, peer, configured).await;
            found_sizes().lock().unwrap_or_else(|e| e.into_inner()).insert(peer, (size, Instant::now()));
            if let Some(size) = size
                && size < configured
            {
                tracing::info!(peer = %peer, size, configured, "path MTU: smaller packets than configured get through; using the smaller size");
            }
            size
        }
    };
    if let Some(size) = size {
        let settle = probe_packet(probe_id(), PROBE_SETTLE, PROBE_HEADER, size as u16);
        for _ in 0..3 {
            let _ = network.send_to(&settle, peer).await;
        }
    }
    size
}
fn probe_id() -> u32 {
    let mut bytes = [0u8; 4];
    let _ = rustls::crypto::ring::default_provider().secure_random.fill(&mut bytes);
    u32::from_le_bytes(bytes).max(1)
}
async fn probe(network: &NetworkSocket, peer: SocketAddr, configured: usize) -> Option<usize> {
    let sizes = probe_sizes(configured);
    let base = probe_id().min(u32::MAX - 64);
    for _ in 0..2 {
        for (index, &size) in sizes.iter().enumerate() {
            let _ = network.send_to(&probe_packet(base + index as u32, PROBE_ASK, size, 0), peer).await;
        }
    }
    let started = Instant::now();
    let mut first: Option<Instant> = None;
    let mut best: Option<usize> = None;
    let mut received = Incoming::new();
    loop {
        let mut until = started + PROBE_WAIT;
        if let Some(first) = first {
            until = until.min(first + PROBE_LINGER);
        }
        if best == Some(configured) || Instant::now() >= until {
            break;
        }
        let Ok(Ok(count)) = tokio::time::timeout_at(until, network.recv_batch(&mut received)).await else {
            break;
        };
        for index in 0..count {
            let (packet, _) = received.packet(index);
            let Some((id, PROBE_ANSWER, _)) = read_probe(packet) else { continue };
            let Some(&size) = id.checked_sub(base).and_then(|index| sizes.get(index as usize)) else { continue };
            if packet.len() == size {
                best = Some(best.map_or(size, |best: usize| best.max(size)));
                first.get_or_insert_with(Instant::now);
            }
        }
    }
    best
}

/// Adaptive FEC on the sending side: how many extra parities each group gets, from the peer's
/// loss reports.
struct ParityControl {
    /// Extra parity rows the sender may use at most (`parity_max - 1`).
    most: usize,
    state: Mutex<ParityState>,
    /// The extra parity rows in use now, for the encoder.
    extra: AtomicUsize,
    /// Whether this end may save parity (`FecOptions::shared_groups`: how many groups share), and whether it does now.
    may_save: usize,
    saving: AtomicBool,
}
#[derive(Default)]
struct ParityState {
    /// Reports in a row without real losses.
    clean: u32,
    /// Recent reports, each older one counting a fifth less.
    recent: [f64; 5],
    /// Reports in a row that would take fewer extra parities than are in use.
    calm: u32,
    /// When the last report came (`None` before the first: the peer may not send any).
    heard: Option<Instant>,
}
/// A sender stops adding extra parity when it hears no report for this long.
const REPORT_SILENCE: Duration = Duration::from_secs(30);
/// Receivers report this often (when groups arrived).
const REPORT_EVERY: Duration = Duration::from_secs(1);
/// Reports in a row that must call for fewer extra parities before one is removed.
const CALM_REPORTS: u32 = 10;
/// One more parity costs about a tenth more packets; it is added only when it would repair at
/// least this share of groups (those that lose exactly one packet more than the parities in use
/// cover), which otherwise wait a round trip for a resend. Measured on a real Iran path whose
/// losses come in bursts (3.8% of groups lost three or more), aiming to repair nearly every group
/// took three extra parities: 26% more packets for no more speed.
const WORTH_A_PARITY: f64 = 0.03;
/// `parity_span` starts after this many reports in a row with at most `CLEAN_LOSS` of the packets
/// lost, and ends with the first report above `REAL_LOSS`. At 0.3% one group of forty in 150 loses
/// two packets, which a wide parity cannot repair.
const CLEAN_REPORTS: u32 = 5;
const CLEAN_LOSS: f64 = 0.001;
const REAL_LOSS: f64 = 0.003;
/// The share of packets lost in groups with these loss counts.
fn lost_share(counts: &[f64; 5]) -> f64 {
    let groups: f64 = counts.iter().sum();
    let lost: f64 = counts.iter().enumerate().map(|(losses, groups)| losses as f64 * groups).sum();
    if groups > 0.0 { lost / (groups * f64::from(SHARDS)) } else { 0.0 }
}
impl ParityControl {
    fn new(parity_max: u8, may_save: usize) -> Self {
        Self {
            most: usize::from(parity_max.saturating_sub(1)).min(MAX_EXTRA),
            state: Mutex::new(ParityState::default()),
            extra: AtomicUsize::new(0),
            may_save,
            saving: AtomicBool::new(false),
        }
    }
    /// How many new groups share a parity (0 = each has its own): only while reports keep coming.
    fn saving(&self) -> usize {
        if !self.saving.load(Ordering::Relaxed) {
            return 0;
        }
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.heard.is_some_and(|heard| heard.elapsed() <= REPORT_SILENCE) { self.may_save } else { 0 }
    }
    /// Starts or ends saving parity. `wide`: the peer repairs with wide parities.
    fn judge_saving(&self, state: &mut ParityState, counts: &LossCounts, wide: bool) {
        let now = lost_share(&counts.0.map(f64::from));
        let recent = lost_share(&state.recent);
        // One lost packet in a second of light traffic is a large share and says little.
        let real = recent > REAL_LOSS || now > REAL_LOSS && counts.groups() >= 40;
        state.clean = if real || recent > CLEAN_LOSS { 0 } else { state.clean.saturating_add(1) };
        let saving = self.saving.load(Ordering::Relaxed);
        let next = self.may_save > 1 && wide && !real && (saving || state.clean >= CLEAN_REPORTS);
        if next != saving {
            self.saving.store(next, Ordering::Relaxed);
            tracing::info!(
                lost = format!("{:.2}%", 100.0 * recent.max(now)),
                "fec: {}",
                if next { "nothing is being lost; fewer repair packets from now on" } else { "losses reported; one repair packet per 10 again" }
            );
        }
    }
    /// Extra parity rows for the next group: none until a report was heard recently.
    fn extra(&self) -> usize {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.heard.is_none_or(|heard| heard.elapsed() > REPORT_SILENCE) {
            return 0;
        }
        self.extra.load(Ordering::Relaxed)
    }
    fn on_report(&self, counts: &LossCounts, wide: bool) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.heard = Some(Instant::now());
        if counts.groups() == 0 {
            return;
        }
        for (recent, &count) in state.recent.iter_mut().zip(&counts.0) {
            *recent = *recent * 0.8 + f64::from(count);
        }
        self.judge_saving(&mut state, counts, wide);
        let total: f64 = state.recent.iter().sum();
        if total < 20.0 || self.most == 0 {
            return;
        }
        // One parity at a time, while the next one would repair enough groups: going from `n` to
        // `n + 1` extra repairs the groups that lost exactly `n + 2` (four or more for the last).
        let mut wanted = 0;
        while wanted < self.most && state.recent[(wanted + 2).min(4)] / total >= WORTH_A_PARITY {
            wanted += 1;
        }
        let current = self.extra.load(Ordering::Relaxed);
        let next = if wanted > current {
            state.calm = 0;
            wanted
        } else if wanted < current {
            state.calm += 1;
            if state.calm >= CALM_REPORTS {
                state.calm = 0;
                current - 1
            } else {
                current
            }
        } else {
            state.calm = 0;
            current
        };
        if next != current {
            self.extra.store(next, Ordering::Relaxed);
            let percent = |from: usize| 100.0 * state.recent[from..].iter().sum::<f64>() / total;
            tracing::info!(
                extra = next,
                losing_1 = format!("{:.1}%", percent(1)),
                losing_2 = format!("{:.1}%", percent(2)),
                losing_3 = format!("{:.1}%", percent(3)),
                "fec: extra parity per group of 10 changed (share of groups that lost 1, 2, 3 or more packets on the way here)"
            );
        }
    }
}

/// Sets the receive and send buffers of a UDP socket. The kernel caps the value at
/// `net.core.rmem_max` / `wmem_max`.
pub fn set_udp_buffers(socket: &UdpSocket, bytes: usize) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let value = i32::try_from(bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "socket buffer too large"))?;
        for option in [libc::SO_RCVBUF, libc::SO_SNDBUF] {
            // SAFETY: the pointer addresses a live i32 for the duration of this call.
            let result = unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    libc::SOL_SOCKET,
                    option,
                    (&value as *const i32).cast(),
                    std::mem::size_of::<i32>() as libc::socklen_t,
                )
            };
            if result < 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (socket, bytes);
    Ok(())
}

/// The secondary knock address used by older FEC-UDP peers.
pub fn knock_address(address: SocketAddr) -> SocketAddr {
    let port = if address.port() <= 55_535 {
        address.port() + 10_000
    } else {
        address.port() - 1000
    };
    SocketAddr::new(address.ip(), port)
}
async fn resolve(addr: &str) -> Result<SocketAddr> {
    tokio::net::lookup_host(addr)
        .await
        .context("resolve fec peer")?
        .next()
        .context("fec peer has no address")
}
async fn knock_on(socket: &UdpSocket, attempt: Duration) -> Result<()> {
    for index in 0..3 {
        socket.send(b"P").await?;
        let mut response = [0; 32];
        if let Ok(Ok(1)) = timeout(attempt, socket.recv(&mut response)).await
            && response[0] == b'A'
        {
            return Ok(());
        }
        if index < 2 {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
    anyhow::bail!("no knock acknowledgement")
}

async fn knock(data: &UdpSocket, peer: SocketAddr, total: Duration, local: Option<&str>) -> Result<()> {
    let attempt = (total / 3).clamp(Duration::from_millis(500), Duration::from_secs(3));
    // Use the actual data socket so the knock follows the same NAT mapping.
    // Older servers only answer on the secondary port. Overlap the retries
    // and let either succeed even if the other receives an ICMP error.
    let secondary = knock_address(peer);
    let legacy = async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let socket = crate::carrier::udp_for_peer(secondary, local).await?;
        socket.connect(secondary).await?;
        knock_on(&socket, attempt).await
    };
    tokio::select! {
        Ok(()) = knock_on(data, attempt) => Ok(()),
        Ok(()) = legacy => Ok(()),
        else => anyhow::bail!(
            "fec-udp knock failed on UDP ports {} and {}. Check the tunnel port and update both peers if the secondary port is blocked",
            peer.port(), secondary.port()
        ),
    }
}

fn admit_knock(knocks: &mut HashMap<IpAddr, Instant>, ip: IpAddr, limit: usize) {
    // Keep a full table from locking out new clients.
    if knocks.len() >= limit && !knocks.contains_key(&ip)
        && let Some(oldest) = knocks.iter().min_by_key(|(_, time)| **time).map(|(ip, _)| *ip)
    {
        knocks.remove(&oldest);
    }
    knocks.insert(ip, Instant::now());
}

struct TaskGuard(JoinHandle<()>);
impl Drop for TaskGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}
/// Paces writes into a KCP stream by its own measured round-trip time (`FecOptions::pacer`), the
/// same idea as `sndwnd` but driven by delay instead of a fixed packet count: the rate grows while
/// RTT stays near its observed minimum, and shrinks once RTT grows past that (a queue building
/// somewhere), independent of loss. Delay, not loss, because on these links loss is often ordinary
/// path noise rather than congestion, and treating it as congestion punishes a clean but lossy path.
struct Pacer {
    rate: f64,
    min_rate: f64,
    max_rate: f64,
    tokens: f64,
    last_refill: Instant,
    min_rtt: Option<Duration>,
    min_rtt_at: Instant,
    last_tick: Instant,
    wait: Option<Pin<Box<Sleep>>>,
}
/// How often the rate is re-judged against a fresh SRTT sample.
const PACER_TICK: Duration = Duration::from_millis(50);
/// Below this many tokens, a write waits rather than sending a sliver: KCP's own per-segment
/// overhead makes many tiny sends less efficient than a few full ones.
const PACER_MIN_CHUNK: f64 = 1024.0;
/// How far the minimum round-trip time may be trusted before a fresh low sample is required, so a
/// path that got permanently slower is not judged against a stale, now-unreachable floor forever.
const PACER_MIN_RTT_MAX_AGE: Duration = Duration::from_secs(10);
/// The pacer's own floor and ceiling, bytes per second. `sndwnd` and KCP's own window already
/// bound the session; these just keep the pacer from either stalling a session completely or
/// (pointlessly) capping a fast, clean link below what it could otherwise reach.
const PACER_MIN_RATE: f64 = 64_000.0;
const PACER_MAX_RATE: f64 = 500_000_000.0;

impl Pacer {
    fn new(min_rate: f64, max_rate: f64) -> Self {
        let now = Instant::now();
        Self {
            rate: min_rate,
            min_rate,
            max_rate,
            tokens: 0.0,
            last_refill: now,
            min_rtt: None,
            min_rtt_at: now,
            last_tick: now,
            wait: None,
        }
    }

    /// Re-judges the rate from a fresh SRTT sample, at most once per `PACER_TICK`.
    fn observe(&mut self, srtt: Duration) {
        if srtt.is_zero() {
            return; // no sample yet (a fresh session)
        }
        let now = Instant::now();
        if now.duration_since(self.last_tick) < PACER_TICK {
            return;
        }
        self.last_tick = now;
        let stale = now.duration_since(self.min_rtt_at) > PACER_MIN_RTT_MAX_AGE;
        if stale || self.min_rtt.is_none_or(|min| srtt < min) {
            self.min_rtt = Some(srtt);
            self.min_rtt_at = now;
        }
        let min_rtt = self.min_rtt.unwrap_or(srtt);
        // A real ~100ms link's ordinary queueing delay under its own load runs tens of ms above
        // its idle floor (seen directly on a production Iran-foreign link: loaded p95 27-80ms above the
        // idle RTT) - the original min_rtt/8 with a 5ms floor read that as congestion almost every
        // tick and starved the session toward PACER_MIN_RATE instead of settling near what the
        // link can actually sustain.
        let slack = (min_rtt / 3).max(Duration::from_millis(20));
        if srtt > min_rtt + slack {
            self.rate = (self.rate * 0.93).max(self.min_rate);
        } else {
            self.rate = (self.rate * 1.10).min(self.max_rate);
        }
    }

    fn refill(&mut self) {
        let now = Instant::now();
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        self.last_refill = now;
        // A little over one tick's worth of burst, plus a floor so a very low rate still lets a
        // small write through instead of starving entirely.
        let ceiling = self.rate * PACER_TICK.as_secs_f64() * 1.2 + PACER_MIN_CHUNK;
        self.tokens = (self.tokens + self.rate * elapsed).min(ceiling);
    }

    /// `Poll::Pending` while there are not yet `PACER_MIN_CHUNK` tokens to spend; the caller must
    /// not proceed with a write until this returns `Ready`. Spends what it allows up to `want`.
    fn poll_ready(&mut self, cx: &mut TaskContext<'_>, srtt: Duration, want: usize) -> Poll<usize> {
        if let Some(wait) = &mut self.wait {
            match wait.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(()) => self.wait = None,
            }
        }
        self.observe(srtt);
        self.refill();
        if self.tokens < PACER_MIN_CHUNK.min(want as f64) {
            let need = PACER_MIN_CHUNK.min(want as f64) - self.tokens;
            let wait_secs = (need / self.rate.max(1.0)).clamp(0.001, 1.0);
            let mut sleep = Box::pin(tokio::time::sleep(Duration::from_secs_f64(wait_secs)));
            // Poll once now so the timer is armed and this task's waker is registered with it;
            // otherwise nothing would ever wake this write up again.
            let polled = sleep.as_mut().poll(cx);
            debug_assert!(matches!(polled, Poll::Pending));
            self.wait = Some(sleep);
            return Poll::Pending;
        }
        let spend = self.tokens.min(want as f64);
        self.tokens -= spend;
        Poll::Ready(spend as usize)
    }
}

struct GuardedStream {
    stream: KcpStream,
    _bridge: Option<TaskGuard>,
    _tuner: Option<TaskGuard>,
    measurements: Option<tuning::SharedMeasurements>,
    pacer: Option<Pacer>,
}
impl Drop for GuardedStream{
    fn drop(&mut self){
        let bridge=self._bridge.take();let tuner=self._tuner.take();
        let session=self.stream.shared_session();
        if session.kcp_socket().lock().can_close(){return;}
        if let Ok(runtime)=tokio::runtime::Handle::try_current(){
            runtime.spawn(async move{
                let _retained=(bridge,tuner);
                let until=tokio::time::Instant::now()+Duration::from_secs(10);
                while tokio::time::Instant::now()<until&&!session.kcp_socket().lock().can_close(){tokio::time::sleep(Duration::from_millis(10)).await;}
            });
        }
    }
}
impl AsyncRead for GuardedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = out.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, out);
        if let Some(measurements) = &self.measurements {
            measurements
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .read(out.filled().len() - before);
        }
        result
    }
}
impl AsyncWrite for GuardedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        // KCP limits the number of fragments accepted by one send call.
        // AsyncWrite may accept a prefix; write_all handles the remainder.
        let mut size = bytes.len().min(16 * 1024);
        if self.pacer.is_some() {
            let srtt = self.stream.session().kcp_socket().lock().srtt();
            let pacer = self.pacer.as_mut().unwrap();
            match pacer.poll_ready(cx, Duration::from_millis(srtt as u64), size) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(allowed) => size = size.min(allowed.max(1)),
            }
        }
        let result = Pin::new(&mut self.stream).poll_write(cx, &bytes[..size]);
        if let Poll::Ready(Ok(size)) = &result
            && let Some(measurements) = &self.measurements
        {
            measurements
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .written(*size);
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// When packets last crossed in either direction, for the idle clean-up.
#[derive(Default)]
struct Activity(AtomicU64);
fn since_start() -> u64 {
    static START: OnceLock<std::time::Instant> = OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64
}
impl Activity {
    fn touch(&self) {
        self.0.store(since_start(), Ordering::Relaxed);
    }
    fn idle(&self) -> Duration {
        Duration::from_millis(since_start().saturating_sub(self.0.load(Ordering::Relaxed)))
    }
}

/// The most packets that may wait for the socket in one conversation (see `send_queue`).
const DELAYED_PACKETS: usize = 8192;

struct SinkState {
    encoder: FecEncoder,
    encoded: Outgoing,
    /// Counts `send_batch` calls, so the flush task can tell whether anything was sent while it
    /// waited.
    batches: u64,
}
/// Where a KCP session's packets go: FEC-encoded, straight onto the network socket, in the same
/// call that KCP made. (Earlier versions sent them to a loopback socket first, where another
/// task read, encoded and forwarded them.)
struct FecSink {
    outside: Arc<NetworkSocket>,
    peer: SocketAddr,
    mtu: usize,
    state: Arc<Mutex<SinkState>>,
    measurements: Option<tuning::SharedMeasurements>,
    activity: Arc<Activity>,
    /// Encoded packets the socket would not take yet (and every packet of a raw socket, which
    /// only has an async send). Bounded (`FecOptions::send_queue`); a full queue drops, like a
    /// datagram lost on the way, and KCP resends.
    delayed: mpsc::Sender<Vec<u8>>,
    dropped: AtomicU64,
    _delay_task: TaskGuard,
    /// Wakes the flush task when a group was left partial (`None` when partial flush is off).
    partial: Option<Arc<tokio::sync::Notify>>,
    _flush_task: Option<TaskGuard>,
    /// Adaptive FEC: how many extra parities each group gets.
    control: Arc<ParityControl>,
    /// Plain KCP: packets go out as they are, without the FEC envelope.
    plain: bool,
}
impl std::fmt::Debug for FecSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FecSink").field("peer", &self.peer).finish()
    }
}
impl FecSink {
    /// Must be called inside a Tokio runtime.
    fn new(
        outside: Arc<NetworkSocket>,
        peer: SocketAddr,
        mtu: usize,
        measurements: Option<tuning::SharedMeasurements>,
        activity: Arc<Activity>,
        partial_flush: Option<Duration>,
        queue_limit: usize,
        control: Arc<ParityControl>,
    ) -> Self {
        let (delayed, mut queue) = mpsc::channel::<Vec<u8>>(queue_limit.max(1));
        let socket = outside.clone();
        let task = tokio::spawn(async move {
            while let Some(packet) = queue.recv().await {
                if let Err(error) = socket.send_to(&packet, peer).await {
                    tracing::debug!(%error, "fec delayed send failed");
                }
            }
        });
        activity.touch();
        let state = Arc::new(Mutex::new(SinkState {
            encoder: FecEncoder::default(),
            encoded: Outgoing::default(),
            batches: 0,
        }));
        let (partial, flush_task) = match partial_flush {
            Some(delay) => {
                let notify = Arc::new(tokio::sync::Notify::new());
                let task = tokio::spawn(flush_partial_groups(
                    state.clone(),
                    notify.clone(),
                    outside.clone(),
                    peer,
                    delay,
                    control.clone(),
                ));
                (Some(notify), Some(TaskGuard(task)))
            }
            None => (None, None),
        };
        Self {
            outside,
            peer,
            mtu,
            state,
            measurements,
            activity,
            delayed,
            dropped: AtomicU64::new(0),
            _delay_task: TaskGuard(task),
            partial,
            _flush_task: flush_task,
            control,
            plain: false,
        }
    }
}

/// Sends the parity of a partial group once nothing more was sent for `delay`: the last packets
/// of a burst are then protected like the others instead of waiting for KCP's retransmission.
async fn flush_partial_groups(
    state: Arc<Mutex<SinkState>>,
    notify: Arc<tokio::sync::Notify>,
    outside: Arc<NetworkSocket>,
    peer: SocketAddr,
    delay: Duration,
    control: Arc<ParityControl>,
) {
    loop {
        notify.notified().await;
        loop {
            let seen = state.lock().unwrap_or_else(|e| e.into_inner()).batches;
            tokio::time::sleep(delay).await;
            let parities = {
                let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
                if state.batches != seen && state.encoder.unprotected() {
                    // Still sending: the group may fill up by itself.
                    continue;
                }
                state.encoder.extra = control.extra();
                state.encoder.saving = control.saving();
                state.encoder.flush()
            };
            for parity in parities {
                if let Err(error) = outside.send_to(&parity, peer).await {
                    tracing::debug!(%error, "fec partial parity not sent");
                }
            }
            break;
        }
    }
}
impl PacketSink for FecSink {
    fn send_batch(&self, packets: &Outgoing) -> io::Result<()> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let SinkState {
            encoder,
            encoded,
            batches,
        } = &mut *state;
        *batches += 1;
        encoder.extra = self.control.extra();
        encoder.saving = self.control.saving();
        let now = Instant::now();
        for packet in packets.iter() {
            let packet = &packet[..packet.len().min(self.mtu)];
            if let Some(stats) = &self.measurements {
                stats
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .observe(packet, true, now);
            }
            if self.plain {
                encoded.push(packet);
                continue;
            }
            for out in encoder.encode(packet) {
                encoded.push(&out);
            }
        }
        if let Some(partial) = &self.partial
            && encoder.unprotected()
        {
            partial.notify_one();
        }
        self.activity.touch();
        let sent = match &*self.outside {
            NetworkSocket::Udp(socket) => {
                encoded
                    .send(socket, Some(self.peer))
                    .unwrap_or_else(|error| {
                        // As with any datagram that is lost: KCP and the parity cover it.
                        tracing::debug!(%error, "fec send failed");
                        encoded.len()
                    })
            }
            #[cfg(target_os = "linux")]
            NetworkSocket::Raw(_) => 0,
            NetworkSocket::Multipath {..} | NetworkSocket::Lanes(_) => 0,
            // Hopping: straight onto the socket while it takes packets; the rest wait in the queue
            // (which also makes the moves to new ports).
            NetworkSocket::HopClient(client) => encoded.iter().take_while(|packet| client.try_send(packet).unwrap_or(false)).count(),
            NetworkSocket::HopServer(server) => encoded.iter().take_while(|packet| server.try_send_to(packet, self.peer).unwrap_or(false)).count(),
            NetworkSocket::Look(socket) => socket.try_send(encoded, self.peer).unwrap_or_else(|error| {
                tracing::debug!(%error, "fec send failed");
                encoded.len()
            }),
        };
        for packet in encoded.iter().skip(sent) {
            if self.delayed.try_send(packet.to_vec()).is_err() {
                let dropped = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
                if dropped.is_power_of_two() {
                    tracing::debug!(dropped, "fec send queue full; packets dropped");
                }
            }
        }
        encoded.clear();
        Ok(())
    }

    /// Congested at three quarters full: `poll_send` then waits (the KCP window already does the
    /// same at `snd_wnd`/`rmt_wnd`) instead of this sink dropping a packet it never had room to
    /// queue, which used to come back ~one timeout later as a KCP resend of something that was
    /// simply never sent. A quarter of headroom is left so one more burst still queues instead of
    /// drops while the writer notices congestion and backs off.
    fn congested(&self) -> bool {
        self.delayed.capacity() <= self.delayed.max_capacity() / 4
    }
}

pub async fn connect(path: &ClientPath) -> Result<BoxIo> {
    connect_with(path, path.fec.clone()).await
}
/// A plain KCP tunnel on this path: the `kcp` carrier with port hopping or MTU discovery. The
/// packets are KCP packets as they are, so it also reaches a plain KCP server.
pub async fn connect_kcp(path: &ClientPath) -> Result<BoxIo> {
    connect_with(path, FecOptions::for_kcp(&path.kcp)).await
}
async fn connect_with(path: &ClientPath, mut options: FecOptions) -> Result<BoxIo> {
    options.validate()?;
    if path.transport == Transport::Mirage {
        crate::mirage::validate(path.raw.as_ref())?;
    }
    let raw = matches!(
        path.transport,
        Transport::FecRaw | Transport::FecRawGaming | Transport::Mirage
    );
    options.packet_hopping_enabled=path.raw.as_ref().is_some_and(|raw|raw.hopping.enabled);
    if path.transport == Transport::FecRawGaming {
        options.profile = FecProfile::Gaming;
    }
    let lanes = path.transport == Transport::Parallax;
    options.over_udp = !raw && !lanes;
    let hopping = !raw && !lanes && options.hopping.enabled;
    let look = if raw || lanes { crate::udp_look::Look::None } else { options.lookalike };
    if lanes || hopping || !look.is_none() {
        // These packets are authenticated; the knock would only give the port away.
        options.knock = false;
    }
    let peer = if raw {
        let settings = path.raw.as_ref().context("raw carrier options required")?;
        SocketAddr::new(IpAddr::V4(settings.peer_ip), settings.l4_port)
    } else if lanes {
        // Lanes dial the configured address themselves (and again after a break); the FEC layer
        // only needs a stable address for this session.
        "[::1]:1".parse()?
    } else {
        resolve(&path.addr).await?
    };
    let mut mtu = options.envelope_mtu(raw);
    let (network, peer) = if raw {
        (raw_network(path.raw.as_ref(), false, mtu, options.initial_buffer()).await?, peer)
    } else if lanes {
        let key = options
            .parallax_lanes_key
            .clone()
            .context("Parallax packet mode requires tunnel_key")?;
        let client = crate::parallax_lanes::ClientLanes::open(
            path.clone(),
            key,
            crate::parallax_lanes::Settings::from_options(&path.parallax).with_silence(path.fec.lane_silence),
        )?;
        let source = client.source();
        (NetworkSocket::Lanes(crate::parallax_lanes::Lanes::Client(client)), source)
    } else if hopping {
        let client = crate::udp_hop::Client::open(peer, &options.hopping, path.local_address.as_deref()).await?;
        let address = client.peer();
        (NetworkSocket::HopClient(client), address)
    } else {
        let socket = crate::carrier::udp_for_peer(peer, path.local_address.as_deref()).await?;
        socket.connect(peer).await?;
        if options.knock {
            knock(&socket, peer, Duration::from_millis(options.knock_timeout_ms),
                path.local_address.as_deref()).await?;
        }
        if look.is_none() {
            (NetworkSocket::Udp(socket), peer)
        } else {
            let key = options.lookalike_key.as_ref().context("a lookalike requires tunnel_key")?;
            (NetworkSocket::Look(crate::udp_look::Socket::dialing(socket, look, key, peer).await?), peer)
        }
    };
    let outside = Arc::new(if lanes { network } else { network.fallback(&options,false,peer).await? });
    if let Some(limit)=outside.payload_limit(){mtu=mtu.min(limit);ensure!(mtu>=512,"raw Mirage overhead leaves less than the minimum 512-byte FEC MTU; reduce padding/redundancy or increase interface MTU");}
    if raw{let outer=mtu+100+if options.packet_hopping_enabled{crate::port_hop::OVERHEAD}else{0};options.mtu=outer;options.peer_mtu=Some(outer);}
    outside.set_socket_buffer_bytes(options.initial_buffer())?;
    // Packets may arrive as large as configured (a server that missed what was settled).
    let receive_mtu = mtu;
    if !raw && !lanes && options.mtu_discovery
        && let Some(found) = discover_mtu(&outside, peer, mtu, path.local_address.as_deref()).await
    {
        mtu = found.min(mtu);
    }
    let plain = options.plain.is_some();
    let mut kcp = options.kcp(raw);
    kcp.mtu = mtu - options.envelope_room();
    let measurements = tuning::Measurements::shared(&options);
    let registry = TuningRegistry::default();
    if let Some(stats) = &measurements {
        registry
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(0, stats.clone());
    }
    let control = Arc::new(ParityControl::new(options.parity_max, options.shared_groups()));
    let mut sink = FecSink::new(
        outside.clone(),
        peer,
        mtu,
        measurements.clone(),
        Arc::new(Activity::default()),
        if plain { None } else { options.partial_flush() },
        options.send_queue(raw),
        control.clone(),
    );
    sink.plain = plain;
    let stream =
        KcpStream::connect_with_sink(&kcp, Arc::new(sink)).context("open fec KCP session")?;
    let conversation = stream.session().conv().await;
    let session = stream.shared_session();
    let buffers = tuning::SocketBuffers::shared(registry, options.initial_buffer());
    let mut controller = measurements.as_ref().map(|measurements| {
        TaskGuard(tuning::Control::spawn(
            measurements.clone(),
            options.clone(),
            outside.clone(),
            Arc::new(AtomicUsize::new(1)),
            buffers,
            raw,
            stream.shared_session(),
        ))
    });
    if options.adaptive.enabled {
        let path_key = format!("{}|{}|{:?}", peer.ip(), path.local_address.as_deref().unwrap_or(""), path.raw.as_ref().and_then(|r|r.interface.as_deref()));
        let network=outside.clone();
        controller = Some(TaskGuard(crate::adaptive::spawn(stream.shared_session(), options.adaptive.clone(), options.profile == FecProfile::Gaming, path_key,Arc::new(move||network.lane_active()))));
    }
    let receive_measurements = measurements.clone();
    let task = tokio::spawn(async move {
        // Datagrams are read in batches: one system call moves up to 64 of them.
        let mut received = Incoming::new();
        let mut decoder = FecDecoder::new(plain);
        let mut inputs: Vec<Vec<u8>> = Vec::new();
        let mut reports = tokio::time::interval(REPORT_EVERY);
        reports.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let result = tokio::select! {
                result = outside.recv_batch(&mut received) => result,
                _ = reports.tick() => {
                    // Adaptive FEC: tell the server how the groups it sent arrived.
                    let losses = decoder.take_losses();
                    if losses.groups() > 0
                        && let Err(error) = outside.send_to(&report_packet(conversation, &losses), peer).await
                    {
                        tracing::debug!(%error, "fec loss report not sent");
                    }
                    continue;
                }
            };
            let count = match result {
                Ok(count) => count,
                // A connected UDP socket reports an ICMP "port unreachable" (the server restarting,
                // a blip on the path) as an error on the next receive. That is one lost datagram,
                // not the end of the tunnel.
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionRefused
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::Interrupted
                            | io::ErrorKind::WouldBlock
                    ) =>
                {
                    tracing::debug!(%error, "fec receive: transient error");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
                Err(error) => {
                    tracing::debug!(%error, "fec receive stopped");
                    break;
                }
            };
            for index in 0..count {
                let (packet, _) = received.packet(index);
                if conversation_of(packet, receive_mtu, plain) != Some(conversation) {
                    continue;
                }
                if is_report(packet) {
                    if let Some((counts, wide)) = read_report(packet) {
                        control.on_report(&counts, wide);
                    }
                    continue;
                }
                for out in decoder.decode(packet, receive_mtu) {
                    if let Some(stats) = &receive_measurements {
                        stats.lock().unwrap_or_else(|e| e.into_inner()).observe(
                            &out,
                            false,
                            Instant::now(),
                        );
                    }
                    inputs.push(out);
                }
            }
            session.input_direct(inputs.iter().map(Vec::as_slice));
            inputs.clear();
        }
    });
    let guard = TaskGuard(task);
    Ok(Box::new(GuardedStream {
        stream,
        _bridge: Some(guard),
        _tuner: controller,
        measurements,
        pacer: options
            .pacer
            .then(|| Pacer::new(PACER_MIN_RATE, PACER_MAX_RATE)),
    }))
}

/// One remote KCP conversation on a listener.
struct Peer {
    session: Arc<KcpSession>,
    decoder: FecDecoder,
    /// Adaptive FEC for what this server sends to the peer.
    control: Arc<ParityControl>,
    /// Decoded KCP packets of the current round, waiting to be input together.
    inbox: Vec<Vec<u8>>,
    activity: Arc<Activity>,
    measurements: Option<tuning::SharedMeasurements>,
    id: u64,
    registry: TuningRegistry,
    population: Arc<AtomicUsize>,
}
type TuningRegistry = Arc<Mutex<HashMap<u64, tuning::SharedMeasurements>>>;
impl Drop for Peer {
    fn drop(&mut self) {
        self.registry
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.id);
        self.population.fetch_sub(1, Ordering::Relaxed);
        self.session.close();
    }
}
type Accepted = (KcpStream, Option<tuning::SharedMeasurements>, SocketAddr);
pub struct FecListener {
    accept_rx: mpsc::Receiver<Accepted>,
    _bridge: TaskGuard,
    address: SocketAddr,
    options: FecOptions,
    outside: Arc<NetworkSocket>,
    population: Arc<AtomicUsize>,
    raw: bool,
    buffers: Arc<tuning::SocketBuffers>,
}
impl FecListener {
    pub async fn bind(settings: &Listener) -> Result<Self> {
        Self::bind_with(settings, settings.fec.clone()).await
    }
    /// A plain KCP listener on this path: the `kcp` carrier with port hopping or MTU discovery.
    /// Plain KCP clients reach it too.
    pub async fn bind_kcp(settings: &Listener) -> Result<Self> {
        Self::bind_with(settings, FecOptions::for_kcp(&settings.kcp)).await
    }
    async fn bind_with(settings: &Listener, mut options: FecOptions) -> Result<Self> {
        options.validate()?;
        let raw = matches!(
            settings.transport,
            Transport::FecRaw | Transport::FecRawGaming | Transport::Mirage
        );
        options.packet_hopping_enabled=settings.raw.as_ref().is_some_and(|raw|raw.hopping.enabled);
        if settings.transport == Transport::Mirage {
            crate::mirage::validate(settings.raw.as_ref())?;
        }
        if settings.transport == Transport::FecRawGaming {
            options.profile = FecProfile::Gaming;
        }
        let lanes = settings.transport == Transport::Parallax;
        options.over_udp = !raw && !lanes;
        let hopping = !raw && !lanes && options.hopping.enabled;
        let look = if raw || lanes { crate::udp_look::Look::None } else { options.lookalike };
        if raw || lanes || hopping || !look.is_none() {
            options.knock = false;
        }
        let mut mtu = options.envelope_mtu(raw);
        let network = if raw {
            raw_network(settings.raw.as_ref(), true, mtu, options.initial_buffer()).await?
        } else if lanes {
            let key = options
                .parallax_lanes_key
                .clone()
                .context("Parallax packet mode requires tunnel_key")?;
            NetworkSocket::Lanes(crate::parallax_lanes::Lanes::Server(
                crate::parallax_lanes::ServerLanes::bind(
                    &settings.addr,
                    key,
                    crate::parallax_lanes::Settings::from_options(&settings.parallax)
                        .with_congestion(settings.tcp_congestion.clone())
                        .with_silence(settings.fec.lane_silence),
                )
                .await?,
            ))
        } else if hopping {
            NetworkSocket::HopServer(
                crate::udp_hop::Server::bind(&settings.addr, &options.hopping, options.peer_limit(), options.max_peers_per_ip)
                    .await
                    .context("bind the hopping UDP ports")?,
            )
        } else {
            let socket = UdpSocket::bind(&settings.addr).await.context("bind fec-udp UDP listener")?;
            if look.is_none() {
                NetworkSocket::Udp(socket)
            } else {
                let key = options.lookalike_key.as_ref().context("a lookalike requires tunnel_key")?;
                NetworkSocket::Look(crate::udp_look::Socket::listening(socket, look, key)?)
            }
        };
        let fallback_peer=if raw {
            let raw=settings.raw.as_ref().context("raw options")?;
            // RawSocket normalizes every physical source-port pair to l4_port.
            // The TCP lane must use the identical demux key, not the wire source port.
            SocketAddr::new(raw.peer_ip.into(),raw.l4_port)
        } else {network.local_addr()?};
        let outside = Arc::new(if lanes { network } else { network.fallback(&options,true,fallback_peer).await? });
        if let Some(limit)=outside.payload_limit(){mtu=mtu.min(limit);ensure!(mtu>=512,"raw Mirage overhead leaves less than the minimum 512-byte FEC MTU; reduce padding/redundancy or increase interface MTU");}
        if raw{let outer=mtu+100+if options.packet_hopping_enabled{crate::port_hop::OVERHEAD}else{0};options.mtu=outer;options.peer_mtu=Some(outer);}
        outside.set_socket_buffer_bytes(options.initial_buffer())?;
        let address = outside.local_addr()?;
        let knock_socket = if options.knock {
            let secondary = knock_address(address);
            match UdpSocket::bind(secondary).await {
                Ok(socket) => Some(socket),
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
                    tracing::warn!(%secondary, "secondary FEC-UDP port busy, only peers supporting a knock on the tunnel port can connect");
                    None
                }
                Err(error) => return Err(error).context("bind fec-udp knock listener"),
            }
        } else {
            None
        };
        let (accept_tx, accept_rx) = mpsc::channel::<Accepted>(1024);
        let registry = TuningRegistry::default();
        let task_registry = registry.clone();
        let buffers = tuning::SocketBuffers::shared(registry.clone(), options.initial_buffer());
        let population = Arc::new(AtomicUsize::new(0));
        let task_population = population.clone();
        let task_outside = outside.clone();
        let task_options = options.clone();
        let task = tokio::spawn(async move {
            let outside = task_outside;
            let options = task_options;
            let kcp = options.kcp(raw);
            let plain = options.plain.is_some();
            let room = options.envelope_room();
            // MTU discovery: what each client settled on (by address), and how many probes each
            // address had answered lately.
            let mut settled: HashMap<IpAddr, (usize, Instant)> = HashMap::new();
            let mut answered: HashMap<IpAddr, (u32, Instant)> = HashMap::new();
            let mut peers: HashMap<(SocketAddr, u32), Peer> = HashMap::new();
            let mut next_id = 0u64;
            let mut knocks: HashMap<IpAddr, Instant> = HashMap::new();
            let mut received = Incoming::new();
            let mut knock_buffer = [0; 64];
            let mut cleanup = tokio::time::interval(Duration::from_secs(5));
            let mut reports = tokio::time::interval(REPORT_EVERY);
            reports.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                let result: io::Result<()> = tokio::select! {
                    count=outside.recv_batch(&mut received)=>async {
                        let mut touched: Vec<(SocketAddr,u32)> = Vec::new();
                        for index in 0..count? {
                            let (packet,source)=received.packet(index);
                            let Some(remote)=source else {continue;};
                            if options.knock && packet == b"P" {
                                admit_knock(&mut knocks, remote.ip(), options.max_peers);
                                if let Err(error) = outside.send_to(b"A", remote).await {
                                    tracing::debug!(%error, "fec-udp knock answer not sent");
                                }
                                continue;
                            }
                            if let Some((id,kind,size))=read_probe(packet) {
                                if options.knock && !knocks.contains_key(&remote.ip()) { continue; }
                                if kind==PROBE_ASK && packet.len()<=mtu {
                                    // At most 64 answers a second to one address, each no larger than
                                    // its question.
                                    let entry=answered.entry(remote.ip()).or_insert((0,Instant::now()));
                                    if entry.1.elapsed()>=Duration::from_secs(1) { *entry=(0,Instant::now()); }
                                    if entry.0<64 {
                                        entry.0+=1;
                                        let answer=probe_packet(id,PROBE_ANSWER,packet.len(),0);
                                        if let Err(error)=outside.send_to(&answer,remote).await { tracing::debug!(%error,"probe answer not sent"); }
                                    }
                                } else if kind==PROBE_SETTLE && usize::from(size)>=512 {
                                    if settled.len()>=4096 && !settled.contains_key(&remote.ip()) { settled.retain(|_,(_,when)|when.elapsed()<PROBE_KEEP); }
                                    if settled.len()<4096 { settled.insert(remote.ip(),(usize::from(size).min(mtu),Instant::now())); }
                                }
                                continue;
                            }
                            let Some(conversation)=conversation_of(packet,mtu,plain) else {continue;};
                            let key=(remote,conversation);
                            if is_report(packet) {
                                // Adaptive FEC: how the peer received what this server sent.
                                if let (Some(peer),Some((counts,wide)))=(peers.get(&key),read_report(packet)) { peer.control.on_report(&counts,wide); }
                                continue;
                            }
                            if !peers.contains_key(&key) {
                                if options.knock && !knocks.contains_key(&remote.ip()) { continue; }
                                if peers.len()>=options.peer_limit() { continue; }
                                if options.max_peers_per_ip>0
                                    && peers.keys().filter(|(address,_)|address.ip()==remote.ip()).count()>=options.max_peers_per_ip {
                                    continue;
                                }
                                let mut decoder=FecDecoder::new(plain);
                                let packets=decoder.decode(packet,mtu);
                                if packets.iter().all(|p|p.len()<24) { continue; }
                                let id=next_id; next_id+=1;
                                let measurements=tuning::Measurements::shared(&options);
                                let activity=Arc::new(Activity::default());
                                let control=Arc::new(ParityControl::new(options.parity_max, options.shared_groups()));
                                // MTU discovery: send no larger than this client settled on.
                                let peer_mtu=settled.get(&remote.ip()).filter(|(_,when)|when.elapsed()<PROBE_KEEP).map_or(mtu,|(size,_)|(*size).min(mtu));
                                let mut peer_kcp=kcp;
                                peer_kcp.mtu=peer_mtu-room;
                                let mut sink=FecSink::new(outside.clone(),remote,peer_mtu,measurements.clone(),activity.clone(),if plain {None} else {options.partial_flush()},options.send_queue(raw),control.clone());
                                sink.plain=plain;
                                let sink=Arc::new(sink);
                                let socket=match KcpSocket::with_sink(&peer_kcp,conversation,sink,peer_kcp.stream) {
                                    Ok(socket)=>socket,
                                    Err(error)=>{ tracing::debug!(%error,"fec session not created"); continue; }
                                };
                                let session=KcpSession::new_shared_server(socket,kcp.session_expire);
                                let stream=KcpStream::with_session(session.clone());
                                if let Some(stats)=&measurements {
                                    task_registry.lock().unwrap_or_else(|e|e.into_inner()).insert(id,stats.clone());
                                }
                                task_population.fetch_add(1,Ordering::Relaxed);
                                // The peer owns the registry entry and the population count from here
                                // on, so a refused session cleans up by being dropped.
                                let mut peer=Peer {session,decoder,control,inbox:Vec::new(),activity,measurements:measurements.clone(),id,
                                    registry:task_registry.clone(),population:task_population.clone()};
                                if accept_tx.try_send((stream,measurements,remote)).is_err() { continue; }
                                for packet in packets { if packet.len()>=24 {
                                    if let Some(stats)=&peer.measurements {stats.lock().unwrap_or_else(|e|e.into_inner()).observe(&packet,false,Instant::now());}
                                    peer.inbox.push(packet);
                                } }
                                peers.insert(key,peer);
                                touched.push(key);
                            } else if let Some(peer)=peers.get_mut(&key) {
                                for packet in peer.decoder.decode(packet,mtu) {
                                    if packet.len()>=24 {
                                        if let Some(stats)=&peer.measurements {stats.lock().unwrap_or_else(|e|e.into_inner()).observe(&packet,false,Instant::now());}
                                        peer.inbox.push(packet);
                                    }
                                }
                                peer.activity.touch();
                                if !touched.contains(&key) { touched.push(key); }
                            }
                        }
                        // Everything decoded in this round goes into each session together.
                        for key in touched {
                            if let Some(peer)=peers.get_mut(&key) {
                                peer.session.input_direct(peer.inbox.iter().map(Vec::as_slice));
                                peer.inbox.clear();
                            }
                        }
                        Ok(())
                    }.await,
                    read=async { match &knock_socket { Some(socket)=>socket.recv_from(&mut knock_buffer).await,
                        None=>std::future::pending().await } }=>async {
                        let (size,remote)=read?;
                        if size==1 && knock_buffer[0]==b'P' {
                            admit_knock(&mut knocks, remote.ip(), options.max_peers);
                            if let Some(socket)=&knock_socket { socket.send_to(b"A",remote).await?; }
                        }
                        Ok(())
                    }.await,
                    // Adaptive FEC: tell every peer how the groups it sent arrived.
                    _=reports.tick()=>{
                        // A report that is not sent is like one lost on the way: the next follows.
                        for ((remote,conversation),peer) in peers.iter_mut() {
                            let losses=peer.decoder.take_losses();
                            if losses.groups()>0 && let Err(error)=outside.send_to(&report_packet(*conversation,&losses),*remote).await {
                                tracing::debug!(%error,"fec loss report not sent");
                            }
                        }
                        Ok(())
                    },
                    // Packet lanes that still hear their keepalives keep an idle session's entry.
                    _=cleanup.tick()=>{ let idle=Duration::from_secs(options.peer_idle_sec);
                        peers.retain(|key,p|p.activity.idle()<idle||outside.heard_within(key.0,idle));
                        knocks.retain(|_,time|time.elapsed()<Duration::from_secs(options.knock_ttl_sec));
                        settled.retain(|_,(_,when)|when.elapsed()<PROBE_KEEP);
                        answered.retain(|_,(_,when)|when.elapsed()<Duration::from_secs(5)); Ok(()) },
                };
                if let Err(error) = result {
                    // A single bad datagram or a transient send/recv error (e.g. an unrelated
                    // ICMP port-unreachable landing on this unconnected socket) must not take
                    // down every peer on the listener; the plain KCP listener tolerates the
                    // same class of error the same way (vendor/tokio_kcp/src/listener.rs).
                    tracing::debug!(%error, "fec listener socket error; continuing");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        });
        Ok(Self {
            accept_rx,
            _bridge: TaskGuard(task),
            address,
            options,
            outside,
            population,
            raw,
            buffers,
        })
    }
    pub async fn accept(&mut self) -> Result<BoxIo> {
        let (stream, measurements, peer) = self
            .accept_rx
            .recv()
            .await
            .context("fec listener stopped")?;
        let mut controller = measurements.as_ref().map(|stats| {
            TaskGuard(tuning::Control::spawn(
                stats.clone(),
                self.options.clone(),
                self.outside.clone(),
                self.population.clone(),
                self.buffers.clone(),
                self.raw,
                stream.shared_session(),
            ))
        });
        if self.options.adaptive.enabled {
            let path_key = format!("{}|{}|{}", peer.ip(), self.address.ip(), self.raw);
            let network=self.outside.clone();
            controller = Some(TaskGuard(crate::adaptive::spawn(stream.shared_session(), self.options.adaptive.clone(), self.options.profile == FecProfile::Gaming, path_key,Arc::new(move||network.lane_active()))));
        }
        Ok(Box::new(GuardedStream {
            stream,
            _bridge: None,
            _tuner: controller,
            measurements,
            pacer: self
                .options
                .pacer
                .then(|| Pacer::new(PACER_MIN_RATE, PACER_MAX_RATE)),
        }))
    }
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn the_pacer_grows_on_a_clean_rtt_and_shrinks_once_it_grows() {
        let mut pacer = Pacer::new(1_000.0, 10_000.0);
        // observe is rate-limited to once per PACER_TICK since Pacer::new; nothing judged yet.
        pacer.observe(Duration::from_millis(50));
        assert_eq!(
            pacer.rate, 1_000.0,
            "too soon since new() to judge anything yet"
        );
        tokio::time::advance(PACER_TICK).await;
        pacer.observe(Duration::from_millis(50)); // first real sample: becomes min_rtt
        assert_eq!(pacer.rate, 1_100.0, "grew: at its own (new) minimum");
        tokio::time::advance(PACER_TICK).await;
        pacer.observe(Duration::from_millis(51)); // within slack of a 50ms min_rtt
        assert_eq!(pacer.rate, 1_210.0, "still grew: within slack");
        tokio::time::advance(PACER_TICK).await;
        pacer.observe(Duration::from_millis(200)); // well past min_rtt + slack: a queue is building
        assert_eq!(
            pacer.rate,
            (1_210.0_f64 * 0.93),
            "shrank: RTT grew past slack"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_pacer_never_leaves_its_floor_or_ceiling() {
        let mut pacer = Pacer::new(1_000.0, 2_000.0);
        for _ in 0..50 {
            tokio::time::advance(PACER_TICK).await;
            pacer.observe(Duration::from_millis(10)); // always clean: keeps growing
        }
        assert_eq!(pacer.rate, 2_000.0, "capped at max_rate");
        for _ in 0..50 {
            tokio::time::advance(PACER_TICK).await;
            pacer.observe(Duration::from_millis(500)); // always congested: keeps shrinking
        }
        assert_eq!(pacer.rate, 1_000.0, "floored at min_rate");
    }

    #[tokio::test(start_paused = true)]
    async fn poll_ready_waits_for_enough_tokens_then_spends_them() {
        let mut pacer = Pacer::new(1_000.0, 1_000.0); // fixed 1000 B/s for a predictable wait
        let waker = std::task::Waker::noop();
        let mut cx = TaskContext::from_waker(waker);
        // No tokens yet: PACER_MIN_CHUNK (1024) at 1000 B/s needs a bit over a second.
        assert!(
            pacer
                .poll_ready(&mut cx, Duration::from_millis(10), 2000)
                .is_pending()
        );
        tokio::time::advance(Duration::from_millis(200)).await;
        assert!(
            pacer
                .poll_ready(&mut cx, Duration::from_millis(10), 2000)
                .is_pending(),
            "not enough time has passed yet"
        );
        tokio::time::advance(Duration::from_secs(2)).await;
        match pacer.poll_ready(&mut cx, Duration::from_millis(10), 2000) {
            Poll::Ready(allowed) => assert!(
                (1..=2000).contains(&allowed),
                "spends what it has, capped at what was asked for"
            ),
            Poll::Pending => panic!("plenty of time has passed"),
        }
    }

    #[test]
    fn the_multiplication_table_is_the_field_multiplication() {
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                assert_eq!(
                    multiplication_table()[usize::from(a)][usize::from(b)],
                    gf_multiply(a, b)
                );
            }
        }
    }

    #[test]
    fn multiply_add_matches_the_byte_by_byte_definition() {
        let source: Vec<u8> = (0..1500u32).map(|i| (i * 7 + 3) as u8).collect();
        for coefficient in [0, 1, 2, 3, 129, 255] {
            let mut fast: Vec<u8> = (0..1600u32).map(|i| (i * 13) as u8).collect();
            let mut slow = fast.clone();
            multiply_add(&mut fast, &source, coefficient);
            for (position, &byte) in source.iter().enumerate() {
                slow[position] ^= gf_multiply(coefficient, byte);
            }
            assert_eq!(fast, slow, "coefficient {coefficient}");
        }
    }

    #[test]
    fn parity_matches_independent_vandermonde_reference_and_recovers_each_loss() {
        let mut encoder = FecEncoder::default();
        let mut packets = Vec::new();
        for index in 0..10 {
            packets.extend(encoder.encode(&(0..=index).collect::<Vec<u8>>()));
        }
        assert_eq!(
            &packets[10][6..],
            &hex::decode("8e0000802cd604b872a50812").unwrap()
        );
        for lost in 0..10 {
            let mut decoder = FecDecoder::default();
            let mut recovered = Vec::new();
            for (index, packet) in packets.iter().enumerate() {
                if index != lost {
                    recovered.extend(decoder.decode(packet, 1350));
                }
            }
            assert_eq!(recovered.len(), 10, "loss at shard {lost}");
            assert!(recovered.contains(&(0..=lost as u8).collect::<Vec<_>>()));
        }
    }
    #[test]
    fn fec_data_and_parity_preserve_conversation_for_demultiplexing() {
        let conversation = 0x12345678_u32;
        let mut encoder = FecEncoder::default();
        let mut packets = Vec::new();
        for index in 0..10 {
            let mut payload = vec![index as u8; 24 + index];
            payload[..4].copy_from_slice(&conversation.to_le_bytes());
            packets.extend(encoder.encode(&payload));
        }
        assert_eq!(packets.len(), 11);
        for packet in packets {
            assert_eq!(fec_conversation(&packet, 1350), Some(conversation));
        }
    }
    /// A KCP-looking packet of conversation `conversation`: its 24-byte header, then `body`.
    fn kcp_packet(conversation: u32, body: &[u8]) -> Vec<u8> {
        let mut packet = vec![0x51; 24];
        packet[..4].copy_from_slice(&conversation.to_le_bytes());
        packet.extend_from_slice(body);
        packet
    }

    #[test]
    fn a_loss_in_a_partial_group_is_repaired_by_its_partial_parity() {
        let conversation = 0x0bad_cafe_u32;
        // Every size of a partial group, including those whose coefficients sum to zero (4, 8).
        for count in 1..DATA {
            let mut encoder = FecEncoder::default();
            // A full group first, so the partial one is not at sequence 0.
            let mut packets = Vec::new();
            let mut sent = Vec::new();
            for index in 0..DATA + count {
                let packet = kcp_packet(conversation, &vec![index as u8; 3 * index]);
                packets.extend(encoder.encode(&packet));
                sent.push(packet);
            }
            let parity = encoder.flush().into_iter().next().expect("a partial parity");
            assert!(encoder.flush().is_empty(), "the group was ended");
            assert_eq!(fec_conversation(&parity, 1350), Some(conversation));
            assert_eq!(u32::from_le_bytes(parity[..4].try_into().unwrap()), 21);
            assert_eq!(parity[4..6], [KIND_PARTIAL, count as u8]);
            // The next packet starts a new group.
            let next = encoder.encode(&kcp_packet(conversation, b"next")).remove(0);
            assert_eq!(u32::from_le_bytes(next[..4].try_into().unwrap()), 22);
            for lost in 0..count {
                let mut decoder = FecDecoder::default();
                let mut received = Vec::new();
                for (index, packet) in packets.iter().enumerate() {
                    // packets: 10 data, 1 parity, then the partial group's data.
                    if index != DATA + 1 + lost {
                        received.extend(decoder.decode(packet, 1350));
                    }
                }
                assert_eq!(received.len(), DATA + count - 1);
                received.extend(decoder.decode(&parity, 1350));
                assert_eq!(received.len(), DATA + count, "count {count}, lost {lost}");
                assert_eq!(received.last(), Some(&sent[DATA + lost]));
                // The parity again (a replay) adds nothing.
                assert!(decoder.decode(&parity, 1350).is_empty());
            }
        }
        // Nothing to end: no packet.
        assert!(FecEncoder::default().flush().is_empty());
    }

    #[test]
    fn partial_parity_kinds_out_of_range_are_ignored() {
        let mut encoder = FecEncoder::default();
        for _ in 0..3 {
            encoder.encode(&kcp_packet(7, b"abc"));
        }
        let parity = encoder.flush().remove(0);
        for count in [0u8, 10, 11, 255] {
            let mut bad = parity.clone();
            bad[5] = count;
            assert_eq!(fec_conversation(&bad, 1350), None);
            assert!(FecDecoder::default().decode(&bad, 1350).is_empty());
        }
        // In a data slot it is not a parity.
        let mut misplaced = parity.clone();
        misplaced[..4].copy_from_slice(&3u32.to_le_bytes());
        assert_eq!(fec_conversation(&misplaced, 1350), None);
    }

    #[tokio::test]
    async fn an_idle_sink_sends_the_partial_parity() -> Result<()> {
        let receiver = UdpSocket::bind("127.0.0.1:0").await?;
        let sender = UdpSocket::bind("127.0.0.1:0").await?;
        let sink = FecSink::new(
            Arc::new(NetworkSocket::Udp(sender)),
            receiver.local_addr()?,
            1350,
            None,
            Arc::new(Activity::default()),
            Some(Duration::from_millis(10)),
            256,
            Arc::new(ParityControl::new(1, 1)),
        );
        let mut batch = Outgoing::default();
        for index in 0..3 {
            batch.push(&kcp_packet(9, &[index; 40]));
        }
        sink.send_batch(&batch)?;
        let mut buffer = [0; 2048];
        let mut kinds = Vec::new();
        for _ in 0..4 {
            let size = timeout(Duration::from_secs(2), receiver.recv(&mut buffer)).await??;
            kinds.push((buffer[4], buffer[5], size));
        }
        assert_eq!(kinds[..3], [(0xf1, 0, 72), (0xf1, 0, 72), (0xf1, 0, 72)]);
        assert_eq!(kinds[3], (KIND_PARTIAL, 3, 72));
        // Only one per quiet moment.
        assert!(
            timeout(Duration::from_millis(100), receiver.recv(&mut buffer))
                .await
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_sink_near_its_queue_limit_reports_congested() -> Result<()> {
        let receiver = UdpSocket::bind("127.0.0.1:0").await?;
        let sender = UdpSocket::bind("127.0.0.1:0").await?;
        let sink = FecSink::new(
            Arc::new(NetworkSocket::Udp(sender)),
            receiver.local_addr()?,
            1350,
            None,
            Arc::new(Activity::default()),
            None,
            8,
            Arc::new(ParityControl::new(1, 1)),
        );
        assert!(!sink.congested(), "an empty queue is not congested");
        // Fill the delayed queue directly (as a packet the socket would not take right away
        // would): three quarters full is where poll_send starts waiting instead of this sink
        // dropping what it has no room to queue.
        for _ in 0..5 {
            sink.delayed.try_send(Vec::new()).unwrap();
        }
        assert!(!sink.congested(), "5 of 8 is not yet three quarters full");
        sink.delayed.try_send(Vec::new()).unwrap();
        assert!(sink.congested(), "6 of 8 is three quarters full");
        Ok(())
    }

    #[test]
    fn the_send_queue_follows_the_window() {
        let mut options = FecOptions::default();
        assert_eq!(options.send_queue(false), 2048);
        options.sndwnd = 128;
        assert_eq!(options.send_queue(false), 256);
        options.sndwnd = 8192;
        assert_eq!(options.send_queue(false), DELAYED_PACKETS);
        options.tuner.mode = FecTunerMode::Auto;
        options.tuner.max_window_bytes = 4 << 20;
        assert_eq!(options.send_queue(false), 2 * (4 << 20) / (1350 - 8));
    }

    #[test]
    fn malformed_fec_and_replays_do_not_escape_or_grow_storage() {
        let mut decoder = FecDecoder::default();
        let mut encoder = FecEncoder::default();
        let packet = encoder.encode(b"valid").remove(0);
        assert_eq!(decoder.decode(&packet, 1350), vec![b"valid".to_vec()]);
        assert!(decoder.decode(&packet, 1350).is_empty());
        for size in 0..8 {
            assert!(decoder.decode(&packet[..size], 1350).is_empty());
        }
        let mut invalid = packet.clone();
        invalid[6..8].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(decoder.decode(&invalid, 1350).is_empty());
        invalid = packet.clone();
        invalid[..4].copy_from_slice(&10_u32.to_le_bytes());
        assert!(decoder.decode(&invalid, 1350).is_empty());
        for seq in (0..1000).step_by(11) {
            let mut next = packet.clone();
            next[..4].copy_from_slice(&(seq as u32).to_le_bytes());
            decoder.decode(&next, 1350);
            assert!(decoder.groups.len() <= MAX_GROUPS);
        }
    }
    #[test]
    fn knock_port_wrap_and_profiles_match_expected_parameters() {
        assert_eq!(
            knock_address("127.0.0.1:1234".parse().unwrap()).port(),
            11_234
        );
        assert_eq!(
            knock_address("127.0.0.1:60000".parse().unwrap()).port(),
            59_000
        );
        let mut options = FecOptions::default();
        assert!(!options.kcp(true).nodelay.nodelay);
        assert!(
            !options.kcp(false).nodelay.nodelay,
            "FEC-UDP: the nodelay timer resent a quarter of an upload that had arrived"
        );
        options.nodelay = Some(true);
        assert!(options.kcp(false).nodelay.nodelay, "a configured value wins");
        options.nodelay = None;
        options.profile = FecProfile::Gaming;
        assert!(options.kcp(true).nodelay.nodelay);
        assert!(options.kcp(false).nodelay.nodelay);
        assert_eq!(options.kcp(true).nodelay.interval, 10);
        assert_eq!(options.kcp(true).nodelay.resend, 2);
        assert!(options.kcp(true).nodelay.nc);
        assert_eq!(options.kcp(false).mtu, 1342);
        assert!(!options.kcp(true).flush_acks_input);
        assert!(options.kcp(false).flush_acks_input);
        assert_eq!(options.kcp(true).mtu, 1242);
        options.mtu = 512;
        assert_eq!(options.kcp(true).mtu, 504);
        options.mtu = 9000;
        assert_eq!(options.kcp(true).mtu, 1492);
    }
    #[test]
    fn configured_windows_and_shared_auto_budget_are_bounded() {
        let mut options = FecOptions {
            sndwnd: 2048,
            rcvwnd: 4096,
            ..FecOptions::default()
        };
        assert_eq!(options.kcp(false).wnd_size, (2048, 4096));
        options.profile = FecProfile::Gaming;
        assert_eq!(options.kcp(true).wnd_size, (1024, 1024));
        options.tuner.mode = FecTunerMode::Auto;
        options.tuner.memory_budget_mb = 8;
        options.max_peers = 4096;
        assert!(options.peer_limit() < 4096);
        assert!(options.peer_limit() * 4 * options.minimum_allocation() <= 8 * 1024 * 1024);
        assert!(options.kcp(false).wnd_size.0 <= 1024);
        options.tuner.min_buffer_bytes = 64 * 1024 * 1024;
        options.tuner.max_buffer_bytes = 64 * 1024 * 1024;
        assert!(options.validate().is_err());
    }
    #[test]
    fn timing_overrides_map_to_kcp_flags_and_preserve_peer_mtu_minimum() {
        let mut options = FecOptions {
            nodelay: Some(false),
            interval_ms: Some(50),
            resend: Some(0),
            congestion_control: Some(true),
            write_delay: Some(true),
            ack_no_delay: Some(false),
            peer_mtu: Some(1000),
            ..FecOptions::default()
        };
        options.validate().unwrap();
        for raw in [false, true] {
            let profile = options.kcp(raw);
            assert!(!profile.nodelay.nodelay);
            assert_eq!(profile.nodelay.interval, 50);
            assert_eq!(profile.nodelay.resend, 0);
            assert!(!profile.nodelay.nc);
            assert!(!profile.flush_write);
            assert!(!profile.flush_acks_input);
        }
        assert_eq!(options.kcp(true).mtu, 892);
        assert_eq!(options.kcp(false).mtu, 1342);
        options.peer_mtu = Some(9000);
        assert_eq!(options.kcp(true).mtu, 1242);
        options.peer_mtu = Some(512);
        assert_eq!(options.kcp(true).mtu, 504);
        options.interval_ms = Some(9);
        assert!(options.validate().is_err());
        options.interval_ms = Some(5001);
        assert!(options.validate().is_err());
        options.interval_ms = Some(10);
        options.resend = Some(256);
        assert!(options.validate().is_err());
        options.resend = Some(255);
        options.tuner.mode = FecTunerMode::Auto;
        options.tuner.max_window_bytes = 256 * 1024;
        assert!(options.validate().is_err());
    }
}

#[cfg(test)]
mod adaptive_fec_tests {
    use super::*;

    fn kcp_packet(conversation: u32, index: usize) -> Vec<u8> {
        let mut packet = vec![(index * 37 + 11) as u8; 24 + (index * 53) % 300];
        packet[..4].copy_from_slice(&conversation.to_le_bytes());
        packet[4] = index as u8;
        packet
    }

    /// Every way of choosing `k` of `items`.
    fn choose(items: &[usize], k: usize) -> Vec<Vec<usize>> {
        if k == 0 {
            return vec![vec![]];
        }
        let mut out = Vec::new();
        for (position, &item) in items.iter().enumerate() {
            for mut rest in choose(&items[position + 1..], k - 1) {
                rest.insert(0, item);
                out.push(rest);
            }
        }
        out
    }

    #[test]
    fn extra_parity_repairs_as_many_lost_shards_as_there_are_parities() {
        let conversation = 0x5a5a_0102_u32;
        for extra in 1..=MAX_EXTRA {
            let mut encoder = FecEncoder { extra, ..FecEncoder::default() };
            let sent: Vec<Vec<u8>> = (0..DATA).map(|index| kcp_packet(conversation, index)).collect();
            let packets: Vec<Vec<u8>> = sent.iter().flat_map(|packet| encoder.encode(packet)).collect();
            assert_eq!(packets.len(), DATA + 1 + extra);
            for packet in &packets {
                assert_eq!(fec_conversation(packet, 1500), Some(conversation), "every parity names the conversation");
            }
            // Lose any `lost` of the 11 + extra packets: all data arrives while lost <= 1 + extra.
            let all: Vec<usize> = (0..packets.len()).collect();
            for lost in 1..=1 + extra {
                for gone in choose(&all, lost) {
                    let mut decoder = FecDecoder::default();
                    let mut received = Vec::new();
                    for (index, packet) in packets.iter().enumerate() {
                        if !gone.contains(&index) {
                            received.extend(decoder.decode(packet, 1500));
                        }
                    }
                    let mut sorted = received.clone();
                    sorted.sort();
                    let mut expected = sent.clone();
                    expected.sort();
                    assert_eq!(sorted, expected, "extra {extra}, lost {gone:?}");
                }
            }
        }
    }

    #[test]
    fn a_partial_group_with_extra_parity_repairs_several_losses() {
        let conversation = 0x0102_0304_u32;
        for count in 1..DATA {
            for extra in 1..=MAX_EXTRA {
                let mut encoder = FecEncoder { extra, ..FecEncoder::default() };
                let sent: Vec<Vec<u8>> = (0..count).map(|index| kcp_packet(conversation, index)).collect();
                let mut packets: Vec<Vec<u8>> = sent.iter().flat_map(|packet| encoder.encode(packet)).collect();
                let parities = encoder.flush();
                assert_eq!(parities.len(), 1 + extra);
                packets.extend(parities);
                let data: Vec<usize> = (0..count).collect();
                for lost in 1..=count.min(1 + extra) {
                    for gone in choose(&data, lost) {
                        let mut decoder = FecDecoder::default();
                        let mut received = Vec::new();
                        for (index, packet) in packets.iter().enumerate() {
                            if !gone.contains(&index) {
                                received.extend(decoder.decode(packet, 1500));
                            }
                        }
                        assert_eq!(received.len(), count, "count {count}, extra {extra}, lost {gone:?}");
                        for index in &gone {
                            assert!(received.contains(&sent[*index]));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn more_losses_than_parities_repair_nothing_wrong() {
        let mut encoder = FecEncoder { extra: 1, ..FecEncoder::default() };
        let sent: Vec<Vec<u8>> = (0..DATA).map(|index| kcp_packet(9, index)).collect();
        let packets: Vec<Vec<u8>> = sent.iter().flat_map(|packet| encoder.encode(packet)).collect();
        let mut decoder = FecDecoder::default();
        let mut received = Vec::new();
        for (index, packet) in packets.iter().enumerate() {
            if ![0, 1, 2].contains(&index) {
                received.extend(decoder.decode(packet, 1500));
            }
        }
        assert_eq!(received.len(), DATA - 3);
        assert!(received.iter().all(|packet| sent.contains(packet)));
    }

    #[test]
    fn the_first_parity_is_unchanged_by_extra_parity() {
        let sent: Vec<Vec<u8>> = (0..DATA).map(|index| kcp_packet(3, index)).collect();
        let mut plain = FecEncoder::default();
        let mut adaptive = FecEncoder { extra: 3, ..FecEncoder::default() };
        let a: Vec<Vec<u8>> = sent.iter().flat_map(|packet| plain.encode(packet)).collect();
        let b: Vec<Vec<u8>> = sent.iter().flat_map(|packet| adaptive.encode(packet)).collect();
        assert_eq!(a[..], b[..DATA + 1], "older versions read the same data and parity");
        for extra in &b[DATA + 1..] {
            assert_eq!(extra[4], KIND_EXTRA);
            assert_eq!(u32::from_le_bytes(extra[..4].try_into().unwrap()), DATA as u32);
        }
    }

    #[test]
    fn extra_parity_kinds_out_of_range_are_ignored() {
        let mut encoder = FecEncoder { extra: 1, ..FecEncoder::default() };
        let packets: Vec<Vec<u8>> = (0..DATA).flat_map(|index| encoder.encode(&kcp_packet(5, index))).collect();
        let extra = packets.last().unwrap().clone();
        for high in [0x0a, 0x40 | 5, 0x10, 0x1b, 0xff] {
            let mut bad = extra.clone();
            bad[5] = high;
            assert_eq!(fec_conversation(&bad, 1500), None, "{high:#x}");
            assert!(FecDecoder::default().decode(&bad, 1500).is_empty());
        }
        let mut misplaced = extra.clone();
        misplaced[..4].copy_from_slice(&4u32.to_le_bytes());
        assert_eq!(fec_conversation(&misplaced, 1500), None, "not in the parity slot");
    }

    /// `count` packets through a saving encoder, then the end of the burst.
    fn saved(count: usize) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let mut encoder = FecEncoder { saving: WIDE_GROUPS, ..FecEncoder::default() };
        let sent: Vec<Vec<u8>> = (0..count).map(|index| kcp_packet(0x0403_0201, index)).collect();
        let mut packets: Vec<Vec<u8>> = sent.iter().flat_map(|packet| encoder.encode(packet)).collect();
        packets.extend(encoder.flush());
        (sent, packets)
    }

    #[test]
    fn a_wide_parity_repairs_any_single_loss_of_its_groups() {
        // Whole spans, spans cut short, and a partial group behind one.
        for count in [10, 20, 30, 40, 47, 80, 93] {
            let (sent, packets) = saved(count);
            for lost in 0..packets.len() {
                for late in [false, true] {
                    let mut decoder = FecDecoder::default();
                    let mut received = Vec::new();
                    for (index, packet) in packets.iter().enumerate() {
                        assert_eq!(fec_conversation(packet, 1500), Some(0x0403_0201));
                        if index != lost {
                            received.extend(decoder.decode(packet, 1500));
                        }
                    }
                    // Later than the decoder remembers, KCP drops the copy.
                    if late && packets.len() - lost < (MAX_GROUPS - 1) * SHARDS as usize {
                        received.extend(decoder.decode(&packets[lost], 1500));
                    }
                    received.sort();
                    let mut wanted = sent.clone();
                    wanted.sort();
                    assert_eq!(received, wanted, "count {count}, lost {lost}, late {late}: each packet once");
                }
            }
        }
    }

    #[test]
    fn a_wide_parity_before_the_data_still_repairs() {
        let (sent, packets) = saved(40);
        assert_eq!(packets.len(), 41, "one repair packet per forty");
        let mut decoder = FecDecoder::default();
        let mut received = decoder.decode(&packets[40], 1500);
        for (index, packet) in packets[..40].iter().enumerate().rev() {
            if index != 23 {
                received.extend(decoder.decode(packet, 1500));
            }
        }
        received.sort();
        let mut wanted = sent;
        wanted.sort();
        assert_eq!(received, wanted);
    }

    #[test]
    fn a_wide_parity_never_invents_a_packet() {
        let (sent, packets) = saved(40);
        for (first, second) in [(0, 1), (3, 17), (9, 10), (0, 39)] {
            let mut decoder = FecDecoder::default();
            let received: Vec<Vec<u8>> =
                packets.iter().enumerate().filter(|(index, _)| ![first, second].contains(index)).flat_map(|(_, packet)| decoder.decode(packet, 1500)).collect();
            assert_eq!(received.len(), 38);
            assert!(received.iter().all(|packet| sent.contains(packet)));
        }
        // A whole group is gone: the receiver has never heard of it.
        let mut decoder = FecDecoder::default();
        let received = packets.iter().enumerate().filter(|(index, _)| !(10..20).contains(index)).flat_map(|(_, packet)| decoder.decode(packet, 1500)).count();
        assert_eq!(received, 30);
    }

    #[test]
    fn saving_parity_starts_and_ends_between_groups() {
        let mut encoder = FecEncoder::default();
        let mut decoder = FecDecoder::default();
        let mut received = 0;
        for index in 0..400 {
            encoder.saving = [0, 4, 2][(index / 7) % 3];
            for (position, packet) in encoder.encode(&kcp_packet(5, index)).iter().enumerate() {
                // One loss in every 97 packets: always repaired.
                if index % 97 == 50 && position == 0 {
                    continue;
                }
                received += decoder.decode(packet, 1500).len();
            }
        }
        for packet in encoder.flush() {
            received += decoder.decode(&packet, 1500).len();
        }
        assert_eq!(received, 400);
        // Bare groups are not counted as if their parity had been lost.
        let counts = decoder.take_losses();
        assert!(counts.0[1] <= 5 && counts.0[2..] == [0, 0, 0], "{counts:?}");
    }

    #[test]
    fn the_numbers_of_a_wide_parity_survive_the_wrap() {
        let mut encoder = FecEncoder { saving: WIDE_GROUPS, next: PAWS - 2 * SHARDS, ..FecEncoder::default() };
        let mut decoder = FecDecoder::default();
        let mut received = 0;
        for index in 0..60 {
            for (position, packet) in encoder.encode(&kcp_packet(5, index)).iter().enumerate() {
                if [13, 33].contains(&index) && position == 0 {
                    continue;
                }
                assert!(u32::from_le_bytes(packet[..4].try_into().unwrap()) < PAWS);
                received += decoder.decode(packet, 1500).len();
            }
        }
        assert_eq!(received, 60);
    }

    #[test]
    fn wide_parities_with_wrong_numbers_are_ignored() {
        let (_, packets) = saved(40);
        let wide = packets.last().unwrap();
        for high in [0, WIDE_GROUPS as u8 + 1, 0xff] {
            let mut bad = wide.clone();
            bad[5] = high;
            assert_eq!(fec_conversation(&bad, 1500), None);
            assert!(FecDecoder::default().decode(&bad, 1500).is_empty());
        }
        // Shorter than the shards it claims to cover: no repair, no panic.
        let mut decoder = FecDecoder::default();
        for packet in &packets[1..40] {
            decoder.decode(packet, 1500);
        }
        assert!(decoder.decode(&wide[..14], 1500).is_empty());
    }

    #[test]
    fn lone_acknowledgements_get_no_parity() {
        let mut ack = vec![0u8; 48];
        for segment in ack.chunks_mut(24) {
            segment[..4].copy_from_slice(&7u32.to_le_bytes());
            segment[4] = 82;
        }
        assert!(only_acknowledges(&ack));
        assert!(!only_acknowledges(&kcp_packet(7, 3)));
        let mut encoder = FecEncoder::default();
        assert_eq!(encoder.encode(&ack).len(), 1);
        assert!(!encoder.unprotected());
        assert!(encoder.flush().is_empty());
        // Data that joins them is protected, and the acknowledgements with it.
        encoder.encode(&kcp_packet(7, 1));
        assert!(encoder.unprotected());
        assert_eq!(encoder.flush().len(), 1);
    }

    #[test]
    fn parity_is_saved_only_while_nothing_is_lost() {
        let clean = LossCounts([100, 0, 0, 0, 0]);
        let control = ParityControl::new(4, 4);
        for _ in 0..CLEAN_REPORTS * 3 {
            control.on_report(&clean, false);
        }
        assert_eq!(control.saving(), 0, "the peer does not know wide parities");
        for _ in 0..CLEAN_REPORTS {
            control.on_report(&clean, true);
        }
        assert_eq!(control.saving(), 4);
        // A single lost packet in light traffic changes nothing; real losses do at once.
        control.on_report(&LossCounts([4, 1, 0, 0, 0]), true);
        assert_eq!(control.saving(), 4);
        control.on_report(&LossCounts([80, 20, 0, 0, 0]), true);
        assert_eq!(control.saving(), 0);
        control.on_report(&clean, true);
        assert_eq!(control.saving(), 0, "not back after one good second");
        for _ in 0..60 {
            control.on_report(&clean, true);
        }
        assert_eq!(control.saving(), 4);
        let never = ParityControl::new(4, 1);
        for _ in 0..60 {
            never.on_report(&clean, true);
        }
        assert_eq!(never.saving(), 0);
    }

    #[test]
    fn a_report_carries_the_loss_counts_and_its_conversation() {
        let counts = LossCounts([90, 6, 3, 1, 0]);
        let packet = report_packet(0x1234_5678, &counts);
        assert_eq!(packet.len(), REPORT_LEN);
        assert!(is_report(&packet));
        assert_eq!(fec_conversation(&packet, 1500), Some(0x1234_5678));
        assert_eq!(read_report(&packet), Some((counts, true)));
        let mut older = packet.clone();
        older[6] = 0;
        assert_eq!(read_report(&older), Some((counts, false)), "a version without wide parities");
        assert!(FecDecoder::default().decode(&packet, 1500).is_empty(), "never handed to KCP");
        let mut wrong = packet.clone();
        wrong[12] ^= 1;
        assert_eq!(read_report(&wrong), None, "the total must match the counts");
        assert_eq!(read_report(&packet[..REPORT_LEN - 1]), None);
        let mut other_version = packet.clone();
        other_version[5] = 2;
        assert!(!is_report(&other_version));
        assert_eq!(fec_conversation(&other_version, 1500), None);
    }

    #[test]
    fn the_decoder_counts_the_losses_of_each_group() {
        let mut encoder = FecEncoder::default();
        let mut decoder = FecDecoder::default();
        // Group g loses g % 4 of its data shards; the parity always arrives.
        for group in 0..(MAX_GROUPS + 8) {
            for index in 0..DATA {
                let packets = encoder.encode(&kcp_packet(1, index));
                if index < group % 4 {
                    // The data shard is lost; a parity (when this was the tenth) still arrives.
                    for packet in &packets[1..] {
                        decoder.decode(packet, 1500);
                    }
                } else {
                    for packet in &packets {
                        decoder.decode(packet, 1500);
                    }
                }
            }
        }
        // The first 8 groups left the window: losses 0, 1, 2, 3, 0, 1, 2, 3.
        assert_eq!(decoder.take_losses(), LossCounts([2, 2, 2, 2, 0]));
        assert_eq!(decoder.take_losses().groups(), 0, "taken");
    }

    #[test]
    fn extra_parity_follows_the_reports() {
        let control = ParityControl::new(4, 1);
        assert_eq!(control.extra(), 0, "nothing before the peer reports");
        let clean = LossCounts([100, 0, 0, 0, 0]);
        control.on_report(&clean, false);
        assert_eq!(control.extra(), 0, "a clean link needs none");
        // A tenth of the groups lose two shards: one extra parity repairs them.
        control.on_report(&LossCounts([80, 10, 10, 0, 0]), false);
        assert_eq!(control.extra(), 1);
        // Losses of three in a group too: two.
        control.on_report(&LossCounts([60, 20, 10, 10, 0]), false);
        assert_eq!(control.extra(), 2);
        // Clean again: one less only after ten calm reports in a row.
        for _ in 0..CALM_REPORTS * 3 {
            control.on_report(&clean, false);
        }
        assert!(control.extra() < 2);
        for _ in 0..CALM_REPORTS * 20 {
            control.on_report(&clean, false);
        }
        assert_eq!(control.extra(), 0);
        // Never more than parity_max allows.
        let limited = ParityControl::new(2, 1);
        for _ in 0..5 {
            limited.on_report(&LossCounts([10, 10, 30, 30, 30]), false);
        }
        assert_eq!(limited.extra(), 1);
        let off = ParityControl::new(1, 1);
        off.on_report(&LossCounts([10, 10, 30, 30, 30]), false);
        assert_eq!(off.extra(), 0);
    }

    /// 3% random loss: a group of 11 loses two or more about 4% of the time, three or more about
    /// 0.4%: one extra parity is enough, and the controller must settle there.
    #[test]
    fn random_loss_of_three_percent_settles_on_one_extra_parity() {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut lost = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % 1000 < 30
        };
        let control = ParityControl::new(4, 1);
        control.on_report(&LossCounts::default(), false);
        let mut encoder = FecEncoder::default();
        let mut decoder = FecDecoder::default();
        let mut histogram = LossCounts::default();
        for round in 0..200 {
            for index in 0..110 {
                encoder.extra = control.extra();
                for packet in encoder.encode(&kcp_packet(7, index)) {
                    if !lost() {
                        decoder.decode(&packet, 1500);
                    }
                }
            }
            let counts = decoder.take_losses();
            for (total, count) in histogram.0.iter_mut().zip(counts.0) {
                *total += count;
            }
            control.on_report(&counts, false);
            let _ = round;
        }
        let groups = f64::from(histogram.groups());
        let share: Vec<f64> = histogram.0.iter().map(|&count| f64::from(count) / groups).collect();
        assert!((0.66..0.77).contains(&share[0]), "{share:?}");
        assert!(share[3] + share[4] < 0.01, "{share:?}");
        assert_eq!(control.extra(), 1, "{share:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn extra_parity_stops_when_reports_stop() {
        let control = ParityControl::new(4, 1);
        for _ in 0..3 {
            control.on_report(&LossCounts([50, 25, 25, 0, 0]), false);
        }
        assert_eq!(control.extra(), 1);
        tokio::time::advance(REPORT_SILENCE + Duration::from_secs(1)).await;
        assert_eq!(control.extra(), 0, "an old peer, or one that went quiet");
    }

    /// A lossy relay between a client and a listener: every group loses two packets, which one
    /// parity cannot repair. Once the reports flow, the data needs fewer KCP resends.
    #[tokio::test]
    async fn a_lossy_path_gets_extra_parity_end_to_end() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut listener_settings: Listener = serde_json::from_value(serde_json::json!({
            "addr": "127.0.0.1:0", "transport": "fec-udp", "fec": {"knock": false}
        }))?;
        listener_settings.fec.knock = false;
        let mut listener = FecListener::bind(&listener_settings).await?;
        let server = listener.local_addr();
        // The relay drops the 3rd and 7th packet of every 12 in each direction.
        let relay = UdpSocket::bind("127.0.0.1:0").await?;
        let relay_address = relay.local_addr()?;
        let upstream = UdpSocket::bind("127.0.0.1:0").await?;
        upstream.connect(server).await?;
        tokio::spawn(async move {
            let mut client = None;
            let (mut up, mut down) = (0u64, 0u64);
            let mut a = vec![0; 2048];
            let mut b = vec![0; 2048];
            loop {
                tokio::select! {
                    Ok((size, from)) = relay.recv_from(&mut a) => {
                        client = Some(from);
                        up += 1;
                        if up % 12 != 3 && up % 12 != 7 { let _ = upstream.send(&a[..size]).await; }
                    }
                    Ok(size) = upstream.recv(&mut b) => {
                        down += 1;
                        if let Some(client) = client && down % 12 != 3 && down % 12 != 7 {
                            let _ = relay.send_to(&b[..size], client).await;
                        }
                    }
                }
            }
        });
        let path: ClientPath = serde_json::from_value(serde_json::json!({
            "addr": relay_address.to_string(), "transport": "fec-udp", "fec": {"knock": false}
        }))?;
        let server_task = tokio::spawn(async move {
            let mut stream = listener.accept().await?;
            let mut buffer = vec![0; 64 * 1024];
            loop {
                let size = stream.read(&mut buffer).await?;
                if size == 0 {
                    break;
                }
                stream.write_all(&buffer[..size]).await?;
            }
            anyhow::Ok(())
        });
        let mut client = connect(&path).await?;
        let block: Vec<u8> = (0..256 * 1024u32).map(|i| (i * 31 % 251) as u8).collect();
        let mut back = vec![0; block.len()];
        for _ in 0..4 {
            client.write_all(&block).await?;
            timeout(Duration::from_secs(30), client.read_exact(&mut back)).await??;
            assert_eq!(back, block);
        }
        drop(client);
        server_task.abort();
        Ok(())
    }
}

#[cfg(test)]
mod path_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn key() -> crate::udp_hop::Key {
        crate::udp_hop::Key::new(zeroize::Zeroizing::new([9; 32]))
    }

    /// Both carriers behind both lookalikes: the tunnel's bytes arrive whole, and nothing a watcher
    /// sees on the way is one of the carrier's own packets.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn lookalikes_carry_fec_and_kcp() -> Result<()> {
        use crate::udp_look::{Key, Look};
        let key = |byte: u8| Some(Key::new(zeroize::Zeroizing::new([byte; 32])));
        for look in [Look::Srtp, Look::Dtls] {
            for kcp in [false, true] {
                let mut settings: Listener = serde_json::from_value(serde_json::json!({
                    "addr": "127.0.0.1:0", "transport": if kcp { "kcp" } else { "fec-udp" }, "kcp": {"mtu_discovery": true}
                }))?;
                (settings.fec.lookalike, settings.kcp.lookalike) = (look, look);
                (settings.fec.lookalike_key, settings.kcp.lookalike_key) = (key(5), key(5));
                let listener = if kcp { FecListener::bind_kcp(&settings).await? } else { FecListener::bind(&settings).await? };
                let server = listener.local_addr();
                let running = echo(listener);
                // A relay that notes the first byte of every packet.
                let relay = UdpSocket::bind("127.0.0.1:0").await?;
                let address = relay.local_addr()?;
                let seen = Arc::new(Mutex::new(std::collections::BTreeSet::new()));
                let noted = seen.clone();
                let watcher = tokio::spawn(async move {
                    let (mut client, mut buffer) = (None, vec![0; 2048]);
                    loop {
                        let Ok((size, from)) = relay.recv_from(&mut buffer).await else { continue };
                        assert!(size <= 1350, "no packet above the MTU");
                        noted.lock().unwrap().insert(buffer[0]);
                        if from == server {
                            if let Some(client) = client { let _ = relay.send_to(&buffer[..size], client).await; }
                        } else {
                            client = Some(from);
                            let _ = relay.send_to(&buffer[..size], server).await;
                        }
                    }
                });
                let mut path: ClientPath = serde_json::from_value(serde_json::json!({
                    "addr": address.to_string(), "transport": if kcp { "kcp" } else { "fec-udp" }, "kcp": {"mtu_discovery": true}
                }))?;
                (path.fec.lookalike, path.kcp.lookalike) = (look, look);
                (path.fec.lookalike_key, path.kcp.lookalike_key) = (key(5), key(5));
                let mut client = if kcp { connect_kcp(&path).await? } else { connect(&path).await? };
                let block: Vec<u8> = (0..1_000_000u32).map(|i| (i * 31 % 251) as u8).collect();
                let (mut reading, mut writing) = tokio::io::split(&mut client);
                let mut back = vec![0; block.len()];
                let (sent, received) = tokio::join!(
                    async { writing.write_all(&block).await?; writing.flush().await },
                    timeout(Duration::from_secs(30), reading.read_exact(&mut back)),
                );
                sent?;
                received??;
                assert_eq!(back, block, "{look:?} kcp={kcp}");
                let kinds: Vec<u8> = seen.lock().unwrap().iter().copied().collect();
                assert_eq!(kinds, if look == Look::Srtp { vec![0, 1, 0x80] } else { vec![20, 22, 23] });
                // Another key, or no lookalike, gets nowhere and says why.
                path.addr = server.to_string();
                (path.fec.lookalike_key, path.kcp.lookalike_key) = (key(6), key(6));
                let refused = if kcp { connect_kcp(&path).await } else { connect(&path).await };
                assert!(format!("{:#}", refused.err().expect("a wrong key")).contains("lookalike"));
                watcher.abort();
                running.abort();
            }
        }
        Ok(())
    }

    /// Echoes everything on every stream the listener accepts.
    fn echo(mut listener: FecListener) -> JoinHandle<()> {
        tokio::spawn(async move {
            while let Ok(mut stream) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buffer = vec![0; 64 * 1024];
                    while let Ok(size) = stream.read(&mut buffer).await {
                        if size == 0 || stream.write_all(&buffer[..size]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        })
    }

    async fn round_trip(stream: &mut BoxIo, bytes: usize) -> Result<()> {
        let block: Vec<u8> = (0..bytes as u32).map(|i| (i * 7 % 253) as u8).collect();
        let mut back = vec![0; block.len()];
        // In pieces, as the tunnel writes: the KCP library refuses one write larger than its window.
        for piece in block.chunks(16 * 1024) {
            stream.write_all(piece).await?;
        }
        timeout(Duration::from_secs(30), stream.read_exact(&mut back)).await??;
        ensure!(back == block, "echo differs");
        Ok(())
    }

    /// A relay that drops every datagram larger than `largest` bytes, both ways.
    async fn narrow_relay(server: SocketAddr, largest: usize) -> Result<SocketAddr> {
        let relay = UdpSocket::bind("127.0.0.1:0").await?;
        let address = relay.local_addr()?;
        let upstream = UdpSocket::bind("127.0.0.1:0").await?;
        upstream.connect(server).await?;
        tokio::spawn(async move {
            let mut client = None;
            let mut a = vec![0; 4096];
            let mut b = vec![0; 4096];
            loop {
                tokio::select! {
                    Ok((size, from)) = relay.recv_from(&mut a) => {
                        client = Some(from);
                        if size <= largest { let _ = upstream.send(&a[..size]).await; }
                    }
                    Ok(size) = upstream.recv(&mut b) => {
                        if let Some(client) = client && size <= largest {
                            let _ = relay.send_to(&b[..size], client).await;
                        }
                    }
                }
            }
        });
        Ok(address)
    }

    #[tokio::test]
    async fn a_narrow_path_is_found_and_used() -> Result<()> {
        let settings: Listener = serde_json::from_value(serde_json::json!({
            "addr": "127.0.0.1:0", "transport": "fec-udp", "fec": {"knock": false}
        }))?;
        let listener = FecListener::bind(&settings).await?;
        let relay = narrow_relay(listener.local_addr(), 1100).await?;
        let server = echo(listener);
        let path: ClientPath = serde_json::from_value(serde_json::json!({
            "addr": relay.to_string(), "transport": "fec-udp", "fec": {"knock": false}
        }))?;
        let mut stream = timeout(Duration::from_secs(10), connect(&path)).await??;
        round_trip(&mut stream, 512 * 1024).await?;
        let found = found_sizes().lock().unwrap().get(&relay).map(|(size, _)| *size);
        assert_eq!(found, Some(Some(1100)), "the largest size that got through both ways");
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn a_server_that_does_not_answer_probes_keeps_the_configured_size() -> Result<()> {
        // A socket that swallows everything stands for an older server.
        let silent = UdpSocket::bind("127.0.0.1:0").await?;
        let network = NetworkSocket::Udp(UdpSocket::bind("127.0.0.1:0").await?);
        let started = Instant::now();
        assert_eq!(probe(&network, silent.local_addr()?, 1350).await, None);
        assert!(started.elapsed() <= PROBE_WAIT + Duration::from_millis(500));
        Ok(())
    }

    #[test]
    fn probes_are_recognised_only_whole() {
        let packet = probe_packet(77, PROBE_ASK, 900, 0);
        assert_eq!(packet.len(), 900);
        assert_eq!(read_probe(&packet), Some((77, PROBE_ASK, 0)));
        assert_eq!(read_probe(&packet[..899]), None, "a cut probe");
        assert_eq!(fec_conversation(&packet, 1500), None, "not an envelope this or an older version reads");
        assert_eq!(plain_conversation(&packet, 1500), None, "not a KCP packet");
        let settle = probe_packet(5, PROBE_SETTLE, 0, 1200);
        assert_eq!(read_probe(&settle), Some((5, PROBE_SETTLE, 1200)));
        assert_eq!(read_probe(&probe_packet(0, PROBE_ASK, 600, 0)), None, "id 0");
        assert_eq!(probe_sizes(1350), vec![1350, 1300, 1280, 1240, 1200, 1150, 1100, 1000, 900, 800, 700, 600]);
    }

    #[tokio::test]
    async fn fec_udp_hops_ports_and_keeps_its_session() -> Result<()> {
        let mut settings: Listener = serde_json::from_value(serde_json::json!({
            "addr": "127.0.0.1:0", "transport": "fec-udp",
            "fec": {"hopping": {"enabled": true, "first_port": 0, "last_port": 0, "every_min_sec": 5, "every_max_sec": 5}}
        }))?;
        // A free run of 33 ports for the tunnel port and its 32 hopping ports.
        let base = loop {
            let probe = UdpSocket::bind("127.0.0.1:0").await?;
            let port = probe.local_addr()?.port();
            drop(probe);
            if port < 60_000 {
                let mut held = Vec::new();
                for next in port..=port + 32 {
                    match UdpSocket::bind(("127.0.0.1", next)).await {
                        Ok(socket) => held.push(socket),
                        Err(_) => break,
                    }
                }
                if held.len() == 33 {
                    break port;
                }
            }
        };
        settings.addr = format!("127.0.0.1:{base}");
        settings.fec.hopping.key = Some(key());
        let server = echo(FecListener::bind(&settings).await?);
        let mut path: ClientPath = serde_json::from_value(serde_json::json!({
            "addr": settings.addr, "transport": "fec-udp",
            "fec": {"hopping": {"enabled": true, "every_min_sec": 5, "every_max_sec": 5}}
        }))?;
        path.fec.hopping.key = Some(key());
        let mut stream = timeout(Duration::from_secs(10), connect(&path)).await??;
        let moves = crate::transport_metrics::HOP_CHANGES.load(Ordering::Relaxed);
        round_trip(&mut stream, 256 * 1024).await?;
        // Keep the session busy across a move (every 5 s).
        let until = Instant::now() + Duration::from_secs(7);
        while Instant::now() < until {
            round_trip(&mut stream, 32 * 1024).await?;
        }
        assert!(crate::transport_metrics::HOP_CHANGES.load(Ordering::Relaxed) > moves, "moved at least once");
        round_trip(&mut stream, 256 * 1024).await?;
        // A client without the key gets nothing through.
        let mut stranger = path.clone();
        stranger.fec.hopping.key = Some(crate::udp_hop::Key::new(zeroize::Zeroizing::new([1; 32])));
        stranger.fec.mtu_discovery = false;
        let mut other = connect(&stranger).await?;
        other.write_all(b"hello").await?;
        let mut byte = [0u8; 1];
        assert!(timeout(Duration::from_secs(2), other.read(&mut byte)).await.is_err(), "nothing comes back");
        server.abort();
        Ok(())
    }

    fn kcp_listener(addr: &str, kcp: serde_json::Value) -> Result<Listener> {
        Ok(serde_json::from_value(serde_json::json!({"addr": addr, "transport": "kcp", "kcp": kcp}))?)
    }
    fn kcp_path(addr: &str, kcp: serde_json::Value) -> Result<ClientPath> {
        Ok(serde_json::from_value(serde_json::json!({"addr": addr, "transport": "kcp", "kcp": kcp}))?)
    }

    #[tokio::test]
    async fn plain_kcp_on_this_path_reaches_a_plain_kcp_server() -> Result<()> {
        // The KCP library's own listener, as every version before 0.15.0 runs it.
        let settings = kcp_listener("127.0.0.1:0", serde_json::json!({}))?;
        let mut acceptor = crate::kcp_carrier::Acceptor::bind(&settings).await?;
        let crate::kcp_carrier::Acceptor::Kcp(listener) = &acceptor else { panic!("the library's listener") };
        let address = listener.local_addr()?;
        let server = tokio::spawn(async move {
            while let Ok(incoming) = acceptor.accept().await {
                let crate::kcp_carrier::Incoming::Kcp(mut stream, _) = incoming else { continue };
                tokio::spawn(async move {
                    let mut buffer = vec![0; 64 * 1024];
                    while let Ok(size) = stream.read(&mut buffer).await {
                        if size == 0 || stream.write_all(&buffer[..size]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let path = kcp_path(&address.to_string(), serde_json::json!({}))?;
        let mut stream = timeout(Duration::from_secs(10), connect_kcp(&path)).await??;
        round_trip(&mut stream, 512 * 1024).await?;
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn kcp_discovery_against_a_plain_kcp_server_still_connects() -> Result<()> {
        // The KCP library's own listener, as a server before 0.15.0 runs it: it takes the probes
        // for a session of their own, on their own socket, and the tunnel's session is untouched.
        let settings = kcp_listener("127.0.0.1:0", serde_json::json!({}))?;
        let mut acceptor = crate::kcp_carrier::Acceptor::bind(&settings).await?;
        let crate::kcp_carrier::Acceptor::Kcp(listener) = &acceptor else { panic!("the library's listener") };
        let address = listener.local_addr()?;
        let server = tokio::spawn(async move {
            while let Ok(incoming) = acceptor.accept().await {
                let crate::kcp_carrier::Incoming::Kcp(mut stream, _) = incoming else { continue };
                tokio::spawn(async move {
                    let mut buffer = vec![0; 64 * 1024];
                    while let Ok(size) = stream.read(&mut buffer).await {
                        if size == 0 || stream.write_all(&buffer[..size]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let path = kcp_path(&address.to_string(), serde_json::json!({"mtu_discovery": true}))?;
        let mut stream = timeout(Duration::from_secs(10), connect_kcp(&path)).await??;
        round_trip(&mut stream, 256 * 1024).await?;
        assert_eq!(found_sizes().lock().unwrap().get(&address).map(|(size, _)| *size), Some(None), "no answers");
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn a_plain_kcp_client_reaches_this_path() -> Result<()> {
        let settings = kcp_listener("127.0.0.1:0", serde_json::json!({"mtu_discovery": true}))?;
        let listener = FecListener::bind_kcp(&settings).await?;
        let address = listener.local_addr();
        let server = echo(listener);
        let mut stream: BoxIo = Box::new(
            crate::kcp_carrier::connect(&address.to_string(), &crate::config::KcpOptions::default(), None).await?,
        );
        round_trip(&mut stream, 512 * 1024).await?;
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn kcp_with_discovery_finds_a_narrow_path() -> Result<()> {
        let settings = kcp_listener("127.0.0.1:0", serde_json::json!({"mtu_discovery": true}))?;
        let listener = FecListener::bind_kcp(&settings).await?;
        let relay = narrow_relay(listener.local_addr(), 1000).await?;
        let server = echo(listener);
        let path = kcp_path(&relay.to_string(), serde_json::json!({"mtu_discovery": true}))?;
        assert!(path.kcp.own_path());
        let mut stream = timeout(Duration::from_secs(10), connect_kcp(&path)).await??;
        round_trip(&mut stream, 512 * 1024).await?;
        assert_eq!(found_sizes().lock().unwrap().get(&relay).map(|(size, _)| *size), Some(Some(1000)));
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn kcp_hops_ports() -> Result<()> {
        let hopping = serde_json::json!({"enabled": true, "first_port": 0, "last_port": 0, "every_min_sec": 5, "every_max_sec": 5});
        let base = loop {
            let probe = UdpSocket::bind("127.0.0.1:0").await?;
            let port = probe.local_addr()?.port();
            drop(probe);
            if port < 60_000 {
                let mut held = Vec::new();
                for next in port..=port + 32 {
                    match UdpSocket::bind(("127.0.0.1", next)).await {
                        Ok(socket) => held.push(socket),
                        Err(_) => break,
                    }
                }
                if held.len() == 33 {
                    break port;
                }
            }
        };
        let mut settings = kcp_listener(&format!("127.0.0.1:{base}"), serde_json::json!({"hopping": hopping, "mtu_discovery": true}))?;
        settings.kcp.hopping.key = Some(key());
        let server = echo(FecListener::bind_kcp(&settings).await?);
        let mut path = kcp_path(&settings.addr, serde_json::json!({"hopping": hopping, "mtu_discovery": true}))?;
        path.kcp.hopping.key = Some(key());
        let mut stream = timeout(Duration::from_secs(10), connect_kcp(&path)).await??;
        let until = Instant::now() + Duration::from_secs(7);
        while Instant::now() < until {
            round_trip(&mut stream, 64 * 1024).await?;
        }
        round_trip(&mut stream, 512 * 1024).await?;
        server.abort();
        Ok(())
    }
}
