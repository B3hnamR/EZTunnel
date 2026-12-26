//! The step-by-step "New tunnel" screen.
use super::plan::{
    Carry, CdnPlan, Direction, IpMode, Plan, Profile, Protocol, RawPlan, Side, TunPlan, check,
    check_name, format_ports, can_use_cdn, is_raw, parse_ports, transport_name, unicast_ipv4,
};
use super::store::Store;
use super::{rawfw, service, tune, ui};
use crate::config::{Transport, XhttpMode};
use crate::tunnel_key::TunnelKey;
use crate::raw_packet::RawProfile;
use anyhow::Result;

const STEPS: usize = 6;

fn step(number: usize, title: &str) {
    ui::heading(
        &format!("New tunnel · {title}"),
        &format!("step {number} of {STEPS}   (Back / Esc = previous page)"),
    );
}

/// The transport list's entry for games: FEC-UDP with Game mode on (see `plan::GamePlan`).
const GAME_LABEL: &str =
    "GAME       built for games: FEC-UDP plus Game mode, game UDP as datagram copies over several ports";

/// Whether a row of the transport list is the GAME entry.
fn is_game_row(label: &str) -> bool {
    label == GAME_LABEL
}

/// The transport list's MUX entries: a stream carrier with the Many users settings.
const MUX_LABELS: [(&str, Transport); 3] = [
    ("TCPMUX     TCP for many users: more shared connections, room for hundreds of people at once", Transport::Tcp),
    ("WSSMUX     WSS for many users: more shared connections", Transport::Wss),
    ("WSMUX      WS for many users: more shared connections", Transport::Ws),
];

fn is_mux_row(label: &str) -> bool {
    MUX_LABELS.iter().any(|(row, _)| *row == label)
}

/// The transport list's ICMP entry: FEC-RAW whose packets look like ping.
const ICMP_LABEL: &str =
    "ICMP       packets look like ping, with error correction; for routes that only let ping through (needs root)";

fn is_icmp_row(label: &str) -> bool {
    label == ICMP_LABEL
}

/// The transport list's RAW-TLS entry: FEC-RAW whose packets look like a TLS connection.
const RAW_TLS_LABEL: &str =
    "RAW-TLS    packets look like a TLS connection to a site you choose, with error correction (needs root)";

fn is_raw_tls_row(label: &str) -> bool {
    label == RAW_TLS_LABEL
}

/// The transport list's UDP lookalikes: FEC-UDP whose packets look like other traffic.
const LOOK_LABELS: [(&str, crate::udp_look::Look); 2] = [
    ("SRTP       FEC-UDP that looks like a voice or video call", crate::udp_look::Look::Srtp),
    ("DTLS       FEC-UDP that looks like a DTLS connection (TLS over UDP)", crate::udp_look::Look::Dtls),
];

fn look_of_row(label: &str) -> crate::udp_look::Look {
    LOOK_LABELS.iter().find(|(row, _)| *row == label).map(|(_, look)| *look).unwrap_or_default()
}

/// What the chosen row of the transport list adds to its transport.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct Entry {
    /// FEC-UDP with Game mode.
    game: bool,
    /// The Many users settings.
    mux: bool,
    /// FEC-RAW with ping-shaped packets.
    icmp: bool,
    /// FEC-RAW whose packets look like a TLS connection.
    raw_tls: bool,
    /// FEC-UDP that looks like other traffic.
    look: crate::udp_look::Look,
    /// The servers talk over IPv6.
    ipv6: bool,
    /// Backup transports behind the same ports (the transport is then the main one).
    failover: bool,
}

impl Entry {
    fn of(label: &str) -> Self {
        Self { game: is_game_row(label), mux: is_mux_row(label), icmp: is_icmp_row(label), raw_tls: is_raw_tls_row(label), look: look_of_row(label), ..Self::default() }
    }
}

/// The transport list's IPv6 entry: any transport between the servers' IPv6 addresses, for a
/// route that blocks or filters IPv4. It asks which transport next.
const IPV6_LABEL: &str =
    "IPv6       any transport over IPv6; for routes that block IPv4 (both servers need IPv6)";

fn is_ipv6_row(label: &str) -> bool {
    label == IPV6_LABEL
}

/// The transport list's failover entry: a main transport and 1 to 3 backups behind the same
/// user ports. It asks for the main transport next and the backups after the forwarded ports.
const FAILOVER_LABEL: &str =
    "Failover   2 to 4 transports on the same ports; if one stops working, users move to the next";

fn is_failover_row(label: &str) -> bool {
    label == FAILOVER_LABEL
}

/// What a failover tunnel can use: the plain carriers (no raw, TUN, Mirage, IPv6 or GAME entry).
fn failover_transports() -> Vec<(Transport, &'static str)> {
    transports()
        .into_iter()
        .filter(|(transport, label)| {
            !is_ipv6_row(label) && !is_game_row(label) && !is_mux_row(label) && look_of_row(label).is_none() && !is_failover_row(label) && !is_raw(*transport)
                && *transport != Transport::Tun && *transport != Transport::Mirage && *transport != Transport::Reality
        })
        .collect()
}

/// What can run over IPv6: every transport of the list except the raw ones (IPv4 by design).
fn ipv6_transports() -> Vec<(Transport, &'static str)> {
    transports()
        .into_iter()
        .filter(|(transport, label)| !is_ipv6_row(label) && !is_failover_row(label) && !is_raw(*transport) && *transport != Transport::Tun)
        .collect()
}

/// Transports offered, with a short explanation of each.
fn transports() -> Vec<(Transport, &'static str)> {
    let [tcpmux, wssmux, wsmux] = MUX_LABELS.map(|(label, transport)| (transport, label));
    let [srtp, dtls] = LOOK_LABELS.map(|(label, _)| (Transport::FecUdp, label));
    vec![
        (
            Transport::Tcp,
            "TCP        simple and fast; best for most tunnels",
        ),
        tcpmux,
        (
            Transport::TcpPlain,
            "TCP-PLAIN  fastest, least CPU; users' TCP data is NOT encrypted between the servers",
        ),
        (
            Transport::Wss,
            "WSS        WebSocket inside TLS; looks like HTTPS (good where TCP is filtered)",
        ),
        wssmux,
        (
            Transport::Ws,
            "WS         WebSocket without TLS; often blocked, most of all when the foreign server dials in; prefer WSS",
        ),
        wsmux,
        (
            Transport::Xhttp,
            "XHTTP      HTTP requests; also works through a CDN",
        ),
        (
            Transport::Xhttps,
            "XHTTPS     XHTTP inside TLS; works through a CDN",
        ),
        (
            Transport::Http,
            "HTTP       HTTP upgrade without TLS; often blocked, most of all when the foreign server dials in; prefer HTTPS",
        ),
        (Transport::Https, "HTTPS      HTTP upgrade inside TLS"),
        (
            Transport::Grpc,
            "GRPC       gRPC calls over HTTP/2 and TLS; works through a CDN with gRPC on",
        ),
        (
            Transport::Http2,
            "HTTP2      one long HTTP/2 request inside TLS",
        ),
        (
            Transport::Reality,
            "REALITY    the server stands in for a real website you choose; whoever probes it sees that website",
        ),
        (
            Transport::Kcp,
            "KCP        over UDP; plain KCP is easy to spot and often blocked, most of all when the foreign server dials in",
        ),
        (
            Transport::FecUdp,
            "FEC-UDP    UDP with error correction; very lossy links",
        ),
        srtp,
        dtls,
        (Transport::Tcp, IPV6_LABEL),
        (
            Transport::FecRaw,
            "FEC-RAW    raw IP packets with error correction (advanced)",
        ),
        (Transport::FecRaw, ICMP_LABEL),
        (Transport::FecRaw, RAW_TLS_LABEL),
        (
            Transport::Tun,
            "RAW-TUN    raw IP packets for a TUN tunnel (advanced)",
        ),
        (Transport::Tcp, FAILOVER_LABEL),
        (
            Transport::FecUdp,
            GAME_LABEL,
        ),
        (
            Transport::Parallax,
            "Parallax   authenticated directional TCP lanes; both endpoints need Parallax support",
        ),
        (
            Transport::Mirage,
            "Mirage     experimental spoofed IPv4 over reliable raw TCP-looking packets",
        ),
    ]
}

fn transport_label(transport: Transport, label: &str) -> String {
    if is_game_row(label) || is_failover_row(label) {
        return console::style(label).for_stderr().green().bold().to_string();
    }
    match transport {
        Transport::Parallax => ui::accent(label),
        Transport::Mirage => console::style(label)
            .for_stderr()
            .yellow()
            .bold()
            .to_string(),
        _ => label.to_string(),
    }
}

#[cfg(test)]
#[test]
fn ipv6_replaces_tcp6_and_offers_every_non_raw_transport() {
    let list = transports();
    assert_eq!(list.iter().filter(|(_, label)| is_ipv6_row(label)).count(), 1);
    assert!(!list.iter().any(|(t, _)| *t == Transport::Tcp6), "TCP6 is not offered any more");
    let over = ipv6_transports();
    assert!(over.iter().all(|(t, label)| !is_raw(*t) && *t != Transport::Tun && !is_ipv6_row(label)));
    for wanted in [Transport::Tcp, Transport::Wss, Transport::Kcp, Transport::FecUdp, Transport::Parallax] {
        assert!(over.iter().any(|(t, _)| *t == wanted), "{wanted:?} over IPv6");
    }
    assert!(over.iter().any(|(_, label)| is_game_row(label)), "GAME over IPv6 too");
}

#[cfg(test)]
#[test]
fn the_ready_made_entries_follow_their_carriers() {
    let list = transports();
    for (label, carrier) in MUX_LABELS {
        let at = list.iter().position(|(_, row)| *row == label).unwrap();
        assert_eq!((list[at].0, list[at - 1].0), (carrier, carrier), "{label} comes after the carrier it sets up");
        assert_eq!(Entry::of(label), Entry { mux: true, ..Entry::default() });
        assert!(super::plan::mux_transport(&label.split_whitespace().next().unwrap().to_lowercase()) == Some(carrier));
        assert!(ipv6_transports().iter().any(|(_, row)| *row == label) && !failover_transports().iter().any(|(_, row)| *row == label));
    }
    assert_eq!(list.iter().find(|(_, label)| is_icmp_row(label)).unwrap().0, Transport::FecRaw);
    assert_eq!(Entry::of(ICMP_LABEL), Entry { icmp: true, ..Entry::default() });
    for (label, look) in LOOK_LABELS {
        assert_eq!(list.iter().find(|(_, row)| *row == label).unwrap().0, Transport::FecUdp);
        assert_eq!(Entry::of(label), Entry { look, ..Entry::default() });
        assert_eq!(super::plan::look_named(&label.split_whitespace().next().unwrap().to_lowercase()), Some(look));
        assert!(ipv6_transports().iter().any(|(_, row)| *row == label) && !failover_transports().iter().any(|(_, row)| *row == label));
    }
    assert!(!ipv6_transports().iter().any(|(_, label)| is_icmp_row(label)), "IPv4 only");
    assert_eq!(list.iter().find(|(_, label)| is_raw_tls_row(label)).unwrap().0, Transport::FecRaw);
    assert_eq!(Entry::of(RAW_TLS_LABEL), Entry { raw_tls: true, ..Entry::default() });
    assert!(!ipv6_transports().iter().chain(&failover_transports()).any(|(_, label)| is_raw_tls_row(label)));
    // The Many users profile is what makes a tunnel of the wizard a MUX one.
    let mut plan = Plan::new("k7m2q-9xa4b-c3d5e-f6g7h-j8k9m".into(), Side::Iran, Direction::Reverse, Transport::Wss);
    plan.ports = super::plan::parse_ports("443").unwrap();
    plan.apply_profile(Profile::ManyUsers);
    assert_eq!(super::plan::shown_name(&plan.to_json().unwrap()), "wssmux");
    assert_eq!(known_name(&plan), "wssmux", "the summary and the suggested name say what was chosen");
}

#[cfg(test)]
#[test]
fn the_game_entry_is_fec_udp_and_listed_once() {
    let list = transports();
    let games: Vec<_> = list.iter().filter(|(_, label)| is_game_row(label)).collect();
    assert_eq!(games.len(), 1);
    assert_eq!(games[0].0, Transport::FecUdp);
    // The plain FEC-UDP entry is still there and is not the game one.
    assert!(list.iter().any(|(t, label)| *t == Transport::FecUdp && !is_game_row(label)));
    // FEC-RAW with the gaming profile replaces the old low-delay raw entry.
    assert!(!list.iter().any(|(t, _)| *t == Transport::FecRawGaming));
}

#[cfg(test)]
#[test]
fn the_failover_entry_is_listed_once_and_offers_only_plain_carriers() {
    let list = transports();
    assert_eq!(list.iter().filter(|(_, label)| is_failover_row(label)).count(), 1);
    let carriers = failover_transports();
    assert!(carriers.iter().all(|(t, label)| !is_raw(*t) && *t != Transport::Tun && *t != Transport::Mirage
        && !is_game_row(label) && !is_ipv6_row(label) && !is_failover_row(label)));
    for wanted in [Transport::Tcp, Transport::Wss, Transport::Xhttps, Transport::Kcp, Transport::FecUdp] {
        assert!(carriers.iter().any(|(t, _)| *t == wanted), "{wanted:?}");
    }
    assert!(!ipv6_transports().iter().any(|(_, label)| is_failover_row(label)), "not an IPv6 carrier");
}

#[cfg(test)]
#[test]
fn featured_transports_are_last_and_keep_readable_labels() {
    let list = transports();
    assert_eq!(list[list.len() - 2].0, Transport::Parallax);
    assert_eq!(list.last().unwrap().0, Transport::Mirage);
    for (transport, label) in list {
        assert_eq!(
            console::strip_ansi_codes(&transport_label(transport, label)),
            label
        );
    }
}

/// Answers that a transport check already gave: the wizard skips those questions.
#[derive(Debug, Clone)]
pub struct Prefill {
    pub side: Side,
    pub direction: Direction,
    pub transport: Transport,
    /// The port the check used; offered as the default.
    pub port: Option<u16>,
    /// The other server's address; offered as the default.
    pub peer_host: Option<String>,
    /// The check's case ran over IPv6.
    pub ipv6: bool,
    pub tested:Option<crate::checker::CaseSpec>,
    /// The website a REALITY case stood in for, and its IP address when one was given.
    pub reality_site: Option<String>,
    pub reality_address: Option<std::net::IpAddr>,
    /// The site name a RAW-TLS case showed.
    pub hello_site: Option<String>,
}

/// Runs the wizard. Returns the name of the created tunnel, or `None` if it was cancelled.
pub fn new_tunnel(store: &Store) -> Result<Option<String>> {
    new_tunnel_with(store, None)
}

/// The wizard with the first answers given (from a transport check).
pub fn new_tunnel_with(store: &Store, prefill: Option<Prefill>) -> Result<Option<String>> {
    let mut prefill = prefill;
    let mut previous = None;
    loop {
        // What the row of the transport list adds (a transport check's prefill is a plain one).
        let mut entry = Entry { ipv6: prefill.as_ref().is_some_and(|p| p.ipv6), ..Entry::default() };
        ui::banner("New tunnel");
        let (side, direction, transport) = match &prefill {
            Some(prefill) => {
                ui::note("From the transport check:");
                ui::ok(&format!("This server · {}", prefill.side.label()));
                if !is_raw(prefill.transport) {
                    ui::ok(&format!("Tunnel type · {}", prefill.direction.label()));
                }
                ui::ok(&format!(
                    "Transport · {}",
                    transport_name(prefill.transport)
                ));
                (prefill.side, prefill.direction, prefill.transport)
            }
            None => match first_questions(store, previous)? {
                First::Answers(side, direction, transport, chosen) => {
                    entry = chosen;
                    (side, direction, transport)
                }
                First::Pairing(result) => return Ok(result),
                First::Cancelled => return Ok(None),
            },
        };
        if prefill.is_some() && transport == Transport::Mirage && !super::mirage::consent()? {
            return Ok(None);
        }
        match finish_wizard(store, side, direction, transport, prefill.clone(), entry) {
            Err(error) if ui::is_back(&error) => {
                previous = Some((side, direction, transport));
                prefill = None;
                continue;
            }
            result => return result,
        }
    }
}

enum First {
    Answers(Side, Direction, Transport, Entry),
    Pairing(Option<String>),
    Cancelled,
}

/// How to set up, which server, which direction, which transport.
fn first_questions(store: &Store, previous: Option<(Side, Direction, Transport)>) -> Result<First> {
    let mut page = if previous.is_some() { 3 } else { 0 };
    let mut chosen_side = usize::from(previous.is_some_and(|p| p.0 == Side::Foreign));
    let mut chosen_direction = usize::from(previous.is_some_and(|p| p.1 == Direction::Direct));
    let mut chosen_transport = previous
        .and_then(|p| transports().iter().position(|(t, _)| *t == p.2))
        .unwrap_or(0);
    loop {
        if page == 0 {
            let methods = vec![
                format!(
                    "{}  {}",
                    ui::bold("Step by step       "),
                    ui::dim("the first server of a tunnel, or to choose everything yourself")
                ),
                format!(
                    "{}  {}",
                    ui::bold("Paste a pairing code"),
                    ui::dim("the other server already has the tunnel and showed a code")
                ),
            ];
            match ui::choose("How do you want to set it up?", &methods, 0)? {
                Some(0) => {
                    page = 1;
                }
                Some(_) => match import_pairing(store) {
                    Ok(Some(name)) => return Ok(First::Pairing(Some(name))),
                    Ok(None) => continue,
                    Err(error) if ui::is_back(&error) => continue,
                    Err(error) => return Err(error),
                },
                None => return Ok(First::Cancelled),
            }
        }
        ui::note(
            "Run this on both servers. Answer the same way on both,\nexcept for the first question.",
        );

        // 1. Which server.
        step(1, "this server");
        let sides = vec![
            format!(
                "{}  {}",
                ui::bold("Iran server   "),
                ui::dim("entry: users connect to this server")
            ),
            format!(
                "{}  {}",
                ui::bold("Foreign server"),
                ui::dim("exit: traffic leaves to the internet from here")
            ),
        ];
        if page == 1 {
            let Some(side) = ui::choose("Which server is this?", &sides, chosen_side)? else {
                page = 0;
                continue;
            };
            chosen_side = side;
            page = 2;
        }
        let side = chosen_side;
        let side = if side == 0 { Side::Iran } else { Side::Foreign };

        // 2. Direction.
        step(2, "tunnel type");
        let directions = vec![
            format!(
                "{}  {}",
                ui::bold("Reverse tunnel"),
                ui::dim("the foreign server connects to the Iran server (recommended)")
            ),
            format!(
                "{}  {}",
                ui::bold("Direct tunnel "),
                ui::dim("the Iran server connects to the foreign server")
            ),
        ];
        if page == 2 {
            let Some(direction) = ui::choose("Tunnel type", &directions, chosen_direction)? else {
                page = 1;
                continue;
            };
            chosen_direction = direction;
            page = 3;
        }
        let direction = chosen_direction;
        let direction = if direction == 0 {
            Direction::Reverse
        } else {
            Direction::Direct
        };

        // 3. Transport.
        step(3, "transport");
        ui::note("The transport is how the two servers talk. Both servers must use the same one.");
        let list = transports();
        let labels: Vec<String> = list
            .iter()
            .map(|(transport, label)| transport_label(*transport, label))
            .collect();
        let Some(choice) = ui::choose("Transport", &labels, chosen_transport)? else {
            page = 2;
            continue;
        };
        chosen_transport = choice;
        if is_ipv6_row(list[choice].1) {
            // Only where this server has IPv6; the other server needs it too.
            let Some(own) = super::local_ip6() else {
                ui::warn("This server has no IPv6 address (a stable global one), so it cannot use the IPv6 entry.");
                ui::pause();
                continue;
            };
            ui::ok(&format!("This server's IPv6 address · {own}"));
            ui::note("The other server needs an IPv6 address too. Choose the transport to run over IPv6.");
            let carriers = ipv6_transports();
            let labels: Vec<String> = carriers.iter().map(|(transport, label)| transport_label(*transport, label)).collect();
            let Some(pick) = ui::choose("Transport over IPv6", &labels, 0)? else {
                continue;
            };
            let (transport, label) = carriers[pick];
            return Ok(First::Answers(side, direction, transport, Entry { ipv6: true, ..Entry::of(label) }));
        }
        if is_failover_row(list[choice].1) {
            ui::note(
                "Failover: one tunnel with a main transport and 1 to 3 backups, all on the same user ports.\nAll of them stay connected; if the main one goes down or works badly, new users move to the\nnext one, and back once the main one has worked for 5 minutes. Choose the main transport first;\nthe backups come after the forwarded ports.",
            );
            let carriers = failover_transports();
            let labels: Vec<String> = carriers.iter().map(|(transport, label)| transport_label(*transport, label)).collect();
            let Some(pick) = ui::choose("Main transport", &labels, 0)? else {
                continue;
            };
            return Ok(First::Answers(side, direction, carriers[pick].0, Entry { failover: true, ..Entry::default() }));
        }
        let transport = list[choice].0;
        if transport == Transport::Mirage && !super::mirage::consent()? {
            continue;
        }
        if transport==Transport::Mirage {
            let choices=["Test my spoof IPs first  guided invitation and saved results","Use existing results / import peer setup","Configure Mirage manually"].map(str::to_string);
            match ui::choose("Mirage setup",&choices,0)?{
                Some(0)|Some(1)=>{super::mirage_flow::menu(store)?;return Ok(First::Pairing(None));}
                Some(2)=>{},_=>continue,
            }
        }
        if is_raw(transport) {
            ui::warn(
                "Raw carriers send packets in both directions; the tunnel type does not apply.",
            );
            ui::warn("They need root rights and the real IPv4 address of each server.");
        }
        return Ok(First::Answers(side, direction, transport, Entry::of(list[choice].1)));
    }
}

/// The rest of the wizard, from the tunnel key on.
fn finish_wizard(
    store: &Store,
    side: Side,
    direction: Direction,
    transport: Transport,
    prefill: Option<Prefill>,
    entry: Entry,
) -> Result<Option<String>> {
    let Entry { game, mux, icmp, raw_tls, look, ipv6, failover } = entry;
    let raw_tls = raw_tls || prefill.as_ref().and_then(|p| p.tested).is_some_and(|spec| spec.variant == crate::checker::Variant::RawTls);
    let tested_raw = prefill.as_ref().filter(|_| raw_tls).map(|p| (p.port, p.peer_host.clone(), p.hello_site.clone())).unwrap_or_default();
    // 4. Shared tunnel key, with pairing-code import available from the first page.
    let (key, created_key) = {
        step(4, "tunnel key");
        ui::note(
            "Both servers share one tunnel key (PSK). Paste the same key on both.\nUse `eztunnel key` or 'Create a new key' to generate one.",
        );
        let options = vec![
            format!(
                "{}  {}",
                ui::bold("Create a new key"),
                ui::dim("this is the first of the two servers")
            ),
            format!(
                "{}  {}",
                ui::bold("Paste a key     "),
                ui::dim("the other server already has the tunnel")
            ),
        ];
        let Some(choice) = ui::choose("Tunnel key", &options, 1)? else {
            return Err(ui::Back.into());
        };
        let created_key = choice == 0;
        let key = if created_key {
            let key = TunnelKey::generate()?.display();
            ui::ok(&format!("New key: {}", ui::accent(&key)));
            ui::note(
                "At the end you get a pairing code that sets up the other server in one step.",
            );
            key
        } else {
            let text = ui::ask("Paste the tunnel key", None, |text: &String| {
                TunnelKey::parse(text)
                    .map(|_| ())
                    .map_err(|error| error.to_string())
            })?;
            TunnelKey::parse(&text)?.display()
        };
        (key, created_key)
    };
    let mut plan = Plan::new(key, side, direction, transport);
    if ipv6 {
        plan.ipv6 = true;
        plan.listen_ip = "::".into();
    }
    plan.lookalike = look;
    if let Some(prefill) = &prefill {
        if let Some(port) = prefill.port {
            plan.tunnel_port = port;
        }
        plan.peer_host = prefill.peer_host.clone();
        plan.reality_site = prefill.reality_site.clone();
        plan.reality_address = prefill.reality_address;
    }

    let mut page = 0usize;
    let mut settings_choice = 0usize;
    let mut applied_choice = None;
    if game {
        // GAME: game UDP must reach the tunnel, and the gaming profile turns Game mode on.
        plan.protocol = super::plan::Protocol::Both;
        settings_choice = Profile::ALL.iter().position(|p| *p == Profile::Gaming).unwrap_or(0);
    }
    if mux {
        settings_choice = Profile::ALL.iter().position(|p| *p == Profile::ManyUsers).unwrap_or(0);
    }
    loop {
        if page == 0 {
            // 5. Connection between the servers.
            step(5, "connection");
            let base = plan.clone();
            match ui::form(|| {
                let mut draft = base.clone();
                connection(&mut draft, icmp, raw_tls, &tested_raw)?;
                Ok(draft)
            }) {
                Ok(draft) => plan = draft,
                Err(error) if ui::is_back(&error) => return Err(error),
                Err(error) => return Err(error),
            }
            page = 1;
        }

        // 6. What to carry.
        if page == 1 {
            step(6, "what to carry");
            let base = plan.clone();
            match ui::form(|| {
                let mut draft = base.clone();
                if !carry(&mut draft)? {
                    return Err(ui::Back.into());
                }
                Ok(draft)
            }) {
                Ok(draft) => plan = draft,
                Err(error) if ui::is_back(&error) => {
                    page = 0;
                    continue;
                }
                Err(error) => return Err(error),
            }
            if let Some(tun) = &mut plan.tun {
                tun.name = free_tun_name(store);
                if tun.forwarding_port.is_some() {
                    tun.forwarding_port = Some(free_forwarding_port(store));
                }
            }
        }

        // Failover: the backup carriers behind the same user ports.
        if failover {
            match failover_backups(&mut plan) {
                Ok(()) => {}
                Err(error) if ui::is_back(&error) => {
                    page = 1;
                    continue;
                }
                Err(error) => return Err(error),
            }
        }

        // Settings.
        ui::heading("Settings", "what will the tunnel mostly be used for?");
        let mut choices: Vec<String> = Profile::ALL
            .iter()
            .map(|p| format!("{:<26}  {}", p.label(), ui::dim(p.description())))
            .collect();
        choices.push(format!(
            "{:<26}  {}",
            "Customize",
            ui::dim(&format!(
                "start from General, then change {} options and limits",
                transport_name(transport)
            ))
        ));
        // Esc leaves the wizard, like at every other step.
        let Some(choice) = ui::choose("Settings", &choices, settings_choice)? else {
            page = 1;
            continue;
        };
        settings_choice = choice;
        select_settings(&mut plan,&mut applied_choice,choice,prefill.as_ref().and_then(|prefill|prefill.tested));
        if game && plan.game.is_none() {
            if plan.carries_udp() && !(plan.side == Side::Foreign && plan.direction == Direction::Direct) {
                plan.set_game(true);
                if plan.game_needs_iran_ip() {
                    let ip = super::tune::ask_iran_host(None)?;
                    if let Some(game) = &mut plan.game {
                        game.iran_host = Some(ip);
                    }
                }
            } else {
                ui::warn("Game mode needs UDP in the tunnel (UDP or TCP and UDP ports, or SOCKS5); turn it on under Customize.");
            }
        }
        if choice == Profile::ALL.len() {
            if let Err(error) = tune::tune_plan(&mut plan) {
                if ui::is_back(&error) {
                    page = 2;
                    continue;
                }
                return Err(error);
            }
        }
        match finish(store, plan.clone(), created_key) {
            Err(error) if ui::is_back(&error) => {
                page = 2;
                continue;
            }
            result => return result,
        }
    }
}

/// C30/C31: an imported TUN setup gets a free local interface name, but the inner
/// forwarding port is agreed by both endpoints and is never rewritten here; a busy port
/// only produces a warning.
fn localize_imported_tun(tun:&mut TunPlan,free_name:String,busy:impl Fn(u16)->bool)->Option<String>{
    tun.name=free_name;
    let port=tun.forwarding_port?;
    busy(port).then(||format!("The paired inner forwarding port {port} is occupied locally. It is preserved because both endpoints must agree; free it or explicitly change both endpoints before starting."))
}

/// Applies the chosen profile and then the measured checker variant, but only when the
/// choice changed: going back to the same choice keeps the user's own edits.
fn select_settings(plan:&mut Plan,applied:&mut Option<usize>,choice:usize,tested:Option<crate::checker::CaseSpec>){
    if *applied==Some(choice){return;}
    plan.apply_profile(profile_for_choice(choice));
    if let Some(spec)=tested{apply_tested(plan,spec);}
    *applied=Some(choice);
}

fn apply_tested(plan:&mut Plan,spec:crate::checker::CaseSpec){
    match spec.variant{
        crate::checker::Variant::BrowserTls=>plan.tls_profile=crate::config::TlsProfile::Chrome,
        crate::checker::Variant::TlsFragment=>plan.tls_fragment=true,
        crate::checker::Variant::Congestion=>plan.tcp_congestion=Some(crate::checker::CONGESTION_TEST_ALGORITHM.into()),
        crate::checker::Variant::Pacer=>plan.fec_pacer=true,
        crate::checker::Variant::Packet=>plan.parallax_mode=crate::parallax_carrier::Mode::Packet,
        crate::checker::Variant::Game=>plan.set_game(true),
        crate::checker::Variant::Srtp=>plan.lookalike=crate::udp_look::Look::Srtp,
        crate::checker::Variant::Dtls=>plan.lookalike=crate::udp_look::Look::Dtls,
        // RAW-TLS comes with the raw details, which ask for the site name.
        crate::checker::Variant::Plain|crate::checker::Variant::Fragment|crate::checker::Variant::RawTls=>{},
    }
    if let(Some(profile),Some(raw))=(spec.profile,&mut plan.raw){raw.profile=crate::checker::profile_name(profile).into();}
    if spec.variant==crate::checker::Variant::Fragment&&let Some(tun)=&mut plan.tun{tun.fragment=true;tun.mtu=crate::checker::FRAGMENT_TEST_MTU;}
}

/// The profile a row of the "Settings" list stands for. The row after the profiles is
/// "Customize", which starts from General.
fn profile_for_choice(choice: usize) -> Profile {
    Profile::ALL
        .get(choice)
        .copied()
        .unwrap_or(Profile::General)
}

/// Sets up the other server's side from a pairing code.
fn import_pairing(store: &Store) -> Result<Option<String>> {
    ui::heading("New tunnel · pairing code", "from the other server");
    ui::note("On the other server: Manage tunnels → the tunnel → Show the pairing code.");
    let text = ui::paste("Paste the pairing code", |text: &String| {
        if text.trim().starts_with("ezm-setup1-"){
            return crate::spoof_session::SetupBundle::decode(text,crate::spoof_session::now().unwrap_or(u64::MAX)).map(|_|()).map_err(|error|format!("{error:#}"));
        }
        if text.trim().starts_with("ezm-test1-"){return Err("This is a temporary test invitation. Use Mirage source tests -> Join on Foreign, not tunnel pairing.".into());}
        super::pairing::decode(text)
            .and_then(|code| super::pairing::to_plan(&code))
            .map(|_| ())
            .map_err(|e| format!("{e:#}"))
    },|text|format!("Pairing code accepted ({} chars)",text.chars().count()))?;
    if text.trim().starts_with("ezm-setup1-"){
        return super::mirage_flow::import_bundle(store,crate::spoof_session::SetupBundle::decode(&text,crate::spoof_session::now()?)?);
    }
    let code = super::pairing::decode(&text)?;
    let (mut plan, missing) = super::pairing::to_plan(&code)?;
    if plan.transport == Transport::Mirage {
        if !super::mirage::consent()? {
            return Ok(None);
        }
        let (settings, interface, local_ip) = ui::form(|| {
            let settings = super::mirage::settings(None)?;
            let (interface, local_ip) = super::mirage::local_settings(None, None)?;
            Ok((settings, interface, local_ip))
        })?;
        let raw = plan
            .raw
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("Mirage pairing code requires raw profile"))?;
        raw.mirage = Some(settings);
        (raw.interface, raw.local_ip) = (interface, local_ip);
    }
    for ignored in super::pairing::ignored_values(&code) {
        ui::warn(&format!(
            "The pairing code has {ignored}, which this version does not know; it is not used."
        ));
    }
    ui::ok(&format!(
        "This server becomes the {} of a {} tunnel over {}.",
        plan.side.label(),
        plan.direction.label().to_lowercase(),
        known_name(&plan)
    ));
    let base = plan.clone();
    plan = ui::form(|| {
        let mut plan = base.clone();
        if missing.carry {
            let options = vec![
                "Port forwarding   users connect to ports on this server".to_string(),
                "SOCKS5 proxy      a proxy on this server that exits abroad".to_string(),
            ];
            if ui::choose_required("What should the tunnel carry?", &options, 0)? == 1 {
                plan.carry = Carry::Socks;
            }
        }
        if missing.port {
            ui::note(
                "The other server connects through a CDN. The CDN comes to this server (the origin) on the\nport the other server connects to, unless a rule in the CDN changes it. Ports CDNs support: for example\n8080 or 2052 for HTTP and 8443 or 2053 for HTTPS.",
            );
            let prompt = "Tunnel port on this server (where the CDN forwards to)";
            plan.tunnel_port = ask_free_port(prompt, plan.tunnel_port, &["tcp"])?;
        }
        if plan.game_needs_iran_ip() {
            ui::note("Game mode sends its datagrams to the Iran server's IP address; the code has only a host name or a CDN domain.");
            let known = plan.game.as_ref().and_then(|g| g.iran_host.clone());
            let ip = super::tune::ask_iran_host(known.as_deref())?;
            if let Some(game) = &mut plan.game {
                game.iran_host = Some(ip);
            }
        }
        if plan.carry == Carry::Socks {
            match plan.side {
                Side::Iran => {
                    plan.socks_bind = ask_socks_bind()?;
                }
                Side::Foreign => {
                    // Otherwise it keeps the plan's port-forwarding default (127.0.0.1 only), which
                    // would leave the proxy unable to reach anything but this server's own localhost.
                    plan.allowed = vec!["*".into()];
                    ui::note("A SOCKS5 proxy may reach any address from this server.");
                }
            }
        } else if missing.ports {
            let text = ui::ask("Ports to forward", Some("443"), |text: &String| {
                parse_ports(text).map(|_| ()).map_err(|e| e.to_string())
            })?;
            plan.ports = parse_ports(&text)?;
            let protocols = [Protocol::Tcp, Protocol::Udp, Protocol::Both];
            let labels: Vec<String> = protocols.iter().map(|p| p.label().to_string()).collect();
            plan.protocol = protocols[ui::choose_required("Protocol", &labels, 0)?];
        }
        if let Some(tun) = &mut plan.tun
            && let Some(warning)=localize_imported_tun(tun,free_tun_name(store),|port|service::port_busy(port,"tcp"))
        {
            ui::warn(&warning);
        }
        Ok(plan)
    })?;
    finish(store, plan, false)
}

/// Names, checks, saves and starts a tunnel, then explains the other side.
pub(super) fn from_mirage_result(store:&Store,report:&crate::spoof_session::Report,index:usize)->Result<()> {
    let row=report.iran_bound.get(index).ok_or_else(||anyhow::anyhow!("selected result no longer exists"))?;
    anyhow::ensure!(row.received>0&&row.error.is_none(),"selected source did not reach Iran");
    let sides=["Iran server  users connect here","Foreign server  traffic exits here"].map(str::to_string);
    let side=if ui::choose_required("Which server is this?",&sides,0)?==0{Side::Iran}else{Side::Foreign};
    if !super::mirage::consent()?{return Ok(());}
    let mut plan=Plan::new(TunnelKey::generate()?.display(),side,Direction::Reverse,Transport::Mirage);
    let down=crate::spoof_session::Report::ranked(&report.foreign_bound).into_iter().find_map(|i|{
        let row=&report.foreign_bound[i];(row.stage=="authenticated-interface-admission"&&row.received>0&&row.error.is_none()).then_some(row)
    });
    let (down_profile,iran_source)=if let Some(row)=down{
        let choices=[format!("Use measured return: {:?}, source {}",row.profile,row.source),"Choose a different return profile/source".into()];
        if ui::choose_required("Iran -> Foreign return path",&choices,0)?==0{(row.profile,row.source)}else{
            let profiles=[RawProfile::Udp,RawProfile::Tcp,RawProfile::Icmp,RawProfile::Gre,RawProfile::Ipip,RawProfile::Bip,RawProfile::Icmpv6];
            let labels=profiles.iter().map(|p|format!("{p:?}")).collect::<Vec<_>>();
            let selected=profiles[ui::choose_required("Return packet type (manual choice is not measured)",&labels,0)?];
            let text=ui::ask("Iran sends as ('real' or one permitted spoof IPv4)",Some("real"),|value:&String|if value=="real"{Ok(())}else{unicast_ipv4(value).map(|_|()).map_err(|e|e.to_string())})?;
            (selected,if text=="real"{report.iran}else{unicast_ipv4(&text)?})
        }
    }else{
        ui::warn("The Iran -> Foreign direction was not measured successfully. Choose it explicitly; this result is not a verified bidirectional tunnel.");
        let profiles=[RawProfile::Tcp,RawProfile::Udp,RawProfile::Icmp,RawProfile::Gre,RawProfile::Ipip,RawProfile::Bip,RawProfile::Icmpv6];
        let names=profiles.iter().map(|p|format!("{p:?}")).collect::<Vec<_>>();
        (profiles[ui::choose_required("Iran -> Foreign packet type",&names,1)?],report.iran)
    };
    let local=if side==Side::Iran{report.iran}else{report.foreign};
    let outgoing=if side==Side::Iran{iran_source}else{row.source};
    let incoming=if side==Side::Iran{row.source}else{iran_source};
    let advanced=serde_json::json!({"uplink":row.profile,"downlink":down_profile,"allow_real_source":outgoing==local,
        "source_pool":if outgoing==local{vec![]}else{vec![outgoing]},"expected_sources":[incoming],"echo_mode":"replies"});
    plan.peer_host=Some(if side==Side::Iran{report.foreign}else{report.iran}.to_string());
    plan.tunnel_port=report.raw_port;
    plan.raw=Some(super::plan::RawPlan{profile:serde_json::to_value(row.profile)?.as_str().unwrap().into(),peer_ip:if side==Side::Iran{report.foreign}else{report.iran},
        ip_mode:super::plan::IpMode::Normal,interface:None,local_ip:Some(local),tls_hello:None, mirage:Some(super::plan::MiragePlan{spoof_src_ip:outgoing,spoof_dst_ip:None,gateway_ip:None,peer_mac:None,advanced:Some(advanced)})});
    ui::note("Source/profile answers are filled from measured samples. The test key is NOT reused: a fresh tunnel key is generated. Configure the other endpoint from the final setup bundle; nothing starts before your confirmation.");
    if !carry(&mut plan)?{return Ok(());}
    if let Some(tun)=&mut plan.tun{tun.name=free_tun_name(store);if tun.forwarding_port.is_some(){tun.forwarding_port=Some(free_forwarding_port(store));}}
    if side==Side::Foreign&&matches!(plan.carry,Carry::Ports|Carry::TunPorts){
        ui::note("The Iran peer also needs the forwarding ports. Enter them here so its setup code is complete.");
        let text=ui::ask("Ports users will connect to on Iran",Some("443"),|text:&String|parse_ports(text).map(|_|()).map_err(|error|error.to_string()))?;
        plan.ports=parse_ports(&text)?;
        let protocols=[Protocol::Tcp,Protocol::Udp,Protocol::Both];let labels=protocols.iter().map(|p|p.label().to_string()).collect::<Vec<_>>();
        plan.protocol=protocols[ui::choose_required("Forwarding protocol",&labels,0)?];
    }
    let peer=mirage_peer_plan(&plan,report,row.profile,row.source,down_profile,iran_source)?;
    let local_config=plan.to_json()?;super::plan::check(&local_config)?;
    let peer_config=peer.to_json()?;super::plan::check(&peer_config)?;
    let bundle=crate::spoof_session::SetupBundle::new(peer_config)?;
    let default=suggest_name(store,&plan);
    let name=ui::ask("Name for this tunnel",Some(&default),|name:&String|{
        check_name(name).map_err(|e|e.to_string())?;
        if store.exists(name){Err("a tunnel with this name already exists".into())}else{Ok(())}
    })?;
    ui::boxed("Measured Mirage tunnel",&summary_lines(&plan));
    ui::note("Save and start is the normal setup. The peer also needs its code imported before the authenticated link can come up. Firewall rules are not changed automatically.");
    if let Some(action)=super::setup::choose(store)?{
        // Always show the peer code after saving, including a local startup
        // error, so the user can complete or repair the opposite endpoint.
        let started=super::setup::save(store,&name,&local_config,action);
        ui::heading("Set up the other endpoint", "New tunnel -> Paste a pairing code (or Mirage -> Import peer tunnel setup)");
        eprintln!("\n{}\n",bundle.encode()?);
        ui::warn("Secret setup code contains the new tunnel key. Valid for 24 hours; share privately. The peer must review and accept local Mirage consent before saving.");ui::pause();
        started?;
    }
    Ok(())
}

fn mirage_peer_plan(plan:&Plan,report:&crate::spoof_session::Report,up:RawProfile,foreign_source:std::net::Ipv4Addr,down:RawProfile,iran_source:std::net::Ipv4Addr)->Result<Plan>{
    let local=if plan.side==Side::Iran{report.iran}else{report.foreign};
    let mut peer=plan.clone();peer.side=plan.side.other();peer.peer_host=Some(local.to_string());
    let peer_local=if peer.side==Side::Iran{report.iran}else{report.foreign};
    let peer_out=if peer.side==Side::Iran{iran_source}else{foreign_source};let peer_in=if peer.side==Side::Iran{foreign_source}else{iran_source};
    peer.raw=Some(super::plan::RawPlan{profile:serde_json::to_value(up)?.as_str().unwrap().into(),peer_ip:local,
        ip_mode:super::plan::IpMode::Normal,interface:None,local_ip:Some(peer_local),tls_hello:None, mirage:Some(super::plan::MiragePlan{spoof_src_ip:peer_out,spoof_dst_ip:None,gateway_ip:None,peer_mac:None,
        advanced:Some(serde_json::json!({"uplink":up,"downlink":down,"allow_real_source":peer_out==peer_local,"source_pool":if peer_out==peer_local{vec![]}else{vec![peer_out]},"expected_sources":[peer_in],"echo_mode":"replies"}))})});
    if peer.side==Side::Foreign {
        peer.allowed=if peer.carry==Carry::Socks{vec!["*".into()]}else{peer.ports.iter().map(|rule|rule.target.clone()).collect()};
    }
    if let Some(tun)=&mut peer.tun{std::mem::swap(&mut tun.local_ip,&mut tun.peer_ip);}
    Ok(peer)
}

fn finish(
    store: &Store,
    mut plan: Plan,
    show_pairing: bool,
) -> Result<Option<String>> {
    // Check the whole configuration before asking for a name: rules that involve several answers
    // are found here, and the answers are not lost (Customize reopens with everything kept).
    let config = loop {
        match plan
            .to_json()
            .and_then(|json| check(&json).map(|parsed| (json, parsed)))
        {
            Ok((json, parsed)) => {
                for warning in parsed.warnings() {
                    ui::warn(&warning);
                }
                break json;
            }
            Err(error) => {
                ui::fail(&format!(
                    "These answers do not form a working tunnel: {error:#}"
                ));
                let options = vec![
                    "Change the settings (Customize); your other answers are kept".to_string(),
                    "Cancel".to_string(),
                ];
                match ui::choose("What now?", &options, 0)? {
                    Some(0) => tune::tune_plan(&mut plan)?,
                    _ => return Ok(None),
                }
            }
        }
    };

    // Name.
    let default_name = suggest_name(store, &plan);
    let name = ui::form(|| {
        let name = ui::ask(
            "Name for this tunnel",
            Some(&default_name),
            |name: &String| {
                check_name(name).map_err(|e| e.to_string())?;
                if store.exists(name) {
                    return Err("a tunnel with this name already exists".into());
                }
                Ok(())
            },
        )?;

        // Summary and confirmation.
        eprintln!();
        ui::boxed(&format!("Tunnel {name}"), &summary_lines(&plan));
        eprintln!();
        let action = if store.system {
            "Create the tunnel and start it now?"
        } else {
            "Save the tunnel?"
        };
        if !ui::confirm(action, true)? {
            return Err(ui::Back.into());
        }
        Ok(name)
    })?;
    store.save(&name, &config)?;
    ui::ok(&format!("Saved {}", store.path(&name).display()));
    if store.system {
        match service::install(store, &name) {
            Ok(()) => {
                ui::ok(&format!("Service {} started", service::unit_name(&name)));
                offer_firewall(store, &name)?;
                offer_raw_rules(store, &name)?;
                wait_for_start(store, &name, !show_pairing);
            }
            Err(error) => ui::fail(&format!("Could not start the service: {error:#}")),
        }
    } else {
        ui::info(&format!(
            "Start it with: eztunnel --config {}",
            store.path(&name).display()
        ));
    }
    eprintln!();
    if show_pairing {
        if let Err(error) = show_pairing_code(&config) {
            ui::warn(&format!("No pairing code: {error:#}"));
            other_server_instructions(&plan);
        }
    } else {
        if plan.transport==Transport::Mirage{ui::note("Local settings saved. Confirm the other endpoint is configured before expecting a connection.");}else{ui::ok("Both sides are set up.");}
    }
    ui::pause();
    Ok(Some(name))
}

/// Prints the pairing code of a saved tunnel, asking for this server's address when the other
/// server needs it.
pub fn show_pairing_code(config: &serde_json::Value) -> Result<()> {
    let address = if super::pairing::needs_address(config) {
        // An IPv6 tunnel listens on IPv6 and dials IPv6: offer this server's IPv6 address.
        let ipv6 = super::pairing::is_ipv6(config);
        let detected = if ipv6 { super::local_ip6().map(|ip| ip.to_string()) } else { super::local_ip() }.unwrap_or_default();
        ui::note("The other server needs this server's address to reach it.");
        Some(ui::ask(
            "This server's public IP or domain",
            (!detected.is_empty()).then_some(detected.as_str()),
            |text: &String| check_host(text, Transport::Tcp),
        )?)
    } else {
        None
    };
    let origin = config["listeners"][0]["xhttp"]["max_requests_per_ip"] == 0
        || config["paths"][0]["xhttp"]["max_requests_per_ip"] == 0;
    let cdn = if origin && super::pairing::needs_address(config) {
        let domain = ui::ask(
            "CDN domain the other server connects to (empty if none)",
            Some(""),
            |text: &String| {
                if text.is_empty() {
                    return Ok(());
                }
                crate::carrier::http_authority(text)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            },
        )?;
        (!domain.is_empty()).then_some(domain)
    } else {
        None
    };
    let pairing = super::pairing::from_config(config, address, cdn)?;
    let code = super::pairing::encode(&pairing)?;
    let other = if pairing.creator == "iran" {
        "Foreign server"
    } else {
        "Iran server"
    };
    ui::boxed(
        "On the other server",
        &[
            format!("1. Run  {}  on the {other}", ui::accent("sudo eztunnel")),
            "2. New tunnel → Paste a pairing code".to_string(),
            "3. Paste the code below".to_string(),
        ],
    );
    eprintln!();
    eprintln!("{}", ui::accent(&code));
    eprintln!();
    ui::note("The code holds the tunnel key: whoever has it can join this tunnel.");
    Ok(())
}

/// Asks for the website a REALITY tunnel stands in for. `listens`: this server is the one that has to
/// reach it, so it is tried from here.
pub(super) fn ask_reality_site(current: Option<&str>, listens: bool) -> Result<(String, Option<std::net::IpAddr>)> {
    ui::note(
        "The listening server passes every stranger on to a real website, so that website is what a\nfilter or a browser sees there. Only the other server, with the tunnel key, gets the tunnel.\nChoose a busy website that is allowed in Iran and has TLS 1.3. The listening server must\nreach it. Both servers need the same one.",
    );
    loop {
        let site = ui::ask("Website to stand in for", current, |text: &String| {
            crate::reality_carrier::Options { site: text.clone(), address: None }.site().map(|_| ()).map_err(|error| error.to_string())
        })?;
        let mut address = None;
        loop {
            if !listens {
                return Ok((site, None));
            }
            let options = crate::reality_carrier::Options { site: site.clone(), address };
            let Err(error) = crate::reality_carrier::check_site(&options, super::own_addresses()) else {
                ui::ok(&format!("{site} answers this server over TLS 1.3."));
                return Ok((site, address));
            };
            ui::warn(&format!("{error:#}"));
            let choices = ["Choose another website", "Enter the website's IP address (this server cannot look up names)", "Use it anyway"].map(str::to_string);
            match ui::choose_required("What now?", &choices, 0)? {
                0 => break,
                1 => {
                    let text = ui::ask("IP address of the website", None, |text: &String| {
                        text.parse::<std::net::IpAddr>().map(|_| ()).map_err(|_| "enter an IP address".to_string())
                    })?;
                    address = text.parse().ok();
                }
                _ => return Ok((site, address)),
            }
        }
    }
}

fn connection(plan: &mut Plan, icmp: bool, raw_tls: bool, tested: &TestedRaw) -> Result<()> {
    let other = plan.side.other().label();
    if let Some(raw) = raw_details(plan, icmp, raw_tls, tested)? {
        if raw.profile == "dns" {
            // Port 53 is where a real resolver listens; anything else would be an odd-looking
            // "DNS" destination. The default raw tunnel port (4443) is never asked for a raw
            // profile, so it is overridden here instead.
            plan.tunnel_port = 53;
        }
        if raw.tls_hello.is_some() {
            // Where TLS is usual. Nothing may listen there: the system would answer the packets.
            plan.tunnel_port = ask_raw_tls_port(tested.0)?;
        }
        plan.raw = Some(raw);
        return Ok(());
    }
    if plan.transport == Transport::Parallax {
        plan.parallax_mode = ask_parallax_mode(plan.parallax_mode)?;
    }
    if plan.transport == Transport::Reality {
        let (site, address) = ask_reality_site(plan.reality_site.as_deref(), !plan.dials())?;
        (plan.reality_site, plan.reality_address) = (Some(site), address);
    }
    if can_use_cdn(plan.transport) {
        plan.cdn = None;
        let choices = vec![
            "No, the servers connect directly".to_string(),
            "Yes, through a CDN such as Cloudflare".to_string(),
        ];
        if ui::choose_required("Does this tunnel go through a CDN?", &choices, 0)? == 1 {
            plan.xhttp_mode = XhttpMode::Auto;
            if plan.dials() {
                let domain = ui::ask(
                    &format!("CDN domain that leads to the {other}"),
                    None,
                    |text: &String| {
                        crate::carrier::http_authority(text)
                            .map(|_| ())
                            .map_err(|e| e.to_string())
                    },
                )?;
                plan.cdn = Some(CdnPlan { domain });
                ui::note(&format!(
                    "A CDN such as Cloudflare comes to the {other} on the port you connect to. Use its tunnel port here,\nfor example {}. {} works only if the {other} listens there or the CDN has a rule that changes the port.",
                    if plan.transport.uses_tls() { "8443 or 2053" } else { "8080 or 2052" },
                    if plan.transport.uses_tls() { 443 } else { 80 },
                ));
                plan.tunnel_port = ask_port("Port to connect to on the CDN", plan.tunnel_port)?;
                ui::note(&format!(
                    "This server will connect to {}:{} through the CDN.",
                    plan.cdn.as_ref().map_or("", |c| c.domain.as_str()),
                    plan.tunnel_port
                ));
                if plan.transport.has_certificate() && cfg!(feature = "browser-tls") {
                    ui::note(ECH_NOTE);
                    plan.ech = ui::confirm("Hide the domain in TLS (ECH)?", false)?;
                }
            } else {
                plan.cdn = Some(CdnPlan {
                    domain: String::new(),
                });
                if plan.transport == Transport::Grpc {
                    ui::note("Switch gRPC on in the CDN (Cloudflare: Network > gRPC); its domain has to be proxied.");
                }
                ui::note(
                    "Point the CDN at this server's tunnel port (origin). Use a port the\nCDN supports, for example 8080 or 2052 for HTTP and 8443 or 2053 for HTTPS.",
                );
            }
        }
    }
    let port_prompt = if plan.dials() {
        format!("Tunnel port on the {other}")
    } else {
        "Tunnel port on this server".to_string()
    };
    if plan.dials() && plan.cdn.is_some() {
        return Ok(());
    }
    if plan.dials() {
        let known = plan.peer_host.clone();
        // IPv6 tunnel: the other server's IPv6 address (the check below insists on one).
        let (prompt, transport) = if plan.ipv6 {
            (format!("IPv6 address of the {other}"), Transport::Tcp6)
        } else {
            (format!("Address of the {other} (IP or domain)"), plan.transport)
        };
        let host = ui::ask(&prompt, known.as_deref(), |text: &String| check_host(text, transport))?;
        plan.peer_host = Some(
            host.trim_start_matches('[')
                .trim_end_matches(']')
                .to_string(),
        );
    }
    if plan.dials() {
        plan.tunnel_port = ask_port(&port_prompt, plan.tunnel_port)?;
    } else {
        let protocol = if super::plan::uses_udp(plan.transport) {
            "udp"
        } else {
            "tcp"
        };
        plan.tunnel_port = ask_free_port(&port_prompt, plan.tunnel_port, &[protocol])?;
    }
    // A call or a DTLS connection stays on its port.
    if super::plan::uses_udp(plan.transport) && plan.lookalike.is_none() {
        plan.hopping = ask_hopping(plan.tunnel_port, !plan.dials(), plan.hopping)?;
    }
    Ok(())
}

/// What ECH does, shown before asking about it.
pub(super) const ECH_NOTE: &str = "ECH hides your domain in the TLS handshake: a filter sees only the CDN's own name. The CDN must
have it on (Cloudflare: SSL/TLS > Edge Certificates > ECH). This server asks for the key and the
address over encrypted DNS (1.1.1.1 or 8.8.8.8), so one of them has to be reachable. Some filters
block ECH itself; if the tunnel does not connect, turn it off.";

/// Asks what the packets of a FEC-UDP or KCP tunnel look like.
pub(super) fn ask_lookalike(current: crate::udp_look::Look) -> Result<crate::udp_look::Look> {
    use crate::udp_look::Look;
    ui::note(
        "The tunnel's UDP packets can look like other, common UDP traffic. Try it when a filter blocks\n\
         UDP it does not know. Both servers need the same choice. It cannot be used together with\n\
         port hopping, and Game mode's own packets (on their own port) are not changed.",
    );
    let looks = [Look::None, Look::Srtp, Look::Dtls];
    let labels = [
        "Off",
        "SRTP   a voice or video call",
        "DTLS   a DTLS connection (TLS over UDP)",
    ]
    .map(str::to_string);
    Ok(looks[ui::choose_required("Looks like", &labels, looks.iter().position(|l| *l == current).unwrap_or(0))?])
}

/// What port hopping is for, shown before asking about it.
pub(super) const HOPPING_NOTE: &str = "Port hopping: the server also listens on a range of UDP ports, and the other end moves
to a new port of the range every 30 to 120 seconds (and at once when the path stalls).
Turn it on when the UDP tunnel slows down or stops after a few minutes and comes back on
a new port: some filters throttle or block one long UDP flow. Leave it off otherwise.
Both servers need it with the same ports, and the range must be open in the firewall.";

/// Asks whether to hop ports and over which range; `listening` checks that the range is free here.
pub(super) fn ask_hopping(tunnel_port: u16, listening: bool, current: Option<(u16, u16)>) -> Result<Option<(u16, u16)>> {
    ui::note(HOPPING_NOTE);
    if !ui::confirm("Use port hopping?", current.is_some())? {
        return Ok(None);
    }
    let default = current.or_else(|| super::plan::default_hopping(tunnel_port));
    let default_text = default.map(|(first, last)| format!("{first}-{last}"));
    loop {
        let text = ui::ask("Hopping ports (first-last, up to 256)", default_text.as_deref(), |text: &String| {
            parse_range(text).map(|_| ())
        })?;
        let (first, last) = parse_range(&text).map_err(|e| anyhow::anyhow!(e))?;
        // The tunnel port may be inside the range: it is listened on once.
        if listening {
            let busy: Vec<u16> = (first..=last)
                .filter(|port| *port != tunnel_port && super::service::port_busy(*port, "udp"))
                .collect();
            if !busy.is_empty() {
                ui::fail(&format!(
                    "{} of these ports {} already in use here ({}); choose another range.",
                    busy.len(),
                    if busy.len() == 1 { "is" } else { "are" },
                    busy.iter().take(5).map(u16::to_string).collect::<Vec<_>>().join(", ")
                ));
                continue;
            }
        }
        return Ok(Some((first, last)));
    }
}

/// A port range typed as `first-last` (or one port).
pub(super) fn parse_range(text: &str) -> std::result::Result<(u16, u16), String> {
    let text = text.trim();
    let (first, last) = text.split_once('-').unwrap_or((text, text));
    let first = first.trim().parse::<u16>().map_err(|_| "type the ports as first-last, for example 40000-40031".to_string())?;
    let last = last.trim().parse::<u16>().map_err(|_| "type the ports as first-last, for example 40000-40031".to_string())?;
    if first < 1024 || last < first || last - first >= 256 {
        return Err("1 to 256 ports, from 1024 up".to_string());
    }
    Ok((first, last))
}

/// Stream mode is Parallax as it always was; packet mode carries the tunnel's packets over several
/// TCP lanes that are redialed on their own, so a dropped lane does not end the tunnel.
pub(super) fn ask_parallax_mode(
    current: crate::parallax_carrier::Mode,
) -> Result<crate::parallax_carrier::Mode> {
    use crate::parallax_carrier::Mode;
    let modes = [Mode::Stream, Mode::Packet];
    let labels: Vec<String> = [
        "Stream   two TCP lanes, one per direction (the classic Parallax)",
        "Packet   the tunnel's packets over several TCP lanes; a dropped lane is dialed again and the tunnel keeps going; both servers must support it",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let index = modes.iter().position(|m| *m == current).unwrap_or(0);
    Ok(modes[ui::choose_required(
        "Parallax mode (use the same on both servers)",
        &labels,
        index,
    )?])
}

/// The site name raw packets show in their TLS opening.
pub(super) fn ask_raw_tls_site(current: Option<&str>) -> Result<String> {
    ui::note(
        "Each session starts like a browser opening this website, and its packets look like that\n\
         connection's. A filter reads the name in the first packets, so choose a busy site that is\n\
         allowed. The site itself is never contacted. Both servers need the same name.",
    );
    let site = ui::ask("Site name to show", current, |t: &String| super::plan::check_sni(t).map_err(|error| error.to_string()))?;
    Ok(site.to_ascii_lowercase())
}

/// What a RAW-TLS case of the checker used, offered as the answers: the port, the other server's
/// address and the site name.
type TestedRaw = (Option<u16>, Option<String>, Option<String>);

/// The port of a RAW-TLS tunnel: one nothing on this server listens on.
fn ask_raw_tls_port(tested: Option<u16>) -> Result<u16> {
    let usual = tested.into_iter().chain([443, 8443, 2053]).find(|port| !super::service::port_busy(*port, "tcp")).unwrap_or(4443);
    ui::note("Both servers use this port, and no program may listen on it on either of them.");
    ask_free_port("Port of the connection", usual, &["tcp"])
}

/// `icmp`, `raw_tls`: that entry was chosen, so the packet type is not asked.
fn raw_details(plan: &Plan, icmp: bool, raw_tls: bool, tested: &TestedRaw) -> Result<Option<RawPlan>> {
    if !is_raw(plan.transport) {
        return Ok(None);
    }
    let other = plan.side.other().label();
    let peer = ui::ask(
        &format!("Real IPv4 address of the {other}"),
        tested.1.as_deref(),
        |text: &String| unicast_ipv4(text).map(|_| ()).map_err(|e| e.to_string()),
    )?;
    if plan.transport == Transport::Mirage {
        let mirage = super::mirage::settings(None)?;
        let (interface, local_ip) = super::mirage::local_settings(None, None)?;
        return Ok(Some(RawPlan {
            profile: "tcp".into(),
            peer_ip: unicast_ipv4(&peer)?,
            ip_mode: IpMode::Normal,
            interface,
            local_ip,
            tls_hello: None,
            mirage: Some(mirage),
        }));
    }
    let profiles = ["tcp", "udp", "icmp", "gre", "ipip", "raw", "dns"];
    let labels: Vec<String> = [
        "TCP     packets look like TCP (recommended)",
        "UDP     packets look like UDP",
        "ICMP    packets look like ping",
        "GRE     GRE packets",
        "IPIP    IP-in-IP packets",
        "RAW     IP protocol 253",
        "DNS     packets look like DNS queries and answers, over UDP port 53",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let profile = if raw_tls { 0 } else if icmp { 2 } else { ui::choose_required("Packet type (same on both servers)", &labels, 0)? };
    // The packets leave from one address, and the other server only takes them from that one.
    let own: Vec<std::net::Ipv4Addr> = super::own_addresses()
        .into_iter()
        .filter_map(|ip| match ip { std::net::IpAddr::V4(ip) => Some(ip), std::net::IpAddr::V6(_) => None })
        .collect();
    let local_ip = if own.len() > 1 {
        let list: Vec<String> = own.iter().map(ToString::to_string).collect();
        let usual = super::local_ip().and_then(|ip| list.iter().position(|own| *own == ip)).unwrap_or(0);
        Some(own[ui::choose_required(&format!("Which address of this server does the {other} know?"), &list, usual)?])
    } else {
        None
    };
    Ok(Some(RawPlan {
        profile: profiles[profile].into(),
        peer_ip: unicast_ipv4(&peer)?,
        ip_mode: IpMode::Normal,
        interface: None,
        local_ip,
        tls_hello: if raw_tls { Some(ask_raw_tls_site(tested.2.as_deref())?) } else { None },
        mirage: None,
    }))
}

/// Returns false when cancelled.
fn carry(plan: &mut Plan) -> Result<bool> {
    plan.tun = None;
    let mut options = vec![
        (
            Carry::Ports,
            "Port forwarding   users connect to ports on the Iran server (recommended)",
        ),
        (
            Carry::Socks,
            "SOCKS5 proxy      a proxy on the Iran server that exits abroad",
        ),
        (
            Carry::TunPorts,
            "TUN + ports       the virtual network and port forwarding",
        ),
        (
            Carry::Tun,
            "IP tunnel (TUN)   a virtual network between the two servers",
        ),
    ];
    if plan.transport == Transport::Tun {
        options.retain(|(carry, _)| carry.uses_tun());
    }
    let labels: Vec<String> = options.iter().map(|(_, l)| l.to_string()).collect();
    let Some(choice) = ui::choose("What should the tunnel carry?", &labels, 0)? else {
        return Ok(false);
    };
    plan.carry = options[choice].0;
    if plan.carry.uses_tun() {
        let (local, peer) = match plan.side {
            Side::Iran => ("10.77.0.1", "10.77.0.2"),
            Side::Foreign => ("10.77.0.2", "10.77.0.1"),
        };
        ui::note(
            "Both servers get an address on a private network. Use the same pair on both,\nswapped.",
        );
        let local_ip = ui::ask("This server's tunnel IP", Some(local), |t: &String| {
            check_ip(t)
        })?;
        let peer_ip = ui::ask("Other server's tunnel IP", Some(peer), |t: &String| {
            check_ip(t)
        })?;
        // A raw tunnel must fit inside one packet of the interface it leaves from.
        let mut mtu = super::iface::DEFAULT_TUN_MTU;
        if plan.transport == Transport::Tun
            && let Some(raw) = &plan.raw
            && let Some((suggested, interface, interface_mtu)) = super::iface::plan_tun_mtu(raw)
            && suggested < mtu
        {
            mtu = suggested;
            ui::note(&format!(
                "The interface {interface} has MTU {interface_mtu}, so the TUN MTU is set to {mtu} to fit the raw packets (change it under Customize)."
            ));
        }
        plan.tun = Some(TunPlan {
            name: "ez0".into(),
            local_ip,
            peer_ip,
            mtu,
            forwarding_port: (plan.carry == Carry::TunPorts).then_some(47475),
            fragment: false,
        });
    }
    match plan.side {
        Side::Iran => match plan.carry {
            Carry::Ports | Carry::TunPorts => {
                ui::note(
                    "Examples:  443   443, 8443   2083=443 (Iran port 2083 to foreign port 443)\n           9000-9010   5000=10.0.0.5:5000 (to another host)",
                );
                // The tunnel's own port cannot also be a forwarded port on a listening server.
                let reserved = (!plan.dials() && !super::plan::uses_udp(plan.transport))
                    .then_some(plan.tunnel_port);
                let mut suggested = if reserved == Some(443) { "8443" } else { "443" }.to_string();
                loop {
                    let text = ui::ask("Ports to forward", Some(&suggested), |text: &String| {
                        let rules = parse_ports(text).map_err(|e| e.to_string())?;
                        match reserved {
                            Some(port) if rules.iter().any(|r| r.listen == port) => Err(format!(
                                "port {port} is the tunnel port; choose other ports"
                            )),
                            _ => Ok(()),
                        }
                    })?;
                    plan.ports = parse_ports(&text)?;
                    let protocols = [Protocol::Tcp, Protocol::Udp, Protocol::Both];
                    let labels: Vec<String> = protocols.iter().map(|p| p.label().to_string()).collect();
                    plan.protocol = protocols[ui::choose_required("Protocol", &labels, protocols.iter().position(|p| *p == plan.protocol).unwrap_or(0))?];
                    let words: &[&str] = match plan.protocol {
                        Protocol::Udp => &["udp"],
                        Protocol::Tcp => &["tcp"],
                        Protocol::Both => &["tcp", "udp"],
                    };
                    let busy = |port: u16| words.iter().any(|protocol| service::port_busy(port, protocol));
                    let taken: Vec<u16> = plan.ports.iter().map(|rule| rule.listen).filter(|port| busy(*port)).collect();
                    if taken.is_empty() {
                        break;
                    }
                    let list: Vec<String> = taken.iter().map(u16::to_string).collect();
                    ui::warn(&format!(
                        "Already in use on this server: {}. The tunnel cannot use a port another program holds.",
                        list.join(", ")
                    ));
                    // The same rules with every taken port moved to the next free one.
                    let mut moved = plan.ports.clone();
                    let mut used: Vec<u16> = moved.iter().map(|rule| rule.listen).collect();
                    for rule in moved.iter_mut().filter(|rule| taken.contains(&rule.listen)) {
                        let free = next_free_port(rule.listen, &|port| busy(port) || used.contains(&port) || Some(port) == reserved);
                        used.push(free);
                        rule.listen = free;
                    }
                    suggested = format_ports(&moved);
                    if !ui::confirm("Choose other ports? (the suggestion uses free ones)", true)? {
                        break;
                    }
                }
            }
            Carry::Socks => {
                ui::note(
                    "The proxy has no password. 127.0.0.1 keeps it on this server only;\n0.0.0.0 opens it to everyone (protect it with a firewall).",
                );
                plan.socks_bind = ask_socks_bind()?;
            }
            Carry::Tun => {}
        },
        Side::Foreign => match plan.carry {
            Carry::Socks => {
                plan.allowed = vec!["*".into()];
                ui::note("A SOCKS5 proxy may reach any address from this server.");
            }
            Carry::Ports | Carry::TunPorts => {
                let choices = vec![
                    "Only services on this server (127.0.0.1, any port) - recommended".to_string(),
                    "Any address (needed when ports lead to other hosts)".to_string(),
                ];
                plan.allowed =
                    if ui::choose_required("Where may forwarded ports lead?", &choices, 0)? == 0 {
                        vec!["127.0.0.1:*".into()]
                    } else {
                        vec!["*".into()]
                    };
            }
            Carry::Tun => {}
        },
    }
    Ok(true)
}

/// The first `ezN` interface name that no saved tunnel uses yet.
pub(super) fn free_tun_name(store: &Store) -> String {
    let used: Vec<String> = store
        .names()
        .unwrap_or_default()
        .iter()
        .filter_map(|name| store.read(name).ok())
        .filter_map(|config| config["tun"]["name"].as_str().map(str::to_string))
        .collect();
    first_free_tun_name(&used, |name| std::path::Path::new("/sys/class/net").join(name).exists())
}

/// C31: the first `ezN` that neither a saved tunnel nor an existing interface uses.
fn first_free_tun_name(used: &[String], exists: impl Fn(&str) -> bool) -> String {
    (0..4096)
        .map(|n| format!("ez{n}"))
        .find(|name| !used.contains(name) && !exists(name))
        .unwrap_or_else(|| "ez0".into())
}

/// The default `tun.forwarding_port`, or the first free one above it that no saved tunnel
/// already uses: a second TUN + ports (or SOCKS) tunnel would otherwise collide with it silently,
/// failing only at runtime.
fn free_forwarding_port(store: &Store) -> u16 {
    const DEFAULT: u16 = 47475;
    let used: Vec<u16> = store
        .names()
        .unwrap_or_default()
        .iter()
        .filter_map(|name| store.read(name).ok())
        .filter_map(|config| config["tun"]["forwarding_port"].as_u64())
        .filter_map(|port| u16::try_from(port).ok())
        .collect();
    (DEFAULT..)
        .find(|port| !used.contains(port))
        .unwrap_or(DEFAULT)
}

fn check_ip(text: &str) -> std::result::Result<(), String> {
    text.parse::<std::net::IpAddr>()
        .map(|_| ())
        .map_err(|_| "enter an IP address such as 10.77.0.1".to_string())
}

fn check_host(text: &str, transport: Transport) -> std::result::Result<(), String> {
    let host = text.trim_start_matches('[').trim_end_matches(']');
    if transport == Transport::Tcp6 {
        return host
            .parse::<std::net::Ipv6Addr>()
            .map(|_| ())
            .map_err(|_| "TCP6 needs an IPv6 address".to_string());
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Ok(());
    }
    let valid = !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    if valid {
        Ok(())
    } else {
        Err("enter an IP address or a domain name".into())
    }
}

/// Most backup carriers the manager offers after the main one.
const FAILOVER_BACKUPS: usize = 3;

/// Asks whether the tunnel should have backup carriers (failover), and which, in order.
fn failover_backups(plan: &mut Plan) -> Result<()> {
    ui::heading("Failover · backup transports", "in the order they take over");
    ui::note(
        "Both servers need the same backups in the same order; the pairing code carries them.\nOpen each backup's tunnel port on the listening server's firewall too.",
    );
    plan.backups.clear();
    let mut offered: Vec<Transport> = Vec::new();
    for (transport, _) in failover_transports() {
        if !offered.contains(&transport) {
            offered.push(transport);
        }
    }
    while plan.backups.len() < FAILOVER_BACKUPS {
        let available: Vec<Transport> = offered
            .iter()
            .copied()
            .filter(|t| *t != plan.transport && !plan.backups.iter().any(|(b, _)| b == t))
            .collect();
        let described = failover_transports();
        let mut labels: Vec<String> = available
            .iter()
            .map(|t| described.iter().find(|(d, _)| d == t).map_or_else(|| transport_name(*t).to_uppercase(), |(_, label)| label.to_string()))
            .collect();
        if !plan.backups.is_empty() {
            labels.push(format!("{}  {}", ui::bold("No more backups"), ui::dim("continue with these")));
        }
        let pick = ui::choose_required(&format!("Backup transport {}", plan.backups.len() + 1), &labels, 0)?;
        if pick >= available.len() {
            break;
        }
        let transport = available[pick];
        let listens = !plan.dials();
        let protocol = if super::plan::uses_udp(transport) { "udp" } else { "tcp" };
        let clashes = |port: u16| {
            port == plan.tunnel_port
                || plan.backups.iter().any(|(_, used)| *used == port)
                || plan.ports.iter().any(|rule| rule.listen == port)
                || (listens && service::port_busy(port, protocol))
        };
        let default = next_free_port(super::plan::default_tunnel_port(transport), &clashes);
        let prompt = format!("Tunnel port for {} (same on both servers)", transport_name(transport).to_uppercase());
        let port = loop {
            let port = if plan.dials() {
                ask_port(&prompt, default)?
            } else {
                ask_free_port(&prompt, default, &[if super::plan::uses_udp(transport) { "udp" } else { "tcp" }])?
            };
            if port == plan.tunnel_port || plan.backups.iter().any(|(_, used)| *used == port) || plan.ports.iter().any(|rule| rule.listen == port) {
                ui::warn("Each transport needs its own tunnel port, apart from the forwarded ports.");
                continue;
            }
            break port;
        };
        plan.backups.push((transport, port));
    }
    let order: Vec<String> = std::iter::once((plan.transport, plan.tunnel_port))
        .chain(plan.backups.iter().copied())
        .map(|(t, p)| format!("{} :{p}", transport_name(t).to_uppercase()))
        .collect();
    ui::ok(&format!("Failover order: {}", order.join("  >  ")));
    // Only the end with the user ports decides who goes where.
    if plan.side == Side::Iran {
        ui::note(
            "All transports at once: every working transport takes new users at the same time, each in\nproportion to the speed it has shown. Say yes when a filter slows one transport; say no when the\nmain one is fast and not limited (users moved to a slower one would be slower). No: one at a time,\nthe others wait as backups.",
        );
        plan.spread = ui::confirm("Use all transports at once?", false)?;
    }
    Ok(())
}

fn ask_port(prompt: &str, default: u16) -> Result<u16> {
    let text = ui::ask(
        prompt,
        Some(&default.to_string()),
        |text: &String| match text.parse::<u16>() {
            Ok(port) if port > 0 => Ok(()),
            _ => Err("enter a port from 1 to 65535".into()),
        },
    )?;
    Ok(text.parse()?)
}

/// Like `ask_port`, but warns and asks again (offering what was just entered as the new default)
/// for as long as the answer is already in use for any of `protocols` ("tcp", "udp", or both).
/// The suggestion is always a free port: when the usual one is taken, the next free one after it
/// is offered (and said so), so pressing Enter just works.
fn ask_free_port(prompt: &str, default: u16, protocols: &[&str]) -> Result<u16> {
    let busy = |port: u16| protocols.iter().any(|protocol| service::port_busy(port, protocol));
    let mut default = next_free_port(default, &busy);
    loop {
        let port = ask_port(prompt, default)?;
        if !busy(port) {
            return Ok(port);
        }
        default = next_free_port(port, &busy);
        ui::warn(&format!("Port {port} is already in use on this server; {default} is free."));
    }
}

/// The SOCKS5 address, suggested on a free port (1080, or the next free one) and asked again
/// while the port typed is taken by another program.
fn ask_socks_bind() -> Result<String> {
    let busy = |port: u16| service::port_busy(port, "tcp");
    let mut suggested = format!("127.0.0.1:{}", next_free_port(1080, &busy));
    loop {
        let text = ui::ask("SOCKS5 address", Some(&suggested), |text: &String| {
            text.parse::<std::net::SocketAddr>()
                .map(|_| ())
                .map_err(|_| "use IP:port, for example 127.0.0.1:1080".to_string())
        })?;
        let bind: std::net::SocketAddr = text.parse()?;
        if !busy(bind.port()) {
            return Ok(text);
        }
        let free = next_free_port(bind.port(), &busy);
        ui::warn(&format!("Port {} is already in use on this server; {free} is free.", bind.port()));
        suggested = std::net::SocketAddr::new(bind.ip(), free).to_string();
    }
}

/// `port` when it is free, otherwise the first free one after it (wrapping to 1024).
fn next_free_port(port: u16, busy: &dyn Fn(u16) -> bool) -> u16 {
    let mut candidate = port.max(1);
    for _ in 0..2000 {
        if !busy(candidate) {
            return candidate;
        }
        candidate = if candidate == u16::MAX { 1024 } else { candidate + 1 };
    }
    port
}

#[cfg(test)]
#[test]
fn a_taken_port_is_replaced_by_the_next_free_one() {
    let taken = [7000u16, 7001, 7003];
    let busy = |port: u16| taken.contains(&port);
    assert_eq!(next_free_port(7000, &busy), 7002);
    assert_eq!(next_free_port(7002, &busy), 7002);
    assert_eq!(next_free_port(7003, &busy), 7004);
    assert_eq!(next_free_port(u16::MAX, &|port| port == u16::MAX), 1024);
}

/// The carrier of `plan` by the name it was chosen under (TCPMUX, ICMP), as the tunnel list shows it.
fn known_name(plan: &Plan) -> String {
    plan.to_json().map_or_else(|_| transport_name(plan.transport), |config| super::plan::shown_name(&config))
}

fn suggest_name(store: &Store, plan: &Plan) -> String {
    let base = format!(
        "{}-{}",
        match plan.side {
            Side::Iran => "iran",
            Side::Foreign => "foreign",
        },
        known_name(plan)
    );
    if !store.exists(&base) {
        return base;
    }
    (2..)
        .map(|n| format!("{base}-{n}"))
        .find(|name| !store.exists(name))
        .unwrap_or(base)
}

pub fn summary_lines(plan: &Plan) -> Vec<String> {
    let other = plan.side.other().label();
    let mut lines = vec![
        format!("{}  {}", ui::dim("This server  "), plan.side.label()),
        format!(
            "{}  {}",
            ui::dim("Tunnel type  "),
            if is_raw(plan.transport) {
                "raw packets".to_string()
            } else {
                format!("{} tunnel", plan.direction.label())
            }
        ),
        format!(
            "{}  {}{}",
            ui::dim("Transport    "),
            known_name(plan),
            if plan.transport == Transport::Parallax
                && plan.parallax_mode == crate::parallax_carrier::Mode::Packet
            {
                " (packet mode)"
            } else {
                ""
            }
        ),
    ];
    if let Some(site) = &plan.reality_site {
        lines.push(format!("{}  {site}", ui::dim("Stands in for")));
    }
    if let Some(site) = plan.raw.as_ref().and_then(|raw| raw.tls_hello.as_ref()) {
        lines.push(format!("{}  a TLS connection to {site}", ui::dim("Looks like   ")));
    }
    let link = if let Some(cdn) = plan.cdn.as_ref().filter(|_| plan.dials()) {
        format!("connects to {other} through CDN {}:{}", cdn.domain, plan.tunnel_port)
    } else if let Some(raw) = &plan.raw {
        format!(
            "raw packets with {} on port {}",
            raw.peer_ip, plan.tunnel_port
        )
    } else if plan.dials() {
        format!(
            "connects to {} at {}:{}",
            other,
            plan.peer_host.as_deref().unwrap_or("?"),
            plan.tunnel_port
        )
    } else {
        format!("waits for the {other} on port {}", plan.tunnel_port)
    };
    lines.push(format!("{}  {link}", ui::dim("Connection   ")));
    if !plan.backups.is_empty() {
        let backups: Vec<String> = plan.backups.iter().map(|(t, p)| format!("{} :{p}", transport_name(*t))).collect();
        lines.push(format!("{}  backups in order: {}", ui::dim("Failover     "), backups.join(" > ")));
    }
    if let Some(mirage) = plan.raw.as_ref().and_then(|raw| raw.mirage.as_ref()) {
        lines.push(format!(
            "Mirage source {} -> destination {} (experimental)",
            mirage.spoof_src_ip,
            mirage
                .spoof_dst_ip
                .map_or("real peer".into(), |ip| ip.to_string())
        ));
    }
    let carry = match (plan.side, plan.carry) {
        (Side::Iran, Carry::Ports | Carry::TunPorts) => format!(
            "{}{} {} ({})",
            if plan.carry == Carry::TunPorts {
                "TUN + "
            } else {
                ""
            },
            "ports",
            format_ports(&plan.ports),
            plan.protocol.label()
        ),
        (Side::Iran, Carry::Socks) => format!("SOCKS5 proxy on {}", plan.socks_bind),
        (_, carry) => carry.label().to_string(),
    };
    lines.push(format!("{}  {carry}", ui::dim("Carries      ")));
    if plan.side == Side::Foreign && plan.carry != Carry::Tun {
        lines.push(format!(
            "{}  {}",
            ui::dim("May reach    "),
            plan.allowed.join(", ")
        ));
    }
    if let Some(tun) = &plan.tun {
        lines.push(format!(
            "{}  {} ↔ {}",
            ui::dim("TUN          "),
            tun.local_ip,
            tun.peer_ip
        ));
    }
    if !plan.tuned.is_empty() {
        lines.push(format!(
            "{}  {} changed",
            ui::dim("Settings     "),
            plan.tuned.len()
        ));
    }
    lines.push(format!("{}  {}", ui::dim("Tunnel key   "), plan.key));
    lines
}

/// What to do on the other server, so both sides match.
pub fn other_server_instructions(plan: &Plan) {
    let other = plan.side.other();
    let mut lines = vec![
        format!(
            "1. Run  {}  on the {}",
            ui::accent("sudo eztunnel"),
            other.label()
        ),
        format!("2. New tunnel → {}", ui::bold(other.label())),
    ];
    if is_raw(plan.transport) {
        lines.push(format!(
            "3. Transport {} · same packet type and port {}",
            ui::bold(&known_name(plan)),
            plan.tunnel_port
        ));
    } else {
        lines.push(format!(
            "3. {} tunnel · transport {} · port {}",
            ui::bold(plan.direction.label()),
            ui::bold(&known_name(plan)),
            plan.tunnel_port
        ));
    }
    lines.push(format!("4. Paste a key → {}", ui::accent(&plan.key)));
    if plan.carry.uses_tun() {
        lines.push(format!("5. Carry {}", ui::bold(plan.carry.label())));
    }
    ui::boxed("On the other server", &lines);
    ui::note("Keep the key secret: whoever has it can join this tunnel.");
}

pub(crate) fn offer_firewall(store: &Store, name: &str) -> Result<()> {
    if !service::ufw_active() {
        return Ok(());
    }
    let config = super::store::check_file(&store.path(name))?;
    let ports = service::listening_ports(&config);
    if ports.is_empty() {
        return Ok(());
    }
    let list: Vec<String> = ports
        .iter()
        .map(|(p, proto)| format!("{p}/{proto}"))
        .collect();
    // A hopping range is many ports: name the first few and count the rest.
    let shown = if list.len() > 8 {
        format!("{} and {} more ports", list[..6].join(", "), list.len() - 6)
    } else {
        list.join(", ")
    };
    if ui::confirm(
        &format!("The ufw firewall is on. Open {shown}?"),
        true,
    )? {
        for (port, protocol) in ports {
            match service::ufw_allow(port, protocol) {
                Ok(()) => ui::ok(&format!("Opened {port}/{protocol}")),
                Err(error) => ui::fail(&format!("{error:#}")),
            }
        }
    }
    Ok(())
}

/// Raw TCP carriers send packets the kernel does not expect; offer the two rules that keep its
/// resets and connection tracking out of the way (see `rawfw`).
fn offer_raw_rules(store: &Store, name: &str) -> Result<()> {
    let Ok(config) = super::store::check_file(&store.path(name)) else {
        return Ok(());
    };
    let Some(raw) = rawfw::endpoints(&config) else {
        return Ok(());
    };
    if rawfw::enabled(name) {
        return Ok(());
    }
    if raw.endpoints.iter().all(|endpoint| endpoint.icmp) {
        ui::note(
            "The Linux kernel answers packets that look like ping, and those answers take the\nplace of the tunnel's own: without the firewall rule below almost nothing gets through.\nIt only concerns ping answers to the other server's address, and it is removed when the tunnel is deleted.",
        );
    } else {
    ui::note(
        "This carrier sends TCP-looking packets that no program owns, so the Linux kernel\nanswers them with resets that can break the link through NATs and firewalls.\nTwo firewall rules prevent that. They only touch the other server's address and\nthe two raw ports, and they are removed when the tunnel is deleted.",
    );
    }
    if !rawfw::iptables_available() {
        ui::warn(
            "iptables was not found, so the rules cannot be added here. See docs/raw-protocol.md.",
        );
        return Ok(());
    }
    for rule in rawfw::rules(&raw, name) {
        ui::note(&format!("  {}", rule.command("-I")));
    }
    if ui::confirm("Add these rules now? (recommended)", true)? {
        match rawfw::enable(name, &config) {
            Ok(()) => ui::ok("Firewall rules added (they start with the tunnel)"),
            Err(error) => ui::fail(&format!("Could not add the rules: {error:#}")),
        }
    }
    Ok(())
}

/// `check_link` is false for the side that just created a new key: the other server almost
/// certainly is not set up yet, so waiting here for a session that cannot exist would only hold
/// up the wizard before telling the operator something they already know. The side that pasted
/// an existing key is normally joining an already-running peer, where the check is worth it.
fn wait_for_start(store: &Store, name: &str, check_link: bool) {
    std::thread::sleep(std::time::Duration::from_millis(1500));
    match service::state(store, name) {
        service::State::Running => {
            ui::ok("The tunnel is running.");
            if !check_link {
                return;
            }
            ui::info("Checking the connection to the other server...");
            match service::wait_link(name, 12) {
                service::LinkCheck::Working(rtt) => {
                    let delay = rtt.map_or(String::new(), |ms| format!(" (round trip {ms:.0} ms)"));
                    ui::ok(&format!(
                        "Connected to the other server, and traffic passes{delay}."
                    ));
                }
                service::LinkCheck::Unconfirmed => {
                    ui::ok("Connected to the other server.");
                    ui::note("This tunnel has no status channel, so traffic could not be checked.");
                }
                service::LinkCheck::NoTraffic => {
                    ui::warn("The servers found each other, but no traffic comes back.");
                    ui::note(
                        "A filter between them is probably blocking this carrier after the handshake.\nTry another transport, or the other direction (direct instead of reverse);\nplain WS, HTTP and KCP are the ones most often blocked.",
                    );
                }
                service::LinkCheck::NotConnected => {
                    ui::note(
                        "Not connected yet. That is expected if the other server is not set up yet;\nManage tunnels shows the link once both sides run.",
                    );
                }
            }
        }
        state => {
            ui::fail(&format!("The service is {state:?}. Recent log lines:"));
            for line in service::recent_logs(name, 8).lines() {
                ui::note(line);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measured_peer_setup_preserves_carry_and_swaps_only_endpoint_state()->Result<()> {
        let report=crate::spoof_session::Report{session:"1".repeat(24),created_at:0,finished:true,depth:crate::spoof_session::Depth::Quick,
            iran:"192.0.2.1".parse()?,foreign:"192.0.2.2".parse()?,raw_port:45670,iran_bound:vec![],foreign_bound:vec![],error:None};
        for side in [Side::Iran,Side::Foreign]{for carry in [Carry::Ports,Carry::Socks,Carry::Tun,Carry::TunPorts]{
            let mut plan=Plan::new(TunnelKey::generate()?.display(),side,Direction::Reverse,Transport::Mirage);
            plan.tunnel_port=45670;plan.carry=carry;plan.peer_host=Some(if side==Side::Iran{report.foreign}else{report.iran}.to_string());
            plan.ports=parse_ports("8443=127.0.0.1:443")?;plan.protocol=Protocol::Both;plan.allowed=vec!["127.0.0.1:443".into()];
            if carry.uses_tun(){plan.tun=Some(TunPlan{name:"ez0".into(),local_ip:if side==Side::Iran{"10.77.0.1"}else{"10.77.0.2"}.into(),peer_ip:if side==Side::Iran{"10.77.0.2"}else{"10.77.0.1"}.into(),mtu:1400,forwarding_port:(carry==Carry::TunPorts).then_some(47475),fragment:false});}
            let peer=mirage_peer_plan(&plan,&report,RawProfile::Udp,"198.51.100.1".parse()?,RawProfile::Icmp,report.iran)?;
            assert_eq!(peer.side,side.other());assert_eq!(peer.key,plan.key);assert_eq!(peer.carry,carry);
            let value=peer.to_json()?;check(&value)?;
            let bundle=crate::spoof_session::SetupBundle::new(value)?;let encoded=bundle.encode()?;
            assert!(crate::spoof_session::SetupBundle::decode(&encoded,crate::spoof_session::now()?).is_ok());
            let raw=&bundle.config[if peer.side==Side::Iran{"listeners"}else{"paths"}][0]["raw"];
            assert_eq!(raw["peer_ip"],if side==Side::Iran{report.iran}else{report.foreign}.to_string());
            assert_eq!(raw["mirage"]["uplink"],"udp");assert_eq!(raw["mirage"]["downlink"],"icmp");
            if let (Some(a),Some(b))=(&plan.tun,&peer.tun){assert_eq!(a.local_ip,b.peer_ip);assert_eq!(a.peer_ip,b.local_ip);}
        }}Ok(())
    }

    /// The "Settings" list has the profiles and then "Customize", which starts from General.
    #[test]
    fn customize_starts_from_general_and_each_profile_is_itself() {
        for (index, profile) in Profile::ALL.iter().enumerate() {
            assert_eq!(profile_for_choice(index), *profile);
        }
        assert_eq!(profile_for_choice(Profile::ALL.len()), Profile::General);
        assert_eq!(profile_for_choice(99), Profile::General);
    }

    fn spec(transport:Transport,variant:crate::checker::Variant,profile:Option<RawProfile>)->crate::checker::CaseSpec{
        crate::checker::CaseSpec{id:1,transport,dialer:None,variant,profile,round:0,ipv6:false}
    }

    /// C18: the measured variant is the starting state of the chosen settings, and a manual
    /// edit survives returning to the same choice; a different choice re-applies it.
    #[test]
    fn measured_variant_is_applied_once_per_choice_and_manual_edits_survive()->Result<()>{
        use crate::checker::Variant;
        let key=||TunnelKey::generate().map(|k|k.display());
        let mut plan=Plan::new(key()?,Side::Iran,Direction::Reverse,Transport::Wss);
        let tested=Some(spec(Transport::Wss,Variant::BrowserTls,None));
        let mut applied=None;
        select_settings(&mut plan,&mut applied,0,tested);
        assert_eq!(plan.tls_profile,crate::config::TlsProfile::Chrome);
        plan.tls_profile=crate::config::TlsProfile::Classic;
        select_settings(&mut plan,&mut applied,0,tested);
        assert_eq!(plan.tls_profile,crate::config::TlsProfile::Classic,"same choice must keep the manual edit");
        select_settings(&mut plan,&mut applied,Profile::ALL.len(),tested);
        assert_eq!(plan.tls_profile,crate::config::TlsProfile::Chrome,"a new choice starts from the tested variant");

        for (variant,check) in [
            (Variant::TlsFragment,(|p:&Plan|p.tls_fragment) as fn(&Plan)->bool),
            (Variant::Congestion,|p:&Plan|p.tcp_congestion.as_deref()==Some(crate::checker::CONGESTION_TEST_ALGORITHM)),
        ]{
            let mut plan=Plan::new(key()?,Side::Iran,Direction::Reverse,Transport::Wss);
            select_settings(&mut plan,&mut None,0,Some(spec(Transport::Wss,variant,None)));
            assert!(check(&plan),"{variant:?} not applied");
        }
        let mut plan=Plan::new(key()?,Side::Iran,Direction::Reverse,Transport::Kcp);
        select_settings(&mut plan,&mut None,0,Some(spec(Transport::Kcp,Variant::Pacer,None)));
        assert!(plan.fec_pacer);

        // Raw TUN: packet type and fragmented MTU come from the measured case.
        let mut plan=Plan::new(key()?,Side::Iran,Direction::Reverse,Transport::Tun);
        plan.raw=Some(RawPlan{profile:"tcp".into(),peer_ip:"192.0.2.2".parse()?,ip_mode:IpMode::Normal,interface:None,local_ip:None,tls_hello:None, mirage:None});
        plan.tun=Some(TunPlan{name:"ez0".into(),local_ip:"10.77.0.1".into(),peer_ip:"10.77.0.2".into(),mtu:1400,forwarding_port:None,fragment:false});
        select_settings(&mut plan,&mut None,0,Some(spec(Transport::Tun,Variant::Fragment,Some(RawProfile::Udp))));
        assert_eq!(plan.raw.as_ref().map(|r|r.profile.as_str()),Some(crate::checker::profile_name(RawProfile::Udp)));
        let tun=plan.tun.as_ref().expect("tun");
        assert!(tun.fragment);assert_eq!(tun.mtu,crate::checker::FRAGMENT_TEST_MTU);

        // Without a measured case nothing beyond the profile changes.
        let mut plan=Plan::new(key()?,Side::Iran,Direction::Reverse,Transport::Wss);
        select_settings(&mut plan,&mut None,0,None);
        assert!(plan.tls_profile.is_classic());assert!(!plan.tls_fragment);assert!(plan.tcp_congestion.is_none());
        Ok(())
    }

    /// C30: a busy agreed forwarding port is kept and reported; only the local name changes.
    #[test]
    fn imported_tun_keeps_the_agreed_port_even_when_busy(){
        let tun=||TunPlan{name:"ez0".into(),local_ip:"10.77.0.2".into(),peer_ip:"10.77.0.1".into(),mtu:1400,forwarding_port:Some(47475),fragment:false};
        let mut busy=tun();
        let warning=localize_imported_tun(&mut busy,"ez3".into(),|port|port==47475);
        assert_eq!(busy.forwarding_port,Some(47475));assert_eq!(busy.name,"ez3");
        assert!(warning.is_some_and(|w|w.contains("47475")));
        let mut free=tun();
        assert!(localize_imported_tun(&mut free,"ez1".into(),|_|false).is_none());
        assert_eq!(free.forwarding_port,Some(47475));assert_eq!(free.name,"ez1");
        let mut plain=TunPlan{forwarding_port:None,..tun()};
        assert!(localize_imported_tun(&mut plain,"ez2".into(),|_|true).is_none());
        assert_eq!(plain.forwarding_port,None);
    }

    /// C31: the free name skips both saved tunnels' names.
    #[test]
    fn free_tun_name_skips_names_saved_tunnels_use(){
        let (_directory, store) = store_with(&[("a", tun_config(47475))]);
        assert_ne!(free_tun_name(&store),"ez0");
        // An interface that exists on the system (another program's, or a stale one) is skipped too.
        let used=vec!["ez0".to_string()];
        assert_eq!(first_free_tun_name(&used,|name|name=="ez1"||name=="ez2"),"ez3");
        assert_eq!(first_free_tun_name(&[],|_|false),"ez0");
    }

    fn store_with(tunnels: &[(&str, serde_json::Value)]) -> (tempfile::TempDir, Store) {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::for_test(directory.path().to_path_buf());
        for (name, config) in tunnels {
            store.save(name, config).unwrap();
        }
        (directory, store)
    }

    fn tun_config(forwarding_port: u16) -> serde_json::Value {
        serde_json::json!({"mode":"client",
            "tunnel_key": crate::tunnel_key::TunnelKey::generate().unwrap().display(),
            "tun": {"name": "ez0", "address": "10.77.0.2", "peer_address": "10.77.0.1",
                "mtu": 1400, "forwarding_port": forwarding_port},
            "allowed_targets": ["127.0.0.1:*"],
            "paths": [{"addr": "192.0.2.1:4443", "transport": "tun",
                "raw": {"profile": "tcp", "peer_ip": "192.0.2.1", "l4_port": 4443}}]})
    }

    #[test]
    fn free_forwarding_port_skips_every_port_a_saved_tunnel_already_uses() {
        let (_directory, store) = store_with(&[]);
        assert_eq!(
            free_forwarding_port(&store),
            47475,
            "the default when nothing is taken"
        );
        let (_directory, store) = store_with(&[("a", tun_config(47475))]);
        assert_eq!(free_forwarding_port(&store), 47476);
        // Gaps are filled before counting further up.
        let (_directory, store) = store_with(&[("a", tun_config(47475)), ("b", tun_config(47477))]);
        assert_eq!(free_forwarding_port(&store), 47476);
    }
}
