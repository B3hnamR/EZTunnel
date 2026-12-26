//! A new tunnel from the dashboard: both ends are built here from one form, with one fresh key, the
//! same way the terminal manager builds a tunnel and its pairing code, with the same per-carrier
//! options (TLS look and fragmentation, TCP congestion control, FEC pacer, speed mode, Parallax
//! mode, parallel connections). Raw-socket, TUN and Mirage tunnels and CDN setups need
//! measurements or choices on the machine, so they stay in the terminal manager.
use crate::{
    config::Transport,
    manager::plan::{self, Carry, Direction, Plan, Protocol, Side, check_name, parse_ports},
    tunnel_key::TunnelKey,
};
use crate::manager::presets::{self, Capacity, Preset};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};

/// The carriers the dashboard can set up, in the order it offers them.
pub const TRANSPORTS: [&str; 14] =
    ["tcp", "tcp-plain", "wss", "xhttps", "https", "grpc", "http2", "reality", "parallax", "fec-udp", "kcp", "xhttp", "ws", "http"];

/// Which of the optional choices a carrier has, for the form (`GET /api/new-tunnel`).
pub fn options_of(transport: Transport) -> Value {
    json!({
        "tls": transport.uses_tls(),
        "sni": transport.has_certificate(),
        "site": transport == Transport::Reality,
        "congestion": !plan::uses_udp(transport) && !plan::is_raw(transport),
        "pacer": matches!(transport, Transport::FecUdp),
        "speed": crate::manager::speed::applies(transport, false),
        "parallax": transport == Transport::Parallax,
        "game": !plan::is_raw(transport),
        "hopping": plan::uses_udp(transport),
        "lookalike": plan::uses_udp(transport),
        // Through a CDN, and hiding the domain there (ECH).
        "cdn": plan::can_use_cdn(transport),
        "ech": plan::can_use_cdn(transport) && transport.has_certificate() && cfg!(feature = "browser-tls"),
    })
}

fn speed_of(word: &str) -> Result<crate::manager::speed::SpeedMode> {
    crate::manager::speed::SpeedMode::from_label(word).with_context(|| format!("unknown speed mode {word}"))
}

/// Both ends of a new tunnel.
#[derive(Debug, Clone, PartialEq)]
pub struct Built {
    pub iran: Value,
    pub foreign: Value,
    /// Which end listens and so is started first.
    pub listening: Side,
}

fn transport_of(word: &str) -> Result<Transport> {
    ensure!(TRANSPORTS.contains(&word), "{word} cannot be set up from the dashboard; use the terminal manager");
    serde_json::from_value(json!(word)).context("unknown transport")
}

/// The form: `name`, `transport`, `direction` ("reverse" or "direct"), `tunnel_port`, `address`
/// (where the dialing end connects), `carry` ("ports" or "socks"), `ports`, `protocol`
/// ("tcp", "udp" or "both"), `socks_bind`, `reach` ("local" or "any"); optional, each only where
/// the carrier has it: `parallax_mode` ("stream" or "packet"), `tls_profile` ("classic" or
/// "chrome"), `sni` (the site name shown in TLS), `site` (REALITY: the website it stands in for) with an optional `site_address` (its IP address), `tls_fragment`, `tcp_congestion` (an algorithm name or "system"), `fec_pacer`,
/// `speed` ("default", "normal", "fast", "fast2", "fast3"), `pool` (1 to 16), `game` (Game mode:
/// game UDP on the direct datagram path in copies) with `game_port`, `game_copies` and, for a
/// direct tunnel, `iran_address` (how the foreign server reaches the Iran server); `lookalike`
/// ("srtp" or "dtls": what the packets of FEC-UDP and KCP look like); `cdn` (the domain of the CDN
/// in front of the listening end, which the other end connects to instead of `address`) with `ech`.
pub fn build(form: &Value) -> Result<Built> {
    build_with_key(form, TunnelKey::generate()?.display())
}

/// Most carriers a failover tunnel may have.
pub const FAILOVER_MOST: usize = 4;

/// The form keys that belong to one carrier. A failover form sets none of them for the whole
/// tunnel: every carrier gets its defaults.
const CARRIER_KEYS: [&str; 21] = [
    "transport", "ipv6_transport", "tunnel_port", "parallax_mode", "tls_profile", "tls_fragment", "sni", "site", "site_address", "tcp_congestion",
    "fec_pacer", "speed", "pool", "game", "game_port", "game_copies", "hopping", "lookalike", "cdn", "ech", "hello",
];

/// The failover form's own keys besides `carriers`.
const FAILOVER_KEYS: [&str; 1] = ["spread"];

/// A failover tunnel: the same form as `build` without the carrier, plus `carriers`, 2 to
/// `FAILOVER_MOST` entries `{"transport", "tunnel_port"}` in order of preference (an absent port
/// is the carrier's usual one). Every carrier is one listener on the Iran end and one path on the
/// foreign end, under one key; the user ports and SOCKS5 belong to the tunnel and are served by
/// whichever carrier is active (see `config::Failover`).
pub fn build_failover(form: &Value) -> Result<Built> {
    let carriers = form["carriers"].as_array().context("choose the carriers of the failover tunnel")?;
    ensure!(
        (2..=FAILOVER_MOST).contains(&carriers.len()),
        "a failover tunnel has 2 to {FAILOVER_MOST} carriers"
    );
    ensure!(form["game"] != true, "Game mode is not available in a failover tunnel");
    let key = TunnelKey::generate()?.display();
    let mut base = form.clone();
    if let Some(object) = base.as_object_mut() {
        object.remove("carriers");
        for failover_key in FAILOVER_KEYS {
            object.remove(failover_key);
        }
        for carrier_key in CARRIER_KEYS {
            object.remove(carrier_key);
        }
    }
    let mut ports: Vec<u16> = Vec::new();
    let mut merged: Option<Built> = None;
    for (index, carrier) in carriers.iter().enumerate() {
        let word = carrier["transport"].as_str().unwrap_or("").trim();
        ensure!(TRANSPORTS.contains(&word) && word != "reality", "carrier {}: choose one of {}", index + 1, TRANSPORTS.join(", ").replace("reality, ", ""));
        let transport = transport_of(word)?;
        let port = match &carrier["tunnel_port"] {
            Value::Null => plan::default_tunnel_port(transport),
            value => value
                .as_u64()
                .and_then(|p| u16::try_from(p).ok())
                .filter(|p| *p > 0)
                .with_context(|| format!("carrier {}: the tunnel port must be 1 to 65535", index + 1))?,
        };
        ensure!(
            !ports.contains(&port),
            "carrier {} uses tunnel port {port} like an earlier one; give each carrier its own port",
            index + 1
        );
        ports.push(port);
        let mut one = base.clone();
        one["transport"] = json!(word);
        one["tunnel_port"] = json!(port);
        let built = build_with_key(&one, key.clone()).with_context(|| format!("carrier {} ({word})", index + 1))?;
        match &mut merged {
            None => merged = Some(built),
            Some(tunnel) => {
                let mut listener = built.iran["listeners"][0].clone();
                // The user ports are the tunnel's: they stay on the first listener only.
                if let Some(entry) = listener.as_object_mut() {
                    entry.remove("maps");
                }
                tunnel.iran["listeners"].as_array_mut().context("Iran end without listeners")?.push(listener);
                tunnel.foreign["paths"]
                    .as_array_mut()
                    .context("foreign end without paths")?
                    .push(built.foreign["paths"][0].clone());
            }
        }
    }
    let mut tunnel = merged.context("no carrier")?;
    for end in [&mut tunnel.iran, &mut tunnel.foreign] {
        end["failover"] = json!({"enabled": true});
    }
    // Spreading users is decided where the user ports are; the other end needs nothing (and an
    // older version there would refuse the field).
    if form["spread"] == true {
        tunnel.iran["failover"]["spread"] = json!(true);
    }
    plan::check(&tunnel.iran).context("the Iran end would not be valid")?;
    plan::check(&tunnel.foreign).context("the foreign end would not be valid")?;
    Ok(tunnel)
}

/// `build` with a given key (failover builds every carrier under one key).
fn build_with_key(form: &Value, key: String) -> Result<Built> {
    let text = |key: &str| form[key].as_str().unwrap_or("").trim().to_string();
    let name = text("name");
    check_name(&name)?;
    // IPv6 is the list's entry for routes that block IPv4: `ipv6_transport` runs between the
    // servers' IPv6 addresses. GAME is the entry for games: FEC-UDP with Game mode on.
    let ipv6_entry = text("transport") == "ipv6";
    let chosen = if ipv6_entry { text("ipv6_transport") } else { text("transport") };
    ensure!(!(ipv6_entry && chosen.is_empty()), "choose the transport to run over IPv6");
    let game_entry = chosen == "game";
    // TCPMUX, WSSMUX, WSMUX: a carrier set up for many users. ICMP: raw packets that look like ping.
    let mux = plan::mux_transport(&chosen);
    // RAW-TLS: raw packets that look like a TLS connection to the site in `hello`.
    let raw_tls = chosen == plan::RAW_TLS;
    let icmp = chosen == "icmp" || raw_tls;
    // SRTP, DTLS: FEC-UDP that looks like other traffic.
    let look_entry = plan::look_named(&chosen);
    ensure!(!(icmp && ipv6_entry), "{} runs between IPv4 addresses", chosen.to_uppercase());
    let transport = match mux {
        Some(carrier) => carrier,
        None if game_entry || look_entry.is_some() => Transport::FecUdp,
        None if icmp => Transport::FecRaw,
        None => transport_of(&chosen)?,
    };
    let real_ip = |key: &str, whose: &str| -> Result<std::net::Ipv4Addr> {
        text(key).parse().ok().filter(|ip: &std::net::Ipv4Addr| !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast())
            .with_context(|| format!("{} needs the {whose} server's IPv4 address", chosen.to_uppercase()))
    };
    let hello = if raw_tls {
        let site = text("hello").to_ascii_lowercase();
        plan::check_sni(&site).context("RAW-TLS needs the site name its packets show")?;
        Some(site)
    } else {
        None
    };
    let raw_ends = if icmp { Some((real_ip("iran_address", "Iran")?, real_ip("foreign_address", "foreign")?)) } else { None };
    let direction = match text("direction").as_str() {
        _ if icmp => Direction::Reverse, // packets go both ways; nobody dials
        "" | "reverse" => Direction::Reverse,
        "direct" => Direction::Direct,
        other => bail!("unknown direction {other}"),
    };
    let tunnel_port = match &form["tunnel_port"] {
        Value::Null => plan::default_tunnel_port(transport),
        value => value
            .as_u64()
            .and_then(|p| u16::try_from(p).ok())
            .filter(|p| *p > 0)
            .context("the tunnel port must be 1 to 65535")?,
    };
    let cdn = match text("cdn").to_ascii_lowercase() {
        domain if domain.is_empty() => None,
        domain => {
            ensure!(plan::can_use_cdn(transport), "{} does not go through a CDN", text("transport"));
            plan::check_sni(&domain).context("the CDN's domain must be a name such as tunnel.example.com")?;
            ensure!(!ipv6_entry, "a tunnel through a CDN has no IPv6 entry: the CDN chooses the addresses");
            Some(domain)
        }
    };
    let ech = form["ech"] == true;
    ensure!(!ech || cdn.is_some() && options_of(transport)["ech"] == true, "ECH hides the domain of a CDN in a TLS transport");
    let address = raw_ends.map_or_else(|| cdn.clone().unwrap_or_else(|| text("address")), |(iran, _)| iran.to_string());
    ensure!(!address.is_empty(), "the address of the server the other end connects to is missing");
    let ipv6 = ipv6_entry || address.trim_matches(['[', ']']).parse::<std::net::Ipv6Addr>().is_ok();
    ensure!(
        !ipv6_entry || address.trim_matches(['[', ']']).parse::<std::net::Ipv6Addr>().is_ok(),
        "an IPv6 tunnel needs the IPv6 address of the server the other end connects to"
    );
    ensure!(
        !address.contains(['/', ' ', '@']) && address.len() <= 253,
        "the address must be an IP address or a host name"
    );
    let carry = match text("carry").as_str() {
        "" | "ports" => Carry::Ports,
        "socks" => Carry::Socks,
        other => bail!("{other} cannot be set up from the dashboard; use the terminal manager"),
    };
    let protocol = match text("protocol").as_str() {
        "" | "tcp" => Protocol::Tcp,
        "udp" => Protocol::Udp,
        "both" => Protocol::Both,
        other => bail!("unknown protocol {other}"),
    };
    let options = options_of(transport);
    let flag = |key: &str| form[key].as_bool().unwrap_or(false);
    let offered = |key: &str, what: &str| -> Result<()> {
        ensure!(options[what] == true, "{key} does not apply to {}", text("transport"));
        Ok(())
    };
    let parallax_mode = match text("parallax_mode").as_str() {
        "" | "stream" => crate::parallax_carrier::Mode::Stream,
        "packet" => {
            offered("parallax_mode", "parallax")?;
            crate::parallax_carrier::Mode::Packet
        }
        other => bail!("unknown Parallax mode {other}"),
    };
    let tls_profile = match text("tls_profile").as_str() {
        "" => None,
        "classic" => Some(crate::config::TlsProfile::Classic),
        "chrome" => {
            offered("tls_profile", "tls")?;
            Some(crate::config::TlsProfile::Chrome)
        }
        other => bail!("unknown TLS look {other}"),
    };
    if flag("tls_fragment") {
        offered("tls_fragment", "tls")?;
    }
    // The certificate comes from the tunnel key, so any site name can be shown in the handshake.
    let sni = match text("sni").to_ascii_lowercase() {
        name if name.is_empty() => None,
        name => {
            offered("sni", "sni")?;
            ensure!(cdn.is_none(), "through a CDN the name is the CDN's domain");
            plan::check_sni(&name)?;
            Some(name)
        }
    };
    let site = match text("site") {
        site if site.is_empty() => {
            ensure!(transport != Transport::Reality, "REALITY needs the website it stands in for");
            None
        }
        site => {
            offered("site", "site")?;
            crate::reality_carrier::Options { site: site.clone(), address: None }.site()?;
            Some(site.to_ascii_lowercase())
        }
    };
    let site_address = match text("site_address") {
        address if address.is_empty() => None,
        address => {
            offered("site_address", "site")?;
            Some(address.parse::<std::net::IpAddr>().context("the website's address must be an IP address")?)
        }
    };
    let congestion = match text("tcp_congestion").as_str() {
        "" => None,
        word => {
            offered("tcp_congestion", "congestion")?;
            ensure!(
                word.len() <= 16 && word.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
                "tcp_congestion must be an algorithm name such as bbr or cubic, or system"
            );
            Some(word.to_string())
        }
    };
    if flag("fec_pacer") {
        offered("fec_pacer", "pacer")?;
    }
    let speed = match text("speed").as_str() {
        "" => crate::manager::speed::SpeedMode::Default,
        word => {
            ensure!(
                crate::manager::speed::applies(transport, parallax_mode == crate::parallax_carrier::Mode::Packet),
                "a speed mode does not apply to {}",
                text("transport")
            );
            speed_of(word)?
        }
    };
    // Port hopping: {"first", "last"}, or true for the 32 ports after the tunnel port.
    let hopping = match &form["hopping"] {
        Value::Null | Value::Bool(false) => None,
        value => {
            offered("hopping", "hopping")?;
            let (first, last) = if value == &Value::Bool(true) {
                plan::default_hopping(tunnel_port).context("the tunnel port is too high for the default hopping ports; give the range")?
            } else {
                let port = |key: &str| value[key].as_u64().and_then(|p| u16::try_from(p).ok());
                (port("first").context("the first hopping port is missing")?, port("last").context("the last hopping port is missing")?)
            };
            ensure!(first >= 1024 && last >= first && last - first < 256, "hopping ports must be 1 to 256 ports from 1024 up");
            Some((first, last))
        }
    };
    let lookalike = match (look_entry, text("lookalike").as_str()) {
        (Some(look), _) => look,
        (None, "" | "none") => crate::udp_look::Look::None,
        (None, word) => {
            offered("lookalike", "lookalike")?;
            plan::look_named(word).with_context(|| format!("unknown lookalike {word}"))?
        }
    };
    ensure!(lookalike.is_none() || hopping.is_none(), "a lookalike and port hopping cannot be used together");
    let pool = match &form["pool"] {
        Value::Null => None,
        value => Some(
            value
                .as_u64()
                .filter(|p| (1..=16).contains(p))
                .context("parallel connections must be 1 to 16")? as usize,
        ),
    };
    let game = if game_entry || flag("game") {
        offered("game", "game")?;
        ensure!(
            carry == Carry::Socks || protocol != Protocol::Tcp,
            "Game mode needs UDP: forward UDP (or TCP and UDP) or use SOCKS5"
        );
        let port = match &form["game_port"] {
            Value::Null => plan::game_port(tunnel_port),
            value => value.as_u64().and_then(|p| u16::try_from(p).ok()).filter(|p| *p > 0)
                .context("the Game mode port must be 1 to 65535")?,
        };
        let copies = match &form["game_copies"] {
            Value::Null => plan::GAME_COPIES,
            value => value.as_u64().filter(|c| (1..=4).contains(c)).context("Game mode copies must be 1 to 4")? as u8,
        };
        let iran_host = match text("iran_address").as_str() {
            "" => None,
            host => {
                let host = host.trim_matches(['[', ']']);
                ensure!(host.parse::<std::net::IpAddr>().is_ok(), "the Iran address for Game mode must be an IP address");
                Some(host.to_string())
            }
        };
        ensure!(
            direction == Direction::Reverse && cdn.is_none() || iran_host.is_some(),
            "Game mode in a direct tunnel or through a CDN needs the Iran server's address"
        );
        Some(plan::GamePlan { port, copies, iran_host })
    } else {
        None
    };
    let plan_for = |side: Side| -> Result<Plan> {
        let mut plan = Plan::new(key.clone(), side, direction, transport);
        plan.tunnel_port = tunnel_port;
        plan.carry = carry;
        plan.protocol = protocol;
        plan.parallax_mode = parallax_mode;
        if let Some(profile) = tls_profile {
            plan.tls_profile = profile;
        }
        plan.reality_site = site.clone();
        plan.reality_address = site_address;
        plan.tls_fragment = flag("tls_fragment");
        plan.sni = sni.clone();
        plan.tcp_congestion = congestion.clone();
        plan.fec_pacer = flag("fec_pacer");
        plan.speed = speed;
        plan.hopping = hopping;
        plan.lookalike = lookalike;
        if game.is_some() {
            plan.set_game(true);
            plan.game = game.clone();
        }
        if let Some(pool) = pool.filter(|_| !transport.single_session()) {
            plan.pool = pool;
        }
        if let Some((iran, foreign)) = raw_ends {
            // Each end sends from the address the other one was given. Where that is not an address of
            // the server itself (behind NAT), the server drops it when it saves the tunnel.
            let (own, peer_ip) = if side == Side::Iran { (iran, foreign) } else { (foreign, iran) };
            plan.raw = Some(plan::RawPlan { profile: if raw_tls { "tcp" } else { "icmp" }.into(), peer_ip, ip_mode: plan::IpMode::Normal, interface: None, local_ip: Some(own), tls_hello: hello.clone(), mirage: None });
        }
        if let Some(domain) = &cdn {
            // The listening end is the CDN's origin: the CDN comes to its tunnel port.
            plan.cdn = Some(plan::CdnPlan { domain: if plan.dials() { domain.clone() } else { String::new() } });
            plan.xhttp_mode = crate::config::XhttpMode::Auto;
            plan.ech = ech;
            if plan.dials() {
                plan.tunnel_port = plan::cdn_port(transport, plan.tunnel_port);
            }
        }
        if plan.dials() {
            plan.peer_host = Some(address.clone());
        } else if ipv6 {
            // An IPv6 tunnel: the other end comes to this server's IPv6 address.
            plan.listen_on_both_families();
        }
        plan.ipv6 = ipv6;
        match carry {
            Carry::Ports => {
                plan.ports = parse_ports(&text("ports"))?;
                ensure!(!plan.ports.is_empty(), "give at least one port");
            }
            _ => {
                let bind = text("socks_bind");
                if !bind.is_empty() {
                    ensure!(bind.parse::<std::net::SocketAddr>().is_ok(), "the SOCKS5 address must look like 127.0.0.1:1080");
                    plan.socks_bind = bind;
                }
            }
        }
        if side == Side::Foreign {
            plan.allowed = match (carry, text("reach").as_str()) {
                (Carry::Socks, _) | (_, "any") => vec!["*".into()],
                _ => vec!["127.0.0.1:*".into()],
            };
        }
        Ok(plan)
    };
    let iran = plan_for(Side::Iran)?;
    let foreign = plan_for(Side::Foreign)?;
    let listening = if iran.dials() { Side::Foreign } else { Side::Iran };
    let (mut iran, mut foreign) = (iran.to_json()?, foreign.to_json()?);
    if mux.is_some() {
        (iran, foreign) = (plan::as_mux(&iran, pool)?, plan::as_mux(&foreign, pool)?);
    }
    plan::check(&iran).context("the Iran end would not be valid")?;
    plan::check(&foreign).context("the foreign end would not be valid")?;
    Ok(Built { iran, foreign, listening })
}

/// Both ends with the preset the form names (`preset`), each sized to its own server. No name
/// leaves them as they are, and so do the MUX entries, which are a set-up of their own. A number
/// of connections the user typed (`pool`) wins over the preset's.
pub fn with_preset(mut built: Built, form: &Value, iran: Capacity, foreign: Capacity) -> Result<Built> {
    let word = form["preset"].as_str().unwrap_or("").trim();
    let carrier = |key: &str| form[key].as_str().is_some_and(|name| plan::mux_transport(name.trim()).is_some());
    if word.is_empty() || carrier("transport") || (form["transport"] == "ipv6" && carrier("ipv6_transport")) {
        return Ok(built);
    }
    let preset = Preset::from_id(word).with_context(|| format!("unknown preset {word}"))?;
    let pool = form["pool"].as_u64().filter(|_| !form["carriers"].is_array());
    for (end, capacity) in [(&mut built.iran, iran), (&mut built.foreign, foreign)] {
        // Only the end that connects has a number of connections, and not on every transport.
        let pooled = presets::outcome(end, preset, capacity)?.pool.is_some();
        *end = presets::apply(end, preset, capacity)?;
        if let Some(pool) = pool.filter(|_| pooled) {
            let key = if end["paths"][0].is_object() { "paths" } else { "listeners" };
            end[key][0]["connection_pool"] = json!(pool);
        }
        plan::check(end)?;
    }
    Ok(built)
}

/// Whether a configuration is one the dashboard may create (what `build` makes): an agent refuses
/// anything else, so a hub can never install a TUN tunnel on it, nor a raw one other than ICMP
/// or RAW-TLS between the two servers' own addresses.
pub fn creatable(config: &Value) -> Result<()> {
    ensure!(config.get("tun").is_none_or(Value::is_null), "TUN tunnels are set up in the terminal manager");
    let entries = config["listeners"]
        .as_array()
        .filter(|l| !l.is_empty())
        .or(config["paths"].as_array())
        .context("no listener or path")?;
    if config["failover"]["enabled"] == true {
        ensure!((2..=FAILOVER_MOST).contains(&entries.len()), "a failover tunnel has 2 to {FAILOVER_MOST} carriers");
    } else {
        ensure!(entries.len() == 1, "one listener or path is expected");
    }
    for entry in entries {
        let transport = entry["transport"].as_str().unwrap_or("tcp");
        let raw = entry.get("raw").filter(|raw| !raw.is_null());
        if transport == "fec-raw" && raw.is_some_and(plain_raw) {
            continue;
        }
        ensure!(TRANSPORTS.contains(&transport), "{transport} tunnels are set up in the terminal manager");
        ensure!(raw.is_none(), "raw tunnels are set up in the terminal manager");
    }
    plan::check(config)?;
    Ok(())
}

/// The website of a REALITY tunnel whose listening end `config` is.
pub fn reality_of_listener(config: &Value) -> Option<crate::reality_carrier::Options> {
    let listens = (config["mode"] == "server") != (config["server_dials"] == true);
    let entry = if config["mode"] == "server" { &config["listeners"][0] } else { &config["paths"][0] };
    if !listens || entry["transport"] != "reality" { return None; }
    serde_json::from_value(entry["reality"].clone()).ok()
}

/// `config` with the raw carrier's own address left out when this server does not have it: behind
/// NAT the address the other server knows is not one to send from.
pub fn with_own_address(config: &Value, own: &[std::net::IpAddr]) -> Value {
    let mut config = config.clone();
    for key in ["listeners", "paths"] {
        if let Some(raw) = config.get_mut(key).and_then(|list| list.get_mut(0)).and_then(|entry| entry.get_mut("raw")).and_then(Value::as_object_mut) {
            let known = raw.get("local_ip").and_then(Value::as_str).and_then(|ip| ip.parse().ok()).is_none_or(|ip| own.contains(&ip));
            if !known { raw.remove("local_ip"); }
        }
    }
    config
}

/// The port of a RAW-TLS tunnel.
pub fn raw_tls_port(config: &Value) -> Option<u16> {
    let raw = ["listeners", "paths"].iter().map(|key| &config[*key][0]["raw"]).find(|raw| raw["tls_hello"].is_string())?;
    raw["l4_port"].as_u64().and_then(|port| u16::try_from(port).ok())
}

/// The raw options of the ICMP and RAW-TLS entries and nothing more: no other packet type,
/// interface or address.
fn plain_raw(raw: &Value) -> bool {
    let known: &[&str] = match (raw["profile"].as_str(), raw["tls_hello"].is_string()) {
        (Some("icmp"), false) => &["profile", "peer_ip", "local_ip", "l4_port", "source_port"],
        (Some("tcp"), true) => &["profile", "peer_ip", "local_ip", "l4_port", "source_port", "tls_hello"],
        _ => return false,
    };
    raw.as_object().is_some_and(|raw| raw.keys().all(|key| known.contains(&key.as_str())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_site_name_is_shown_by_the_connecting_end_of_a_tls_carrier() {
        for (direction, dialing, other) in [("reverse", "foreign", "iran"), ("direct", "iran", "foreign")] {
            let mut f = form("wssmux", direction);
            f["sni"] = json!(" WWW.Example.com ");
            let built = build(&f).unwrap();
            let ends = json!({"iran": built.iran["listeners"][0], "foreign": built.foreign["paths"][0]});
            assert_eq!(ends[dialing]["server_name"], "www.example.com");
            assert!(ends[other].get("server_name").is_none(), "the listening end needs nothing");
            assert_eq!(ends[dialing]["tls_auto"], true);
        }
        for bad in ["localhost", "a b.com", "https://example.com", "example.com:443", "203.0.113.7", "-a.com", "a..com"] {
            let mut f = form("https", "reverse");
            f["sni"] = json!(bad);
            assert!(build(&f).is_err(), "{bad}");
        }
        let mut f = form("tcp", "reverse");
        f["sni"] = json!("www.example.com");
        assert!(build(&f).unwrap_err().to_string().contains("does not apply"));
    }

    #[test]
    fn a_reality_tunnel_has_the_same_website_on_both_ends_and_no_certificate() {
        for direction in ["reverse", "direct"] {
            let mut f = form("reality", direction);
            assert!(build(&f).unwrap_err().to_string().contains("website"));
            f["site"] = json!("WWW.Example.com");
            let built = build(&f).unwrap();
            for end in [&built.iran["listeners"][0], &built.foreign["paths"][0]] {
                assert_eq!(end["reality"]["site"], "www.example.com");
                assert!(end.get("tls_auto").is_none() && end.get("server_name").is_none());
            }
            creatable(&built.iran).unwrap();
            creatable(&built.foreign).unwrap();
            f["site_address"] = json!("198.51.100.80");
            let built = build(&f).unwrap();
            let (listening, dialing) = if direction == "reverse" { (&built.iran["listeners"][0], &built.foreign["paths"][0]) } else { (&built.foreign["paths"][0], &built.iran["listeners"][0]) };
            assert_eq!(listening["reality"]["address"], "198.51.100.80");
            assert!(dialing["reality"].get("address").is_none());
            f["sni"] = json!("www.example.org");
            assert!(build(&f).is_err(), "the website is the name");
        }
        let mut other = form("wss", "reverse");
        other["site"] = json!("www.example.com");
        assert!(build(&other).is_err());
        let mut backup = form("tcp", "reverse");
        backup["carriers"] = json!([{"transport": "tcp"}, {"transport": "reality", "tunnel_port": 8443}]);
        assert!(build_failover(&backup).is_err());
    }

    #[test]
    fn a_new_tunnel_gets_the_preset_on_both_ends_sized_for_each_server() {
        let (small, big) = (Capacity { memory_mb: 2048, cores: 2 }, Capacity { memory_mb: 8192, cores: 8 });
        let mut names: Vec<&str> = TRANSPORTS.to_vec();
        names.extend(["srtp", "dtls"]);
        for name in names {
            for direction in ["reverse", "direct"] {
                for preset in Preset::ALL {
                    let mut f = form(name, direction);
                    if name == "reality" { f["site"] = json!("www.example.com"); }
                    f["preset"] = json!(preset.id());
                    let built = with_preset(build(&f).unwrap(), &f, small, big).unwrap_or_else(|e| panic!("{name} {direction} {preset:?}: {e:#}"));
                    for (end, capacity) in [(&built.iran, small), (&built.foreign, big)] {
                        assert!(presets::outcome(end, preset, capacity).unwrap().active(), "{name} {direction} {preset:?}");
                        creatable(end).unwrap();
                    }
                }
            }
        }
        let mut f = form("tcp", "reverse");
        f["preset"] = json!("max-capacity");
        let built = with_preset(build(&f).unwrap(), &f, small, big).unwrap();
        assert_eq!((&built.iran["memory_budget_mb"], &built.foreign["memory_budget_mb"]), (&json!(1024), &json!(4096)));
        // The number of connections the user typed wins, on the end that connects only.
        f["pool"] = json!(3);
        let built = with_preset(build(&f).unwrap(), &f, small, big).unwrap();
        assert_eq!(built.foreign["paths"][0]["connection_pool"], 3);
        assert!(built.iran["listeners"][0]["connection_pool"].is_null());
        f["preset"] = json!("fastest");
        assert!(with_preset(build(&f).unwrap(), &f, small, big).is_err());
        // Without a preset, and for a MUX entry, both ends stay as they were built.
        for (name, preset) in [("tcp", Value::Null), ("tcpmux", json!("gaming"))] {
            let mut f = form(name, "reverse");
            f["preset"] = preset;
            let before = build(&f).unwrap();
            let (iran, foreign) = (before.iran.clone(), before.foreign.clone());
            let after = with_preset(before, &f, small, big).unwrap();
            assert_eq!((after.iran, after.foreign), (iran, foreign));
        }
        // Failover: the tunnel's limits on both ends.
        let mut f = form("tcp", "reverse");
        f.as_object_mut().unwrap().remove("transport");
        f["carriers"] = json!([{"transport": "tcp", "tunnel_port": 7001}, {"transport": "wss", "tunnel_port": 7002}]);
        f["preset"] = json!("max-capacity");
        let built = with_preset(build_failover(&f).unwrap(), &f, small, big).unwrap();
        assert_eq!((&built.iran["memory_budget_mb"], &built.foreign["memory_budget_mb"]), (&json!(1024), &json!(4096)));
        creatable(&built.iran).unwrap();
    }

    #[test]
    fn the_mux_entries_are_a_carrier_set_up_for_many_users() {
        for (name, carrier) in plan::MUX {
            let built = build(&form(name, "reverse")).unwrap();
            let plain = build(&form(&plan::transport_name(carrier), "reverse")).unwrap();
            for (end, before) in [(&built.iran, &plain.iran), (&built.foreign, &plain.foreign)] {
                assert_eq!(end["max_streams"], 8192, "{name}");
                assert_eq!(end["worker_threads"], 2, "not this server's number of processors");
                assert_eq!(plan::shown_name(end), name);
                assert_eq!(plan::shown_name(before), plan::transport_name(carrier), "the plain entry keeps its name");
                creatable(end).unwrap();
            }
            assert_eq!(built.foreign["paths"][0]["connection_pool"], 9);
            let mut chosen = form(name, "reverse");
            chosen["pool"] = json!(3);
            assert_eq!(build(&chosen).unwrap().foreign["paths"][0]["connection_pool"], 3, "the user's own number wins");
            // Over IPv6 and in the other direction too.
            assert_eq!(plan::shown_name(&build(&form(name, "direct")).unwrap().iran), name);
        }
        assert!(plan::mux_transport("tcp").is_none());
    }

    #[test]
    fn a_cdn_tunnel_dials_the_domain_and_can_hide_it() {
        for transport in ["xhttps", "grpc"] {
            let mut f = form(transport, "reverse");
            f["cdn"] = json!("Tunnel.Example.com");
            f["tunnel_port"] = json!(2053);
            let built = build(&f).unwrap();
            let (listener, path) = (&built.iran["listeners"][0], &built.foreign["paths"][0]);
            assert!(listener["addr"].as_str().unwrap().ends_with(":2053") && listener["tls_auto"] == true);
            assert_eq!((&path["addr"], &path["server_name"]), (&json!("tunnel.example.com:2053"), &json!("tunnel.example.com")));
            // A port no CDN passes on needs a rule there, and the CDN's usual port is dialed.
            f["tunnel_port"] = json!(9000);
            assert_eq!(build(&f).unwrap().foreign["paths"][0]["addr"], "tunnel.example.com:443");
            assert!(path.get("tls_auto").is_none() && path.get("ech").is_none());
            f["ech"] = json!(true);
            if cfg!(feature = "browser-tls") {
                let path = build(&f).unwrap().foreign["paths"][0].clone();
                assert_eq!((&path["ech"], &path["tls_profile"]), (&json!("auto"), &json!("chrome")));
            } else {
                assert!(build(&f).is_err());
            }
            f["cdn"] = json!("");
            assert!(build(&f).is_err(), "ECH without a CDN");
        }
        for (transport, domain) in [("tcp", "tunnel.example.com"), ("grpc", "203.0.113.7"), ("grpc", "https://x.example.com")] {
            let mut f = form(transport, "reverse");
            f["cdn"] = json!(domain);
            assert!(build(&f).is_err(), "{transport} {domain}");
        }
    }

    #[test]
    fn lookalikes_are_entries_of_their_own_and_an_option_of_udp_carriers() {
        for (entry, carrier) in [("srtp", "fec-udp"), ("dtls", "fec-udp")] {
            let built = build(&form(entry, "reverse")).unwrap();
            for (end, key) in [(&built.iran, "listeners"), (&built.foreign, "paths")] {
                assert_eq!((&end[key][0]["transport"], &end[key][0]["fec"]["lookalike"]), (&json!(carrier), &json!(entry)));
                assert_eq!(plan::shown_name(end), entry);
                creatable(end).unwrap();
            }
        }
        let mut kcp = form("kcp", "direct");
        kcp["lookalike"] = json!("srtp");
        assert_eq!(build(&kcp).unwrap().iran["listeners"][0]["kcp"]["lookalike"], "srtp");
        kcp["hopping"] = json!(true);
        assert!(build(&kcp).is_err(), "not together with hopping");
        let mut tcp = form("tcp", "reverse");
        tcp["lookalike"] = json!("srtp");
        assert!(build(&tcp).is_err());
        let mut odd = form("fec-udp", "reverse");
        odd["lookalike"] = json!("quic");
        assert!(build(&odd).is_err());
    }

    #[test]
    fn raw_tls_shows_the_same_site_on_both_ends() {
        let mut f = form("raw-tls", "reverse");
        f["iran_address"] = json!("203.0.113.7");
        f["foreign_address"] = json!("198.51.100.9");
        f["tunnel_port"] = json!(443);
        assert!(build(&f).unwrap_err().to_string().contains("site name"));
        f["hello"] = json!("WWW.Example.com");
        let built = build(&f).unwrap();
        for (end, key) in [(&built.iran, "listeners"), (&built.foreign, "paths")] {
            let raw = &end[key][0]["raw"];
            assert_eq!((&raw["profile"], &raw["tls_hello"], &raw["l4_port"]), (&json!("tcp"), &json!("www.example.com"), &json!(443)));
            assert_eq!((plan::shown_name(end).as_str(), raw_tls_port(end)), ("raw-tls", Some(443)));
            creatable(end).unwrap();
            // Without the look it is a plain raw TCP tunnel, which the dashboard does not create.
            let mut plain = (*end).clone();
            plain[key][0]["raw"].as_object_mut().unwrap().remove("tls_hello");
            assert!(creatable(&plain).is_err());
            // The system must not answer the packets: the same rules as any raw TCP tunnel.
            let config = plan::check(end).unwrap();
            assert_eq!(crate::manager::rawfw::rules(&crate::manager::rawfw::endpoints(&config).unwrap(), "t").len(), 2);
        }
        f["hello"] = json!("not a name");
        assert!(build(&f).is_err());
    }

    #[test]
    fn icmp_runs_between_the_two_real_addresses_and_nothing_else_raw_is_created() {
        let mut f = form("icmp", "direct");
        assert!(build(&f).unwrap_err().to_string().contains("IPv4"), "both addresses are needed");
        f["iran_address"] = json!("203.0.113.7");
        f["foreign_address"] = json!("198.51.100.9");
        f["pool"] = json!(4);
        let built = build(&f).unwrap();
        let (iran, foreign) = (&built.iran["listeners"][0], &built.foreign["paths"][0]);
        assert_eq!((&iran["raw"]["peer_ip"], &foreign["raw"]["peer_ip"]), (&json!("198.51.100.9"), &json!("203.0.113.7")));
        assert_eq!(iran["raw"]["profile"], "icmp");
        assert_eq!((&iran["raw"]["local_ip"], &foreign["raw"]["local_ip"]), (&json!("203.0.113.7"), &json!("198.51.100.9")), "a server with several addresses uses this one");
        assert!(built.iran.get("server_dials").is_none() && foreign.get("connection_pool").is_none());
        for end in [&built.iran, &built.foreign] {
            assert_eq!(plan::shown_name(end), "icmp");
            creatable(end).unwrap();
        }
        // Only this: another packet type, or an address that is not this server's, is refused.
        for (key, value) in [("profile", json!("tcp")), ("spoof_src_ip", json!("192.0.2.1")), ("interface", json!("eth0"))] {
            let mut other = built.foreign.clone();
            other["paths"][0]["raw"][key] = value;
            assert!(creatable(&other).is_err(), "{key}");
        }
        let own = |ip: &str| [ip.parse().unwrap()];
        assert_eq!(with_own_address(&built.iran, &own("203.0.113.7")), built.iran);
        assert!(with_own_address(&built.iran, &own("10.0.0.5"))["listeners"][0]["raw"].get("local_ip").is_none(), "behind NAT");
        let mut six = f.clone();
        six["transport"] = json!("ipv6");
        six["ipv6_transport"] = json!("icmp");
        assert!(build(&six).is_err());
        // One firewall rule on each end: the kernel does not answer the tunnel's pings.
        let config = plan::check(&built.iran).unwrap();
        let rules = crate::manager::rawfw::rules(&crate::manager::rawfw::endpoints(&config).unwrap(), "t");
        assert_eq!(rules.iter().map(|r| r.command("-I")).collect::<Vec<_>>(),
            ["iptables -w 2 -t mangle -I OUTPUT -p icmp -d 198.51.100.9 -m comment --comment eztunnel:t --icmp-type echo-reply -j DROP"]);
    }

    fn form(transport: &str, direction: &str) -> Value {
        json!({"name": "game", "transport": transport, "direction": direction, "address": "203.0.113.7",
               "carry": "ports", "ports": "9392, 2083=443", "protocol": "both", "reach": "local"})
    }

    #[test]
    fn both_ends_share_one_key_and_the_right_end_dials() {
        for transport in TRANSPORTS {
            for direction in ["reverse", "direct"] {
                let mut f = form(transport, direction);
                if transport == "reality" {
                    f["site"] = json!("www.example.com");
                }
                let peer = "203.0.113.7:";
                let built = build(&f).unwrap_or_else(|e| panic!("{transport} {direction}: {e:#}"));
                assert_eq!(built.iran["tunnel_key"], built.foreign["tunnel_key"]);
                // The IPv6 entry with this transport: the dialing end goes to the IPv6 address,
                // the listening end listens on IPv6.
                {
                    let mut v6 = f.clone();
                    v6["transport"] = json!("ipv6");
                    v6["ipv6_transport"] = json!(transport);
                    v6["address"] = json!("2001:db8::7");
                    let built6 = build(&v6).unwrap_or_else(|e| panic!("{transport} {direction} over IPv6: {e:#}"));
                    let (listening, dialing) = if direction == "reverse" { (&built6.iran["listeners"][0], &built6.foreign["paths"][0]) } else { (&built6.foreign["paths"][0], &built6.iran["listeners"][0]) };
                    assert!(dialing["addr"].as_str().unwrap().starts_with("[2001:db8::7]:"), "{transport} {direction}: {dialing}");
                    assert!(listening["addr"].as_str().unwrap().starts_with("[::]:"), "{transport} {direction}: {listening}");
                    let mut v4_address = v6.clone();
                    v4_address["address"] = json!("203.0.113.7");
                    assert!(build(&v4_address).is_err(), "the IPv6 entry needs an IPv6 address");
                    crate::manager::plan::check(&built6.iran).unwrap();
                    crate::manager::plan::check(&built6.foreign).unwrap();
                }
                assert_eq!(built.iran["mode"], "server");
                assert_eq!(built.foreign["mode"], "client");
                let iran_addr = built.iran["listeners"][0]["addr"].as_str().unwrap();
                let foreign_addr = built.foreign["paths"][0]["addr"].as_str().unwrap();
                if direction == "reverse" {
                    assert_eq!(built.listening, Side::Iran);
                    assert!(foreign_addr.starts_with(peer), "{foreign_addr}");
                } else {
                    assert_eq!(built.listening, Side::Foreign);
                    assert_eq!(built.iran["server_dials"], true);
                    assert!(iran_addr.starts_with(peer), "{iran_addr}");
                }
                assert_eq!(built.foreign["allowed_targets"], json!(["127.0.0.1:*"]));
                creatable(&built.iran).unwrap();
                creatable(&built.foreign).unwrap();
            }
        }
        // Two tunnels never share a key.
        assert_ne!(build(&form("tcp", "reverse")).unwrap().iran["tunnel_key"], build(&form("tcp", "reverse")).unwrap().iran["tunnel_key"]);
    }

    #[test]
    fn ports_socks_and_reach_are_written_on_the_right_end() {
        let built = build(&form("tcp", "reverse")).unwrap();
        let maps = built.iran["listeners"][0]["maps"].as_array().unwrap();
        assert_eq!(maps.len(), 4, "{maps:?}");
        let mut socks = form("wss", "reverse");
        socks["carry"] = json!("socks");
        socks["socks_bind"] = json!("0.0.0.0:1080");
        let built = build(&socks).unwrap();
        assert_eq!(built.iran["socks5"], "0.0.0.0:1080");
        assert_eq!(built.foreign["allowed_targets"], json!(["*"]));
        let mut any = form("tcp", "reverse");
        any["reach"] = json!("any");
        assert_eq!(build(&any).unwrap().foreign["allowed_targets"], json!(["*"]));
    }

    #[test]
    fn carrier_options_reach_the_right_end() {
        // Parallax packet mode: both ends, since the mode must match.
        let mut parallax = form("parallax", "reverse");
        parallax["parallax_mode"] = json!("packet");
        parallax["speed"] = json!("fast2");
        parallax["pool"] = json!(3);
        let built = build(&parallax).unwrap();
        for end in [&built.iran, &built.foreign] {
            let entry = end.get("listeners").or(end.get("paths")).unwrap();
            assert_eq!(entry[0]["parallax"]["mode"], "packet");
            assert_eq!(entry[0]["fec"]["interval_ms"], 20, "speed mode on the packet session");
            creatable(end).unwrap();
        }
        assert_eq!(crate::manager::plan::pool_now(&built.foreign["paths"][0], crate::config::Transport::Parallax), 3, "the dialing end keeps the pool");
        // TLS look and fragmentation: only the dialing end (the foreign one in a reverse tunnel).
        let mut wss = form("wss", "reverse");
        // The browser-like look exists only in builds with that feature; others refuse it.
        if cfg!(feature = "browser-tls") {
            wss["tls_profile"] = json!("chrome");
        }
        wss["tls_fragment"] = json!(true);
        wss["tcp_congestion"] = json!("cubic");
        let built = build(&wss).unwrap();
        let path = &built.foreign["paths"][0];
        if cfg!(feature = "browser-tls") {
            assert_eq!(path["tls_profile"], "chrome");
        }
        assert_eq!(path["tls_fragment"]["enabled"], true);
        assert_eq!(path["tcp_congestion"], "cubic");
        let listener = &built.iran["listeners"][0];
        assert!(listener.get("tls_fragment").is_none() && listener.get("tcp_congestion").is_none());
        // FEC pacer on fec-udp.
        let mut fec = form("fec-udp", "direct");
        fec["fec_pacer"] = json!(true);
        let built = build(&fec).unwrap();
        assert_eq!(built.iran["paths"].get(0).or(built.iran["listeners"].get(0)).unwrap()["fec"]["pacer"], true);
        // An option the carrier does not have is refused, not silently dropped.
        for (transport, key, value) in [("tcp", "tls_fragment", json!(true)), ("tcp", "parallax_mode", json!("packet")),
            ("wss", "fec_pacer", json!(true)), ("kcp", "tcp_congestion", json!("cubic")), ("tcp", "speed", json!("fast")),
            ("parallax", "speed", json!("fast")), ("tcp", "pool", json!(17))] {
            let mut bad = form(transport, "reverse");
            bad[key] = value;
            assert!(build(&bad).is_err(), "{transport} {key}");
        }
    }

    #[test]
    fn game_mode_is_written_on_both_ends() {
        let mut game = form("fec-udp", "reverse");
        game["game"] = json!(true);
        let built = build(&game).unwrap();
        let port = plan::default_tunnel_port(Transport::FecUdp) + 1;
        assert_eq!(built.iran["gaming"]["control_address"], format!("0.0.0.0:{port}"));
        assert_eq!(built.foreign["gaming"]["control_address"], format!("203.0.113.7:{port}"));
        assert_eq!(built.foreign["gaming"]["copies"], 3);
        assert_eq!(built.foreign["paths"][0]["fec"]["interval_ms"], 10, "fast3 for the carrier");
        creatable(&built.iran).unwrap();
        creatable(&built.foreign).unwrap();
        // Direct: the foreign end needs the Iran address; TCP-only forwarding has no game UDP.
        let mut direct = form("tcp", "direct");
        direct["game"] = json!(true);
        assert!(build(&direct).is_err());
        direct["iran_address"] = json!("198.51.100.30");
        direct["game_port"] = json!(45001);
        direct["game_copies"] = json!(2);
        let built = build(&direct).unwrap();
        assert_eq!(built.foreign["gaming"]["control_address"], "198.51.100.30:45001");
        assert_eq!(built.foreign["gaming"]["copies"], 2);
        let mut tcp_only = form("tcp", "reverse");
        tcp_only["game"] = json!(true);
        tcp_only["protocol"] = json!("tcp");
        assert!(build(&tcp_only).is_err());
        for (key, value) in [("game_copies", json!(5)), ("game_port", json!(0))] {
            let mut bad = form("tcp", "reverse");
            bad["game"] = json!(true);
            bad[key] = value;
            assert!(build(&bad).is_err(), "{key}");
        }
    }

    #[test]
    fn the_game_entry_builds_fec_udp_with_game_mode() {
        let built = build(&form("game", "reverse")).unwrap();
        for end in [&built.iran, &built.foreign] {
            let entry = end.get("listeners").or(end.get("paths")).unwrap();
            assert_eq!(entry[0]["transport"], "fec-udp");
            assert_eq!(end["gaming"]["copies"], 3);
        }
        // With TCP-only forwarding there is no game UDP: refused, not silently without Game mode.
        let mut tcp = form("game", "reverse");
        tcp["protocol"] = json!("tcp");
        assert!(build(&tcp).is_err());
    }

    fn failover_form(direction: &str, carriers: Value) -> Value {
        let mut f = form("tcp", direction);
        f.as_object_mut().unwrap().remove("transport");
        f["carriers"] = carriers;
        f
    }

    #[test]
    fn spreading_users_is_written_on_the_iran_end_only() {
        let carriers = json!([{"transport": "tcp"}, {"transport": "wss", "tunnel_port": 8443}]);
        let mut form = failover_form("reverse", carriers);
        let plain = build_failover(&form).unwrap();
        assert!(plain.iran["failover"].get("spread").is_none());
        form["spread"] = json!(true);
        let spread = build_failover(&form).unwrap();
        assert_eq!(spread.iran["failover"]["spread"], true);
        assert!(spread.foreign["failover"].get("spread").is_none(), "the other end decides nothing");
        assert!(plan::check(&spread.iran).unwrap().failover.spread);
    }

    #[test]
    fn a_failover_tunnel_has_its_carriers_in_order_under_one_key() {
        let carriers = json!([{"transport": "tcp"}, {"transport": "wss", "tunnel_port": 8443}, {"transport": "xhttps", "tunnel_port": 8181}]);
        for direction in ["reverse", "direct"] {
            let built = build_failover(&failover_form(direction, carriers.clone())).unwrap_or_else(|e| panic!("{direction}: {e:#}"));
            let listeners = built.iran["listeners"].as_array().unwrap();
            let paths = built.foreign["paths"].as_array().unwrap();
            for entries in [listeners, paths] {
                let order: Vec<&str> = entries.iter().map(|e| e["transport"].as_str().unwrap()).collect();
                assert_eq!(order, ["tcp", "wss", "xhttps"], "{direction}");
            }
            // The user ports stay on the first listener only.
            assert_eq!(listeners[0]["maps"].as_array().unwrap().len(), 4);
            assert!(listeners[1..].iter().all(|l| l.get("maps").is_none_or(|m| m.as_array().is_some_and(Vec::is_empty))));
            for end in [&built.iran, &built.foreign] {
                assert_eq!(end["failover"]["enabled"], true);
                assert_eq!(end["tunnel_key"], built.iran["tunnel_key"]);
                creatable(end).unwrap_or_else(|e| panic!("{direction}: {e:#}"));
            }
            // Each carrier on its own tunnel port, at the address the dialing end goes to.
            let ports: Vec<String> = paths.iter().map(|p| p["addr"].as_str().unwrap().rsplit(':').next().unwrap().to_string()).collect();
            assert_eq!(ports[1..], ["8443", "8181"], "{direction}");
        }
        // Refused: too few or too many carriers, a port used twice, a carrier the dashboard does
        // not set up, and Game mode.
        for bad in [
            json!([{"transport": "tcp"}]),
            json!([{"transport": "tcp", "tunnel_port": 7000}, {"transport": "wss", "tunnel_port": 7000}]),
            json!([{"transport": "tcp"}, {"transport": "fec-raw", "tunnel_port": 9000}]),
            json!([{"transport": "tcp"}, {"transport": "wss", "tunnel_port": 1}, {"transport": "ws", "tunnel_port": 2},
                   {"transport": "kcp", "tunnel_port": 3}, {"transport": "http", "tunnel_port": 4}]),
        ] {
            assert!(build_failover(&failover_form("reverse", bad.clone())).is_err(), "{bad}");
        }
        let mut game = failover_form("reverse", carriers);
        game["game"] = json!(true);
        assert!(build_failover(&game).is_err());
        // A single-carrier end with two entries is not one the dashboard made.
        let mut two = build(&form("tcp", "reverse")).unwrap().foreign;
        let second = two["paths"][0].clone();
        two["paths"].as_array_mut().unwrap().push(second);
        assert!(creatable(&two).is_err());
    }

    #[test]
    fn bad_forms_and_machine_specific_tunnels_are_refused() {
        let with = |key: &str, value: Value| {
            let mut f = form("tcp", "reverse");
            f[key] = value;
            f
        };
        for bad in [
            with("name", json!("../x")),
            with("transport", json!("fec-raw")),
            with("transport", json!("mirage")),
            with("carry", json!("tun")),
            with("ports", json!("")),
            with("tunnel_port", json!(0)),
            with("tunnel_port", json!(70000)),
            with("address", json!("")),
            with("address", json!("a b")),
            with("direction", json!("sideways")),
        ] {
            assert!(build(&bad).is_err(), "{bad}");
        }
        let mut raw = build(&form("tcp", "reverse")).unwrap().iran;
        raw["listeners"][0]["transport"] = json!("fec-raw");
        assert!(creatable(&raw).is_err());
        let mut tun = build(&form("tcp", "reverse")).unwrap().foreign;
        tun["tun"] = json!({"name": "ez0"});
        assert!(creatable(&tun).is_err());
    }
}
