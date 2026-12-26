//! Editing a saved tunnel from the dashboard: its forwarded ports (Iran end), its traffic limit and
//! the numeric settings the terminal manager offers for it. Changes are applied to the
//! configuration the same way the manager applies them; saving checks the result like any save.
use crate::{
    manager::{
        manage::{current_ports, current_proxy, tunnel_ports, with_ports, with_tunnel_ports},
        plan::{self, Protocol, apply_setting, format_ports, parse_ports, read_setting},
        scope::{Scope, Section, section},
        tune::settings_of,
    },
    settings::{Place, Setting},
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};

fn place_word(place: Place) -> &'static str {
    match place {
        Place::Top => "top",
        Place::Listener => "listener",
        Place::Path => "path",
    }
}

fn protocol_word(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
        Protocol::Both => "both",
    }
}

fn protocol_of(word: &str) -> Result<Protocol> {
    Ok(match word {
        "tcp" => Protocol::Tcp,
        "udp" => Protocol::Udp,
        "both" => Protocol::Both,
        _ => bail!("protocol must be tcp, udp or both"),
    })
}

/// Whether the tunnel forwards ports itself (the Iran end of a port-forwarding tunnel).
fn has_ports(config: &Value) -> bool {
    config["mode"] == "server" && config["listeners"][0]["maps"].as_array().is_some_and(|m| !m.is_empty())
}

/// What the edit screen shows for a tunnel, with the current values.
pub fn editable(config: &Value) -> Result<Value> {
    let ports = if has_ports(config) {
        let (rules, protocol, _, several) = current_ports(config);
        json!({"text": format_ports(&rules), "protocol": protocol_word(protocol), "several_addresses": several,
               "proxy_protocol": current_proxy(config).unwrap_or(0)})
    } else {
        Value::Null
    };
    // The traffic limit and the scheduled restart have their own parts of the screen. The rest
    // is listed by group, the carrier's own settings first, as in the terminal manager.
    let scope = Scope::of_config(config)?;
    let mut listed: Vec<Setting> = settings_of(config)?
        .into_iter()
        .filter(|s| !s.name.starts_with("quota.") && !s.name.starts_with("schedule."))
        .collect();
    listed.sort_by_key(|s| Section::ALL.iter().position(|g| *g == section(s)));
    let settings: Vec<Value> = listed
        .iter()
        .map(|s| {
            let group = section(s);
            json!({
                "name": s.name, "place": place_word(s.place), "unit": s.unit, "min": s.min, "max": s.max,
                "default": s.default, "value": read_setting(config, s), "description": s.description,
                "group": group.id(), "group_title": group.title(&scope), "carrier": scope.carrier_title(),
            })
        })
        .collect();
    let tunnel: Vec<Value> = tunnel_ports(config)
        .into_iter()
        .map(|c| json!({"transport": c.transport, "port": c.port, "fixed": c.fixed}))
        .collect();
    Ok(json!({
        "ports": ports,
        "tunnel_ports": tunnel,
        "carrier": carrier_of(config, &scope),
        "quota": {
            "limit_gb": config["quota"]["limit_gb"].as_u64().unwrap_or(0),
            "period_days": config["quota"]["period_days"].as_u64().unwrap_or(30),
        },
        "settings": settings,
        "speed_limit": speed_limits(config),
        "restart_hours": config["schedule"]["restart_every_hours"].as_u64().unwrap_or(0),
        // Sized on the server that runs the tunnel (an agent answers for its own server).
        "presets": crate::manager::presets::listed(config, crate::manager::presets::Capacity::here()),
    }))
}

/// The listener or path the tunnel's carrier settings live in.
fn entry_key(scope: &Scope) -> &'static str {
    match scope.mode {
        crate::config::Mode::Server => "listeners",
        crate::config::Mode::Client => "paths",
    }
}

/// The carrier choices the terminal's Change settings has, each only where it applies to this
/// tunnel (`null` otherwise): Parallax mode, parallel connections and the TLS look and
/// fragmentation of the side that dials, and the speed mode.
fn carrier_of(config: &Value, scope: &Scope) -> Value {
    use crate::config::Transport;
    let entry = &config[entry_key(scope)][0];
    let single = crate::manager::plan::is_raw(scope.transport) || config["tun"].is_object();
    let tls = scope.transport.uses_tls() && scope.dials();
    let speed = crate::manager::speed::applies(scope.transport, scope.parallax_packet).then(|| {
        crate::manager::speed::detect(config, scope.transport).map_or("custom", |mode| mode.label())
    });
    json!({
        "transport": scope.transport,
        "parallax_mode": (scope.transport == Transport::Parallax)
            .then(|| if scope.parallax_packet { "packet" } else { "stream" }),
        "pool": (scope.dials() && !single).then(|| crate::manager::plan::pool_now(entry, scope.transport)),
        "speed": speed,
        "tls_profile": tls.then(|| entry["tls_profile"].as_str().unwrap_or("classic")),
        "tls_fragment": tls.then(|| entry["tls_fragment"]["enabled"].as_bool().unwrap_or(false)),
        // REALITY: the website it stands in for. The dashboard changes it on both ends.
        "site": entry["reality"]["site"].as_str(),
        // RAW-TLS: the site name its packets show. The dashboard changes it on both ends.
        "hello": entry["raw"]["tls_hello"].as_str(),
        // Only the listening end looks the website up.
        "site_address": (scope.transport == Transport::Reality && !scope.dials()).then(|| entry["reality"]["address"].as_str().unwrap_or("")),
        "sni": (tls && plan::sni_is_free(entry, scope.transport)).then(|| entry["server_name"].as_str().unwrap_or("")),
        // The CDN's domain this end connects to, for a copy of the tunnel.
        "cdn": (scope.dials() && plan::can_use_cdn(scope.transport)).then(|| plan::cdn_domain(entry)).flatten(),
        // Hides the site name in TLS: only where the certificate is a real site's, as through a CDN.
        "ech": plan::ech_of(entry, scope.transport).filter(|_| tls),
        // Game mode where users' UDP goes through (UDP maps or SOCKS5 on the Iran end) and no
        // hand-made gaming setup would be overwritten.
        "game": game_offered(config, scope).then(|| match crate::manager::pairing::game_of(config) {
            Some((port, copies)) => json!({"on": true, "port": port, "copies": copies,
                "iran_address": iran_address(config)}),
            None => json!({"on": false, "port": crate::manager::plan::game_port(tunnel_port(config, scope)),
                "copies": crate::manager::plan::GAME_COPIES, "iran_address": null}),
        }),
        "game_needs_iran_address": crate::manager::tune::game_asks_iran_ip(config),
        // FEC-UDP and KCP: port hopping (both servers the same) and MTU discovery.
        "hopping": crate::manager::plan::has_udp_options(config).then(|| {
            let port = tunnel_port(config, scope);
            match crate::manager::plan::hopping_of(config) {
                Some((first, last)) => json!({"on": true, "first": first, "last": last}),
                None => {
                    let (first, last) = crate::manager::plan::default_hopping(port).unwrap_or((40000, 40031));
                    json!({"on": false, "first": first, "last": last})
                }
            }
        }),
        "mtu_discovery": crate::manager::plan::mtu_discovery_of(config),
        // FEC-UDP and KCP: what the packets look like (both servers the same).
        "lookalike": crate::manager::plan::lookalike_of(config),
    })
}

/// The speed limits the users of this tunnel get (Iran end, with forwarded ports or SOCKS5):
/// the whole tunnel's, and each port's.
fn speed_limits(config: &Value) -> Value {
    let maps = config["listeners"][0]["maps"].as_array().cloned().unwrap_or_default();
    if config["mode"] != "server" || (maps.is_empty() && !config["socks5"].is_string()) {
        return Value::Null;
    }
    let (download, upload) = crate::manager::plan::speed_of(&config["speed_limit"]);
    let ports: Vec<Value> = maps
        .iter()
        .map(|map| {
            let (download, upload) = crate::manager::plan::speed_of(&map["speed_limit"]);
            json!({"bind": map["bind"], "type": map["type"], "download": download, "upload": upload})
        })
        .collect();
    json!({"download": download, "upload": upload, "ports": ports})
}

/// A speed from the screen: 0 (none) or 0.1 to 100000 Mbit/s.
fn speed_value(value: &Value, what: &str) -> Result<f64> {
    let mbps = if value.is_null() { 0.0 } else { value.as_f64().with_context(|| format!("{what} must be a number"))? };
    ensure!(mbps == 0.0 || (0.1..=100_000.0).contains(&mbps), "{what} must be 0 (no limit) or 0.1 to 100000 Mbit/s");
    Ok(mbps)
}

fn game_offered(config: &Value, scope: &Scope) -> bool {
    let custom = config["gaming"]["control_address"].is_string() && crate::manager::pairing::game_of(config).is_none();
    let udp = scope.mode == crate::config::Mode::Client
        || config["socks5"].is_string()
        || config["listeners"][0]["maps"].as_array().is_some_and(|maps| maps.iter().any(|m| m["type"] == "udp"));
    udp && !custom && !config["tun"].is_object() && !crate::manager::plan::is_raw(scope.transport)
}

fn tunnel_port(config: &Value, scope: &Scope) -> u16 {
    config[entry_key(scope)][0]["addr"].as_str().and_then(|a| a.rsplit_once(':'))
        .and_then(|(_, p)| p.parse().ok()).unwrap_or(7000)
}

/// The Iran address a foreign end's Game mode connects to, when it is set.
fn iran_address(config: &Value) -> Option<String> {
    (config["mode"] == "client").then_some(())?;
    let address = config["gaming"]["control_address"].as_str()?;
    Some(address.rsplit_once(':')?.0.trim_matches(['[', ']']).to_string())
}

/// Applies `{"parallax_mode", "pool", "speed", "tls_profile", "tls_fragment", "sni", "site",
/// "site_address", "hello"}` (each optional).
/// A choice this tunnel does not have is refused. Values of the old Parallax mode or of TLS
/// fragmentation that no longer apply are removed, as the terminal manager does when it saves.
fn apply_carrier(config: &mut Value, carrier: &Value) -> Result<()> {
    use crate::manager::speed::{self, SpeedMode};
    let before = Scope::of_config(config)?;
    let offered = carrier_of(config, &before);
    let key = entry_key(&before);
    let has = |name: &str| !offered[name].is_null();
    if let Some(mode) = carrier.get("parallax_mode").filter(|v| !v.is_null()) {
        ensure!(has("parallax_mode"), "Parallax mode applies to Parallax tunnels only");
        match mode.as_str() {
            Some("packet") => crate::settings::set_dotted(&mut config[key][0], "parallax.mode", json!("packet")),
            Some("stream") => {
                if before.parallax_packet {
                    // Stream mode has no packet timer: the speed mode's fields go first.
                    speed::apply_config(config, before.transport, SpeedMode::Default);
                }
                if let Some(parallax) = config[key][0]["parallax"].as_object_mut() {
                    parallax.remove("mode");
                    if parallax.is_empty()
                        && let Some(entry) = config[key][0].as_object_mut()
                    {
                        entry.remove("parallax");
                    }
                }
            }
            _ => bail!("Parallax mode must be stream or packet"),
        }
    }
    if let Some(word) = carrier.get("speed").filter(|v| !v.is_null()) {
        let now = Scope::of_config(config)?;
        ensure!(speed::applies(now.transport, now.parallax_packet), "this carrier has no speed mode");
        let mode = word.as_str().and_then(SpeedMode::from_label).context("unknown speed mode")?;
        speed::apply_config(config, now.transport, mode);
    }
    if let Some(pool) = carrier.get("pool").filter(|v| !v.is_null()) {
        ensure!(has("pool"), "only the side that connects has parallel connections");
        let pool = pool.as_u64().filter(|p| (1..=16).contains(p)).context("parallel connections must be 1 to 16")?;
        let transport = Scope::of_config(config)?.transport;
        crate::manager::plan::set_pool(&mut config[key][0], transport, pool);
    }
    if let Some(profile) = carrier.get("tls_profile").filter(|v| !v.is_null()) {
        ensure!(has("tls_profile"), "the TLS look applies to the connecting side of a TLS carrier only");
        let entry = &mut config[key][0];
        match profile.as_str() {
            Some("classic") => {
                if let Some(object) = entry.as_object_mut() {
                    object.remove("tls_profile");
                }
            }
            Some("chrome") => entry["tls_profile"] = json!("chrome"),
            _ => bail!("the TLS look must be classic or chrome"),
        }
    }
    // After the look: ECH brings the browser's look with it.
    if let Some(on) = carrier.get("ech").filter(|v| !v.is_null()) {
        ensure!(has("ech"), "ECH is for the connecting side of a TLS tunnel through a CDN");
        plan::set_ech(&mut config[key][0], on.as_bool().context("ech must be true or false")?);
    }
    if let Some(hopping) = carrier.get("hopping").filter(|v| !v.is_null()) {
        ensure!(has("hopping"), "port hopping is for FEC-UDP and KCP tunnels");
        let range = if hopping["on"].as_bool().unwrap_or(false) {
            let first = hopping["first"].as_u64().and_then(|p| u16::try_from(p).ok()).context("the first hopping port is missing")?;
            let last = hopping["last"].as_u64().and_then(|p| u16::try_from(p).ok()).context("the last hopping port is missing")?;
            ensure!(first >= 1024 && last >= first && last - first < 256, "hopping ports must be 1 to 256 ports from 1024 up");
            Some((first, last))
        } else {
            None
        };
        crate::manager::plan::set_hopping(config, range)?;
    }
    // After hopping: choosing a lookalike switches hopping off.
    if let Some(look) = carrier.get("lookalike").filter(|v| !v.is_null()) {
        ensure!(has("lookalike"), "lookalikes are for FEC-UDP and KCP tunnels");
        crate::manager::plan::set_lookalike(config, serde_json::from_value(look.clone()).context("a lookalike is none, srtp or dtls")?)?;
    }
    if let Some(on) = carrier.get("mtu_discovery").filter(|v| !v.is_null()) {
        ensure!(has("mtu_discovery"), "MTU discovery is for FEC-UDP and KCP tunnels");
        crate::manager::plan::set_mtu_discovery(config, on.as_bool().context("mtu_discovery must be true or false")?)?;
    }
    if let Some(site) = carrier.get("site").filter(|v| !v.is_null()) {
        ensure!(has("site"), "a website belongs to REALITY tunnels only");
        let site = site.as_str().context("site must be a website's name")?.trim().to_ascii_lowercase();
        crate::reality_carrier::Options { site: site.clone(), address: None }.site()?;
        // An address belongs to the website it was set for.
        config[key][0]["reality"] = json!({"site": site});
    }
    if let Some(site) = carrier.get("hello").filter(|v| !v.is_null()) {
        ensure!(has("hello"), "a shown site name belongs to RAW-TLS tunnels only");
        let site = site.as_str().context("hello must be a site name")?.trim().to_ascii_lowercase();
        plan::check_sni(&site)?;
        config[key][0]["raw"]["tls_hello"] = json!(site);
    }
    if let Some(address) = carrier.get("site_address").filter(|v| !v.is_null()) {
        ensure!(has("site_address"), "the website's address belongs to the listening end of a REALITY tunnel");
        match address.as_str().context("site_address must be an IP address, or empty for none")?.trim() {
            "" => { config[key][0]["reality"].as_object_mut().context("no website")?.remove("address"); }
            text => config[key][0]["reality"]["address"] = json!(text.parse::<std::net::IpAddr>().context("the website's address must be an IP address")?),
        }
    }
    if let Some(name) = carrier.get("sni").filter(|v| !v.is_null()) {
        ensure!(has("sni"), "the TLS name can be chosen on the connecting side of a TLS carrier with the key's own certificate");
        let name = name.as_str().context("sni must be a site name, or empty for none")?.trim().to_ascii_lowercase();
        let object = config[key][0].as_object_mut().context("no listener or path")?;
        if name.is_empty() {
            object.remove("server_name");
        } else {
            plan::check_sni(&name)?;
            object.insert("server_name".into(), json!(name));
        }
    }
    if let Some(on) = carrier.get("tls_fragment").filter(|v| !v.is_null()) {
        ensure!(has("tls_fragment"), "TLS fragmentation applies to the connecting side of a TLS carrier only");
        let entry = &mut config[key][0];
        if on.as_bool().context("tls_fragment must be true or false")? {
            entry["tls_fragment"] = json!({"enabled": true});
        } else if let Some(object) = entry.as_object_mut() {
            object.remove("tls_fragment");
        }
    }
    if let Some(game) = carrier.get("game").filter(|v| !v.is_null()) {
        ensure!(has("game"), "Game mode is not offered for this tunnel");
        if game["on"].as_bool().unwrap_or(false) {
            let port = game["port"].as_u64().and_then(|p| u16::try_from(p).ok()).filter(|p| *p > 0)
                .context("the Game mode port must be 1 to 65535")?;
            let copies = game["copies"].as_u64().filter(|c| (1..=4).contains(c)).context("Game mode copies must be 1 to 4")? as u8;
            let iran_host = game["iran_address"].as_str().map(str::trim).filter(|h| !h.is_empty()).map(str::to_string);
            crate::manager::tune::set_game_config(config, Some((port, copies, iran_host)))?;
            let now = Scope::of_config(config)?;
            if speed::applies(now.transport, now.parallax_packet)
                && speed::detect(config, now.transport) == Some(SpeedMode::Default)
            {
                speed::apply_config(config, now.transport, SpeedMode::Fast3);
            }
        } else {
            crate::manager::tune::set_game_config(config, None)?;
        }
    }
    let after = Scope::of_config(config)?;
    for setting in crate::manager::scope::stale(&before, &after, config) {
        apply_setting(config, &setting, None)?;
    }
    // A carrier object left empty by the removals is not written either.
    if let Some(entry) = config[key][0].as_object_mut() {
        entry.retain(|name, value| {
            !(matches!(name.as_str(), "parallax" | "fec" | "tls_fragment")
                && value.as_object().is_some_and(|o| o.is_empty()))
        });
    }
    Ok(())
}

/// The configuration with `changes` applied: `{"ports": {"text", "protocol"}, "quota": {"limit_gb",
/// "period_days"}, "settings": [{"name", "place", "value"}]}`; each part is optional, a setting
/// value of `null` goes back to its default. Every value is checked against its allowed range.
pub fn apply(config: &Value, changes: &Value) -> Result<Value> {
    let mut edited = config.clone();
    if let Some(ports) = changes.get("ports").filter(|p| !p.is_null()) {
        ensure!(has_ports(config), "this tunnel does not forward ports here");
        let text = ports["text"].as_str().context("ports.text is missing")?;
        let rules = parse_ports(text)?;
        ensure!(!rules.is_empty(), "give at least one port");
        let protocol = protocol_of(ports["protocol"].as_str().unwrap_or("tcp"))?;
        edited = with_ports(&edited, &rules, protocol);
    }
    if let Some(quota) = changes.get("quota").filter(|q| !q.is_null()) {
        let limit = quota["limit_gb"].as_u64().context("quota.limit_gb must be a whole number")?;
        let days = quota["period_days"].as_u64().unwrap_or(30);
        ensure!(limit <= 1_000_000, "the traffic limit must be 0 (none) to 1000000 GB");
        ensure!((1..=3650).contains(&days), "the period must be 1 to 3650 days");
        if limit == 0 {
            if let Some(object) = edited.as_object_mut() {
                object.remove("quota");
            }
        } else {
            edited["quota"] = json!({"limit_gb": limit, "period_days": days});
        }
    }
    if let Some(limits) = changes.get("speed_limit").filter(|l| !l.is_null()) {
        ensure!(!speed_limits(config).is_null(), "speed limits are set on the Iran server of a tunnel with forwarded ports or SOCKS5");
        let download = speed_value(&limits["download"], "the download limit")?;
        let upload = speed_value(&limits["upload"], "the upload limit")?;
        crate::manager::plan::set_speed(&mut edited, download, upload);
        for port in limits["ports"].as_array().into_iter().flatten() {
            let bind = port["bind"].as_str().context("a port limit without its port")?;
            let is_port = |m: &Value| m["bind"] == bind && m["type"] == port["type"];
            let found = edited["listeners"][0]["maps"].as_array_mut().and_then(|maps| maps.iter_mut().find(|m| is_port(m)));
            let Some(map) = found else {
                // A port this same save takes out (or moves to the other protocol) has no limit to set.
                ensure!(
                    config["listeners"][0]["maps"].as_array().is_some_and(|maps| maps.iter().any(is_port)),
                    "{bind} is not a forwarded port of this tunnel"
                );
                continue;
            };
            let download = speed_value(&port["download"], "a port's download limit")?;
            let upload = speed_value(&port["upload"], "a port's upload limit")?;
            crate::manager::plan::set_speed(map, download, upload);
        }
    }
    if let Some(version) = changes.get("proxy_protocol").filter(|p| !p.is_null()) {
        ensure!(has_ports(config), "this tunnel does not forward ports here");
        let version = version.as_u64().filter(|v| *v <= 2).context("PROXY protocol must be 0 (off), 1 or 2")?;
        for map in edited["listeners"][0]["maps"].as_array_mut().into_iter().flatten() {
            if map["type"] == "udp" {
                continue;
            }
            if version == 0 {
                if let Some(object) = map.as_object_mut() {
                    object.remove("proxy_protocol");
                }
            } else {
                map["proxy_protocol"] = json!(version);
            }
        }
    }
    if let Some(hours) = changes.get("restart_hours").filter(|h| !h.is_null()) {
        let hours = hours.as_u64().filter(|h| *h <= 8760).context("the restart interval must be 0 (never) to 8760 hours")?;
        let setting = settings_of(config)?
            .into_iter()
            .find(|s| s.name == "schedule.restart_every_hours")
            .context("this tunnel has no scheduled restart setting")?;
        apply_setting(&mut edited, &setting, (hours > 0).then_some(hours))?;
    }
    if let Some(list) = changes.get("settings").and_then(Value::as_array) {
        let known: Vec<Setting> = settings_of(config)?;
        for change in list {
            let name = change["name"].as_str().context("a setting without a name")?;
            let place = change["place"].as_str().unwrap_or("top");
            let setting = known
                .iter()
                .find(|s| s.name == name && place_word(s.place) == place)
                .with_context(|| format!("{name} is not a setting of this tunnel"))?;
            let value = match &change["value"] {
                Value::Null => None,
                value => {
                    let value = value.as_u64().with_context(|| format!("{name} must be a whole number"))?;
                    ensure!(
                        (setting.min..=setting.max).contains(&value),
                        "{name} must be {} to {}",
                        setting.min,
                        setting.max
                    );
                    Some(value)
                }
            };
            apply_setting(&mut edited, setting, value)?;
        }
    }
    if let Some(carrier) = changes.get("carrier").filter(|c| !c.is_null()) {
        apply_carrier(&mut edited, carrier)?;
    }
    // The port between the servers, one entry per carrier (`null` keeps it). The dashboard sends
    // the same ports to the other end of the tunnel.
    if let Some(list) = changes.get("tunnel_ports").filter(|p| !p.is_null()) {
        let list = list.as_array().context("tunnel_ports must be a list")?;
        let ports = list
            .iter()
            .map(|p| match p {
                Value::Null => Ok(None),
                p => p.as_u64().and_then(|p| u16::try_from(p).ok()).filter(|p| *p > 0).map(Some)
                    .context("a tunnel port must be 1 to 65535"),
            })
            .collect::<Result<Vec<_>>>()?;
        edited = with_tunnel_ports(&edited, &ports)?;
    }
    plan::check(&edited).context("the changed settings are not valid")?;
    Ok(edited)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iran() -> Value {
        json!({
            "mode": "server", "tunnel_key": crate::tunnel_key::TunnelKey::generate().unwrap().display(),
            "listeners": [{"addr": "0.0.0.0:7000", "transport": "tcp",
                "maps": [{"type": "tcp", "bind": "0.0.0.0:443", "target": "127.0.0.1:443"},
                         {"type": "udp", "bind": "0.0.0.0:9392", "target": "127.0.0.1:9392"}]}]
        })
    }

    #[test]
    fn the_edit_screen_lists_ports_limit_and_settings() {
        let screen = editable(&iran()).unwrap();
        assert_eq!(screen["ports"]["text"], "443, 9392");
        assert_eq!(screen["ports"]["protocol"], "both");
        assert_eq!(screen["quota"]["limit_gb"], 0);
        let names: Vec<&str> = screen["settings"].as_array().unwrap().iter().map(|s| s["name"].as_str().unwrap()).collect();
        assert!(names.contains(&"stream_window"), "{names:?}");
        assert!(!names.iter().any(|n| n.starts_with("quota.")), "{names:?}");
        // A foreign end has no ports to edit.
        let foreign = json!({"mode": "client", "tunnel_key": iran()["tunnel_key"], "allowed_targets": ["127.0.0.1:443"],
            "paths": [{"addr": "203.0.113.10:7000", "transport": "tcp"}]});
        assert!(editable(&foreign).unwrap()["ports"].is_null());
    }

    #[test]
    fn speed_limits_hopping_and_mtu_discovery_are_edited_from_the_dashboard() {
        let iran = iran();
        let screen = editable(&iran).unwrap();
        assert_eq!(screen["speed_limit"]["download"], 0.0);
        assert_eq!(screen["speed_limit"]["ports"].as_array().unwrap().len(), 2);
        assert!(screen["carrier"]["hopping"].is_null(), "TCP has no port hopping");
        let capped = apply(&iran, &json!({"speed_limit": {"download": 100, "upload": 0,
            "ports": [{"bind": "0.0.0.0:443", "type": "tcp", "download": 20, "upload": 5}]}})).unwrap();
        assert_eq!(capped["speed_limit"]["download_mbps"], 100.0);
        assert!(capped["speed_limit"].get("upload_mbps").is_none());
        assert_eq!(capped["listeners"][0]["maps"][0]["speed_limit"]["download_mbps"], 20.0);
        assert!(capped["listeners"][0]["maps"][1].get("speed_limit").is_none());
        assert_eq!(editable(&capped).unwrap()["speed_limit"]["ports"][0]["upload"], 5.0);
        let cleared = apply(&capped, &json!({"speed_limit": {"download": 0, "upload": 0,
            "ports": [{"bind": "0.0.0.0:443", "type": "tcp", "download": 0, "upload": 0}]}})).unwrap();
        assert!(cleared.get("speed_limit").is_none() && cleared["listeners"][0]["maps"][0].get("speed_limit").is_none());
        // One save takes a port out and changes the tunnel's limit: the form still lists that port.
        let ports = editable(&iran).unwrap()["speed_limit"]["ports"].clone();
        let kept = crate::manager::manage::current_ports(&iran).0[0].clone();
        let both = apply(&iran, &json!({"ports": {"text": crate::manager::plan::format_ports(&[kept]), "protocol": "tcp"},
            "speed_limit": {"download": 50, "upload": 0, "ports": ports}})).unwrap();
        assert_eq!(both["speed_limit"]["download_mbps"], 50.0);
        assert!(apply(&iran, &json!({"speed_limit": {"download": 0.01}})).is_err());
        assert!(apply(&iran, &json!({"speed_limit": {"ports": [{"bind": "0.0.0.0:1", "type": "tcp", "download": 5}]}})).is_err());
        // A foreign end has nothing to cap.
        let foreign = json!({"mode": "client", "tunnel_key": iran["tunnel_key"], "allowed_targets": ["127.0.0.1:443"],
            "paths": [{"addr": "203.0.113.10:7000", "transport": "kcp"}]});
        assert!(editable(&foreign).unwrap()["speed_limit"].is_null());
        assert!(apply(&foreign, &json!({"speed_limit": {"download": 5}})).is_err());
        // KCP: hopping and MTU discovery.
        let carrier = &editable(&foreign).unwrap()["carrier"];
        assert_eq!(carrier["hopping"]["on"], false);
        assert_eq!(carrier["hopping"]["first"], 7001);
        assert_eq!(carrier["mtu_discovery"], false);
        let hopping = apply(&foreign, &json!({"carrier": {"hopping": {"on": true, "first": 42000, "last": 42031}, "mtu_discovery": true}})).unwrap();
        assert_eq!(hopping["paths"][0]["kcp"]["hopping"]["first_port"], 42000);
        assert_eq!(hopping["paths"][0]["kcp"]["mtu_discovery"], true);
        let carrier = &editable(&hopping).unwrap()["carrier"];
        assert_eq!((carrier["hopping"]["on"].clone(), carrier["hopping"]["last"].clone()), (json!(true), json!(42031)));
        let off = apply(&hopping, &json!({"carrier": {"hopping": {"on": false}, "mtu_discovery": false}})).unwrap();
        assert!(off["paths"][0].get("kcp").is_none(), "nothing left to write");
        assert!(apply(&foreign, &json!({"carrier": {"hopping": {"on": true, "first": 500, "last": 600}}})).is_err());
        assert!(apply(&iran, &json!({"carrier": {"mtu_discovery": true}})).is_err(), "TCP has none");
    }

    #[test]
    fn carrier_choices_follow_the_tunnel_and_mode_switches_clean_up() {
        let key = iran()["tunnel_key"].clone();
        // The foreign end of a reverse Parallax tunnel dials: mode, pool and (packet) speed.
        let foreign = json!({"mode": "client", "tunnel_key": key, "allowed_targets": ["127.0.0.1:*"],
            "paths": [{"addr": "203.0.113.10:7003", "transport": "parallax", "connection_pool": 4,
                       "parallax": {"buffer_bytes": 131072}}]});
        let carrier = &editable(&foreign).unwrap()["carrier"];
        assert_eq!(carrier["parallax_mode"], "stream");
        assert_eq!(carrier["pool"], 4);
        assert!(carrier["speed"].is_null(), "stream mode has no speed mode");
        assert!(carrier["tls_profile"].is_null());
        // To packet mode with a speed mode: the stream-only value goes, the FEC timer is written.
        let packet = apply(&foreign, &json!({"carrier": {"parallax_mode": "packet", "speed": "fast2"}})).unwrap();
        let path = &packet["paths"][0];
        assert_eq!(path["parallax"]["mode"], "packet");
        assert!(path["parallax"].get("buffer_bytes").is_none(), "{path}");
        assert_eq!(path["fec"]["interval_ms"], 20);
        let screen = editable(&packet).unwrap();
        assert_eq!(screen["carrier"]["speed"], "fast2");
        let names: Vec<&str> = screen["settings"].as_array().unwrap().iter().map(|s| s["name"].as_str().unwrap()).collect();
        assert!(names.contains(&"parallax.lanes") && names.contains(&"fec.sndwnd"), "{names:?}");
        assert!(!names.contains(&"parallax.buffer_bytes"), "{names:?}");
        // And back: the packet timer and packet-only values go again.
        let mut tuned = packet.clone();
        tuned["paths"][0]["parallax"]["lanes"] = json!(4);
        let stream = apply(&tuned, &json!({"carrier": {"parallax_mode": "stream"}})).unwrap();
        assert!(stream["paths"][0].get("fec").is_none(), "{}", stream["paths"][0]);
        assert!(stream["paths"][0].get("parallax").is_none(), "{}", stream["paths"][0]);
        // Pool 1 is no longer the default: it is written. The automatic size is not.
        let one = apply(&foreign, &json!({"carrier": {"pool": 1}})).unwrap();
        assert_eq!(one["paths"][0]["connection_pool"], 1);
        let auto = crate::config::Transport::Parallax.auto_pool() as u64;
        let automatic = apply(&one, &json!({"carrier": {"pool": auto}})).unwrap();
        assert!(automatic["paths"][0].get("connection_pool").is_none());
        // TLS look and fragmentation: only on the dialing side of a TLS carrier.
        let wss = json!({"mode": "client", "tunnel_key": iran()["tunnel_key"], "allowed_targets": ["127.0.0.1:*"],
            "paths": [{"addr": "203.0.113.10:443", "transport": "wss", "tls_auto": true}]});
        let mut own = wss.clone();
        own["paths"][0].as_object_mut().unwrap().remove("server_name");
        own["paths"][0]["tls_auto"] = json!(true);
        assert_eq!(editable(&own).unwrap()["carrier"]["sni"], "");
        let named = apply(&own, &json!({"carrier": {"sni": "www.example.com"}})).unwrap();
        assert_eq!(named["paths"][0]["server_name"], "www.example.com");
        assert_eq!(editable(&named).unwrap()["carrier"]["sni"], "www.example.com");
        assert_eq!(apply(&named, &json!({"carrier": {"sni": ""}})).unwrap(), own, "and back to none");
        assert!(apply(&own, &json!({"carrier": {"sni": "not a name"}})).is_err());
        let reality = json!({"mode": "client", "tunnel_key": own["tunnel_key"], "allowed_targets": ["127.0.0.1:443"],
            "paths": [{"addr": "203.0.113.10:443", "transport": "reality", "reality": {"site": "www.example.com"}}]});
        assert_eq!(editable(&reality).unwrap()["carrier"]["site"], "www.example.com");
        assert!(editable(&reality).unwrap()["carrier"]["sni"].is_null());
        assert!(editable(&reality).unwrap()["carrier"]["site_address"].is_null(), "the dialing end");
        let mut listening = reality.clone();
        listening["server_dials"] = json!(true);
        listening["paths"][0]["addr"] = json!("0.0.0.0:443");
        assert_eq!(editable(&listening).unwrap()["carrier"]["site_address"], "");
        let given = apply(&listening, &json!({"carrier": {"site_address": "198.51.100.80"}})).unwrap();
        assert_eq!(given["paths"][0]["reality"], json!({"site": "www.example.com", "address": "198.51.100.80"}));
        assert_eq!(apply(&given, &json!({"carrier": {"site_address": ""}})).unwrap(), listening);
        assert_eq!(apply(&given, &json!({"carrier": {"site": "www.example.org"}})).unwrap()["paths"][0]["reality"], json!({"site": "www.example.org"}), "another website has another address");
        assert!(apply(&listening, &json!({"carrier": {"site_address": "nowhere"}})).is_err());
        let moved = apply(&reality, &json!({"carrier": {"site": "www.example.org"}})).unwrap();
        assert_eq!(moved["paths"][0]["reality"]["site"], "www.example.org");
        assert!(apply(&reality, &json!({"carrier": {"site": "nothing"}})).is_err() && apply(&own, &json!({"carrier": {"site": "www.example.org"}})).is_err());
        let mut hosted = own.clone();
        hosted["paths"][0]["transport"] = json!("xhttps");
        assert_eq!(editable(&hosted).unwrap()["carrier"]["sni"], "");
        hosted["paths"][0]["xhttp"] = json!({"host": "cdn.example.com"});
        assert!(editable(&hosted).unwrap()["carrier"]["sni"].is_null(), "the XHTTP host is the name sent");
        assert!(apply(&iran(), &json!({"carrier": {"sni": "www.example.com"}})).is_err());
        let on = apply(&wss, &json!({"carrier": {"tls_fragment": true}})).unwrap();
        assert_eq!(on["paths"][0]["tls_fragment"]["enabled"], true);
        let mut set = on.clone();
        set["paths"][0]["tls_fragment"]["min_bytes"] = json!(20);
        let off = apply(&set, &json!({"carrier": {"tls_fragment": false}})).unwrap();
        assert!(off["paths"][0].get("tls_fragment").is_none());
        // Choices the tunnel does not have are refused.
        for (config, carrier) in [
            (iran(), json!({"parallax_mode": "packet"})),
            (iran(), json!({"pool": 2})),
            (iran(), json!({"tls_fragment": true})),
            (iran(), json!({"speed": "fast"})),
            (foreign.clone(), json!({"speed": "fast"})),
            (foreign.clone(), json!({"pool": 17})),
            (foreign.clone(), json!({"parallax_mode": "turbo"})),
            (wss.clone(), json!({"tls_profile": "firefox"})),
        ] {
            assert!(apply(&config, &json!({"carrier": carrier})).is_err(), "{carrier}");
        }
    }

    #[test]
    fn game_mode_can_be_switched_from_edit() {
        let screen = editable(&iran()).unwrap();
        assert_eq!(screen["carrier"]["game"]["on"], false, "a UDP map offers Game mode");
        assert_eq!(screen["carrier"]["game"]["port"], 7001);
        let on = apply(&iran(), &json!({"carrier": {"game": {"on": true, "port": 45001, "copies": 3}}})).unwrap();
        assert_eq!(on["gaming"], json!({"control_address": "0.0.0.0:45001", "udp_bind": "0.0.0.0:45001", "copies": 3}));
        assert_eq!(editable(&on).unwrap()["carrier"]["game"]["on"], true);
        let off = apply(&on, &json!({"carrier": {"game": {"on": false}}})).unwrap();
        assert!(off.get("gaming").is_none());
        // A foreign end of a reverse tunnel connects to the Iran address it already dials.
        let foreign = json!({"mode": "client", "tunnel_key": iran()["tunnel_key"], "allowed_targets": ["127.0.0.1:*"],
            "paths": [{"addr": "203.0.113.10:7000", "transport": "fec-udp"}]});
        let on = apply(&foreign, &json!({"carrier": {"game": {"on": true, "port": 7001, "copies": 2}}})).unwrap();
        assert_eq!(on["gaming"]["control_address"], "203.0.113.10:7001");
        assert_eq!(on["paths"][0]["fec"]["interval_ms"], 10, "fast3 comes with it");
        // TCP-only forwarding: nothing to speed up.
        let mut tcp = iran();
        tcp["listeners"][0]["maps"] = json!([{"type": "tcp", "bind": "0.0.0.0:443", "target": "127.0.0.1:443"}]);
        assert!(editable(&tcp).unwrap()["carrier"]["game"].is_null());
        assert!(apply(&tcp, &json!({"carrier": {"game": {"on": true, "port": 7001, "copies": 3}}})).is_err());
        for bad in [json!({"on": true, "port": 0, "copies": 3}), json!({"on": true, "port": 7001, "copies": 9})] {
            assert!(apply(&iran(), &json!({"carrier": {"game": bad}})).is_err());
        }
    }

    #[test]
    fn the_tunnel_port_changes_on_every_kind_of_end() {
        let key = iran()["tunnel_key"].clone();
        // Iran end, listening: only the port of the address changes; the maps stay.
        let screen = editable(&iran()).unwrap();
        assert_eq!(screen["tunnel_ports"], json!([{"transport": "tcp", "port": 7000, "fixed": false}]));
        let moved = apply(&iran(), &json!({"tunnel_ports": [7100]})).unwrap();
        assert_eq!(moved["listeners"][0]["addr"], "0.0.0.0:7100");
        assert_eq!(moved["listeners"][0]["maps"], iran()["listeners"][0]["maps"]);
        // Foreign end, dialing an IPv6 address: the host is kept.
        let foreign = json!({"mode": "client", "tunnel_key": key, "allowed_targets": ["127.0.0.1:*"],
            "paths": [{"addr": "[2001:db8::1]:7000", "transport": "tcp"}]});
        assert_eq!(apply(&foreign, &json!({"tunnel_ports": [7100]})).unwrap()["paths"][0]["addr"], "[2001:db8::1]:7100");
        // A raw carrier's l4_port follows.
        let raw = json!({"mode": "client", "tunnel_key": key, "allowed_targets": ["127.0.0.1:*"],
            "paths": [{"addr": "192.0.2.7:4443", "transport": "fec-raw",
                       "raw": {"profile": "udp", "peer_ip": "192.0.2.7", "l4_port": 4443}}]});
        let raw_moved = apply(&raw, &json!({"tunnel_ports": [5443]})).unwrap();
        assert_eq!(raw_moved["paths"][0]["addr"], "192.0.2.7:5443");
        assert_eq!(raw_moved["paths"][0]["raw"]["l4_port"], 5443);
        // Failover: one port per carrier, null keeps one; two carriers cannot share a port.
        let mut failover = iran();
        failover["listeners"].as_array_mut().unwrap().push(json!({"addr": "0.0.0.0:7001", "transport": "kcp"}));
        failover["failover"] = json!({"enabled": true});
        let second = apply(&failover, &json!({"tunnel_ports": [null, 7200]})).unwrap();
        assert_eq!(second["listeners"][0]["addr"], "0.0.0.0:7000");
        assert_eq!(second["listeners"][1]["addr"], "0.0.0.0:7200");
        assert!(apply(&failover, &json!({"tunnel_ports": [7001, null]})).is_err(), "shared with the second carrier");
        assert!(apply(&failover, &json!({"tunnel_ports": [7100]})).is_err(), "one port per carrier");
        // A port the tunnel already uses for users, and bad values, are refused.
        for bad in [json!([443]), json!([9392]), json!([0]), json!([70000]), json!(["7100"]), json!(7100)] {
            assert!(apply(&iran(), &json!({"tunnel_ports": bad})).is_err(), "{bad}");
        }
        let mut game = iran();
        game["gaming"] = json!({"control_address": "0.0.0.0:7001", "udp_bind": "0.0.0.0:7001", "copies": 3});
        assert!(apply(&game, &json!({"tunnel_ports": [7001]})).is_err(), "the Game mode port");
        // The same port again is no change.
        let same = iran();
        assert_eq!(apply(&same, &json!({"tunnel_ports": [7000]})).unwrap(), same);
        // Through a CDN the dialing end's port is the CDN's: shown as fixed, not changed.
        let cdn = json!({"mode": "client", "tunnel_key": key, "allowed_targets": ["127.0.0.1:*"],
            "paths": [{"addr": "cdn.example.com:443", "transport": "xhttps", "server_name": "cdn.example.com", "xhttp": {"mode": "stream-up", "host": "cdn.example.com"}}]});
        assert_eq!(editable(&cdn).unwrap()["tunnel_ports"][0]["fixed"], true);
        assert!(apply(&cdn, &json!({"tunnel_ports": [8443]})).is_err());
        assert_eq!(apply(&cdn, &json!({"tunnel_ports": [null]})).unwrap(), cdn);
        // On any other port the CDN comes to the server on that same port: both ends change together.
        let mut passed = cdn.clone();
        passed["paths"][0]["addr"] = json!("cdn.example.com:8443");
        assert_eq!(editable(&passed).unwrap()["tunnel_ports"][0]["fixed"], false);
        assert_eq!(apply(&passed, &json!({"tunnel_ports": [2053]})).unwrap()["paths"][0]["addr"], "cdn.example.com:2053");
        assert!(apply(&passed, &json!({"tunnel_ports": [9001]})).unwrap_err().to_string().contains("does not pass port 9001"));
        // gRPC has no XHTTP host: the certificate's name says that a CDN is in front.
        let mut grpc = json!({"mode": "client", "tunnel_key": key, "allowed_targets": ["127.0.0.1:*"],
            "paths": [{"addr": "cdn.example.com:443", "transport": "grpc", "server_name": "cdn.example.com"}]});
        assert_eq!(editable(&grpc).unwrap()["tunnel_ports"][0]["fixed"], true);
        assert!(apply(&grpc, &json!({"tunnel_ports": [9001]})).is_err());
        grpc["paths"][0]["tls_auto"] = json!(true);
        assert_eq!(editable(&grpc).unwrap()["tunnel_ports"][0]["fixed"], false, "no CDN: the tunnel's own certificate");
    }

    #[test]
    fn changes_are_applied_checked_and_limited() {
        let config = iran();
        let edited = apply(&config, &json!({
            "ports": {"text": "443, 8443", "protocol": "tcp"},
            "quota": {"limit_gb": 500, "period_days": 30},
            "settings": [{"name": "stream_window", "place": "top", "value": 256}]
        }))
        .unwrap();
        let screen = editable(&edited).unwrap();
        assert_eq!(screen["ports"]["text"], "443, 8443");
        assert_eq!(screen["quota"]["limit_gb"], 500);
        assert_eq!(edited["stream_window"], 256);
        // PROXY protocol on the TCP maps only, and a scheduled restart.
        let more = apply(&edited, &json!({"proxy_protocol": 2, "restart_hours": 24})).unwrap();
        let maps = more["listeners"][0]["maps"].as_array().unwrap();
        assert!(maps.iter().all(|m| (m["type"] == "tcp") == (m["proxy_protocol"] == 2)), "{maps:?}");
        assert_eq!(more["schedule"]["restart_every_hours"], 24);
        let screen = editable(&more).unwrap();
        assert_eq!(screen["ports"]["proxy_protocol"], 2);
        assert_eq!(screen["restart_hours"], 24);
        let off = apply(&more, &json!({"proxy_protocol": 0, "restart_hours": 0})).unwrap();
        assert!(off["listeners"][0]["maps"].as_array().unwrap().iter().all(|m| m.get("proxy_protocol").is_none()));
        assert_eq!(editable(&off).unwrap()["restart_hours"], 0);
        assert!(apply(&more, &json!({"proxy_protocol": 3})).is_err());
        assert!(apply(&more, &json!({"restart_hours": 9000})).is_err());
        // Back to the default, and no limit.
        let back = apply(&edited, &json!({"quota": {"limit_gb": 0}, "settings": [{"name": "stream_window", "place": "top", "value": null}]})).unwrap();
        assert!(back.get("quota").is_none());
        assert!(back.get("stream_window").is_none());
        for bad in [
            json!({"settings": [{"name": "stream_window", "place": "top", "value": 999_999}]}),
            json!({"settings": [{"name": "rm -rf", "place": "top", "value": 1}]}),
            json!({"quota": {"limit_gb": 5, "period_days": 0}}),
            json!({"ports": {"text": "", "protocol": "tcp"}}),
            json!({"ports": {"text": "443", "protocol": "sctp"}}),
        ] {
            assert!(apply(&config, &bad).is_err(), "{bad}");
        }
    }
}
