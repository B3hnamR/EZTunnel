//! Encrypted Client Hello: the site name of a TLS connection goes out encrypted, and a watcher sees
//! only the public name of the CDN (or other front) that serves the site. Set with `ech` on the
//! dialing side of a TLS carrier whose certificate is a real one, as through a CDN.
//!
//! The site publishes the key for it in its DNS record of type HTTPS. `"auto"` looks it up over an
//! encrypted connection to a public resolver: an ordinary DNS question would show the name that is
//! to be hidden. The site's address is looked up the same way. When the site has changed its key, it
//! answers with the new one, which is checked against the public name's certificate and used from
//! the next connection on.
use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const AUTO: &str = "auto";

/// Public resolvers that answer DNS over HTTPS: (address, name). Asked at the same time.
const RESOLVERS: [(&str, &str); 4] = [
    ("1.1.1.1:443", "cloudflare-dns.com"),
    ("8.8.8.8:443", "dns.google"),
    ("[2606:4700:4700::1111]:443", "cloudflare-dns.com"),
    ("[2001:4860:4860::8888]:443", "dns.google"),
];

/// The resolvers this server can ask: the ones of the IP version it connects from, when that is set.
fn resolvers(local: Option<&str>) -> impl Iterator<Item = (&'static str, &'static str)> {
    let six = local.map(|ip| ip.contains(':'));
    RESOLVERS.into_iter().filter(move |(address, _)| six.is_none_or(|six| address.starts_with('[') == six))
}
const ANSWER_WITHIN: Duration = Duration::from_secs(5);
const KEEP_KEY: Duration = Duration::from_secs(3600);
const KEEP_ADDRESS: Duration = Duration::from_secs(300);
const MOST_KEPT: usize = 256;
const A: u16 = 1;
const AAAA: u16 = 28;
const HTTPS: u16 = 65;

static KEYS: LazyLock<Mutex<HashMap<String, (Vec<u8>, Instant)>>> = LazyLock::new(Mutex::default);
static ADDRESSES: LazyLock<Mutex<HashMap<String, (Vec<IpAddr>, Instant)>>> = LazyLock::new(Mutex::default);

/// The key list in an `ech` setting; `None` for `"auto"`.
pub fn parse(setting: &str) -> Result<Option<Vec<u8>>> {
    if setting == AUTO {
        return Ok(None);
    }
    let list = base64::engine::general_purpose::STANDARD
        .decode(setting.trim())
        .context("ech must be \"auto\" or the site's ECH key list in base64")?;
    ensure!(is_list(&list), "ech is not an ECH key list");
    Ok(Some(list))
}

/// A list's own length comes first, and it holds at least one configuration.
fn is_list(list: &[u8]) -> bool {
    list.len() > 6 && list.len() <= 4096 && usize::from(u16::from_be_bytes([list[0], list[1]])) == list.len() - 2
}

fn kept<T: Clone>(store: &Mutex<HashMap<String, (T, Instant)>>, name: &str, fresh: Option<Duration>) -> Option<T> {
    let store = store.lock().unwrap_or_else(|e| e.into_inner());
    store.get(name).filter(|(_, when)| fresh.is_none_or(|limit| when.elapsed() < limit)).map(|(value, _)| value.clone())
}
fn keep<T>(store: &Mutex<HashMap<String, (T, Instant)>>, name: &str, value: T) {
    let mut store = store.lock().unwrap_or_else(|e| e.into_inner());
    if store.len() >= MOST_KEPT {
        store.clear();
    }
    store.insert(name.to_string(), (value, Instant::now()));
}

/// Uses `list`, which the site itself sent, from now on.
pub fn remember(name: &str, list: Vec<u8>) {
    keep(&KEYS, name, list);
}
/// Forgets the key of `name`, which the site did not take.
pub fn forget(name: &str) {
    KEYS.lock().unwrap_or_else(|e| e.into_inner()).remove(name);
}

/// The key list to use for `name` now.
pub async fn key_list(name: &str, setting: &str, local: Option<&str>) -> Result<Vec<u8>> {
    let fixed = parse(setting)?;
    if let Some(list) = kept(&KEYS, name, fixed.is_none().then_some(KEEP_KEY)) {
        return Ok(list);
    }
    if let Some(list) = fixed {
        return Ok(list);
    }
    let records = match ask(name, HTTPS, local).await {
        Ok(records) => records,
        // The resolvers are not reachable now: the last key most likely still works, and the site
        // sends its new one when it does not.
        Err(error) => return kept(&KEYS, name, None).map_or_else(|| Err(error).with_context(|| format!("look up the ECH key of {name}")), Ok),
    };
    let list = records
        .iter()
        .find_map(|record| key_in(record))
        .with_context(|| format!("{name} publishes no ECH key; switch ECH on at its CDN, or turn it off for this tunnel"))?;
    keep(&KEYS, name, list.clone());
    Ok(list)
}

/// The addresses to connect to for `address` ("host:port"), without asking for the name in the open.
pub async fn addresses(address: &str, local: Option<&str>) -> Result<Vec<String>> {
    let (host, port) = address.rsplit_once(':').context("address without port")?;
    if host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok() {
        return Ok(vec![address.to_string()]);
    }
    let found = match kept(&ADDRESSES, host, Some(KEEP_ADDRESS)) {
        Some(found) => found,
        None => {
            let six = local.is_some_and(|ip| ip.contains(':'));
            let mut found = Vec::new();
            let mut failed = None;
            for kind in if six { [AAAA, A] } else { [A, AAAA] } {
                if found.is_empty() {
                    match ask(host, kind, local).await {
                        Ok(records) => found = records.iter().filter_map(|record| ip_in(record)).collect(),
                        Err(error) => { failed = Some(error); break; }
                    }
                }
            }
            if found.is_empty() {
                // As with the key: the last addresses serve while the resolvers cannot be reached.
                match (failed, kept(&ADDRESSES, host, None)) {
                    (Some(_), Some(last)) => last,
                    (Some(error), None) => return Err(error).with_context(|| format!("look up the address of {host}")),
                    (None, _) => bail!("{host} has no address"),
                }
            } else {
                keep(&ADDRESSES, host, found.clone());
                found
            }
        }
    };
    Ok(found.into_iter().take(3).map(|ip| std::net::SocketAddr::new(ip, port.parse().unwrap_or(443)).to_string()).collect())
}

/// The records of `kind` for `name`, from the first resolver that answers.
async fn ask(name: &str, kind: u16, local: Option<&str>) -> Result<Vec<Vec<u8>>> {
    let question = question(name, kind)?;
    let asked = resolvers(local).map(|(address, host)| {
        let question = &question;
        Box::pin(async move {
            let body = tokio::time::timeout(ANSWER_WITHIN, post(address, host, question, local))
                .await
                .ok()
                .with_context(|| format!("{host} did not answer"))??;
            records(&body, kind).with_context(|| host.to_string())
        })
    });
    futures_util::future::select_ok(asked).await.map(|(records, _)| records)
}

async fn post(address: &str, host: &str, question: &[u8], local: Option<&str>) -> Result<Vec<u8>> {
    let tcp = crate::carrier::dial_tcp(address, local).await?;
    let mut tls = crate::carrier::web_connect(host, tcp).await?;
    let head = format!(
        "POST /dns-query HTTP/1.1\r\nHost: {host}\r\nAccept: application/dns-message\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        question.len()
    );
    tls.write_all(&[head.as_bytes(), question].concat()).await?;
    let mut answer = Vec::new();
    let mut part = [0; 4096];
    loop {
        // Some servers close without the TLS goodbye; what came before counts.
        let size = tls.read(&mut part).await.unwrap_or(0);
        answer.extend_from_slice(&part[..size]);
        if let Some(body) = body_of(&answer)? {
            return Ok(body);
        }
        ensure!(size > 0 && answer.len() < 64 * 1024, "{host} closed the connection before its answer was complete");
    }
}

/// The body of an HTTP answer once all of it is there.
fn body_of(answer: &[u8]) -> Result<Option<Vec<u8>>> {
    let Some(end) = answer.windows(4).position(|w| w == b"\r\n\r\n") else { return Ok(None) };
    let head = String::from_utf8_lossy(&answer[..end]).to_ascii_lowercase();
    let status = head.split_whitespace().nth(1).unwrap_or("");
    ensure!(status == "200", "the resolver answered {status}");
    let header = |name: &str| head.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(':').map(str::trim));
    let mut rest = &answer[end + 4..];
    if let Some(length) = header("content-length") {
        let length: usize = length.parse().context("bad Content-Length")?;
        return Ok(rest.get(..length).map(<[u8]>::to_vec));
    }
    ensure!(header("transfer-encoding") == Some("chunked"), "an answer without a length");
    let mut body = Vec::new();
    loop {
        let Some(line) = rest.windows(2).position(|w| w == b"\r\n") else { return Ok(None) };
        let size = std::str::from_utf8(&rest[..line])?.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size, 16).context("bad chunk")?;
        ensure!(size <= 64 * 1024, "an answer that is too long");
        if size == 0 {
            return Ok(Some(body));
        }
        let Some(chunk) = rest.get(line + 2..line + 2 + size) else { return Ok(None) };
        body.extend_from_slice(chunk);
        rest = rest.get(line + 4 + size..).unwrap_or(&[]);
    }
}

fn question(name: &str, kind: u16) -> Result<Vec<u8>> {
    // Id 0, as DNS over HTTPS advises; recursion wanted; one question.
    let mut message = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.trim_end_matches('.').split('.') {
        ensure!((1..=63).contains(&label.len()) && label.is_ascii(), "{name} is not a site name");
        message.push(label.len() as u8);
        message.extend_from_slice(label.as_bytes());
    }
    message.push(0);
    message.extend_from_slice(&kind.to_be_bytes());
    message.extend_from_slice(&[0, 1]);
    Ok(message)
}

fn number(message: &[u8], at: usize) -> Result<u16> {
    let bytes = message.get(at..at + 2).context("a DNS answer that is cut short")?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

/// Where the name at `at` ends.
fn after_name(message: &[u8], mut at: usize) -> Result<usize> {
    loop {
        match *message.get(at).context("a DNS answer that is cut short")? {
            0 => return Ok(at + 1),
            length if length & 0xc0 == 0xc0 => return Ok(at + 2),
            length => at += 1 + usize::from(length),
        }
    }
}

/// The data of every answer record of `kind`.
fn records(message: &[u8], kind: u16) -> Result<Vec<Vec<u8>>> {
    match number(message, 2)? & 0xf {
        0 => {}
        3 => bail!("there is no such name"),
        code => bail!("the resolver failed with code {code}"),
    }
    let mut at = 12;
    for _ in 0..number(message, 4)? {
        at = after_name(message, at)? + 4;
    }
    let mut found = Vec::new();
    for _ in 0..number(message, 6)? {
        at = after_name(message, at)?;
        let (this, length) = (number(message, at)?, usize::from(number(message, at + 8)?));
        let data = message.get(at + 10..at + 10 + length).context("a DNS answer that is cut short")?;
        if this == kind {
            found.push(data.to_vec());
        }
        at += 10 + length;
    }
    Ok(found)
}

fn ip_in(record: &[u8]) -> Option<IpAddr> {
    <[u8; 4]>::try_from(record)
        .map(|ip| IpAddr::V4(Ipv4Addr::from(ip)))
        .or_else(|_| <[u8; 16]>::try_from(record).map(|ip| IpAddr::V6(Ipv6Addr::from(ip))))
        .ok()
}

/// The ECH key list of one HTTPS record: priority, target name, then parameters (5 is `ech`).
fn key_in(record: &[u8]) -> Option<Vec<u8>> {
    let mut at = after_name(record, 2).ok()?;
    while at < record.len() {
        let (key, length) = (number(record, at).ok()?, usize::from(number(record, at + 2).ok()?));
        let value = record.get(at + 4..at + 4 + length)?;
        if key == 5 {
            return is_list(value).then(|| value.to_vec());
        }
        at += 4 + length;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: [u8; 9] = [0, 7, 0xfe, 0x0d, 0, 3, 1, 2, 3];

    /// An answer with a CNAME before the HTTPS record, whose names are compressed.
    fn answer() -> Vec<u8> {
        let mut message = question("shop.example.com", HTTPS).unwrap();
        message[2] = 0x81;
        message[7] = 2;
        let mut record = |kind: u16, data: &[u8]| {
            message.extend_from_slice(&[0xc0, 12]);
            message.extend_from_slice(&kind.to_be_bytes());
            message.extend_from_slice(&[0, 1, 0, 0, 1, 44]);
            message.extend_from_slice(&(data.len() as u16).to_be_bytes());
            message.extend_from_slice(data);
        };
        record(5, &[3, b'c', b'd', b'n', 0xc0, 17]);
        // Priority 1, target ".", alpn h2, ech, ipv4hint.
        let mut https = vec![0, 1, 0, 0, 1, 0, 3, 2, b'h', b'2', 0, 5, 0, LIST.len() as u8];
        https.extend_from_slice(&LIST);
        https.extend_from_slice(&[0, 4, 0, 4, 203, 0, 113, 7]);
        record(HTTPS, &https);
        message
    }

    #[test]
    fn the_key_is_found_in_an_https_record() {
        let found = records(&answer(), HTTPS).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(key_in(&found[0]).as_deref(), Some(&LIST[..]));
        assert_eq!(key_in(&[0, 1, 0, 0, 1, 0, 3, 2, b'h', b'2']), None, "a site without ECH");
        for length in 0..answer().len() {
            let _ = records(&answer()[..length], HTTPS).map(|all| all.iter().for_each(|r| drop(key_in(r))));
        }
        let mut missing = answer();
        missing[3] = 3;
        assert!(records(&missing, HTTPS).is_err());
    }

    #[test]
    fn http_answers_are_read_whole() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";
        assert_eq!(body_of(plain).unwrap().as_deref(), Some(&b"abc"[..]));
        assert_eq!(body_of(&plain[..plain.len() - 1]).unwrap(), None);
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n1;x=y\r\nc\r\n0\r\n\r\n";
        assert_eq!(body_of(chunked).unwrap().as_deref(), Some(&b"abc"[..]));
        for length in 0..chunked.len() - 4 {
            assert_eq!(body_of(&chunked[..length]).unwrap(), None, "{length}");
        }
        assert!(body_of(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n").is_err());
    }

    #[test]
    fn a_setting_is_auto_or_a_key_list() {
        assert_eq!(parse(AUTO).unwrap(), None);
        let text = base64::engine::general_purpose::STANDARD.encode(LIST);
        assert_eq!(parse(&text).unwrap().as_deref(), Some(&LIST[..]));
        assert!(parse("on").is_err() && parse("AAAA").is_err());
    }

    #[test]
    fn the_resolvers_fit_the_address_this_server_connects_from() {
        let of = |local| resolvers(local).map(|(address, _)| address.starts_with('[')).collect::<Vec<_>>();
        assert_eq!(of(None), [false, false, true, true]);
        assert_eq!(of(Some("192.0.2.4")), [false, false]);
        assert_eq!(of(Some("2001:db8::4")), [true, true]);
        assert!(RESOLVERS.iter().all(|(address, _)| address.parse::<std::net::SocketAddr>().is_ok()));
    }

    /// The tests have no network, so every lookup here fails.
    #[tokio::test]
    async fn what_was_known_serves_while_no_resolver_answers() {
        let old = Instant::now().checked_sub(KEEP_KEY * 2).unwrap_or_else(Instant::now);
        let name = "stale.example.com";
        KEYS.lock().unwrap().insert(name.into(), (LIST.to_vec(), old));
        ADDRESSES.lock().unwrap().insert(name.into(), (vec!["203.0.113.9".parse().unwrap()], old));
        // Asked from an address this computer does not have: it fails at once, with a network or without.
        let from = Some("192.0.2.4");
        assert_eq!(key_list(name, AUTO, from).await.unwrap(), LIST);
        assert_eq!(addresses(&format!("{name}:8443"), from).await.unwrap(), ["203.0.113.9:8443"]);
        assert!(key_list("new.example.com", AUTO, from).await.is_err() && addresses("new.example.com:443", from).await.is_err());
    }

    #[tokio::test]
    async fn addresses_that_are_numbers_are_used_as_they_are() {
        for address in ["203.0.113.7:443", "[2001:db8::7]:8443"] {
            assert_eq!(addresses(address, None).await.unwrap(), [address]);
        }
    }
}
