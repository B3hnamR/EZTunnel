//! A TLS client whose ClientHello is the one Chrome sends, built on BoringSSL (the library Chrome
//! itself uses). Used when a path has `tls_profile: "chrome"`.
//!
//! What is copied from Chrome 152, measured on 2026-10-10 with a WebSocket and a page load against a
//! fingerprint service: the 15 cipher suites in Chrome's order, the groups `X25519MLKEM768`,
//! `X25519`, `P-256`, `P-384`, the signature algorithms (including the three ML-DSA ones Chrome
//! lists first), GREASE values, a random extension order on every connection, ECH GREASE,
//! certificate compression (brotli), OCSP and SCT requests, the session-ticket extension and ALPN
//! `http/1.1` (what Chrome sends for a WebSocket). The HTTP/2 carriers offer `h2` and `http/1.1`
//! with the application-settings extension, as Chrome does for a page.
//!
//! Only the dialing side uses this. The listening side stays rustls and serves an ECDSA certificate
//! to a client that cannot verify Ed25519 (see `tunnel_key.rs`).
use crate::{carrier::BoxIo, config::ClientPath};
use anyhow::{Context, Result, anyhow, bail, ensure};
use boring::{
    ssl::{
        CertificateCompressionAlgorithm, CertificateCompressor, SslAlert, SslConnector, SslMethod,
        SslSignatureAlgorithm, SslVerifyError, SslVerifyMode, SslVersion,
    },
    x509::{X509, store::X509StoreBuilder},
};
use tokio::io::{AsyncRead, AsyncWrite};

/// Chrome's TLS 1.2 cipher suites in its order (the TLS 1.3 suites are added by BoringSSL itself).
const CIPHERS: &str = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:\
ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:\
ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:\
ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:\
AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA";

const GROUPS: &str = "X25519MLKEM768:X25519:P-256:P-384";

/// The signature algorithms Chrome 152 offers, in its order: three ML-DSA (draft codepoints
/// 0x0904-0x0906), then ECDSA and RSA.
const SIGNATURE_ALGORITHMS: [u16; 11] = [
    0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
];

/// ALPN wire form of `http/1.1`.
const ALPN_HTTP1: &[u8] = b"\x08http/1.1";

/// ALPN wire form of `h2` and `http/1.1`, what Chrome sends for a page.
const ALPN_HTTP2: &[u8] = b"\x02h2\x08http/1.1";

/// A server may send its certificate compressed with brotli because the hello offered it.
struct Brotli;

impl CertificateCompressor for Brotli {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::BROTLI;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;

    fn decompress<W>(&self, input: &[u8], output: &mut W) -> std::io::Result<()>
    where
        W: std::io::Write,
    {
        // RFC7932 window bits are at most24. The locked generic decoder also
        // accepts a nonstandard large-window escape by default, which TLS
        // certificate compression must reject BEFORE history allocation.
        if input.is_empty() || input[0]&0x7f==0x11 {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData,"nonstandard or missing Brotli certificate window"));
        }
        let mut input = input;
        brotli_decompressor::BrotliDecompress(&mut input, output)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
    }
}

#[cfg(test)]
mod tests{
    use super::*;

    /// An ECH configuration for X25519, HKDF-SHA256 and AES-128-GCM.
    fn ech_config(id: u8, public_key: &[u8; 32], public_name: &str) -> Vec<u8> {
        let mut contents = vec![id, 0, 0x20, 0, 32];
        contents.extend_from_slice(public_key);
        contents.extend_from_slice(&[0, 4, 0, 1, 0, 1, 64, public_name.len() as u8]);
        contents.extend_from_slice(public_name.as_bytes());
        contents.extend_from_slice(&[0, 0]);
        let mut config = vec![0xfe, 0x0d];
        config.extend_from_slice(&(contents.len() as u16).to_be_bytes());
        config.extend(contents);
        config
    }
    fn ech_list(config: &[u8]) -> Vec<u8> {
        [&(config.len() as u16).to_be_bytes(), config].concat()
    }

    /// A front that serves `hidden.example.org` behind `front.example.org`: a watcher sees only the
    /// front's name, and a key it no longer has is replaced by the one it sends.
    #[tokio::test]
    async fn ech_hides_the_name_and_follows_a_changed_key() -> Result<()> {
        use base64::Engine;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (hidden, front) = ("hidden.example.org", "front.example.org");
        let made = rcgen::generate_simple_self_signed(vec![hidden.to_string(), front.to_string()])?;
        let directory = tempfile::tempdir()?;
        let ca = directory.path().join("ca.pem");
        std::fs::write(&ca, made.cert.pem())?;
        let pair = |byte: u8| -> Result<([u8; 32], [u8; 32])> {
            Ok(([byte; 32], crate::tunnel_key::public_of(&zeroize::Zeroizing::new([byte; 32]))?))
        };
        let ((private, public), (_, old_public)) = (pair(0x51)?, pair(0x52)?);
        let (current, old) = (ech_config(1, &public, front), ech_config(2, &old_public, front));
        let mut keys = boring::ssl::SslEchKeys::builder()?;
        keys.add_key(true, &current, boring::hpke::HpkeKey::dhkem_p256_sha256(&private)?)?;
        let mut acceptor = boring::ssl::SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
        let certificate = X509::from_pem(made.cert.pem().as_bytes())?;
        acceptor.set_certificate(&certificate)?;
        let private_key = boring::pkey::PKey::private_key_from_pem(made.key_pair.serialize_pem().as_bytes())?;
        acceptor.set_private_key(&private_key)?;
        acceptor.set_ech_keys(&keys.build())?;
        let acceptor = acceptor.build();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let (names, mut seen) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let mut first = vec![0; 4096];
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                let size = tcp.peek(&mut first).await.unwrap_or(0);
                let shown = String::from_utf8_lossy(&first[..size]).into_owned();
                let served = match tokio_boring::accept(&acceptor, tcp).await {
                    Ok(mut tls) => {
                        let name = tls.ssl().servername(boring::ssl::NameType::HOST_NAME).map(str::to_string);
                        let _ = tls.write_all(b"ok").await;
                        let _ = tls.shutdown().await;
                        name
                    }
                    Err(_) => None,
                };
                let _ = names.send((shown, served));
            }
        });
        let path = |list: &[u8]| -> Result<ClientPath> {
            Ok(serde_json::from_value(serde_json::json!({
                "addr": address.to_string(), "transport": "wss", "server_name": hidden, "ca_file": ca, "tls_profile": "chrome",
                "ech": base64::engine::general_purpose::STANDARD.encode(list),
            }))?)
        };
        let dial = |path: ClientPath| async move {
            let mut tls = connect(&path, hidden, tokio::net::TcpStream::connect(address).await?).await?;
            let mut said = [0; 2];
            tls.read_exact(&mut said).await?;
            anyhow::Ok(said)
        };
        crate::ech::forget(hidden);
        // With an old key the first connection fails and brings the new key; the next one works.
        let error = dial(path(&ech_list(&old))?).await.expect_err("an old key");
        assert!(format!("{error:#}").contains("new ECH key"), "{error:#}");
        assert_eq!(&dial(path(&ech_list(&old))?).await?, b"ok");
        let (shown, served) = seen.recv().await.context("first")?;
        assert!(shown.contains(front) && !shown.contains(hidden), "a refused name is not shown either");
        assert_ne!(served.as_deref(), Some(hidden));
        let (shown, served) = seen.recv().await.context("second")?;
        assert!(shown.contains(front) && !shown.contains(hidden), "only the front's name is in the open");
        assert_eq!(served.as_deref(), Some(hidden));
        // And with the right key from the start.
        crate::ech::forget(hidden);
        assert_eq!(&dial(path(&ech_list(&current))?).await?, b"ok");
        crate::ech::forget(hidden);
        Ok(())
    }
    #[test]
    fn nonstandard_large_window_certificate_is_refused_before_any_output(){
        let decoder=Brotli;let mut out=Vec::new();
        for extension in [0x11,0x91]{assert!(decoder.decompress(&[extension,30,0,0],&mut out).is_err());assert!(out.is_empty());}
    }
}

/// How the server's certificate is checked.
enum Trust {
    /// `tls_auto`: the certificate must carry the public key derived from the tunnel key.
    Pinned(Vec<u8>),
    /// A file of trusted certificates, and the name must match.
    File(std::path::PathBuf),
    /// The system's trusted roots, and the name must match.
    System,
    /// A website (REALITY): the roots browsers trust, as this program ships them, and its name.
    Web(String),
}

fn trust_of(path: &ClientPath) -> Result<Trust> {
    if path.tls_auto {
        let auto = path
            .auto_tls
            .as_ref()
            .context("tls_auto needs the tunnel key")?;
        return Ok(Trust::Pinned(auto.ecdsa_public_key().to_vec()));
    }
    Ok(match &path.ca_file {
        Some(file) => Trust::File(file.clone()),
        None if path.transport == crate::config::Transport::Reality => Trust::Web(path.server_name.clone().context("the website's name is missing")?),
        None => Trust::System,
    })
}

fn signature_algorithms() -> &'static [SslSignatureAlgorithm] {
    static ALGORITHMS:std::sync::OnceLock<Vec<SslSignatureAlgorithm>>=std::sync::OnceLock::new();
    // Use the pinned dependency's public typed constructor rather than making
    // application layout assumptions at an unsafe slice boundary.
    ALGORITHMS.get_or_init(||SIGNATURE_ALGORITHMS.iter().copied().map(SslSignatureAlgorithm::from).collect())
}

fn connector(path: &ClientPath) -> Result<(SslConnector, Trust)> {
    let trust = trust_of(path)?;
    let mut builder = SslConnector::builder(SslMethod::tls())?;
    // Everything below is what makes the hello look like Chrome's.
    builder.set_grease_enabled(true);
    builder.set_permute_extensions(true);
    builder.enable_ocsp_stapling();
    builder.enable_signed_cert_timestamps();
    // Keep Chrome's advertised versions/ciphers. Require TLS 1.3 after negotiation,
    // before handing any application bytes to the connection.
    builder.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    builder.set_max_proto_version(Some(SslVersion::TLS1_3))?;
    builder.set_cipher_list(CIPHERS)?;
    builder.set_curves_list(GROUPS)?;
    builder.set_verify_algorithm_prefs(signature_algorithms())?;
    builder.add_certificate_compression_algorithm(Brotli)?;
    builder.set_alpn_protos(if path.transport.offers_http2() { ALPN_HTTP2 } else { ALPN_HTTP1 })?;
    match &trust {
        Trust::Pinned(public_key) => {
            let public_key = public_key.clone();
            builder.set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
                let presented = ssl
                    .peer_certificate()
                    .and_then(|certificate| certificate.public_key().ok())
                    .and_then(|key| key.public_key_to_der().ok());
                match presented {
                    Some(presented) if presented == public_key => Ok(()),
                    _ => Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE)),
                }
            });
        }
        Trust::File(file) => {
            // `SslConnector::builder` already loaded the system's trusted roots. With a CA file the
            // classic client trusts only that file, so this one replaces the store instead of adding
            // to it.
            let pem = std::fs::read(file)
                .with_context(|| format!("read the CA file {}", file.display()))?;
            let certificates = X509::stack_from_pem(&pem)
                .with_context(|| format!("the CA file {} is not valid PEM", file.display()))?;
            if certificates.is_empty() {
                bail!("the CA file {} holds no certificate", file.display());
            }
            let mut store = X509StoreBuilder::new()?;
            for certificate in certificates {
                store.add_cert(certificate)?;
            }
            builder.set_cert_store(store.build());
        }
        Trust::Web(host) => {
            let name = rustls::pki_types::ServerName::try_from(host.clone())?;
            let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
                std::sync::Arc::new(crate::carrier::web_roots()),
                std::sync::Arc::new(rustls::crypto::ring::default_provider()),
            )
            .build()?;
            builder.set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
                use rustls::client::danger::ServerCertVerifier;
                let chain: Vec<_> = ssl
                    .peer_cert_chain()
                    .into_iter()
                    .flatten()
                    .filter_map(|certificate| certificate.to_der().ok().map(rustls::pki_types::CertificateDer::from))
                    .collect();
                let valid = chain.split_first().is_some_and(|(own, others)| {
                    verifier.verify_server_cert(own, others, &name, &[], rustls::pki_types::UnixTime::now()).is_ok()
                });
                if valid { Ok(()) } else { Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE)) }
            });
        }
        Trust::System => builder
            .set_default_verify_paths()
            .context("load the system's trusted certificates")?,
    }
    Ok((builder.build(), trust))
}

/// Chrome offers application settings (ALPS) for HTTP/2, empty, under their newer number.
fn offer_application_settings(ssl: &boring::ssl::SslRef) -> Result<()> {
    use foreign_types::ForeignTypeRef;
    // SAFETY: `ssl` is a live handle for both calls, and BoringSSL copies the two byte strings.
    let added = unsafe {
        boring_sys::SSL_set_alps_use_new_codepoint(ssl.as_ptr(), 1);
        boring_sys::SSL_add_application_settings(ssl.as_ptr(), b"h2".as_ptr(), 2, std::ptr::null(), 0)
    };
    ensure!(added == 1, "offer application settings");
    Ok(())
}

/// Checks that the settings of a path can build a Chrome-like TLS client (files exist, the key
/// is there), without connecting.
pub fn validate(path: &ClientPath) -> Result<()> {
    connector(path).map(|_| ())
}

/// Runs the TLS handshake over `stream` with the Chrome-like hello and returns the encrypted
/// stream. `host` is the name to send as SNI (an IP address sends none, like Chrome).
pub async fn connect<S>(path: &ClientPath, host: &str, stream: S) -> Result<BoxIo>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (connector, trust) = connector(path)?;
    let mut configuration = connector.configure()?;
    configuration.set_enable_ech_grease(true);
    if let Some(setting) = &path.ech {
        let list = crate::ech::key_list(host, setting, path.local_address.as_deref()).await?;
        configuration.set_ech_config_list(&list).context("use the site's ECH key")?;
    }
    if path.transport.offers_http2() {
        offer_application_settings(&configuration)?;
    }
    if matches!(trust, Trust::Pinned(_) | Trust::Web(_)) {
        // The pinned key is the identity, or the name was checked with the certificate.
        configuration.set_verify_hostname(false);
    }
    match tokio_boring::connect(configuration, host, stream).await {
        Ok(secure) => {
            ensure!(secure.ssl().version2() == Some(SslVersion::TLS1_3), "TLS 1.3 is required");
            ensure!(path.ech.is_none() || secure.ssl().ech_accepted(), "the site did not take the hidden name");
            if path.transport.uses_http2() {
                ensure!(secure.ssl().selected_alpn_protocol() == Some(&b"h2"[..]), crate::carrier::NO_HTTP2);
            }
            Ok(Box::new(secure))
        }
        // The site could not open the hidden name. By now its certificate was checked for the
        // public name, so the key it sends is its own.
        Err(error) if path.ech.is_some() && error.to_string().contains("ECH_REJECTED") => {
            match error.ssl().and_then(|ssl| ssl.get_ech_retry_configs()).filter(|list| !list.is_empty()) {
                Some(list) => {
                    crate::ech::remember(host, list.to_vec());
                    bail!("the site has a new ECH key; it is used from the next connection on")
                }
                None => {
                    crate::ech::forget(host);
                    bail!("the site does not use ECH any more; switch ECH on at its CDN, or turn it off for this tunnel")
                }
            }
        }
        Err(error) => bail!(anyhow!("TLS peer verification failed: {error}")),
    }
}
