//! An HTTP transport over `reqwest` (blocking) and `rustls`, with the
//! server's key pinned (SPEC.md § 5.3). Feature `http`.
//!
//! Each TLS connection is checked as its handshake ends, before a byte of
//! the request is written: a key other than the one pinned fails the
//! handshake and the request fails with [`Error::PinMismatch`], nothing sent.
//!
//! - `verify` true and no pin: the certificate must chain to a CA (the
//!   Mozilla roots, plus `ca`).
//! - a pin (the SHA-256 of the key's `SubjectPublicKeyInfo`, hex): the
//!   connection must be over that key, whatever a CA says.
//! - `verify` false and no pin: any key; the one seen is on the answer
//!   (`Response::spki`) so that a client pins it (pairing, § 5.3).

use std::fmt::Write as _;
use std::io::Read;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use reqwest::blocking::Client as Http;
use reqwest::redirect::Policy;
use rustls::DigitallySignedStruct;
use rustls::SignatureScheme;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, ring};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};

use crate::error::{Error, Result};
use crate::limits::clip;
use crate::spki::{check_pin, is_sha256_hex, spki_sha256};
use crate::transport::{Headers, Request, Response, Transport};

const MARK: &str = "lantern-pin-mismatch";

#[derive(Debug, Default)]
struct State {
    pin: Mutex<Option<String>>,
    seen: Mutex<Option<String>>,
    /// The threads that wait on the network now: one per request until its headers, one per body being read.
    waiting: AtomicUsize,
}

/// Threads waiting on the network at most. `reqwest`'s blocking calls cannot be cancelled: a thread whose
/// request was given up on lives until the server answers or [`HttpOptions::total`] ends it, so a muted
/// server could otherwise be handed a new thread by every retry.
const MAX_WAITING: usize = 256;

/// A thread that waits on the network, counted for as long as it lives.
struct Waiting(Arc<State>);

impl Waiting {
    fn enter(state: &Arc<State>) -> Option<Self> {
        let live = state.waiting.fetch_add(1, Ordering::SeqCst);
        let guard = Self(Arc::clone(state));
        (live < MAX_WAITING).then_some(guard)
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.waiting.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Debug)]
struct PinVerifier {
    state: Arc<State>,
    verify: bool,
    inner: Arc<WebPkiServerVerifier>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let seen = spki_sha256(end_entity.as_ref())
            .map_err(|e| rustls::Error::General(format!("no key in the certificate: {e}")))?;
        *self
            .state
            .seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(seen.clone());
        let pin = self
            .state
            .pin
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        match pin {
            Some(pinned) if check_pin(&seen, &pinned) => Ok(ServerCertVerified::assertion()),
            Some(pinned) => Err(rustls::Error::General(format!(
                "{MARK} seen={seen} pinned={pinned}"
            ))),
            None if self.verify => {
                self.inner
                    .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
            }
            None => Ok(ServerCertVerified::assertion()),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// What an [`HttpTransport`] is made with.
#[derive(Debug, Clone)]
pub struct HttpOptions {
    /// False: a server no CA vouches for, whose key the client reads to pin
    /// it (pairing, SPEC.md § 5.3).
    pub verify: bool,
    /// The key pinned (SHA-256 of its SPKI, hex): every connection is over it,
    /// or fails.
    pub pin: Option<String>,
    /// CA certificates to trust beyond the Mozilla roots (DER).
    pub ca: Vec<Vec<u8>>,
    /// The wait to connect, and the TCP keep-alive that ends a connection
    /// the server stopped answering. `send` bounds the wait for the headers,
    /// and the wait between two reads of the body, by the `timeout` it is
    /// given (`reqwest`'s blocking client has neither, so the response is read
    /// by a thread that hands it over in chunks).
    pub timeout: Duration,
    /// A deadline for a whole request, body included: a server that drips a
    /// byte at a time never idles, and a thread a muted server holds ends
    /// here. `None`: none (a download of any length).
    pub total: Option<Duration>,
}

impl Default for HttpOptions {
    fn default() -> Self {
        Self {
            verify: true,
            pin: None,
            ca: Vec::new(),
            timeout: Duration::from_secs(30),
            total: Some(Duration::from_secs(3600)),
        }
    }
}

/// Sends requests with `reqwest`; pins a LAN server's key.
#[derive(Debug)]
pub struct HttpTransport {
    http: Http,
    state: Arc<State>,
    verify: bool,
}

impl HttpTransport {
    /// A transport.
    ///
    /// # Errors
    ///
    /// [`Error::Document`] for a pin that is not a SHA-256 in hex or a CA that
    /// is not DER; [`Error::Transport`] when the TLS stack cannot be built.
    pub fn new(options: &HttpOptions) -> Result<Self> {
        if let Some(pin) = &options.pin
            && !is_sha256_hex(&pin.to_ascii_lowercase())
        {
            return Err(Error::field(
                "pin is the SHA-256 of the server key's SPKI, hex",
                "pin",
            ));
        }
        let provider = Arc::new(ring::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for der in &options.ca {
            roots
                .add(CertificateDer::from(der.clone()))
                .map_err(|e| Error::field(format!("not a CA certificate: {e}"), "ca"))?;
        }
        let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()
            .map_err(|e| Error::Transport(format!("TLS: {e}")))?;
        let state = Arc::new(State {
            pin: Mutex::new(options.pin.as_ref().map(|p| p.to_ascii_lowercase())),
            seen: Mutex::new(None),
            waiting: AtomicUsize::new(0),
        });
        let verifier = PinVerifier {
            state: state.clone(),
            verify: options.verify,
            inner,
            provider: provider.clone(),
        };
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::Transport(format!("TLS: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        let http = with_environment_proxies(Http::builder())?
            .use_preconfigured_tls(config)
            .redirect(Policy::none())
            .connect_timeout(options.timeout)
            .tcp_keepalive(options.timeout)
            .timeout(options.total)
            .build()
            .map_err(|e| Error::Transport(format!("HTTP client: {e}")))?;
        Ok(Self {
            http,
            state,
            verify: options.verify,
        })
    }

    /// The key pinned now.
    #[must_use]
    pub fn pin(&self) -> Option<String> {
        self.state
            .pin
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// Hosts a proxy is never used for: the machine itself (the Go client's `ProxyFromEnvironment` does the same).
const LOOPBACK: &str = "localhost,127.0.0.0/8,::1";

/// The proxies the environment names, as (`http`, `https`, no-proxy list): the lower-case variable first,
/// then the upper-case one, `ALL_PROXY` last. `None` when it names none, so that the system's own settings
/// stay in charge; the no-proxy list is the loopback hosts then the user's `NO_PROXY`.
fn environment_proxies(
    get: &dyn Fn(&str) -> Option<String>,
) -> Option<(Option<String>, Option<String>, String)> {
    let var = |lower: &str| {
        get(lower)
            .or_else(|| get(&lower.to_ascii_uppercase()))
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    let all = var("all_proxy");
    let http = var("http_proxy").or_else(|| all.clone());
    let https = var("https_proxy").or(all);
    if http.is_none() && https.is_none() {
        return None;
    }
    let mut skip = LOOPBACK.to_owned();
    if let Some(user) = var("no_proxy") {
        skip.push(',');
        skip.push_str(&user);
    }
    Some((http, https, skip))
}

/// Applies [`environment_proxies`] to a client being built.
fn with_environment_proxies(
    mut builder: reqwest::blocking::ClientBuilder,
) -> Result<reqwest::blocking::ClientBuilder> {
    let Some((http, https, skip)) = environment_proxies(&|name| std::env::var(name).ok()) else {
        return Ok(builder);
    };
    // The environment's proxies are set here, so that the loopback is left out of them.
    builder = builder.no_proxy();
    let bad = |e: reqwest::Error| Error::Transport(format!("proxy: {e}"));
    if let Some(url) = http {
        builder = builder.proxy(
            reqwest::Proxy::http(url)
                .map_err(bad)?
                .no_proxy(reqwest::NoProxy::from_string(&skip)),
        );
    }
    if let Some(url) = https {
        builder = builder.proxy(
            reqwest::Proxy::https(url)
                .map_err(bad)?
                .no_proxy(reqwest::NoProxy::from_string(&skip)),
        );
    }
    Ok(builder)
}

fn failure(url: &str, error: &reqwest::Error) -> Error {
    let mut text = String::new();
    let mut at: Option<&dyn std::error::Error> = Some(error);
    while let Some(e) = at {
        let _ = write!(text, "{e}: ");
        at = e.source();
    }
    if let Some(rest) = text.split(MARK).nth(1) {
        let field = |name: &str| {
            rest.split(name)
                .nth(1)
                .and_then(|r| r.split(|c: char| !c.is_ascii_hexdigit()).next())
                .unwrap_or("")
                .to_owned()
        };
        return Error::PinMismatch {
            seen: field("seen="),
            pinned: field("pinned="),
        };
    }
    Error::Transport(format!("{url}: {}", clip(text.trim_end_matches(": "), 300)))
}

const CHUNK: usize = 64 * 1024;

/// A body read by a thread, so that a wait for the next bytes can end:
/// `reqwest`'s blocking response has no timeout between two reads.
struct IdleBody {
    chunks: Receiver<std::io::Result<Vec<u8>>>,
    current: Vec<u8>,
    at: usize,
    timeout: Duration,
    done: bool,
}

impl IdleBody {
    fn new(mut source: reqwest::blocking::Response, timeout: Duration, alive: Waiting) -> Self {
        let (send, chunks): (SyncSender<_>, _) = sync_channel(2);
        std::thread::spawn(move || {
            let _alive = alive;
            loop {
                let mut buffer = vec![0u8; CHUNK];
                match source.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(n) => {
                        buffer.truncate(n);
                        if send.send(Ok(buffer)).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = send.send(Err(e));
                        break;
                    }
                }
            }
        });
        Self {
            chunks,
            current: Vec::new(),
            at: 0,
            timeout,
            done: false,
        }
    }
}

impl Read for IdleBody {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        while self.at >= self.current.len() {
            if self.done {
                return Ok(0);
            }
            match self.chunks.recv_timeout(self.timeout) {
                Ok(Ok(chunk)) => {
                    self.current = chunk;
                    self.at = 0;
                }
                Ok(Err(e)) => {
                    self.done = true;
                    return Err(e);
                }
                Err(RecvTimeoutError::Timeout) => {
                    self.done = true;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "the server stopped sending",
                    ));
                }
                Err(RecvTimeoutError::Disconnected) => {
                    self.done = true;
                    return Ok(0);
                }
            }
        }
        let rest = self.current.get(self.at..).unwrap_or_default();
        let n = rest.len().min(out.len());
        if let (Some(to), Some(from)) = (out.get_mut(..n), rest.get(..n)) {
            to.copy_from_slice(from);
        }
        self.at += n;
        Ok(n)
    }
}

impl Transport for HttpTransport {
    fn send(&self, request: &Request, timeout: Duration) -> Result<Response> {
        let method = reqwest::Method::from_bytes(request.method.as_bytes())
            .map_err(|_| Error::field("not an HTTP method", "method"))?;
        let mut builder = self.http.request(method, &request.url);
        for (name, value) in request.headers.iter() {
            builder = builder.header(name, value);
        }
        if !request.body.is_empty() {
            builder = builder.body(request.body.clone());
        }
        *self
            .state
            .seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        let url = request.url.clone();
        let Some(alive) = Waiting::enter(&self.state) else {
            return Err(Error::Transport(format!(
                "{url}: too many requests are still waiting for a server that does not answer"
            )));
        };
        let (answer, wait) = sync_channel(1);
        std::thread::spawn(move || {
            let _alive = alive;
            let _ = answer.send(builder.send().map_err(|e| failure(&url, &e)));
        });
        let sent = match wait.recv_timeout(timeout) {
            Ok(result) => result?,
            Err(RecvTimeoutError::Timeout) => {
                return Err(Error::Transport(format!(
                    "{}: no answer within {}s",
                    request.url,
                    timeout.as_secs_f32()
                )));
            }
            Err(RecvTimeoutError::Disconnected) => {
                return Err(Error::Transport(format!(
                    "{}: request aborted",
                    request.url
                )));
            }
        };
        let Some(body_alive) = Waiting::enter(&self.state) else {
            return Err(Error::Transport(format!(
                "{}: too many requests are still waiting for a server that does not answer",
                request.url
            )));
        };
        let mut headers = Headers::new();
        for (name, value) in sent.headers() {
            if let Ok(v) = value.to_str() {
                headers.add(name.as_str(), v);
            }
        }
        let spki = request
            .url
            .starts_with("https:")
            .then(|| {
                self.state
                    .seen
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone()
            })
            .flatten();
        Ok(Response {
            status: sent.status().as_u16(),
            headers,
            spki,
            body: Box::new(IdleBody::new(sent, timeout, body_alive)),
        })
    }

    fn pin_seen(&self, spki: &str) {
        let mut pin = self
            .state
            .pin
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !self.verify && pin.is_none() {
            *pin = Some(spki.to_ascii_lowercase());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::environment_proxies;

    fn env(pairs: &'static [(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        move |name| {
            pairs
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| (*v).to_owned())
        }
    }

    #[test]
    fn no_proxy_variable_leaves_the_system_in_charge() {
        assert!(environment_proxies(&env(&[("NO_PROXY", "a.example.org")])).is_none());
        assert!(environment_proxies(&env(&[("HTTP_PROXY", "  ")])).is_none());
    }

    #[test]
    fn the_loopback_is_never_proxied() {
        let (http, https, skip) =
            environment_proxies(&env(&[("HTTPS_PROXY", "http://proxy.example.org:3128")])).unwrap();
        assert_eq!(http, None);
        assert_eq!(https.as_deref(), Some("http://proxy.example.org:3128"));
        for host in ["localhost", "127.0.0.0/8", "::1"] {
            assert!(skip.split(',').any(|h| h == host), "{skip}");
        }
    }

    #[test]
    fn the_users_no_proxy_follows_the_loopback() {
        let (http, https, skip) = environment_proxies(&env(&[
            ("http_proxy", "http://low.example.org"),
            ("HTTP_PROXY", "http://up.example.org"),
            ("ALL_PROXY", "http://all.example.org"),
            ("no_proxy", ".lan.example.org"),
        ]))
        .unwrap();
        assert_eq!(http.as_deref(), Some("http://low.example.org"));
        assert_eq!(https.as_deref(), Some("http://all.example.org"));
        assert!(skip.starts_with("localhost,") && skip.ends_with(",.lan.example.org"));
    }
}
