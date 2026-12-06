//! Mirrors and peers (SPEC.md § 19): a file read from somewhere nearer than
//! the server, checked as if the server had served it.
//!
//! Mirrors and peers are untrusted: nothing they say (a size, a header, a
//! redirect) decides anything, the bytes are checked against the server's
//! document before anything is kept (L-19.1-1), and they get none of the
//! server's credentials (L-19.1-2): no token, no signature, no cookie. A peer
//! gets a grant (§ 19.3) and nothing else.
//!
//! They are reached through transports of their own: a mirror's certificate
//! is checked as any site's, a peer's is its own and nobody pins it (§ 19.4),
//! so neither is the transport of the client, which pins the server's key. An
//! [`HttpTransport`](crate::http_transport::HttpTransport) made with
//! `verify: true` and no pin is right for mirrors, and with `verify: false`
//! and no pin for peers.

use crate::download::{DownloadSink, Expected, run_download};
use crate::error::{Error, Result};
use crate::generated::models::{App, Grant, Mirror};
use crate::peers::{
    GRANT_HEADER, GRANT_LIFETIME_LIMIT, GRANT_LIMIT, Peer, blob_url, grant_key, lower_hex,
    plain_http_to_peer, usable_mirrors, verify_grant,
};
use crate::transport::{Headers, Request, Response, Transport};

use super::{Call, Client, document};

/// The seconds a grant may live beyond `peers.grant_lifetime` before it is
/// refused: the clocks of the two sides are not the same to the second.
const GRANT_SLACK: i64 = 60;

/// Where a file came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Source {
    /// A peer of the network (§ 19.4).
    Peer,
    /// One of the file's mirrors (§ 19.2).
    Mirror,
    /// The server.
    Server,
}

/// Where [`Client::download_via`] looks for a file before it asks the server.
#[derive(Clone, Copy, Default)]
pub struct Sources<'a> {
    peers: &'a [Peer],
    peer_transport: Option<&'a dyn Transport>,
    mirror_transport: Option<&'a dyn Transport>,
}

impl std::fmt::Debug for Sources<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sources")
            .field("peers", &self.peers.len())
            .field("mirrors", &self.mirror_transport.is_some())
            .finish_non_exhaustive()
    }
}

impl<'a> Sources<'a> {
    /// No source: the server alone.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Peers to try first, in order: those that take this server's grants (see
    /// [`peers_of`](crate::discovery::peers_of)), reached through `transport`,
    /// which must accept a certificate of the peer's own. A grant is asked of
    /// the server once.
    #[must_use]
    pub fn with_peers(mut self, peers: &'a [Peer], transport: &'a dyn Transport) -> Self {
        self.peers = peers;
        self.peer_transport = Some(transport);
        self
    }

    /// The file's own mirrors (SPEC.md § 19.2) are tried, after the peers,
    /// through `transport`, which must check certificates as a browser does.
    #[must_use]
    pub fn with_mirrors(mut self, transport: &'a dyn Transport) -> Self {
        self.mirror_transport = Some(transport);
        self
    }
}

fn source_failure(what: &str, status: u16, _headers: &Headers, _body: &[u8]) -> Error {
    Error::UnexpectedResponse {
        message: if (300..400).contains(&status) {
            format!("{what}: a redirect ({status}), which Lantern never sends")
        } else {
            format!("{what}: status {status}")
        },
        status: Some(status),
    }
}

impl<T: Transport> Client<T> {
    /// A grant to read a file from a peer (SPEC.md § 19.3), by its SHA-256, for
    /// the scope `library`. It is checked before it is given: it names this file
    /// and its size, it is signed by the server's grant key (the handshake's
    /// `peers.key`) for this server's `uid`, and it lives `peers.grant_lifetime`
    /// seconds at most (L-19.3-2).
    ///
    /// # Errors
    ///
    /// [`ProblemKind::NotFound`](crate::problem::ProblemKind) for a file the
    /// server would not serve; [`Error::UnexpectedResponse`] for a grant that
    /// does not hold, or from a server that offers no peers; any other error of
    /// the exchange.
    pub fn grant(&mut self, sha256: &str) -> Result<Grant> {
        if !lower_hex(sha256) {
            return Err(Error::field("64 lower-case hex digits", "sha256"));
        }
        let path = format!("/grants/sha256/{sha256}");
        let reply = self.send(&Call::get("grant", &path))?;
        let grant: Grant = document(&reply.body, "grant")?;
        if self.hello.is_none() {
            self.handshake()?;
        }
        let bad = |why: &str| Error::UnexpectedResponse {
            message: format!("grant: {why}"),
            status: None,
        };
        let peers = self
            .hello
            .as_ref()
            .and_then(|h| h.peers.clone().map(|p| (h.uid.clone(), p)))
            .ok_or_else(|| bad("a grant from a server that offers no peers"))?;
        let (uid, peers) = peers;
        if grant_key(&peers).is_none() {
            return Err(bad("the server's grant key is not a key"));
        }
        #[allow(clippy::cast_possible_truncation)]
        let now = self.now().floor() as i64;
        let keys: std::collections::HashMap<String, String> =
            std::iter::once((uid, peers.key.clone())).collect();
        let Some(payload) = verify_grant(&grant.grant, &keys, now) else {
            return Err(bad("it does not verify with the server's grant key"));
        };
        if grant.grant.len() > GRANT_LIMIT {
            return Err(bad("above its limit"));
        }
        if grant.sha256 != sha256 || payload.sha256 != sha256 {
            return Err(bad("it names another file"));
        }
        if payload.size != grant.size {
            return Err(bad("its size is not the document's"));
        }
        if peers.grant_lifetime > GRANT_LIFETIME_LIMIT
            || payload.exp > now + peers.grant_lifetime + GRANT_SLACK
        {
            return Err(bad("it lives longer than peers.grant_lifetime"));
        }
        Ok(grant)
    }

    /// Saves an app's file into `sink` as [`download_app`](Self::download_app)
    /// does, from a peer or a mirror when it can, and from the server when none
    /// gives the file (see [`download_via`](Self::download_via)).
    ///
    /// # Errors
    ///
    /// As [`download_via`](Self::download_via).
    pub fn download_app_via(
        &mut self,
        app: &App,
        sink: &mut dyn DownloadSink,
        sources: &Sources<'_>,
    ) -> Result<Source> {
        let size = u64::try_from(app.size).map_err(|_| Error::field("a negative size", "size"))?;
        let mirrors = app.mirrors.clone().unwrap_or_default();
        self.download_via(
            &app.file,
            &mirrors,
            Expected {
                sha256: &app.sha256,
                size,
            },
            sink,
            sources,
        )
    }

    /// A file of the library (an app's, a homebrew package's) saved into `sink`
    /// from a peer or a mirror when it can, and from the server when none gives
    /// it (L-19.1-3): a source that fails, or whose bytes fail the check, is
    /// passed by. A copy a source left half done is resumed from the next one.
    /// It gives the source the file came from.
    ///
    /// `url` is the file's route on the server, `mirrors` its own mirrors
    /// (those a client may not read are passed by), `expected` its size and
    /// SHA-256 from the server's document.
    ///
    /// # Errors
    ///
    /// As [`download`](Self::download), when the server's turn comes;
    /// [`Error::PinMismatch`] at once, whatever the source.
    pub fn download_via(
        &mut self,
        url: &str,
        mirrors: &[Mirror],
        expected: Expected<'_>,
        sink: &mut dyn DownloadSink,
        sources: &Sources<'_>,
    ) -> Result<Source> {
        let mut tried = false;
        if let (Some(transport), false) = (sources.peer_transport, sources.peers.is_empty()) {
            match self.grant(expected.sha256) {
                Ok(grant) if u64::try_from(grant.size) == Ok(expected.size) => {
                    // A peer is on the LAN (§ 19.5): the grant goes to no public address, `tls=1` or not.
                    for peer in sources
                        .peers
                        .iter()
                        .filter(|p| plain_http_to_peer(&p.address.to_string()))
                    {
                        let Ok(target) = blob_url(&peer.url, expected.sha256) else {
                            continue;
                        };
                        tried = true;
                        let mut extra = Headers::new();
                        extra.set(GRANT_HEADER, grant.grant.clone());
                        if self
                            .read_source(transport, &target, &extra, sink, expected)
                            .is_ok()
                        {
                            return Ok(Source::Peer);
                        }
                    }
                }
                Err(e @ Error::PinMismatch { .. }) => return Err(e),
                _ => {}
            }
        }
        if let Some(transport) = sources.mirror_transport {
            for address in usable_mirrors(mirrors) {
                tried = true;
                if self
                    .read_source(transport, &address, &Headers::new(), sink, expected)
                    .is_ok()
                {
                    return Ok(Source::Mirror);
                }
            }
        }
        let mut result = self.download(url, sink, expected, true);
        if tried && matches!(result, Err(Error::Integrity(_))) {
            // What a source left half done was not the file's: the sink is
            // clean now, and the server gives the whole.
            result = self.download(url, sink, expected, true);
        }
        result.map(|()| Source::Server)
    }

    /// One read of a file at an address that is not the server's: none of the
    /// server's credentials goes, a redirect is not followed, and the answer is
    /// checked as the server's is.
    fn read_source(
        &self,
        transport: &dyn Transport,
        target: &str,
        extra: &Headers,
        sink: &mut dyn DownloadSink,
        expected: Expected<'_>,
    ) -> Result<()> {
        let timeout = self.options.timeout;
        let agent = self.options.user_agent.clone();
        run_download(
            target,
            sink,
            expected,
            true,
            &mut |offset| -> Result<Response> {
                let mut headers = Headers::new();
                headers.set("User-Agent", agent.clone());
                headers.set("Accept", "*/*");
                headers.set("Accept-Encoding", "identity");
                if offset > 0 {
                    headers.set("Range", format!("bytes={offset}-"));
                }
                for (name, value) in extra.iter() {
                    headers.set(name, value);
                }
                transport.send(
                    &Request {
                        method: "GET".to_owned(),
                        url: target.to_owned(),
                        headers,
                        body: Vec::new(),
                    },
                    timeout,
                )
            },
            &source_failure,
        )
    }
}
