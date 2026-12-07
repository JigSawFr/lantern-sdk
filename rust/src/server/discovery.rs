//! LAN discovery, the server's side (SPEC.md § 4.1): the answer to the datagram
//! a client sends on UDP 47115.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Map, Value};

use super::Server;
use crate::documents::{SCHEMA, schema_of};
use crate::generated::models::Discovery as DiscoveryReply;
use crate::limits::{DATAGRAM, load_json};

/// How many datagrams of one address are answered in a second (L-4.1-3).
const MAX_PER_SECOND: usize = 5;

/// Answers the datagram a client sends on UDP 47115 (SPEC.md § 4.1): only a
/// datagram it can read, only to an address of a local network (L-4.1-2), a few
/// times a second at most per address (L-4.1-3), with its handshake's `uid`,
/// `base` and `versions` and the port it answers HTTPS on (L-4.1-1).
///
/// [`Discovery::reply`] is the answer to one datagram; [`Discovery::serve`]
/// reads a socket the application bound (to [`crate::discovery::PORT`]) until it fails.
pub struct Discovery {
    server: Arc<Server>,
    https_port: u16,
    hits: RateLimit,
}

/// Whether `ip` is an address of a local network: loopback, private (RFC 1918,
/// unique local), link-local, or shared (carrier-grade NAT, which no one routes
/// to the internet).
pub(super) fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || (v4.octets().first() == Some(&100)
                    && v4.octets().get(1).is_some_and(|b| (64..128).contains(b)))
        }
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_local(IpAddr::V4(v4)),
            None => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
        },
    }
}

/// Whether a failed read leaves the socket usable: a signal, or the error that a
/// datagram answered to a gone peer leaves behind (a refused or reset connection,
/// reported on the next read of some systems). The loops that answer go on after
/// it; any other error (a closed socket, a read timeout the application set to
/// stop them) ends them.
pub(super) fn transient(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
    )
}

/// How many datagrams of one address are let through in a second.
pub(super) struct RateLimit {
    max: usize,
    hits: Mutex<HashMap<IpAddr, Vec<Instant>>>,
}

impl RateLimit {
    pub(super) fn new(max: usize) -> Self {
        Self {
            max,
            hits: Mutex::new(HashMap::new()),
        }
    }

    /// Counts a datagram of `ip`; false when it is past the limit.
    pub(super) fn allow(&self, ip: IpAddr) -> bool {
        let Ok(mut hits) = self.hits.lock() else {
            return false;
        };
        let now = Instant::now();
        let recent = hits.entry(ip).or_default();
        recent.retain(|t| now.duration_since(*t) < Duration::from_secs(1));
        if recent.len() >= self.max {
            return false;
        }
        recent.push(now);
        if hits.len() > 4096 {
            // Keep the table small: forget the addresses that stopped.
            hits.retain(|_, times| {
                times
                    .last()
                    .is_some_and(|t| now.duration_since(*t) < Duration::from_secs(1))
            });
        }
        true
    }
}

fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    }
}

impl Discovery {
    /// A responder for `server`, which answers HTTPS on `https_port`.
    #[must_use]
    pub fn new(server: Arc<Server>, https_port: u16) -> Self {
        Self {
            server,
            https_port,
            hits: RateLimit::new(MAX_PER_SECOND),
        }
    }

    fn limited(&self, ip: IpAddr) -> bool {
        !self.hits.allow(unmap(ip))
    }

    /// The answer to one datagram from `ip`, or `None` to stay silent.
    #[must_use]
    pub fn reply(&self, data: &[u8], ip: IpAddr) -> Option<Vec<u8>> {
        if data.len() > DATAGRAM || !is_local(ip) {
            return None;
        }
        let value = load_json(data, DATAGRAM, "datagram").ok()?;
        if value.get("lantern") != Some(&Value::String("discover".to_owned())) {
            return None;
        }
        // Not a request this server can read (SPEC.md § 3.2).
        if schema_of(&value, "datagram").ok()? != SCHEMA {
            return None;
        }
        if self.limited(unmap(ip)) {
            return None;
        }
        let reply = serde_json::to_vec(&DiscoveryReply {
            schema: SCHEMA,
            lantern: "server".to_owned(),
            uid: self.server.uid().to_owned(),
            name: self.server.name().to_owned(),
            port: i64::from(self.https_port),
            base: self.server.base().to_owned(),
            versions: vec![1],
            extra: Map::new(),
        })
        .ok()?;
        (reply.len() <= DATAGRAM).then_some(reply)
    }

    /// Answers on `socket` until a read fails for good (a failed read that
    /// leaves the socket usable, like a peer that went away, is skipped).
    ///
    /// # Errors
    ///
    /// The error that ended the reading (the socket was closed or broken).
    pub fn serve(&self, socket: &UdpSocket) -> io::Result<()> {
        let mut buffer = vec![0u8; DATAGRAM + 1];
        loop {
            let (n, from) = match socket.recv_from(&mut buffer) {
                Ok(read) => read,
                Err(e) if transient(&e) => continue,
                Err(e) => return Err(e),
            };
            let data = buffer.get(..n).unwrap_or_default();
            if let Some(reply) = self.reply(data, from.ip()) {
                // A reply that cannot be sent is not the reading's end.
                let _ = socket.send_to(&reply, from);
            }
        }
    }

    /// Binds `address` (`0.0.0.0:47115` for every interface) and answers on it.
    ///
    /// # Errors
    ///
    /// When the address cannot be bound, or the reading fails.
    pub fn listen_and_serve(&self, address: (Ipv4Addr, u16)) -> io::Result<()> {
        self.serve(&UdpSocket::bind(address)?)
    }
}
