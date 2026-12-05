//! LAN discovery (SPEC.md § 4.1): the datagram a client sends on UDP 47115,
//! and the replies it reads.
//!
//! Discovery is a hint: it gives an address and a name, nothing more. A reply
//! proves nothing; the client trusts a server only through TLS and pairing
//! (§ 5, L-4.1-5). A reply is read by the `schema` rule: one of a newer
//! schema is absent, and a reply this library cannot read is left out.
//!
//! Peers (§ 19.5) are looked for the same way: the datagram with `"peers":
//! true`, or DNS-SD's `_lantern-peer._tcp`. DNS-SD is the application's own
//! mDNS library's to browse; [`from_txt`] and [`peer_from_txt`] read what it
//! found.
//!
//! The sockets are the caller's: [`Datagram`] is the one thing this module
//! needs of them, and [`UdpDatagram`] is the standard library's.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::documents::SCHEMA;
use crate::error::{Error, Result};
use crate::limits::{DATAGRAM, NAME, printable};
use crate::peers::{Peer, peer_url_zone, scoped_host};

/// The UDP port.
pub const PORT: u16 = 47115;
/// The request a client sends (SPEC.md § 4.1).
pub const REQUEST: &[u8] = br#"{"schema":1,"lantern":"discover"}"#;
/// The request that also asks the peers of the network (SPEC.md § 19.5).
pub const PEERS_REQUEST: &[u8] = br#"{"schema":1,"lantern":"discover","peers":true}"#;
/// The DNS-SD service type (RFC 6763).
pub const SERVICE: &str = "_lantern._tcp.local.";

/// A server that answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The reply's source address.
    pub address: IpAddr,
    /// Its HTTPS port.
    pub port: u16,
    /// Its handshake's `uid`.
    pub uid: String,
    /// Its `name`, bounded and on one line.
    pub name: String,
    /// Its `base` path.
    pub base: String,
    /// Its `versions`.
    pub versions: Vec<i64>,
    /// The zone (interface) of an IPv6 link-local address, when DNS-SD gave
    /// one.
    pub zone: Option<String>,
    /// The server's address, for the handshake over TLS; a link-local address
    /// keeps its zone as `%25eth0` (RFC 6874).
    pub url: String,
}

/// The broadcast address of `address`'s network (`192.168.1.255` for
/// `192.168.1.20`/24): where a client sends the datagram, since some consoles
/// drop `255.255.255.255`.
///
/// # Errors
///
/// When `prefix` is above 32.
pub fn directed_broadcast(address: Ipv4Addr, prefix: u8) -> Result<Ipv4Addr> {
    if prefix > 32 {
        return Err(Error::field(
            format!("{address}/{prefix} is not an IPv4 network"),
            "prefix",
        ));
    }
    let host_bits = 32 - u32::from(prefix);
    let mask = if host_bits == 32 {
        u32::MAX
    } else {
        (1u32 << host_bits) - 1
    };
    Ok(Ipv4Addr::from(u32::from(address) | mask))
}

fn base_ok(base: &str) -> bool {
    base.starts_with('/')
        && !base.starts_with("//")
        && base.len() <= 256
        && base.bytes().all(|b| (0x21..=0x7e).contains(&b))
        && !base.contains(['?', '#', '\\'])
}

fn whole(value: Option<&Value>, low: i64, high: i64) -> Option<i64> {
    value?.as_i64().filter(|n| (low..=high).contains(n))
}

/// A server's reply (SPEC.md § 4.1), or `None` when it is not one this
/// library reads: above 1200 bytes, not UTF-8 JSON, of a newer schema, not a
/// server's, or with a field not of its form.
#[must_use]
pub fn read_reply(data: &[u8], address: IpAddr) -> Option<Found> {
    if data.len() > DATAGRAM {
        return None;
    }
    let doc: Value = serde_json::from_str(std::str::from_utf8(data).ok()?).ok()?;
    let object = doc.as_object()?;
    whole(object.get("schema"), 1, SCHEMA)?;
    if object.get("lantern")?.as_str()? != "server" {
        return None;
    }
    let uid = object.get("uid")?.as_str()?;
    if uid.is_empty() || uid.len() > 64 {
        return None;
    }
    let name = object.get("name")?.as_str()?;
    let base = object.get("base")?.as_str().filter(|b| base_ok(b))?;
    let port = u16::try_from(whole(object.get("port"), 1, 65535)?).ok()?;
    let versions: Vec<i64> = object
        .get("versions")?
        .as_array()?
        .iter()
        .map(|v| v.as_i64().filter(|n| *n >= 1))
        .collect::<Option<_>>()?;
    if versions.is_empty() {
        return None;
    }
    Some(found_of(
        address,
        port,
        uid.to_owned(),
        name,
        base.to_owned(),
        versions,
        None,
    ))
}

fn found_of(
    address: IpAddr,
    port: u16,
    uid: String,
    name: &str,
    base: String,
    versions: Vec<i64>,
    zone: Option<&str>,
) -> Found {
    let host = scoped_host(address, zone);
    let zone = match address {
        IpAddr::V6(a) if a.is_unicast_link_local() => zone.filter(|z| !z.is_empty()),
        _ => None,
    };
    let url = if port == 443 {
        format!("https://{host}/")
    } else {
        format!("https://{host}:{port}/")
    };
    Found {
        address,
        port,
        uid,
        name: printable(name, NAME).replace('\n', " "),
        base,
        versions,
        zone: zone.map(str::to_owned),
        url,
    }
}

/// A server's DNS-SD advertisement (SPEC.md § 4.1: `uid=`, `path=`, `v=`), or
/// `None` when it is not one this library reads. `txt` maps the record's keys
/// to their values; `name` is the instance's.
#[must_use]
pub fn from_txt<S: std::hash::BuildHasher>(
    address: IpAddr,
    port: u16,
    txt: &HashMap<String, String, S>,
    name: &str,
) -> Option<Found> {
    from_txt_zone(address, None, port, txt, name)
}

/// [`from_txt`] for an address with a `zone`: the interface an IPv6
/// link-local address (an AAAA record in `fe80::/10`) was found on, which the
/// URL keeps as `%25eth0` (RFC 6874). The zone is ignored for any other
/// address.
#[must_use]
pub fn from_txt_zone<S: std::hash::BuildHasher>(
    address: IpAddr,
    zone: Option<&str>,
    port: u16,
    txt: &HashMap<String, String, S>,
    name: &str,
) -> Option<Found> {
    let uid = txt.get("uid").filter(|u| !u.is_empty())?;
    let base = txt.get("path").filter(|b| base_ok(b))?;
    let versions: Vec<i64> = txt
        .get("v")?
        .split(',')
        .map(|v| v.parse::<i64>().ok().filter(|n| *n >= 1))
        .collect::<Option<_>>()?;
    if port == 0 || uid.len() > 64 {
        return None;
    }
    Some(found_of(
        address,
        port,
        uid.clone(),
        name,
        base.clone(),
        versions,
        zone,
    ))
}

/// A peer's reply (SPEC.md § 19.5), or `None` when it is not one this library
/// reads: above 1200 bytes, not UTF-8 JSON, of a newer schema, not a peer's,
/// with a field not of its form, or plain HTTP from an address outside a
/// private network (a grant never goes there, L-19.4-6). A hint, as any reply.
#[must_use]
pub fn read_peer_reply(data: &[u8], address: IpAddr) -> Option<Peer> {
    if data.len() > DATAGRAM {
        return None;
    }
    let doc: Value = serde_json::from_str(std::str::from_utf8(data).ok()?).ok()?;
    let object = doc.as_object()?;
    whole(object.get("schema"), 1, SCHEMA)?;
    if object.get("lantern")?.as_str()? != "peer" {
        return None;
    }
    let uid = object.get("uid")?.as_str()?;
    if uid.is_empty() || uid.len() > 64 {
        return None;
    }
    let name = object.get("name")?.as_str()?;
    let base = object.get("base")?.as_str().filter(|b| base_ok(b))?;
    let tls = object.get("tls")?.as_bool()?;
    let port = u16::try_from(whole(object.get("port"), 1, 65535)?).ok()?;
    let slots = u8::try_from(whole(object.get("slots"), 1, 8)?).ok()?;
    let listed = object.get("servers")?.as_array()?;
    if listed.len() > MAX_SERVERS {
        return None;
    }
    let servers: Vec<String> = listed
        .iter()
        .map(|s| s.as_str().filter(|s| s.len() <= 64).map(str::to_owned))
        .collect::<Option<_>>()?;
    peer_of(address, None, port, base, tls, uid, name, slots, servers)
}

/// A peer's DNS-SD advertisement (SPEC.md § 19.5: `servers=`, `path=`, `v=1`,
/// `tls=0|1`), or `None` when it is not one this library reads. A peer's
/// slots are not advertised: one is assumed, and its `uid` is not known.
#[must_use]
pub fn peer_from_txt<S: std::hash::BuildHasher>(
    address: IpAddr,
    port: u16,
    txt: &HashMap<String, String, S>,
    name: &str,
) -> Option<Peer> {
    peer_from_txt_zone(address, None, port, txt, name)
}

/// [`peer_from_txt`] for an address with a `zone` (see [`from_txt_zone`]).
#[must_use]
pub fn peer_from_txt_zone<S: std::hash::BuildHasher>(
    address: IpAddr,
    zone: Option<&str>,
    port: u16,
    txt: &HashMap<String, String, S>,
    name: &str,
) -> Option<Peer> {
    let base = txt.get("path").filter(|b| base_ok(b))?;
    txt.get("v")?.parse::<i64>().ok().filter(|v| *v >= 1)?;
    let tls = match txt.get("tls")?.as_str() {
        "0" => false,
        "1" => true,
        _ => return None,
    };
    if port == 0 {
        return None;
    }
    let mut servers = Vec::new();
    for server in txt.get("servers").map_or("", String::as_str).split(',') {
        if server.is_empty() {
            continue;
        }
        if server.len() > 64 || servers.len() == MAX_SERVERS {
            return None;
        }
        servers.push(server.to_owned());
    }
    peer_of(address, zone, port, base, tls, "", name, 1, servers)
}

/// The most servers a peer names.
const MAX_SERVERS: usize = 16;

#[allow(clippy::too_many_arguments)]
fn peer_of(
    address: IpAddr,
    zone: Option<&str>,
    port: u16,
    base: &str,
    tls: bool,
    uid: &str,
    name: &str,
    slots: u8,
    servers: Vec<String>,
) -> Option<Peer> {
    let url = peer_url_zone(address, zone, port, base, tls).ok()?;
    Some(Peer {
        address,
        port,
        base: base.to_owned(),
        tls,
        uid: uid.to_owned(),
        name: printable(name, NAME).replace('\n', " "),
        slots,
        servers,
        url,
    })
}

/// The socket discovery needs.
pub trait Datagram {
    /// Sends `data` to `target`.
    ///
    /// # Errors
    ///
    /// [`Error::Transport`] when it cannot.
    fn send_to(&self, data: &[u8], target: SocketAddr) -> Result<()>;
    /// Waits up to `wait` for a datagram: the bytes read into `buffer` and the
    /// address they came from, or `None` when nothing came.
    ///
    /// # Errors
    ///
    /// [`Error::Transport`] when the socket fails.
    fn recv_from(&self, buffer: &mut [u8], wait: Duration) -> Result<Option<(usize, IpAddr)>>;
}

/// The standard library's UDP socket, with broadcast on.
#[derive(Debug)]
pub struct UdpDatagram {
    socket: UdpSocket,
}

impl UdpDatagram {
    /// A socket on any free port of `bind`.
    ///
    /// # Errors
    ///
    /// [`Error::Transport`] when the socket cannot be made.
    pub fn bind(bind: SocketAddr) -> Result<Self> {
        let io = |e: std::io::Error| Error::Transport(format!("UDP: {e}"));
        let socket = UdpSocket::bind(bind).map_err(io)?;
        socket.set_broadcast(true).map_err(io)?;
        Ok(Self { socket })
    }

    /// The socket's own address.
    ///
    /// # Errors
    ///
    /// [`Error::Transport`] when it cannot be read.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.socket
            .local_addr()
            .map_err(|e| Error::Transport(format!("UDP: {e}")))
    }
}

impl Datagram for UdpDatagram {
    fn send_to(&self, data: &[u8], target: SocketAddr) -> Result<()> {
        self.socket
            .send_to(data, target)
            .map(|_| ())
            .map_err(|e| Error::Transport(format!("UDP: {e}")))
    }

    fn recv_from(&self, buffer: &mut [u8], wait: Duration) -> Result<Option<(usize, IpAddr)>> {
        self.socket
            .set_read_timeout(Some(wait.max(Duration::from_millis(1))))
            .map_err(|e| Error::Transport(format!("UDP: {e}")))?;
        match self.socket.recv_from(buffer) {
            Ok((n, from)) => Ok(Some((n, from.ip()))),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(Error::Transport(format!("UDP: {e}"))),
        }
    }
}

/// Sends `request` to each of `targets` and gathers what answers within
/// `wait`: each reply read by `read`, kept once by `same` (the first reply
/// wins).
fn gather<T>(
    socket: &dyn Datagram,
    request: &[u8],
    targets: &[SocketAddr],
    wait: Duration,
    read: fn(&[u8], IpAddr) -> Option<T>,
    same: fn(&T, &T) -> bool,
) -> Result<Vec<T>> {
    for target in targets {
        socket.send_to(request, *target)?;
    }
    let deadline = Instant::now() + wait;
    let mut found: Vec<T> = Vec::new();
    // One byte more than a datagram may hold, to tell an oversized one.
    let mut buffer = vec![0u8; DATAGRAM + 1];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(found);
        }
        let Some((n, from)) = socket.recv_from(&mut buffer, left)? else {
            return Ok(found);
        };
        let Some(data) = buffer.get(..n) else {
            continue;
        };
        if let Some(reply) = read(data, from)
            && !found.iter().any(|f| same(f, &reply))
        {
            found.push(reply);
        }
    }
}

/// Sends the request to each of `targets` (an address and the port, usually
/// [`PORT`]) and collects the servers that answer within `wait`, one per
/// `uid` (the first reply wins).
///
/// # Errors
///
/// [`Error::Transport`] when the socket fails.
pub fn discover(
    socket: &dyn Datagram,
    targets: &[SocketAddr],
    wait: Duration,
) -> Result<Vec<Found>> {
    gather(socket, REQUEST, targets, wait, read_reply, |a, b| {
        a.uid == b.uid
    })
}

/// Sends the datagram that also asks for peers ([`PEERS_REQUEST`]) to each of
/// `targets` and collects the peers that answer within `wait`, one per `uid`
/// and address. Keep those that [`peers_of`] a server. Look at most once a
/// minute (L-19.5-2): [`PeerFinder`] does.
///
/// # Errors
///
/// [`Error::Transport`] when the socket fails.
pub fn discover_peers(
    socket: &dyn Datagram,
    targets: &[SocketAddr],
    wait: Duration,
) -> Result<Vec<Peer>> {
    gather(
        socket,
        PEERS_REQUEST,
        targets,
        wait,
        read_peer_reply,
        |a, b| a.uid == b.uid && a.address == b.address,
    )
}

/// The peers that take a server's grants (SPEC.md § 19.5): those whose
/// `servers` hold `uid`.
#[must_use]
pub fn peers_of(peers: &[Peer], uid: &str) -> Vec<Peer> {
    peers
        .iter()
        .filter(|p| p.servers.iter().any(|s| s == uid))
        .cloned()
        .collect()
}

/// How often a client looks for peers at most (SPEC.md § 19.5, L-19.5-2).
pub const PEER_SEARCH_INTERVAL: Duration = Duration::from_secs(60);

/// The peers of a server, looked for at most once a minute (L-19.5-2), by
/// discovery or by any other search (the application's DNS-SD browse);
/// between two searches, the last answer.
pub struct PeerFinder {
    search: Box<dyn FnMut() -> Result<Vec<Peer>> + Send>,
    interval: Duration,
    clock: Box<dyn Fn() -> Duration + Send>,
    last: Option<Duration>,
    found: Vec<Peer>,
}

impl std::fmt::Debug for PeerFinder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerFinder")
            .field("interval", &self.interval)
            .field("found", &self.found.len())
            .finish_non_exhaustive()
    }
}

impl PeerFinder {
    /// A finder that runs `search` when it must look.
    pub fn new(search: impl FnMut() -> Result<Vec<Peer>> + Send + 'static) -> Self {
        let start = Instant::now();
        Self::with_clock(search, PEER_SEARCH_INTERVAL, move || start.elapsed())
    }

    /// A finder with its own `interval` and `clock` (a monotonic time since any
    /// fixed moment).
    pub fn with_clock(
        search: impl FnMut() -> Result<Vec<Peer>> + Send + 'static,
        interval: Duration,
        clock: impl Fn() -> Duration + Send + 'static,
    ) -> Self {
        Self {
            search: Box::new(search),
            interval,
            clock: Box::new(clock),
            last: None,
            found: Vec::new(),
        }
    }

    /// The peers that take the grants of the server `server_uid`: the last
    /// answer when the last search is less than the interval old, a new search
    /// otherwise.
    ///
    /// # Errors
    ///
    /// What the search fails with (it is tried again at the next call).
    pub fn peers(&mut self, server_uid: &str) -> Result<Vec<Peer>> {
        let now = (self.clock)();
        if self
            .last
            .is_none_or(|last| now.saturating_sub(last) >= self.interval)
        {
            self.found = (self.search)()?;
            self.last = Some(now);
        }
        Ok(peers_of(&self.found, server_uid))
    }
}
