//! DNS-SD over multicast DNS, the server's side (SPEC.md § 4.1, RFC 6762,
//! RFC 6763): a responder that advertises the server as `_lantern._tcp`, with
//! the TXT keys `uid`, `path` and `v`.
//!
//! [`Responder::reply`] is the answer to one datagram, without input or
//! output; [`Responder::serve`] reads a UDP socket the application bound (to
//! port 5353, with the address reusable, since other responders share it) until
//! it fails. It answers the questions for the service type (PTR), its instance
//! (SRV, TXT), its host name (A) and the list of services
//! (`_services._dns-sd._udp`): by multicast to a querier on port 5353 that does
//! not ask for a unicast reply, and by unicast otherwise, to a one-shot query
//! from another port as the conformance suite sends (RFC 6762 § 6.7). IPv4
//! only; one service per responder. Names and TXT values are cut to DNS's
//! limits (63 bytes a label, 255 a string).
//!
//! ```
//! use lantern_protocol::server::mdns::Responder;
//!
//! let responder = Responder::new(
//!     "_lantern._tcp",
//!     "Living room shelf",
//!     443,
//!     &[("uid", "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f"), ("path", "/api/lantern"), ("v", "1")],
//!     "lantern-3d5c7e1a",
//! );
//! assert!(!responder.announcement("192.168.1.20".parse().unwrap()).is_empty());
//! ```

use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};

use super::Server;
use super::discovery::is_local;

/// The multicast group of mDNS.
pub const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
/// The port of mDNS.
pub const PORT: u16 = 5353;

const A: u16 = 1;
const PTR: u16 = 12;
const TXT: u16 = 16;
const SRV: u16 = 33;
const ANY: u16 = 255;
const IN: u16 = 1;
const FLUSH: u16 = 0x8000;
const QU: u16 = 0x8000;
const TTL: u32 = 4500;
const HOST_TTL: u32 = 120;
const LEGACY_TTL: u32 = 10;
const SERVICES: &str = "_services._dns-sd._udp.local";
/// A datagram of mDNS is read to this size.
const DATAGRAM: usize = 9000;

/// A name's wire form, uncompressed; a label may hold a dot escaped as `\.`.
fn encode_name(name: &str) -> Vec<u8> {
    let mut parts: Vec<Vec<u8>> = Vec::new();
    let mut part = String::new();
    let mut escaped = false;
    for c in name.trim_end_matches('.').chars() {
        if escaped {
            part.push(c);
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == '.' {
            parts.push(std::mem::take(&mut part).into_bytes());
        } else {
            part.push(c);
        }
    }
    parts.push(part.into_bytes());
    let mut out = Vec::new();
    for part in parts {
        let raw = part.get(..part.len().min(63)).unwrap_or_default();
        out.push(u8::try_from(raw.len()).unwrap_or(63));
        out.extend_from_slice(raw);
    }
    out.push(0);
    out
}

/// The name at `pos` in lower case (a dot inside a label escaped), and the
/// position after it; `None` when it is malformed.
fn decode_name(data: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut parts: Vec<String> = Vec::new();
    let mut end = None;
    let mut hops = 0;
    loop {
        let n = usize::from(*data.get(pos)?);
        if n == 0 {
            pos += 1;
            break;
        }
        if n & 0xC0 == 0xC0 {
            let target = ((n & 0x3F) << 8) | usize::from(*data.get(pos + 1)?);
            end.get_or_insert(pos + 2);
            // A pointer goes back, never forward, and not forever.
            if target >= pos || hops > 16 {
                return None;
            }
            pos = target;
            hops += 1;
            continue;
        }
        if n & 0xC0 != 0 {
            return None;
        }
        let label = data.get(pos + 1..pos + 1 + n)?;
        parts.push(String::from_utf8_lossy(label).replace('.', "\\."));
        pos += 1 + n;
    }
    Some((parts.join(".").to_lowercase(), end.unwrap_or(pos)))
}

fn record(name: &str, rtype: u16, ttl: u32, rdata: &[u8], flush: bool) -> Vec<u8> {
    let mut out = encode_name(name);
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&(IN | if flush { FLUSH } else { 0 }).to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&u16::try_from(rdata.len()).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(rdata);
    out
}

fn txt_data(txt: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (key, value) in txt {
        let raw = format!("{key}={value}").into_bytes();
        let raw = raw.get(..raw.len().min(255)).unwrap_or_default();
        out.push(u8::try_from(raw.len()).unwrap_or(255));
        out.extend_from_slice(raw);
    }
    if out.is_empty() {
        out.push(0);
    }
    out
}

struct Question {
    name: String,
    qtype: u16,
    unicast: bool,
}

/// `(id, questions, the end of the questions)` of a query; `None` when the
/// datagram is not one.
fn questions(data: &[u8]) -> Option<(u16, Vec<Question>, usize)> {
    let word = |at: usize| -> Option<u16> {
        Some(u16::from_be_bytes([*data.get(at)?, *data.get(at + 1)?]))
    };
    if data.len() < 12 {
        return None;
    }
    let (id, flags, count) = (word(0)?, word(2)?, word(4)?);
    if flags & 0x8000 != 0 {
        return None; // a response
    }
    let mut pos = 12;
    let mut out = Vec::new();
    for _ in 0..count.min(32) {
        let (name, next) = decode_name(data, pos)?;
        let (qtype, class) = (word(next)?, word(next + 2)?);
        pos = next + 4;
        out.push(Question {
            name,
            qtype,
            unicast: class & QU != 0,
        });
    }
    Some((id, out, pos))
}

/// Where the answer to a datagram goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Destination {
    /// To the querier alone.
    Unicast(SocketAddr),
    /// To the group of mDNS, on its port.
    Multicast,
}

/// An answer to a datagram: its bytes, and where it goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The message.
    pub message: Vec<u8>,
    /// Where to send it.
    pub to: Destination,
}

/// Advertises one service: `service` (`_lantern._tcp`), `instance` (the
/// server's name), its TCP `port`, its TXT keys, and a `host` label whose
/// address is the one the querier reaches.
#[derive(Debug, Clone)]
pub struct Responder {
    service: String,
    instance: String,
    port: u16,
    txt: Vec<(String, String)>,
    host: String,
}

impl Responder {
    /// A responder for `service` (`_lantern._tcp`, without `.local`), named
    /// `instance`, which answers TCP on `port`, with `txt` and the host label
    /// `host` (`lantern-3d5c7e1a`).
    #[must_use]
    pub fn new(service: &str, instance: &str, port: u16, txt: &[(&str, &str)], host: &str) -> Self {
        let service = format!("{}.local", service.trim_end_matches('.'));
        let label: String = instance
            .replace('\\', "")
            .replace('.', "\\.")
            .chars()
            .take(63)
            .collect();
        Self {
            instance: format!("{label}.{service}"),
            service,
            port,
            txt: txt
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            host: format!("{}.local", host.chars().take(63).collect::<String>()),
        }
    }

    /// The responder of `server`, which answers HTTPS on `https_port`: the
    /// service `_lantern._tcp` named as the server, with the TXT keys
    /// `uid=<uid>`, `path=<base>` and `v=1` (SPEC.md § 4.1, L-4.1-4).
    #[must_use]
    pub fn for_server(server: &Server, https_port: u16) -> Self {
        let uid = server.uid();
        Self::new(
            "_lantern._tcp",
            server.name(),
            https_port,
            &[("uid", uid), ("path", server.base()), ("v", "1")],
            &format!("lantern-{}", uid.get(..8).unwrap_or(uid)),
        )
    }

    fn answers(
        &self,
        asked: &[Question],
        address: Ipv4Addr,
        legacy: bool,
    ) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let ttl = if legacy { LEGACY_TTL } else { TTL };
        let host_ttl = if legacy { LEGACY_TTL } else { HOST_TTL };
        let flush = !legacy;
        let mut srv_data = Vec::new();
        srv_data.extend_from_slice(&[0, 0, 0, 0]);
        srv_data.extend_from_slice(&self.port.to_be_bytes());
        srv_data.extend_from_slice(&encode_name(&self.host));
        let srv = record(&self.instance, SRV, host_ttl, &srv_data, flush);
        let txt = record(&self.instance, TXT, ttl, &txt_data(&self.txt), flush);
        let a = record(&self.host, A, host_ttl, &address.octets(), flush);
        let (service, instance, host) = (
            self.service.to_lowercase(),
            self.instance.to_lowercase(),
            self.host.to_lowercase(),
        );
        let mut answers: Vec<Vec<u8>> = Vec::new();
        let mut extra: Vec<Vec<u8>> = Vec::new();
        for q in asked {
            let any = q.qtype == PTR || q.qtype == ANY;
            if q.name == service && any {
                answers.push(record(
                    &self.service,
                    PTR,
                    ttl,
                    &encode_name(&self.instance),
                    false,
                ));
                extra.extend([srv.clone(), txt.clone(), a.clone()]);
            } else if q.name == SERVICES && any {
                answers.push(record(
                    SERVICES,
                    PTR,
                    ttl,
                    &encode_name(&self.service),
                    false,
                ));
            } else if q.name == instance {
                if q.qtype == SRV || q.qtype == ANY {
                    answers.push(srv.clone());
                    extra.push(a.clone());
                }
                if q.qtype == TXT || q.qtype == ANY {
                    answers.push(txt.clone());
                }
            } else if q.name == host && (q.qtype == A || q.qtype == ANY) {
                answers.push(a.clone());
            }
        }
        let mut kept: Vec<Vec<u8>> = Vec::new();
        for record in extra {
            if !answers.contains(&record) && !kept.contains(&record) {
                kept.push(record);
            }
        }
        (answers, kept)
    }

    /// The answer to one datagram `data` from `from`, with `address` the
    /// address of this host that the querier reaches (the A record), or `None`
    /// to stay silent: for a datagram that is no query, that asks for nothing
    /// this responder has, or comes from outside the local networks (multicast
    /// DNS is for the link). `multicast`: whether the application joined the
    /// group; without it, every answer is unicast.
    #[must_use]
    pub fn reply(
        &self,
        data: &[u8],
        from: SocketAddr,
        address: Ipv4Addr,
        multicast: bool,
    ) -> Option<Answer> {
        if !is_local(from.ip()) {
            return None;
        }
        let (id, asked, end) = questions(data)?;
        // A one-shot query comes from another port than 5353: it gets a
        // unicast answer that echoes its questions (RFC 6762 § 6.7).
        let legacy = from.port() != PORT;
        let (answers, extra) = self.answers(&asked, address, legacy);
        if answers.is_empty() {
            return None;
        }
        let count = |n: usize| u16::try_from(n).unwrap_or(u16::MAX).to_be_bytes();
        let mut message = Vec::new();
        message.extend_from_slice(&if legacy { id } else { 0 }.to_be_bytes());
        message.extend_from_slice(&0x8400u16.to_be_bytes());
        message.extend_from_slice(&count(if legacy { asked.len() } else { 0 }));
        message.extend_from_slice(&count(answers.len()));
        message.extend_from_slice(&[0, 0]);
        message.extend_from_slice(&count(extra.len()));
        if legacy {
            message.extend_from_slice(data.get(12..end)?);
        }
        for record in answers.iter().chain(&extra) {
            message.extend_from_slice(record);
        }
        let unicast = legacy || asked.iter().any(|q| q.unicast) || !multicast;
        Some(Answer {
            message,
            to: if unicast {
                Destination::Unicast(from)
            } else {
                Destination::Multicast
            },
        })
    }

    /// The unsolicited response a server sends when it starts: the service's
    /// records, for the group.
    #[must_use]
    pub fn announcement(&self, address: Ipv4Addr) -> Vec<u8> {
        let asked = [Question {
            name: self.service.to_lowercase(),
            qtype: PTR,
            unicast: false,
        }];
        let (answers, extra) = self.answers(&asked, address, false);
        let count = |n: usize| u16::try_from(n).unwrap_or(u16::MAX).to_be_bytes();
        let mut message = vec![0, 0];
        message.extend_from_slice(&0x8400u16.to_be_bytes());
        message.extend_from_slice(&[0, 0]);
        message.extend_from_slice(&count(answers.len()));
        message.extend_from_slice(&[0, 0]);
        message.extend_from_slice(&count(extra.len()));
        for record in answers.iter().chain(&extra) {
            message.extend_from_slice(record);
        }
        message
    }

    /// Joins the group of mDNS on `socket`; false when there is no multicast
    /// here (a container): one-shot unicast queries are answered all the same.
    #[must_use]
    pub fn join(socket: &UdpSocket) -> bool {
        socket
            .join_multicast_v4(&GROUP, &Ipv4Addr::UNSPECIFIED)
            .is_ok()
            && socket.set_multicast_ttl_v4(255).is_ok()
    }

    /// Answers on `socket` until a read fails, and announces the service once.
    /// The application bound it (to [`PORT`], reusable, `0.0.0.0`); `address`
    /// is the A record, or by default the address of this host that the
    /// querier reaches.
    ///
    /// # Errors
    ///
    /// The error that ended the reading (the socket was closed or broken).
    pub fn serve(&self, socket: &UdpSocket, address: Option<Ipv4Addr>) -> io::Result<()> {
        let multicast = Self::join(socket);
        let port = socket.local_addr()?.port();
        let own = |peer: SocketAddr| address.unwrap_or_else(|| route_address(peer.ip()));
        if multicast {
            let message = self.announcement(own(SocketAddr::from((GROUP, port))));
            // An announcement that cannot be sent is not the reading's end.
            let _ = socket.send_to(&message, (GROUP, port));
        }
        let mut buffer = vec![0u8; DATAGRAM];
        loop {
            let (n, from) = socket.recv_from(&mut buffer)?;
            let data = buffer.get(..n).unwrap_or_default();
            if let Some(answer) = self.reply(data, from, own(from), multicast) {
                let to = match answer.to {
                    Destination::Unicast(to) => to,
                    Destination::Multicast => SocketAddr::from((GROUP, port)),
                };
                let _ = socket.send_to(&answer.message, to);
            }
        }
    }
}

/// The address of this host that `peer` reaches: the one a datagram to it
/// leaves from, or loopback.
fn route_address(peer: std::net::IpAddr) -> Ipv4Addr {
    let found = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).and_then(|probe| {
        probe.connect((peer, 9))?;
        probe.local_addr()
    });
    match found.map(|a| a.ip()) {
        Ok(std::net::IpAddr::V4(v4)) => v4,
        _ => Ipv4Addr::LOCALHOST,
    }
}
