//! Mirrors, grants and peers (SPEC.md § 19): what a client checks of a
//! mirror's address, what a grant says and whether it verifies, and the
//! addresses a peer is reached at.
//!
//! A file comes from a mirror or a peer only by its hash: whatever they serve
//! is checked by its size and SHA-256 before anything is kept (L-19.1-1), and
//! they get no credential of the server (L-19.1-2).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};

use serde_json::Value;
use url::{Host, Url};

use crate::bytes::{from_base64, from_base64url};
use crate::error::{Error, Result};
use crate::generated::models::{HandshakePeers, Mirror};
use crate::http::is_loopback;
use crate::limits::{IJSON_INTEGER, load_json};
use crate::signatures::{DeviceKey, ed25519_verify, to_base64url};
use crate::spki::is_sha256_hex;

/// A grant's `purpose` (SPEC.md § 19.3).
pub const GRANT_PURPOSE: &str = "lantern-grant-1";
/// A grant's longest text (SPEC.md § 13).
pub const GRANT_LIMIT: usize = 1024;
/// The longest life of a grant, in seconds (SPEC.md § 19.3).
pub const GRANT_LIFETIME_LIMIT: i64 = 900;
/// A file's mirrors, at most (SPEC.md § 19.2).
pub const MIRRORS_LIMIT: usize = 8;
/// The header a peer reads a grant from (SPEC.md § 19.4).
pub const GRANT_HEADER: &str = "Lantern-Grant";
/// The DNS-SD service type of peers (SPEC.md § 19.5).
pub const PEER_SERVICE: &str = "_lantern-peer._tcp.local.";

/// The length of an Ed25519 signature, in base64url without padding.
const SIGNATURE_TEXT: usize = 86;
/// The longest address of a mirror.
const MIRROR_URL: usize = 4096;

/// What a grant says (SPEC.md § 19.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantPayload {
    /// When it ends, in Unix seconds.
    pub exp: i64,
    /// Always [`GRANT_PURPOSE`].
    pub purpose: String,
    /// The file it names, SHA-256 in hex.
    pub sha256: String,
    /// The file's size.
    pub size: i64,
    /// The `uid` of the server that gave it.
    pub uid: String,
}

/// A grant's payload: the UTF-8 bytes of the object with these keys in this
/// order and no space (SPEC.md § 19.3).
///
/// # Errors
///
/// [`Error::Document`] for a `sha256` that is not 64 lower-case hex digits, or
/// a `size` or `exp` that is not an integer from 0 to 2^53-1.
pub fn make_grant_payload(uid: &str, sha256: &str, size: i64, exp: i64) -> Result<Vec<u8>> {
    if !lower_hex(sha256) {
        return Err(Error::field("64 lower-case hex digits", "sha256"));
    }
    let range = 0..=i64::try_from(IJSON_INTEGER).unwrap_or(i64::MAX);
    if !range.contains(&size) || !range.contains(&exp) {
        return Err(Error::field("integers from 0 to 2^53-1", "size and exp"));
    }
    let uid = serde_json::to_string(uid).map_err(|_| Error::field("not text", "uid"))?;
    Ok(format!(
        r#"{{"exp":{exp},"purpose":"{GRANT_PURPOSE}","sha256":"{sha256}","size":{size},"uid":{uid}}}"#
    )
    .into_bytes())
}

/// A grant signed by a server's grant key: `<payload>.<signature>`, each in
/// base64url without padding.
///
/// # Errors
///
/// As [`make_grant_payload`].
pub fn sign_grant(key: &DeviceKey, uid: &str, sha256: &str, size: i64, exp: i64) -> Result<String> {
    let payload = make_grant_payload(uid, sha256, size, exp)?;
    Ok(format!(
        "{}.{}",
        to_base64url(&payload),
        to_base64url(&key.sign(&payload))
    ))
}

pub(crate) fn lower_hex(text: &str) -> bool {
    is_sha256_hex(text) && !text.bytes().any(|b| b.is_ascii_uppercase())
}

/// A grant's payload as it reads, unverified; `None` when it is not of a
/// grant's form. Only the canonical bytes are a grant: another spelling of
/// the same object is not.
#[must_use]
pub fn grant_contents(grant: &str) -> Option<GrantPayload> {
    if grant.len() > GRANT_LIMIT {
        return None;
    }
    let (body, signature) = grant.split_once('.')?;
    if signature.len() != SIGNATURE_TEXT {
        return None;
    }
    let payload = from_base64url(body)?;
    from_base64url(signature)?;
    let document = load_json(&payload, GRANT_LIMIT, "grant").ok()?;
    let object = document.as_object()?;
    let number = |name: &str| object.get(name).and_then(Value::as_i64);
    let text = |name: &str| object.get(name).and_then(Value::as_str);
    let (exp, size) = (number("exp")?, number("size")?);
    let (purpose, sha256, uid) = (text("purpose")?, text("sha256")?, text("uid")?);
    if purpose != GRANT_PURPOSE || !lower_hex(sha256) {
        return None;
    }
    if make_grant_payload(uid, sha256, size, exp).ok()? != payload {
        return None;
    }
    Some(GrantPayload {
        exp,
        purpose: purpose.to_owned(),
        sha256: sha256.to_owned(),
        size,
        uid: uid.to_owned(),
    })
}

/// The payload of a grant that verifies (SPEC.md § 19.4): signed by the grant
/// key of the server whose `uid` it names, among `keys` (`uid` → the
/// handshake's `peers.key`, in base64), and not past at `now` (Unix seconds);
/// `None` otherwise. The signature is checked by the strict equation
/// (L-8.4-4).
#[must_use]
pub fn verify_grant<S: std::hash::BuildHasher>(
    grant: &str,
    keys: &HashMap<String, String, S>,
    now: i64,
) -> Option<GrantPayload> {
    let contents = grant_contents(grant)?;
    let key = from_base64(keys.get(&contents.uid)?)?;
    if key.len() != 32 || contents.exp < now {
        return None;
    }
    let (body, signature) = grant.split_once('.')?;
    ed25519_verify(&key, &from_base64url(body)?, &from_base64url(signature)?).then_some(contents)
}

/// The 32 bytes of a handshake's `peers.key`; `None` when it is not one.
#[must_use]
pub fn grant_key(peers: &HandshakePeers) -> Option<[u8; 32]> {
    <[u8; 32]>::try_from(from_base64(&peers.key)?).ok()
}

/// Whether `host` (an address, IPv6 in brackets or not) is of a private
/// network: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7` or
/// `fe80::/10` (SPEC.md § 19.2). A name is not: what it resolves to is not
/// known here.
#[must_use]
pub fn is_private_address(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let host = host.split('%').next().unwrap_or(host);
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => a.is_private(),
        Ok(IpAddr::V6(a)) => private_v6(a),
        Err(_) => false,
    }
}

fn private_v6(address: Ipv6Addr) -> bool {
    if let Some(v4) = address.to_ipv4_mapped() {
        return v4.is_private();
    }
    let first = address.segments()[0];
    first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80
}

/// Whether plain HTTP may go to `host`: a private network's (SPEC.md § 19.2),
/// or loopback (§ 2, for testing).
#[must_use]
pub fn plain_http_to_peer(host: &str) -> bool {
    is_private_address(host) || is_loopback(host)
}

/// Whether a client may read a mirror at `address` (SPEC.md § 19.2,
/// L-19.2-1): absolute, `https`, or `http` at an address of a private network
/// (or loopback, as § 2 allows for testing); no credentials, no fragment.
#[must_use]
pub fn mirror_allowed(address: &str) -> bool {
    if address.len() > MIRROR_URL
        || address
            .bytes()
            .any(|b| b <= b' ' || b == 0x7f || b == b'\\' || b == b'#')
    {
        return false;
    }
    let Some((scheme, rest)) = address.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let Ok(parsed) = Url::parse(address) else {
        return false;
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    let host = match parsed.host() {
        Some(Host::Domain(d)) => d.to_owned(),
        Some(Host::Ipv4(a)) => a.to_string(),
        Some(Host::Ipv6(a)) => a.to_string(),
        None => return false,
    };
    match scheme.to_ascii_lowercase().as_str() {
        "https" => true,
        "http" => plain_http_to_peer(&host),
        _ => false,
    }
}

/// The mirrors of a file a client may read, at most 8 (SPEC.md § 19.2); the
/// others are passed by.
#[must_use]
pub fn usable_mirrors(mirrors: &[Mirror]) -> Vec<String> {
    mirrors
        .iter()
        .take(MIRRORS_LIMIT)
        .filter(|m| mirror_allowed(&m.url))
        .map(|m| m.url.clone())
        .collect()
}

/// A peer found on the network (SPEC.md § 19.5): where it serves, and whose
/// grants it takes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Peer {
    /// Its address.
    pub address: IpAddr,
    /// Its port.
    pub port: u16,
    /// Its `base` path.
    pub base: String,
    /// Whether it speaks HTTPS (with a certificate of its own that nobody
    /// pins, § 19.4).
    pub tls: bool,
    /// Its own `uid` (empty when only DNS-SD told of it).
    pub uid: String,
    /// Its `name`, bounded and on one line.
    pub name: String,
    /// The downloads it serves at once, 1 to 8.
    pub slots: u8,
    /// The `uid`s of the servers whose grants it takes.
    pub servers: Vec<String>,
    /// `<scheme>://<address>:<port><base>`: where its route is.
    pub url: String,
}

/// An address as the host of a URL; an IPv6 link-local address keeps its zone
/// (the interface it is reached on, `eth0`), written `%25eth0` (RFC 6874). A
/// zone on any other address is dropped, and a character outside the
/// unreserved ones of a zone is percent-encoded.
pub(crate) fn scoped_host(address: IpAddr, zone: Option<&str>) -> String {
    match address {
        IpAddr::V4(a) => a.to_string(),
        IpAddr::V6(a) => match zone.filter(|z| !z.is_empty() && a.is_unicast_link_local()) {
            Some(zone) => {
                use std::fmt::Write as _;
                let mut out = format!("[{a}%25");
                for byte in zone.bytes().take(64) {
                    if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                        out.push(char::from(byte));
                    } else {
                        let _ = write!(out, "%{byte:02X}");
                    }
                }
                out.push(']');
                out
            }
            None => format!("[{a}]"),
        },
    }
}

/// A peer's base URL: plain HTTP only at an address of a private network or
/// loopback (L-19.4-6).
///
/// # Errors
///
/// [`Error::InsecureTransport`] for plain HTTP to another address.
pub fn peer_url(address: IpAddr, port: u16, base: &str, tls: bool) -> Result<String> {
    peer_url_zone(address, None, port, base, tls)
}

/// [`peer_url`] for an IPv6 link-local address with its `zone` (`eth0`): the
/// URL carries it as `%25eth0` (RFC 6874).
///
/// # Errors
///
/// [`Error::InsecureTransport`] for plain HTTP to another address.
pub fn peer_url_zone(
    address: IpAddr,
    zone: Option<&str>,
    port: u16,
    base: &str,
    tls: bool,
) -> Result<String> {
    if !tls && !plain_http_to_peer(&address.to_string()) {
        return Err(Error::InsecureTransport(format!(
            "{address}: a grant goes over plain HTTP only to a private network (SPEC.md § 19.4)"
        )));
    }
    let scheme = if tls { "https" } else { "http" };
    Ok(format!(
        "{scheme}://{}:{port}{}",
        scoped_host(address, zone),
        base.trim_end_matches('/')
    ))
}

/// The address of a file on a peer: `<peer base>/v1/blobs/sha256/<hex>`. The
/// peer's own address is checked again: a grant never goes over plain HTTP to
/// an address outside a private network (L-19.4-6).
///
/// # Errors
///
/// [`Error::Document`] for a `sha256` that is not 64 lower-case hex digits or
/// an address that is not a peer's; [`Error::InsecureTransport`] for plain
/// HTTP to a public address.
pub fn blob_url(peer: &str, sha256: &str) -> Result<String> {
    if !lower_hex(sha256) {
        return Err(Error::field("64 lower-case hex digits", "sha256"));
    }
    let parsed = Url::parse(peer)
        .ok()
        .filter(|u| {
            u.username().is_empty()
                && u.password().is_none()
                && u.query().is_none()
                && u.fragment().is_none()
        })
        .ok_or_else(|| Error::field("not a peer's address", "peer"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| Error::field("not a peer's address", "peer"))?;
    match parsed.scheme() {
        "https" => {}
        "http" if plain_http_to_peer(host) => {}
        "http" => {
            return Err(Error::InsecureTransport(format!(
                "{host}: a grant goes over plain HTTP only to a private network (SPEC.md § 19.4)"
            )));
        }
        _ => return Err(Error::field("not a peer's address", "peer")),
    }
    Ok(format!(
        "{}/v1/blobs/sha256/{sha256}",
        peer.trim_end_matches('/')
    ))
}
