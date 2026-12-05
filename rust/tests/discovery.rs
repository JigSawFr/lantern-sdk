//! LAN discovery: the replies a client reads, and the datagram over UDP on
//! loopback.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use lantern_protocol::discovery::{
    Datagram, REQUEST, UdpDatagram, directed_broadcast, discover, read_reply,
};

const LOOP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn reply(extra: &str) -> Vec<u8> {
    format!(
        r#"{{"schema":1,"lantern":"server","port":8443,"versions":[1],"uid":"6f1c2a8e","name":"Living room shelf","base":"/api/lantern"{extra}}}"#
    )
    .into_bytes()
}

#[test]
fn a_reply_is_read_and_a_hint_only() {
    let found = read_reply(&reply(""), LOOP).unwrap();
    assert_eq!(found.url, "https://127.0.0.1:8443/");
    assert_eq!(found.base, "/api/lantern");
    assert_eq!(found.versions, [1]);
    let v6 = read_reply(&reply(""), "::1".parse().unwrap()).unwrap();
    assert_eq!(v6.url, "https://[::1]:8443/");
    let default = String::from_utf8(reply("")).unwrap().replace("8443", "443");
    assert_eq!(
        read_reply(default.as_bytes(), LOOP).unwrap().url,
        "https://127.0.0.1/"
    );
    let named = String::from_utf8(reply(""))
        .unwrap()
        .replace("Living room shelf", "A\\nB\\u0007C");
    assert_eq!(read_reply(named.as_bytes(), LOOP).unwrap().name, "A BC");
}

#[test]
fn a_reply_that_is_not_one_is_left_out() {
    let text = String::from_utf8(reply("")).unwrap();
    for bad in [
        text.replace("\"schema\":1", "\"schema\":2"),
        text.replace("\"server\"", "\"peer\""),
        text.replace("8443", "0"),
        text.replace("8443", "70000"),
        text.replace("[1]", "[]"),
        text.replace("[1]", "[0]"),
        text.replace("/api/lantern", "//evil.example.org"),
        text.replace("/api/lantern", "/a?b"),
        text.replace("6f1c2a8e", ""),
        "not json".to_owned(),
        "[]".to_owned(),
    ] {
        assert!(read_reply(bad.as_bytes(), LOOP).is_none(), "{bad}");
    }
    let big = reply(&format!(",\"x\":\"{}\"", "a".repeat(1300)));
    assert!(read_reply(&big, LOOP).is_none());
    assert!(read_reply(&[0xff, 0xfe], LOOP).is_none());
}

#[test]
fn the_broadcast_address_of_a_network() {
    let b = |a: &str, p| {
        directed_broadcast(a.parse().unwrap(), p)
            .unwrap()
            .to_string()
    };
    assert_eq!(b("192.168.1.20", 24), "192.168.1.255");
    assert_eq!(b("10.1.2.3", 8), "10.255.255.255");
    assert_eq!(b("10.1.2.3", 32), "10.1.2.3");
    assert_eq!(b("10.1.2.3", 0), "255.255.255.255");
    assert!(directed_broadcast(Ipv4Addr::LOCALHOST, 33).is_err());
}

#[test]
fn discovery_over_udp_takes_one_reply_per_server() {
    let server = UdpDatagram::bind(SocketAddr::new(LOOP, 0)).unwrap();
    let target = server.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let mut buffer = [0u8; 1500];
        let (n, _) = server
            .recv_from(&mut buffer, Duration::from_secs(5))
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..n], REQUEST);
    });
    let client = UdpDatagram::bind(SocketAddr::new(LOOP, 0)).unwrap();
    let client_addr = client.local_addr().unwrap();
    // The server above checks the request; replies come from a helper socket.
    let found = {
        let answerer = UdpDatagram::bind(SocketAddr::new(LOOP, 0)).unwrap();
        answerer.send_to(b"nonsense", client_addr).unwrap();
        answerer.send_to(&reply(""), client_addr).unwrap();
        answerer.send_to(&reply(""), client_addr).unwrap();
        discover(&client, &[target], Duration::from_millis(500)).unwrap()
    };
    handle.join().unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].name, "Living room shelf");
}

// Peers (SPEC.md § 19.5) and DNS-SD.

const PEER: &str = r#"{"schema":1,"lantern":"peer","uid":"p1","name":"Lea's Switch","port":47116,"base":"/lantern","tls":false,"slots":2,"servers":["s1","s2"]}"#;

#[test]
fn a_peers_reply_is_read_and_a_hint_only() {
    use lantern_protocol::discovery::read_peer_reply;
    let lan: IpAddr = "192.168.1.30".parse().unwrap();
    let peer = read_peer_reply(PEER.as_bytes(), lan).unwrap();
    assert_eq!(peer.url, "http://192.168.1.30:47116/lantern");
    assert_eq!((peer.slots, peer.servers.len()), (2, 2));
    assert_eq!(peer.name, "Lea's Switch");
    let bad = [
        ("a server's", PEER.replace("\"peer\"", "\"server\"")),
        (
            "a newer schema",
            PEER.replace("\"schema\":1", "\"schema\":2"),
        ),
        ("no slots", PEER.replace("\"slots\":2", "\"slots\":0")),
        ("nine slots", PEER.replace("\"slots\":2", "\"slots\":9")),
        ("port 0", PEER.replace("47116", "0")),
        ("port 65536", PEER.replace("47116", "65536")),
        ("a base with ?", PEER.replace("/lantern", "/l?x")),
        ("a base without /", PEER.replace("/lantern", "lantern")),
        ("servers not text", PEER.replace("[\"s1\",\"s2\"]", "[1]")),
        (
            "tls not a boolean",
            PEER.replace("\"tls\":false", "\"tls\":\"no\""),
        ),
        ("no uid", PEER.replace("\"uid\":\"p1\",", "")),
        ("not JSON", "peer".to_owned()),
        (
            "too long",
            format!("{}{}}}", &PEER[..PEER.len() - 1], " ".repeat(1300)),
        ),
        (
            "seventeen servers",
            PEER.replace(
                "[\"s1\",\"s2\"]",
                &format!("[{}]", vec!["\"s\""; 17].join(",")),
            ),
        ),
    ];
    for (name, doc) in bad {
        assert!(
            read_peer_reply(doc.as_bytes(), lan).is_none(),
            "{name} was read"
        );
    }
    // Plain HTTP from a public address: a grant never goes there (L-19.4-6).
    let public: IpAddr = "8.8.8.8".parse().unwrap();
    assert!(read_peer_reply(PEER.as_bytes(), public).is_none());
    let tls = PEER.replace("\"tls\":false", "\"tls\":true");
    assert!(read_peer_reply(tls.as_bytes(), public).is_some());
    // What a server says is not a peer's.
    assert!(read_peer_reply(&reply(""), lan).is_none());
    assert!(read_reply(PEER.as_bytes(), lan).is_none());
}

fn txt(pairs: &[(&str, &str)]) -> std::collections::HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

#[test]
fn dns_sd_advertisements_are_read() {
    use lantern_protocol::discovery::{from_txt, peer_from_txt};
    let lan: IpAddr = "10.0.0.7".parse().unwrap();
    let server = from_txt(
        lan,
        8443,
        &txt(&[("uid", "6f1c2a8e"), ("path", "/api/lantern"), ("v", "1,2")]),
        "Shelf",
    )
    .unwrap();
    assert_eq!(server.url, "https://10.0.0.7:8443/");
    assert_eq!(server.versions, [1, 2]);
    for pairs in [
        vec![("path", "/api"), ("v", "1")],
        vec![("uid", "u"), ("path", "api"), ("v", "1")],
        vec![("uid", "u"), ("path", "/api"), ("v", "x")],
        vec![("uid", "u"), ("path", "/api"), ("v", "0")],
        vec![("uid", "u"), ("path", "/api")],
    ] {
        assert!(
            from_txt(lan, 8443, &txt(&pairs), "n").is_none(),
            "{pairs:?}"
        );
    }
    assert!(
        from_txt(
            lan,
            0,
            &txt(&[("uid", "u"), ("path", "/a"), ("v", "1")]),
            "n"
        )
        .is_none()
    );

    let peer = peer_from_txt(
        lan,
        47116,
        &txt(&[
            ("servers", "s1,s2"),
            ("path", "/lantern"),
            ("v", "1"),
            ("tls", "0"),
        ]),
        "Console",
    )
    .unwrap();
    assert_eq!(peer.url, "http://10.0.0.7:47116/lantern");
    assert_eq!((peer.servers.len(), peer.tls, peer.slots), (2, false, 1));
    for pairs in [
        vec![("servers", "s1"), ("path", "/lantern"), ("v", "1")],
        vec![
            ("servers", "s1"),
            ("path", "/lantern"),
            ("v", "x"),
            ("tls", "0"),
        ],
        vec![
            ("servers", "s1"),
            ("path", "lantern"),
            ("v", "1"),
            ("tls", "0"),
        ],
        vec![
            ("servers", "s1"),
            ("path", "/lantern"),
            ("v", "1"),
            ("tls", "2"),
        ],
    ] {
        assert!(
            peer_from_txt(lan, 1, &txt(&pairs), "n").is_none(),
            "{pairs:?}"
        );
    }
    // Plain HTTP at a public address is no peer's.
    let public: IpAddr = "8.8.8.8".parse().unwrap();
    let plain = txt(&[("servers", "s"), ("path", "/l"), ("v", "1"), ("tls", "0")]);
    assert!(peer_from_txt(public, 1, &plain, "n").is_none());
}

#[test]
fn a_link_local_address_keeps_its_zone_in_the_url() {
    use lantern_protocol::discovery::{from_txt_zone, peer_from_txt_zone};
    let server_txt = txt(&[("uid", "6f1c2a8e"), ("path", "/api/lantern"), ("v", "1")]);
    let link: IpAddr = "fe80::1".parse().unwrap();
    let found = from_txt_zone(link, Some("eth0"), 443, &server_txt, "Shelf").unwrap();
    assert_eq!(found.url, "https://[fe80::1%25eth0]/");
    assert_eq!(found.zone.as_deref(), Some("eth0"));
    // A zone with a character outside the unreserved ones is percent-encoded.
    let odd = from_txt_zone(link, Some("Wi Fi/1"), 8443, &server_txt, "Shelf").unwrap();
    assert_eq!(odd.url, "https://[fe80::1%25Wi%20Fi%2F1]:8443/");
    // No zone, an empty one, or an address that is not link-local: none kept.
    for (address, zone) in [
        (link, None),
        (link, Some("")),
        ("2001:db8::1".parse().unwrap(), Some("eth0")),
        ("10.0.0.7".parse().unwrap(), Some("eth0")),
    ] {
        let found = from_txt_zone(address, zone, 443, &server_txt, "Shelf").unwrap();
        assert_eq!(found.zone, None);
        assert!(!found.url.contains('%'), "{}", found.url);
    }

    let peer_txt = txt(&[("path", "/lantern"), ("v", "1"), ("tls", "1")]);
    let peer = peer_from_txt_zone(link, Some("eth0"), 47116, &peer_txt, "Console").unwrap();
    assert_eq!(peer.url, "https://[fe80::1%25eth0]:47116/lantern");
}
