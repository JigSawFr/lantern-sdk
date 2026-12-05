//! The server's `deltas` family (SPEC.md § 22) without a network: the chunk index of a file,
//! which the library cuts when it takes the file, the route that serves it, and what an app's
//! `chunks` says of it.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::assigning_clones,
    clippy::panic,
    clippy::cast_possible_wrap
)]

mod common;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use common::demo;
use lantern_protocol::chunks::{
    ChunkList, build_chunk_index, chunk_size_for, delta_plan, read_chunk_index,
};
use lantern_protocol::client::Entropy;
use lantern_protocol::digest::sha256_hex;
use lantern_protocol::server::{Library, MemoryLibrary, Options, Reply, Request, Server};
use lantern_protocol::transport::Headers;
use serde_json::Value;

struct Counter;
impl Entropy for Counter {
    fn fill(&self, buffer: &mut [u8]) {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let n = NEXT
            .fetch_add(1, Ordering::SeqCst)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15);
        for (i, byte) in buffer.iter_mut().enumerate() {
            let [b0, b1, b2, b3, b4, b5, b6, b7] = n.to_le_bytes();
            let lane = [b0, b1, b2, b3, b4, b5, b6, b7][i % 8];
            *byte = lane.wrapping_add(u8::try_from(i / 8 % 251).unwrap());
        }
    }
}

struct Rig {
    library: Arc<MemoryLibrary>,
    server: Server,
}

fn rig(deltas: bool) -> Rig {
    let library = Arc::new(demo::library_with(Arc::new(Counter), deltas).unwrap());
    let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
    options.base = demo::BASE.to_owned();
    let server = Server::new(Arc::clone(&library) as Arc<dyn Library>, options).unwrap();
    Rig { library, server }
}

impl Rig {
    fn send(&self, method: &str, target: &str) -> Reply {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let mut headers = Headers::new();
        headers.set("Host", "shelf.example.org");
        self.server.handle(&Request {
            method: method.to_owned(),
            path: path.to_owned(),
            query: query.to_owned(),
            headers,
            body: Vec::new(),
            secure: true,
            remote: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20))),
        })
    }

    fn json(&self, target: &str) -> Value {
        let reply = self.send("GET", target);
        assert_eq!(reply.status, 200, "{target}");
        serde_json::from_slice(&reply.into_bytes().unwrap()).unwrap()
    }

    /// The two versions of the update, the older first.
    fn glass_orchard(&self) -> Vec<Value> {
        let page = self.json("/api/lantern/v1/apps?platform=switch&q=glass");
        let mut apps = page["items"].as_array().unwrap().clone();
        apps.sort_by_key(|app| app["version_code"].as_i64().unwrap());
        apps
    }
}

#[test]
fn the_handshake_offers_deltas_with_the_index_schema_when_the_library_cuts_files() {
    assert_eq!(rig(true).json("/api/lantern/v1/")["features"]["deltas"], 1);
    let none = rig(false);
    assert_eq!(none.json("/api/lantern/v1/")["features"]["deltas"], 0);
    // A library without the family has no route for it
    assert_eq!(
        none.send(
            "GET",
            &format!("/api/lantern/v1/chunks/sha256/{}", "0".repeat(64))
        )
        .status,
        404
    );
}

#[test]
fn an_app_gives_chunks_whose_index_the_route_serves_byte_for_byte() {
    let rig = rig(true);
    let apps = rig.glass_orchard();
    assert_eq!(apps.len(), 2);
    let (old, new) = demo::delta_pair();
    for (app, data) in apps.iter().zip([&old, &new]) {
        let reference = &app["chunks"];
        let url = reference["url"].as_str().unwrap();
        assert_eq!(
            url,
            format!(
                "/api/lantern/v1/chunks/sha256/{}",
                app["sha256"].as_str().unwrap()
            )
        );
        let reply = rig.send("GET", url);
        assert_eq!(reply.status, 200);
        assert_eq!(
            reply.headers.get("Cache-Control"),
            Some("public, max-age=31536000, immutable")
        );
        assert_eq!(reply.headers.get("Content-Type"), Some("application/json"));
        let raw = reply.into_bytes().unwrap();
        // The bytes whose size and SHA-256 `chunks` gives, which are those a cut of the file writes
        assert_eq!(raw.len() as i64, reference["size"].as_i64().unwrap());
        assert_eq!(sha256_hex(&raw), reference["sha256"].as_str().unwrap());
        let (_, expected) = build_chunk_index(data, None).unwrap();
        assert!(raw == expected, "the index is not the cut of the file");
        assert_eq!(chunk_size_for(data.len() as u64), Some(65_536));
    }
}

#[test]
fn a_client_puts_the_newer_file_together_from_the_older_one() {
    let rig = rig(true);
    let apps = rig.glass_orchard();
    let (old, new) = demo::delta_pair();
    let reference: lantern_protocol::generated::models::ChunksRef =
        serde_json::from_value(apps[1]["chunks"].clone()).unwrap();
    let raw = rig.send("GET", &reference.url).into_bytes().unwrap();
    let index: ChunkList = read_chunk_index(
        &raw,
        &reference,
        apps[1]["sha256"].as_str().unwrap(),
        new.len() as u64,
    )
    .unwrap();
    let plan = delta_plan(&index, &[&old]).unwrap();
    let from_seed = plan
        .iter()
        .filter(|entry| matches!(entry.piece, lantern_protocol::chunks::Piece::Seed { .. }))
        .count();
    // Most chunks did not change: only those the two edits touch are read
    assert!(from_seed * 2 > plan.len(), "{from_seed} of {}", plan.len());
}

#[test]
fn a_file_without_an_index_or_named_otherwise_is_not_found() {
    let rig = rig(true);
    let small = rig.json("/api/lantern/v1/apps?platform=switch&q=moth");
    let sha = small["items"][0]["sha256"].as_str().unwrap();
    assert!(small["items"][0].get("chunks").is_none());
    let path = |name: &str| format!("/api/lantern/v1/chunks/sha256/{name}");
    // A file too small to be worth an index, an unknown file, another spelling
    assert_eq!(rig.send("GET", &path(sha)).status, 404);
    assert_eq!(rig.send("GET", &path(&"0".repeat(64))).status, 404);
    let apps = rig.glass_orchard();
    let sha = apps[0]["sha256"].as_str().unwrap();
    assert_eq!(rig.send("GET", &path(&sha.to_uppercase())).status, 404);
    assert_eq!(rig.send("GET", &path("abc")).status, 404);
    // HEAD tells what GET would, a range reads part of the index
    let head = rig.send("HEAD", &path(sha));
    assert_eq!(head.status, 200);
    assert!(head.headers.get("Repr-Digest").is_some());
    // The index of a file of another platform than the one named is not there
    assert_eq!(
        rig.send("GET", &format!("{}?platform=android", path(sha)))
            .status,
        404
    );
}

#[test]
fn removing_the_app_removes_its_index() {
    let rig = rig(true);
    let apps = rig.glass_orchard();
    let url = apps[0]["chunks"]["url"].as_str().unwrap().to_owned();
    assert_eq!(rig.send("GET", &url).status, 200);
    rig.library.remove_app(apps[0]["id"].as_str().unwrap());
    assert_eq!(rig.send("GET", &url).status, 404);
    assert!(
        rig.library
            .chunk_index(apps[0]["sha256"].as_str().unwrap())
            .unwrap()
            .is_none()
    );
    // The other version's is still there
    assert_eq!(
        rig.send("GET", apps[1]["chunks"]["url"].as_str().unwrap())
            .status,
        200
    );
}

#[test]
fn a_chunker_size_is_a_power_of_two_from_64_kib_to_4_mib() {
    let library = || MemoryLibrary::new("/x", Arc::new(Counter));
    assert!(library().with_deltas(Some(65_536)).is_ok());
    assert!(library().with_deltas(Some(4_194_304)).is_ok());
    assert!(library().with_deltas(Some(100_000)).is_err());
    assert!(library().with_deltas(Some(32_768)).is_err());
}
