//! Differential updates (SPEC.md § 22): the chunker, the index and the plan
//! against the specification's vectors, then a client against a scripted
//! server that serves ranges: what it reuses, what it reads, and what it
//! refuses before it keeps a byte.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::needless_pass_by_value,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::assigning_clones,
    clippy::similar_names
)]

use std::io::Cursor;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lantern_protocol::chunks::{
    ByteRange, CHUNKER_SIZES, ChunkList, Piece, assemble, build_chunk_index, chunk_bounds,
    chunk_size_for, chunks_ref_for, cut_file, delta_plan, gear, ranges_of, read_chunk_index,
};
use lantern_protocol::client::{Client, ClientOptions, Entropy};
use lantern_protocol::download::MemorySink;
use lantern_protocol::error::{Error, Result};
use lantern_protocol::generated::models::{App, ChunksRef};
use lantern_protocol::transport::{Headers, Request, Response, Transport};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn vectors() -> Value {
    let path = format!("{}/../spec/vectors/chunks.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hex(data: &[u8]) -> String {
    use std::fmt::Write;
    Sha256::digest(data)
        .iter()
        .fold(String::new(), |mut out, b| {
            write!(out, "{b:02x}").unwrap();
            out
        })
}

/// The vectors' bytes: SHA-256(seed ‖ i, i on 8 bytes big-endian), cut to `size`.
fn stream(seed: &str, size: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(size + 32);
    let mut i = 0u64;
    while out.len() < size {
        let mut input = seed.as_bytes().to_vec();
        input.extend_from_slice(&i.to_be_bytes());
        out.extend_from_slice(&Sha256::digest(&input));
        i += 1;
    }
    out.truncate(size);
    out
}

/// The file of a vector case.
fn file_of(case: &Value, original: &[u8]) -> Vec<u8> {
    let file = &case["file"];
    if let Some(zeros) = file.get("zeros") {
        return vec![0; zeros.as_u64().unwrap() as usize];
    }
    if file.get("edit").is_some() {
        let mut out = original[..300_000].to_vec();
        out.extend(stream("an insertion", 777));
        out.extend_from_slice(&original[300_000..700_000]);
        out.extend_from_slice(&original[710_000..]);
        return out;
    }
    stream(
        file["seed"].as_str().unwrap(),
        file["size"].as_u64().unwrap() as usize,
    )
}

fn original() -> Vec<u8> {
    stream("lantern-cdc-1 vector", 1_000_000)
}

#[test]
fn the_gear_table() {
    let v = vectors();
    let table = gear();
    let first: Vec<String> = table[..4].iter().map(|g| format!("{g:016x}")).collect();
    let expected: Vec<String> = v["gear"]["first"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(first, expected);
    assert_eq!(
        format!("{:016x}", table[255]),
        v["gear"]["last"].as_str().unwrap()
    );
    let all: Vec<u8> = table.iter().flat_map(|g| g.to_be_bytes()).collect();
    assert_eq!(hex(&all), v["gear"]["sha256"].as_str().unwrap());
}

#[test]
fn files_are_cut_and_indexed_as_the_vectors_say() {
    let v = vectors();
    let base = original();
    for case in v["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let data = file_of(case, &base);
        assert_eq!(hex(&data), case["file_sha256"].as_str().unwrap(), "{name}");
        let size = case["chunker"]["size"].as_u64().unwrap();
        let cuts = cut_file(&data, size).unwrap();
        let starts: Vec<u64> = cuts.iter().map(|c| c.offset).collect();
        let expected: Vec<u64> = case["cuts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n.as_u64().unwrap())
            .collect();
        assert_eq!(starts, expected, "{name}");
        let (list, raw) = build_chunk_index(&data, Some(size)).unwrap();
        assert_eq!(
            std::str::from_utf8(&raw).unwrap(),
            case["index"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(raw.len() as u64, case["index_size"].as_u64().unwrap());
        assert_eq!(hex(&raw), case["index_sha256"].as_str().unwrap());
        for (entry, wanted) in list.chunks.iter().zip(case["chunks"].as_array().unwrap()) {
            assert_eq!(entry.size, wanted[0].as_u64().unwrap(), "{name}");
            assert_eq!(entry.sha256, wanted[1].as_str().unwrap(), "{name}");
        }
        // The index a client reads is the one a server wrote.
        let reference = chunks_ref_for("v1/chunks/x", &raw);
        let read = read_chunk_index(&raw, &reference, &hex(&data), data.len() as u64).unwrap();
        assert_eq!(read, list, "{name}");
    }
}

#[test]
fn the_chunker_keeps_to_its_bounds() {
    for size in CHUNKER_SIZES {
        let (min, max, bits) = chunk_bounds(size).unwrap();
        assert_eq!((min, max, 1u64 << bits), (size / 4, size * 4, size));
    }
    for bad in [0, 1, 65_535, 65_537, 8_388_608] {
        assert!(chunk_bounds(bad).is_err(), "{bad}");
        assert!(cut_file(b"x", bad).is_err());
    }
    // Chunks stay about 16,384 and within 100,000 whatever the bytes.
    assert_eq!(chunk_size_for(0), Some(65_536));
    assert_eq!(chunk_size_for(1 << 30), Some(65_536));
    assert_eq!(chunk_size_for(1 << 31), Some(131_072));
    assert_eq!(chunk_size_for(1 << 45), None);
    // No chunk but the last is below the least, none above the most.
    let data = stream("bounds", 3_000_000);
    let cuts = cut_file(&data, 65_536).unwrap();
    assert_eq!(cuts.iter().map(|c| c.length).sum::<u64>(), 3_000_000);
    for (n, cut) in cuts.iter().enumerate() {
        assert!(cut.length <= 262_144);
        if n + 1 < cuts.len() {
            assert!(cut.length >= 16_384);
        }
    }
}

fn newer() -> (Vec<u8>, ChunkList, Vec<u8>) {
    let v = vectors();
    let base = original();
    let case = &v["cases"][4];
    let data = file_of(case, &base);
    let (list, raw) = build_chunk_index(&data, Some(65_536)).unwrap();
    assert_eq!(hex(&raw), v["update"]["index_sha256"].as_str().unwrap());
    (data, list, raw)
}

#[test]
fn the_newer_version_is_put_together_from_the_older() {
    let v = vectors();
    let base = original();
    let (data, list, _) = newer();
    let plan = delta_plan(&list, &[&base]).unwrap();
    let wanted = v["update"]["plan"].as_array().unwrap();
    assert_eq!(plan.len(), wanted.len());
    for (entry, w) in plan.iter().zip(wanted) {
        assert_eq!(entry.offset, w["offset"].as_u64().unwrap());
        assert_eq!(entry.length, w["size"].as_u64().unwrap());
        assert_eq!(entry.sha256, w["sha256"].as_str().unwrap());
        let from = w["from"].as_str().unwrap();
        match entry.piece {
            Piece::Read => assert_eq!(from, "read"),
            Piece::Seed { seed, at } => {
                assert_eq!((seed, from.to_owned()), (0, format!("seed at {at}")));
            }
        }
    }
    let ranges = ranges_of(&plan, 0);
    let headers: Vec<String> = ranges.iter().map(ByteRange::header).collect();
    let expected: Vec<&str> = v["update"]["ranges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap())
        .collect();
    assert_eq!(headers, expected);
    let read: u64 = ranges.iter().map(|r| r.end - r.start + 1).sum();
    assert_eq!(read, v["update"]["read"].as_u64().unwrap());
    // Joined only while a range stays within its limit.
    assert_eq!(ranges_of(&plan, 150_000).len(), 2);
    assert_eq!(ranges_of(&plan, 100_000).len(), 2);

    let mut out = Vec::new();
    let mut asked = Vec::new();
    assemble(
        &list,
        &[&base],
        None,
        &mut |start, end| {
            asked.push((start, end));
            Ok(data[start as usize..=end as usize].to_vec())
        },
        &mut |piece| {
            out.extend_from_slice(piece);
            Ok(())
        },
        &hex(&data),
        data.len() as u64,
    )
    .unwrap();
    assert_eq!(out, data);
    assert_eq!(asked, vec![(223_418, 364_436), (528_735, 757_525)]);
}

#[test]
fn what_does_not_match_is_refused() {
    let base = original();
    let (data, list, _) = newer();
    let sha = hex(&data);
    let size = data.len() as u64;
    let run = |seeds: &[&[u8]], flip: Option<usize>, short: bool| {
        let mut out = Vec::new();
        let result = assemble(
            &list,
            seeds,
            None,
            &mut |start, end| {
                let mut got = data[start as usize..=end as usize].to_vec();
                if let Some(at) = flip {
                    got[at] ^= 1;
                }
                if short {
                    got.pop();
                }
                Ok(got)
            },
            &mut |piece| {
                out.extend_from_slice(piece);
                Ok(())
            },
            &sha,
            size,
        );
        (result, out.len())
    };
    // A flipped bit in a range, a range cut short, a corrupted seed.
    assert!(matches!(
        run(&[&base], Some(5), false).0,
        Err(Error::Integrity(_))
    ));
    assert!(matches!(
        run(&[&base], None, true).0,
        Err(Error::Integrity(_))
    ));
    let mut bent = base.clone();
    bent[100] ^= 1;
    let (result, _) = run(&[&bent], None, false);
    // The first chunk is read whole, so what is wrong with the seed is only
    // what is taken from it: the chunk is found by its hash, so it is dropped.
    assert!(result.is_ok());
    // The file is not the one the index describes.
    let mut out = Vec::new();
    let wrong = assemble(
        &list,
        &[&base],
        None,
        &mut |s, e| Ok(data[s as usize..=e as usize].to_vec()),
        &mut |p| {
            out.extend_from_slice(p);
            Ok(())
        },
        &hex(b"other"),
        size,
    );
    assert!(matches!(wrong, Err(Error::Integrity(_))));
    assert!(out.is_empty());
}

#[test]
fn indexes_a_client_refuses() {
    let v = vectors();
    for case in v["refused"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let reference: ChunksRef = serde_json::from_value(case["chunks"].clone()).unwrap();
        let raw = case["index"].as_str().unwrap().as_bytes();
        let sha = case["file_sha256"].as_str().unwrap();
        let size = case["file_size"].as_u64().unwrap();
        let usable = read_chunk_index(raw, &reference, sha, size).is_ok();
        assert_eq!(usable, case["usable"].as_bool().unwrap(), "{name}");
    }
    // Bytes that are not the document's, a size that is not, and no hash.
    let (data, _, raw) = newer();
    let reference = chunks_ref_for("v1/chunks/x", &raw);
    let sha = hex(&data);
    let size = data.len() as u64;
    assert!(read_chunk_index(&raw, &reference, &sha, size).is_ok());
    let mut other = raw.clone();
    other[10] ^= 1;
    assert!(read_chunk_index(&other, &reference, &sha, size).is_err());
    let mut wrong_size = reference.clone();
    wrong_size.size += 1;
    assert!(read_chunk_index(&raw, &wrong_size, &sha, size).is_err());
    let mut upper = reference.clone();
    upper.sha256 = upper.sha256.to_uppercase();
    assert!(read_chunk_index(&raw, &upper, &sha, size).is_err());
    assert!(read_chunk_index(&raw, &reference, &sha, size + 1).is_err());
}

// The client, against a scripted server.

type Handler = dyn Fn(&Request) -> Result<Response> + Send + Sync;

#[derive(Clone)]
struct Fake {
    seen: Arc<Mutex<Vec<Request>>>,
    handler: Arc<Handler>,
}

impl Fake {
    fn new(handler: impl Fn(&Request) -> Result<Response> + Send + Sync + 'static) -> Self {
        Self {
            seen: Arc::new(Mutex::new(Vec::new())),
            handler: Arc::new(handler),
        }
    }
    fn files(&self) -> Vec<Request> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.url.contains("/files/"))
            .cloned()
            .collect()
    }
    fn index_reads(&self) -> usize {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.url.contains("/chunks/"))
            .count()
    }
}

impl Transport for Fake {
    fn send(&self, request: &Request, _timeout: Duration) -> Result<Response> {
        self.seen.lock().unwrap().push(request.clone());
        (self.handler)(request)
    }
}

struct Counter;
impl Entropy for Counter {
    fn fill(&self, buffer: &mut [u8]) {
        buffer.fill(7);
    }
}

const URL: &str = "https://shelf.example.org";

fn reply(status: u16, content_type: &str, extra: &[(&str, String)], body: Vec<u8>) -> Response {
    let mut headers = Headers::new();
    headers.set("Content-Type", content_type);
    for (k, v) in extra {
        headers.set(k, v.clone());
    }
    Response {
        status,
        headers,
        spki: Some("ab".repeat(32)),
        body: Box::new(Cursor::new(body)),
    }
}

fn example(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../spec/examples/v1/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(path).unwrap()
}

/// A server that has `data` as its file and `index` as its chunk index; how
/// it behaves is the test's: `tamper` changes what a range gives.
fn server(
    data: Vec<u8>,
    index: Vec<u8>,
    deltas: bool,
    tamper: impl Fn(Vec<u8>) -> Vec<u8> + Send + Sync + 'static,
) -> (Fake, Client<Fake>) {
    let fake = Fake::new(move |r| {
        if r.url.ends_with("/.well-known/lantern") {
            let mut hello: Value = serde_json::from_slice(&example("handshake")).unwrap();
            if !deltas {
                hello["features"]["deltas"] = 0.into();
            }
            return Ok(reply(
                200,
                "application/json",
                &[],
                hello.to_string().into_bytes(),
            ));
        }
        if r.url.contains("/chunks/") {
            return Ok(reply(200, "application/json", &[], index.clone()));
        }
        let total = data.len();
        match r.headers.get("Range") {
            Some(range) => {
                let (s, e) = range
                    .strip_prefix("bytes=")
                    .and_then(|r| r.split_once('-'))
                    .unwrap();
                let (s, e): (usize, usize) = (s.parse().unwrap(), e.parse().unwrap());
                let e = e.min(total - 1);
                let part = tamper(data[s..=e].to_vec());
                Ok(reply(
                    206,
                    "application/octet-stream",
                    &[("Content-Range", format!("bytes {s}-{e}/{total}"))],
                    part,
                ))
            }
            None => Ok(reply(200, "application/octet-stream", &[], data.clone())),
        }
    });
    let mut o = ClientOptions::new(Arc::new(Counter));
    o.clock = Arc::new(|| 0.0);
    o.platform = Some("switch".to_owned());
    let mut client = Client::new(URL, fake.clone(), o).unwrap();
    client.set_token(Some("et_example"), None).unwrap();
    (fake, client)
}

fn app_for(data: &[u8], raw: &[u8]) -> App {
    let mut app = App::default();
    app.file = "/api/lantern/v1/files/game.nsp".to_owned();
    app.size = data.len() as i64;
    app.sha256 = hex(data);
    app.chunks = Some(chunks_ref_for("/api/lantern/v1/chunks/sha256/x", raw));
    app
}

#[test]
fn a_client_reads_only_what_the_seeds_lack() {
    let base = original();
    let (data, _, raw) = newer();
    let (fake, mut client) = server(data.clone(), raw.clone(), true, |p| p);
    let app = app_for(&data, &raw);
    let mut sink = MemorySink::new();
    let report = client
        .download_app_with_seeds(&app, &mut sink, &[&base])
        .unwrap()
        .expect("a differential download");
    assert!(sink.committed());
    assert_eq!(sink.bytes(), &data[..]);
    assert_eq!(report.ranges, 2);
    assert_eq!(report.read, 369_810);
    assert_eq!(report.reused + report.read, data.len() as u64);
    let ranges: Vec<String> = fake
        .files()
        .iter()
        .map(|r| r.headers.get("Range").unwrap().to_owned())
        .collect();
    assert_eq!(ranges, vec!["bytes=223418-364436", "bytes=528735-757525"]);
    // The credentials went to the server's own origin, the ranges asked for no encoding.
    assert!(fake.files().iter().all(|r| {
        r.headers.get("Accept-Encoding") == Some("identity")
            && r.headers.get("Authorization").is_some()
    }));
}

#[test]
fn the_whole_file_is_read_when_the_index_cannot_serve() {
    let base = original();
    let (data, _, raw) = newer();
    let app = app_for(&data, &raw);

    // A server that withdrew the family: no index is read.
    let (fake, mut client) = server(data.clone(), raw.clone(), false, |p| p);
    client.handshake().unwrap();
    let mut sink = MemorySink::new();
    assert!(
        client
            .download_app_with_seeds(&app, &mut sink, &[&base])
            .unwrap()
            .is_none()
    );
    assert_eq!(sink.bytes(), &data[..]);
    assert_eq!(fake.index_reads(), 0);
    assert!(
        fake.files()
            .iter()
            .all(|r| r.headers.get("Range").is_none())
    );

    // No seed, no chunk to find, no index on the app: the whole file.
    let (fake, mut client) = server(data.clone(), raw.clone(), true, |p| p);
    let mut sink = MemorySink::new();
    assert!(
        client
            .download_app_with_seeds(&app, &mut sink, &[])
            .unwrap()
            .is_none()
    );
    assert_eq!(fake.index_reads(), 0);
    let unrelated = stream("nothing in common", 500_000);
    let mut sink = MemorySink::new();
    assert!(
        client
            .download_app_with_seeds(&app, &mut sink, &[&unrelated])
            .unwrap()
            .is_none()
    );
    assert_eq!(sink.bytes(), &data[..]);
    let mut bare = app.clone();
    bare.chunks = None;
    let mut sink = MemorySink::new();
    assert!(
        client
            .download_app_with_seeds(&bare, &mut sink, &[&base])
            .unwrap()
            .is_none()
    );
    assert_eq!(sink.bytes(), &data[..]);

    // An index that is not the one the app names: read as unusable.
    let mut bad = raw.clone();
    bad[12] ^= 1;
    let (fake, mut client) = server(data.clone(), bad, true, |p| p);
    let mut sink = MemorySink::new();
    assert!(
        client
            .download_app_with_seeds(&app, &mut sink, &[&base])
            .unwrap()
            .is_none()
    );
    assert_eq!(sink.bytes(), &data[..]);
    assert_eq!(fake.index_reads(), 1);
    assert!(
        fake.files()
            .iter()
            .all(|r| r.headers.get("Range").is_none())
    );
}

#[test]
fn a_range_that_lies_drops_what_was_written() {
    let base = original();
    let (data, _, raw) = newer();
    let app = app_for(&data, &raw);
    // The first range comes back with a bit flipped; the whole file is read.
    let first = Arc::new(Mutex::new(true));
    let (fake, mut client) = server(data.clone(), raw.clone(), true, move |mut p| {
        if p.len() < 400_000 && std::mem::take(&mut *first.lock().unwrap()) {
            p[7] ^= 1;
        }
        p
    });
    let mut sink = MemorySink::new();
    let report = client
        .download_app_with_seeds(&app, &mut sink, &[&base])
        .unwrap();
    assert!(report.is_none());
    assert!(sink.committed());
    assert_eq!(sink.bytes(), &data[..]);
    let last = fake.files().pop().unwrap();
    assert!(last.headers.get("Range").is_none(), "the file whole");
}

#[test]
fn a_package_is_checked_before_a_byte_is_read() {
    use lantern_protocol::generated::models::{Homebrew, Package};
    let base = original();
    let (data, _, raw) = newer();
    let (fake, mut client) = server(data.clone(), raw.clone(), true, |p| p);
    let mut entry = Homebrew::default();
    entry.platform = "switch".to_owned();
    let mut package = Package::default();
    package.file = "/api/lantern/v1/files/game.nsp".to_owned();
    package.size = data.len() as i64;
    package.sha256 = hex(&data);
    package.chunks = app_for(&data, &raw).chunks;
    // A sha256 that is not 64 hex digits is refused whatever the index says.
    let mut broken = package.clone();
    broken.sha256 = "nope".to_owned();
    let mut sink = MemorySink::new();
    assert!(
        client
            .download_package_with_seeds(&entry, &broken, &mut sink, &[&base])
            .is_err()
    );
    assert!(fake.files().is_empty() && fake.index_reads() == 0);
    entry.package = package.clone();
    let report = client
        .download_package_with_seeds(&entry, &entry.package.clone(), &mut sink, &[&base])
        .unwrap();
    assert!(report.is_some());
    assert_eq!(sink.bytes(), &data[..]);
}
