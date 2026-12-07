//! Encrypted save backups (SPEC.md § 9.4) against the specification's vectors
//! and the client against a scripted server.

#![cfg(feature = "e2e")]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::panic,
    clippy::unnecessary_wraps
)]

use std::io::Cursor;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lantern_protocol::bytes::{from_hex, to_hex};
use lantern_protocol::client::{Client, ClientOptions, Entropy, SaveMeta};
use lantern_protocol::digest::sha256_hex;
use lantern_protocol::e2e::{
    CHUNK, HEADER, SCHEME, SaveKey, chunk_nonce, decrypt, encrypt, encrypted_size,
    encryption_header, hkdf_sha256, key_id_of, make_header, new_header, open_header,
    xchacha20poly1305_open, xchacha20poly1305_seal,
};
use lantern_protocol::error::{Error, Result};
use lantern_protocol::transport::{Headers, Request, Response, Transport};
use serde_json::{Value, json};

fn vectors() -> Value {
    let path = format!(
        "{}/../spec/vectors/encrypted-saves.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hex(value: &Value, key: &str) -> Vec<u8> {
    from_hex(value[key].as_str().unwrap()).unwrap()
}

fn key_of(value: &Value) -> SaveKey {
    SaveKey::from_bytes(&hex(value, "save_key")).unwrap()
}

/// The archive of a vector: its bytes in hex, or `size` bytes of `i % 251`.
fn archive_of(backup: &Value) -> Vec<u8> {
    let archive = &backup["archive"];
    match archive.as_str() {
        Some(text) => from_hex(text).unwrap(),
        None => (0..archive["size"].as_u64().unwrap())
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect(),
    }
}

#[test]
fn the_primitives_match_the_vectors() {
    let file = vectors();
    for v in file["primitives"]["hkdf_sha256"].as_array().unwrap() {
        let okm = hkdf_sha256(
            &hex(v, "ikm"),
            v["info"].as_str().unwrap().as_bytes(),
            usize::try_from(v["length"].as_u64().unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(to_hex(&okm), v["okm"].as_str().unwrap());
    }
    for v in file["primitives"]["xchacha20poly1305"].as_array().unwrap() {
        let sealed = xchacha20poly1305_seal(
            &hex(v, "key"),
            &hex(v, "nonce"),
            &hex(v, "plaintext"),
            &hex(v, "aad"),
        )
        .unwrap();
        assert_eq!(to_hex(&sealed), v["sealed"].as_str().unwrap());
        let opened =
            xchacha20poly1305_open(&hex(v, "key"), &hex(v, "nonce"), &sealed, &hex(v, "aad"))
                .unwrap();
        assert_eq!(opened.unwrap(), hex(v, "plaintext"));
        let mut changed = sealed.clone();
        changed[0] ^= 1;
        assert!(
            xchacha20poly1305_open(&hex(v, "key"), &hex(v, "nonce"), &changed, &hex(v, "aad"))
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn the_keys_match_the_vectors() {
    for v in vectors()["keys"].as_array().unwrap() {
        let key = key_of(v);
        assert_eq!(key.key_id(), v["key_id"].as_str().unwrap());
        assert_eq!(
            to_hex(&key.wrapping_key()),
            v["wrapping_key"].as_str().unwrap()
        );
        assert_eq!(key.phrase(), v["phrase"].as_str().unwrap());
        assert_eq!(key.qr(), v["qr"].as_str().unwrap());
        assert_eq!(SaveKey::from_phrase(&key.phrase()).unwrap(), key);
        assert_eq!(SaveKey::from_qr(&key.qr()).unwrap(), key);
        assert!(!format!("{key:?}").contains(&to_hex(key.raw())));
    }
    assert!(SaveKey::from_qr("LANTERN-SAVE-KEY-2:222J").is_err());
    assert!(SaveKey::from_bytes(&[0; 31]).is_err());
}

#[test]
fn the_phrases_are_accepted_or_refused_as_the_vectors_say() {
    for v in vectors()["phrases"].as_array().unwrap() {
        let accepted = SaveKey::from_phrase(v["phrase"].as_str().unwrap()).is_ok();
        assert_eq!(accepted, v["accepted"].as_bool().unwrap(), "{}", v["name"]);
    }
}

#[test]
fn the_backups_match_the_vectors_and_open() {
    for backup in vectors()["backups"].as_array().unwrap() {
        let name = backup["name"].as_str().unwrap();
        let key = key_of(backup);
        let archive = archive_of(backup);
        let header =
            make_header(&key, &hex(backup, "file_key"), &hex(backup, "wrap_nonce")).unwrap();
        assert_eq!(header, hex(backup, "header"), "{name}");
        assert_eq!(
            open_header(&key, &header).unwrap(),
            hex(backup, "file_key"),
            "{name}"
        );
        let sealed = encrypt(&key, &archive, &header).unwrap();
        assert_eq!(
            sealed.len() as u64,
            backup["size"].as_u64().unwrap(),
            "{name}"
        );
        assert_eq!(
            sealed.len() as u64,
            encrypted_size(archive.len() as u64),
            "{name}"
        );
        assert_eq!(
            sha256_hex(&sealed),
            backup["sha256"].as_str().unwrap(),
            "{name}"
        );
        if let Some(whole) = backup["encrypted"].as_str() {
            assert_eq!(to_hex(&sealed), whole, "{name}");
        }
        for (i, tag) in backup["chunk_tags"].as_array().unwrap().iter().enumerate() {
            let end = if i + 1 == backup["chunk_tags"].as_array().unwrap().len() {
                sealed.len()
            } else {
                HEADER + (i + 1) * (CHUNK + 16)
            };
            assert_eq!(
                to_hex(&sealed[end - 16..end]),
                tag.as_str().unwrap(),
                "{name}"
            );
        }
        assert_eq!(decrypt(&key, &sealed).unwrap(), archive, "{name}");
    }
}

fn refuse(name: &str, key: &SaveKey, backup: &[u8]) -> Vec<u8> {
    let mut data = backup.to_vec();
    match name {
        "A byte of the chunk changed" => data[90] ^= 1,
        "A byte of the tag changed" => *data.last_mut().unwrap() ^= 1,
        "The key id changed" => data[8] ^= 1,
        "The wrapped file key changed" => data[40] ^= 1,
        "The last chunk cut short" => {
            data.pop();
        }
        "The last chunk dropped" => data.truncate(HEADER + CHUNK + 16),
        "Bytes after the last chunk" => data.extend([0u8; 16]),
        "Chunks swapped" => {
            let first = data[HEADER..HEADER + CHUNK + 16].to_vec();
            let second = data[HEADER + CHUNK + 16..].to_vec();
            data.truncate(HEADER);
            data.extend(second);
            data.extend(first);
        }
        "Another save key" | "Not an encrypted backup" => {}
        other => panic!("{other}: an operation the test does not know"),
    }
    let _ = key;
    data
}

#[test]
fn what_the_vectors_refuse_is_refused() {
    let file = vectors();
    let backups = file["backups"].as_array().unwrap();
    for case in file["refused"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let key = key_of(case);
        let data = match case["backup"].as_str() {
            Some(from) => {
                let source = backups.iter().find(|b| b["name"] == from).unwrap();
                let (sk, header) = (
                    key_of(source),
                    make_header(
                        &key_of(source),
                        &hex(source, "file_key"),
                        &hex(source, "wrap_nonce"),
                    )
                    .unwrap(),
                );
                let full = encrypt(&sk, &archive_of(source), &header).unwrap();
                refuse(name, &key, &full)
            }
            None => b"PK\x03\x04 a zip in clear, long enough to hold a header and a chunk".to_vec(),
        };
        if case["backup"].is_string() && name != "Another save key" {
            assert_eq!(
                sha256_hex(&data),
                case["sha256"].as_str().unwrap(),
                "{name}"
            );
        }
        assert!(
            matches!(decrypt(&key, &data), Err(Error::RefusedBackup(_))),
            "{name}"
        );
    }
}

#[test]
fn a_nonce_marks_the_last_chunk_and_the_index() {
    let nonce = chunk_nonce(0x0102_0304, true);
    assert_eq!(&nonce[..16], &[0u8; 16]);
    assert_eq!(&nonce[16..], &[0, 0, 0, 1, 2, 3, 4, 1]);
    assert_eq!(chunk_nonce(1, false)[23], 0);
}

#[test]
fn a_backup_round_trips_at_the_chunk_boundaries() {
    struct Counter;
    impl Entropy for Counter {
        fn fill(&self, buffer: &mut [u8]) {
            for (i, b) in buffer.iter_mut().enumerate() {
                *b = u8::try_from(i % 251).unwrap().wrapping_add(7);
            }
        }
    }
    let key = SaveKey::generate(&Counter);
    for size in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK] {
        let archive: Vec<u8> = (0..size).map(|i| u8::try_from(i % 253).unwrap()).collect();
        let header = new_header(&key, &Counter).unwrap();
        let sealed = encrypt(&key, &archive, &header).unwrap();
        assert_eq!(sealed.len() as u64, encrypted_size(size as u64));
        assert_eq!(key_id_of(&sealed).unwrap(), key.key_id());
        assert_eq!(decrypt(&key, &sealed).unwrap(), archive, "{size}");
    }
    assert!(
        decrypt(
            &SaveKey::from_bytes(&[9; 32]).unwrap(),
            &encrypt(&key, b"x", &new_header(&key, &Counter).unwrap()).unwrap()
        )
        .is_err()
    );
    assert!(decrypt(&key, b"LTNE2E01").is_err());
    assert!(decrypt(&key, b"").is_err());
}

// The client.

type Handler = dyn Fn(&Request) -> Result<Response> + Send + Sync;

#[derive(Clone)]
struct Fake {
    seen: Arc<Mutex<Vec<Request>>>,
    handler: Arc<Handler>,
}

impl Transport for Fake {
    fn send(&self, request: &Request, _timeout: Duration) -> Result<Response> {
        self.seen.lock().unwrap().push(request.clone());
        (self.handler)(request)
    }
}

struct Fixed;
impl Entropy for Fixed {
    fn fill(&self, buffer: &mut [u8]) {
        buffer.fill(5);
    }
}

fn reply(status: u16, content_type: &str, body: &[u8]) -> Result<Response> {
    let mut headers = Headers::new();
    headers.set("Content-Type", content_type);
    Ok(Response {
        status,
        headers,
        spki: Some("ab".repeat(32)),
        body: Box::new(Cursor::new(body.to_vec())),
    })
}

/// The `204` of a chunk taken: SPEC.md § 9.3 gives the new `Upload-Offset`.
fn taken(offset: usize) -> Result<Response> {
    let mut answer = reply(204, "text/plain", b"")?;
    answer.headers.set("Upload-Offset", offset.to_string());
    Ok(answer)
}

fn example(name: &str) -> Value {
    let path = format!(
        "{}/../spec/examples/v1/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

const URL: &str = "https://shelf.example.org";

fn client(
    handler: impl Fn(&Request) -> Result<Response> + Send + Sync + 'static,
) -> (Client<Fake>, Fake) {
    let fake = Fake {
        seen: Arc::new(Mutex::new(Vec::new())),
        handler: Arc::new(handler),
    };
    let mut options = ClientOptions::new(Arc::new(Fixed));
    options.platform = Some("switch".to_owned());
    let mut client = Client::new(URL, fake.clone(), options).unwrap();
    client.set_token(Some("et_example"), None).unwrap();
    (client, fake)
}

fn serve(request: &Request) -> Result<Response> {
    let path = request.url.strip_prefix(URL).unwrap_or_default();
    assert!(path.starts_with("/.well-known/lantern"), "{path}");
    reply(
        200,
        "application/json",
        example("handshake").to_string().as_bytes(),
    )
}

#[test]
fn an_encrypted_save_goes_in_one_request_with_its_key_id() {
    let (mut client, fake) = client(|r| {
        if r.method == "POST" {
            let mut saved = example("save");
            saved["encryption"] = json!({"scheme": SCHEME, "key_id": "15d65cfba86a1bce"});
            reply(201, "application/json", saved.to_string().as_bytes())
        } else {
            serve(r)
        }
    });
    let key = SaveKey::from_bytes(&[3; 32]).unwrap();
    let meta = SaveMeta {
        kind: Some("account".to_owned()),
        ..SaveMeta::default()
    };
    let saved = client
        .save_upload_encrypted("0100ABCD00010000", b"PK archive", &key, &meta, None)
        .unwrap();
    assert_eq!(saved.save_id, "s_03");
    let sent = fake.seen.lock().unwrap().pop().unwrap();
    assert_eq!(
        sent.headers.get("Lantern-Save-Encryption"),
        Some(encryption_header(&key.key_id()).as_str())
    );
    assert_eq!(sent.body.len() as u64, encrypted_size(10));
    assert!(!sent.body.windows(10).any(|w| w == b"PK archive"));
    assert_eq!(decrypt(&key, &sent.body).unwrap(), b"PK archive");
    assert_eq!(
        sent.headers.get("Content-Digest").unwrap(),
        lantern_protocol::digest::content_digest(&sent.body)
    );
}

#[test]
fn an_encrypted_save_resumes_on_the_encrypted_bytes() {
    let received = Arc::new(Mutex::new(Vec::<u8>::new()));
    let opened = Arc::new(Mutex::new(Value::Null));
    let (r2, o2) = (received.clone(), opened.clone());
    let (mut client, _fake) = client(move |r| {
        if r.url.ends_with("/uploads") {
            *o2.lock().unwrap() = serde_json::from_slice(&r.body).unwrap();
            let mut upload = example("upload");
            upload["upload"] = json!(format!("{URL}/api/lantern/v1/saves/uploads/u_1"));
            upload["offset"] = json!(0);
            upload["chunk_size"] = json!(100);
            return reply(201, "application/json", upload.to_string().as_bytes());
        }
        if r.method == "PATCH" {
            r2.lock().unwrap().extend_from_slice(&r.body);
            let total = o2.lock().unwrap()["size"].as_u64().unwrap();
            if r2.lock().unwrap().len() as u64 >= total {
                return reply(
                    201,
                    "application/json",
                    example("save").to_string().as_bytes(),
                );
            }
            return taken(r2.lock().unwrap().len());
        }
        serve(r)
    });
    let key = SaveKey::from_bytes(&[4; 32]).unwrap();
    let archive = vec![42u8; 250];
    client
        .save_upload_encrypted_resumable(
            "0100ABCD00010000",
            &archive,
            &key,
            &SaveMeta::default(),
            None,
            2,
        )
        .unwrap();
    let request = opened.lock().unwrap().clone();
    assert_eq!(request["size"].as_u64().unwrap(), encrypted_size(250));
    assert_eq!(request["encryption"]["scheme"], SCHEME);
    assert_eq!(request["encryption"]["key_id"], key.key_id());
    let bytes = received.lock().unwrap().clone();
    assert_eq!(sha256_hex(&bytes), request["sha256"].as_str().unwrap());
    assert_eq!(decrypt(&key, &bytes).unwrap(), archive);
}

#[test]
fn an_encrypted_save_downloads_checked_and_opened() {
    let key = SaveKey::from_bytes(&[6; 32]).unwrap();
    let header = new_header(&key, &Fixed).unwrap();
    let sealed = encrypt(&key, b"the archive", &header).unwrap();
    let mut save = example("save");
    save["size"] = json!(sealed.len());
    save["sha256"] = json!(sha256_hex(&sealed));
    save["encryption"] = json!({"scheme": SCHEME, "key_id": key.key_id()});
    let body = sealed.clone();
    let (mut client, _) = client(move |r| {
        if r.url.contains("/saves/0100") {
            reply(200, "application/octet-stream", &body)
        } else {
            serve(r)
        }
    });
    let save: lantern_protocol::generated::models::Save = serde_json::from_value(save).unwrap();
    assert_eq!(
        client.save_download_encrypted(&save, &key).unwrap(),
        b"the archive"
    );
    // Another key, a save in clear, another scheme: refused before anything is fetched.
    let other = SaveKey::from_bytes(&[7; 32]).unwrap();
    assert!(matches!(
        client.save_download_encrypted(&save, &other),
        Err(Error::RefusedBackup(_))
    ));
    let mut clear = save.clone();
    clear.encryption = None;
    assert!(matches!(
        client.save_download_encrypted(&clear, &key),
        Err(Error::RefusedBackup(_))
    ));
    let mut elsewhere = save.clone();
    elsewhere.encryption.as_mut().unwrap().scheme = "other".to_owned();
    assert!(matches!(
        client.save_download_encrypted(&elsewhere, &key),
        Err(Error::RefusedBackup(_))
    ));
}

// Streams.

/// A source that gives a few bytes at a time, as a socket does.
struct Trickle<'a>(&'a [u8], usize);
impl std::io::Read for Trickle<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let n = self.1.min(buffer.len()).min(self.0.len());
        buffer[..n].copy_from_slice(&self.0[..n]);
        self.0 = &self.0[n..];
        Ok(n)
    }
}

/// A sink that keeps the size of each write.
#[derive(Default)]
struct Sizes(Vec<usize>, Vec<u8>);
impl std::io::Write for Sizes {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.push(bytes.len());
        self.1.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_stream_gives_the_same_backup_in_chunks_and_opens() {
    let key = SaveKey::from_bytes(&[3; 32]).unwrap();
    let header = new_header(&key, &Fixed).unwrap();
    for size in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK] {
        let archive: Vec<u8> = (0..size).map(|i| u8::try_from(i % 249).unwrap()).collect();
        let whole = encrypt(&key, &archive, &header).unwrap();

        let mut sealed = Sizes::default();
        let n = lantern_protocol::e2e::encrypt_stream(
            &key,
            &header,
            &mut Trickle(&archive, 1000),
            &mut sealed,
        )
        .unwrap();
        assert_eq!(sealed.1, whole, "{size}");
        assert_eq!(n, whole.len() as u64);
        assert!(
            sealed.0.iter().all(|&w| w <= CHUNK + 16),
            "{size}: a write holds more than a chunk"
        );

        let mut opened = Sizes::default();
        let n = lantern_protocol::e2e::decrypt_stream(&key, &mut Trickle(&whole, 777), &mut opened)
            .unwrap();
        assert_eq!(opened.1, archive, "{size}");
        assert_eq!(n, size as u64);
        assert!(opened.0.iter().all(|&w| w <= CHUNK), "{size}");
    }
}

#[test]
fn a_stream_refuses_what_the_buffers_refuse() {
    let key = SaveKey::from_bytes(&[3; 32]).unwrap();
    let header = new_header(&key, &Fixed).unwrap();
    let archive = vec![7_u8; 2 * CHUNK + 5];
    let whole = encrypt(&key, &archive, &header).unwrap();
    let chunk = CHUNK + 16;
    let mut dropped = whole[..HEADER + chunk].to_vec();
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("cut", whole[..whole.len() - 3].to_vec()),
        ("dropped last", whole[..HEADER + 2 * chunk].to_vec()),
        ("header only", whole[..HEADER].to_vec()),
        ("header cut", whole[..40].to_vec()),
        ("extra", {
            dropped.extend_from_slice(&whole[HEADER + 2 * chunk..]);
            dropped
        }),
        ("trailing", [whole.clone(), vec![1; 4]].concat()),
    ];
    for (name, bad) in cases {
        let streamed = lantern_protocol::e2e::decrypt_stream(
            &key,
            &mut Trickle(&bad, 999),
            &mut Sizes::default(),
        );
        assert_eq!(
            streamed.map_err(|e| e.to_string()),
            decrypt(&key, &bad)
                .map(|v| v.len() as u64)
                .map_err(|e| e.to_string()),
            "{name}"
        );
        assert!(decrypt(&key, &bad).is_err(), "{name}");
    }
}

#[test]
fn a_stream_failure_of_the_sink_is_an_io_error() {
    struct Full;
    impl std::io::Write for Full {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("disk full"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let key = SaveKey::from_bytes(&[3; 32]).unwrap();
    let header = new_header(&key, &Fixed).unwrap();
    let error = lantern_protocol::e2e::encrypt_stream(&key, &header, &mut &b"abc"[..], &mut Full)
        .unwrap_err();
    assert!(matches!(error, Error::Io(_)), "{error}");
}

// Clients on streams: the archive and the backup are never both held whole.

/// A seekable source that records the largest read it served.
struct Probe {
    inner: Cursor<Vec<u8>>,
    largest: Arc<Mutex<usize>>,
}
impl std::io::Read for Probe {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buffer)?;
        let mut largest = self.largest.lock().unwrap();
        *largest = (*largest).max(n);
        Ok(n)
    }
}
impl std::io::Seek for Probe {
    fn seek(&mut self, to: std::io::SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(to)
    }
}

#[test]
fn a_sealed_source_gives_the_backup_by_ranges() {
    let key = SaveKey::from_bytes(&[3; 32]).unwrap();
    let header = new_header(&key, &Fixed).unwrap();
    for size in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 5] {
        let archive: Vec<u8> = (0..size).map(|i| u8::try_from(i % 241).unwrap()).collect();
        let whole = encrypt(&key, &archive, &header).unwrap();
        let mut source =
            lantern_protocol::e2e::SealedSource::new(&key, &header, Cursor::new(archive)).unwrap();
        assert_eq!(source.size(), whole.len() as u64);
        assert_eq!(source.sha256_hex().unwrap(), sha256_hex(&whole));
        // Pieces that do not line up with the chunks, read from any offset.
        for piece in [100, CHUNK, CHUNK + 16 + 7] {
            let mut got = Vec::new();
            while (got.len() as u64) < source.size() {
                let part = source.read_at(got.len() as u64, piece).unwrap();
                assert!(!part.is_empty() && part.len() <= piece);
                got.extend_from_slice(&part);
            }
            assert_eq!(got, whole, "size {size}, piece {piece}");
        }
        assert!(source.read_at(source.size(), 10).unwrap().is_empty());
    }
}

#[test]
fn a_big_encrypted_save_goes_up_a_chunk_at_a_time() {
    let sent = Arc::new(Mutex::new((Vec::<usize>::new(), Vec::<u8>::new())));
    let opened = Arc::new(Mutex::new(Value::Null));
    let (s2, o2) = (sent.clone(), opened.clone());
    let (mut client, _fake) = client(move |r| {
        if r.url.ends_with("/uploads") {
            *o2.lock().unwrap() = serde_json::from_slice(&r.body).unwrap();
            let mut upload = example("upload");
            upload["upload"] = json!(format!("{URL}/api/lantern/v1/saves/uploads/u_1"));
            upload["offset"] = json!(0);
            upload["chunk_size"] = json!(100_000);
            return reply(201, "application/json", upload.to_string().as_bytes());
        }
        if r.method == "PATCH" {
            let mut sent = s2.lock().unwrap();
            sent.0.push(r.body.len());
            sent.1.extend_from_slice(&r.body);
            let total = o2.lock().unwrap()["size"].as_u64().unwrap();
            if sent.1.len() as u64 >= total {
                return reply(
                    201,
                    "application/json",
                    example("save").to_string().as_bytes(),
                );
            }
            return taken(sent.1.len());
        }
        serve(r)
    });
    let key = SaveKey::from_bytes(&[4; 32]).unwrap();
    let archive: Vec<u8> = (0..5 * CHUNK + 9)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let largest = Arc::new(Mutex::new(0));
    let mut source = Probe {
        inner: Cursor::new(archive.clone()),
        largest: largest.clone(),
    };
    client
        .save_upload_encrypted_resumable_from(
            "0100ABCD00010000",
            &mut source,
            &key,
            &SaveMeta::default(),
            None,
            2,
        )
        .unwrap();
    let (sizes, bytes) = sent.lock().unwrap().clone();
    assert!(sizes.len() > 3, "{sizes:?}");
    assert!(sizes.iter().all(|n| *n <= 100_000), "{sizes:?}");
    // The archive was read one chunk at a time, never whole.
    assert!(*largest.lock().unwrap() <= CHUNK);
    let request = opened.lock().unwrap().clone();
    assert_eq!(
        request["size"].as_u64().unwrap(),
        encrypted_size(archive.len() as u64)
    );
    assert_eq!(sha256_hex(&bytes), request["sha256"].as_str().unwrap());
    assert_eq!(decrypt(&key, &bytes).unwrap(), archive);
}

#[test]
fn a_big_encrypted_save_comes_down_a_chunk_at_a_time() {
    let key = SaveKey::from_bytes(&[6; 32]).unwrap();
    let header = new_header(&key, &Fixed).unwrap();
    let archive: Vec<u8> = (0..4 * CHUNK + 3)
        .map(|i| u8::try_from(i % 239).unwrap())
        .collect();
    let sealed = encrypt(&key, &archive, &header).unwrap();
    let mut save = example("save");
    save["size"] = json!(sealed.len());
    save["sha256"] = json!(sha256_hex(&sealed));
    save["encryption"] = json!({"scheme": SCHEME, "key_id": key.key_id()});
    let body = sealed.clone();
    let (mut client, _) = client(move |r| {
        if r.url.contains("/saves/0100") {
            reply(200, "application/octet-stream", &body)
        } else {
            serve(r)
        }
    });
    let save: lantern_protocol::generated::models::Save = serde_json::from_value(save).unwrap();
    let dir = std::env::temp_dir().join(format!("lantern-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut sink = lantern_protocol::download::FileSink::new(dir.join("backup.zip.enc"));
    let mut out = Sizes::default();
    // Only the writes are counted: the plain archive is not kept whole.
    let written = client
        .save_download_encrypted_to(&save, &key, &mut sink, &mut out)
        .unwrap();
    assert_eq!(written, archive.len() as u64);
    assert!(
        out.0.len() > 3 && out.0.iter().all(|n| *n <= CHUNK),
        "{:?}",
        out.0
    );
    assert_eq!(out.1, archive);
    // Another key: refused before anything is fetched or written.
    let other = SaveKey::from_bytes(&[7; 32]).unwrap();
    let mut none = Sizes::default();
    assert!(matches!(
        client.save_download_encrypted_to(&save, &other, &mut sink, &mut none),
        Err(Error::RefusedBackup(_))
    ));
    assert!(none.1.is_empty());
    std::fs::remove_dir_all(&dir).ok();
}

/// An archive another hand can change while a source reads it.
struct Shared(std::rc::Rc<std::cell::RefCell<Vec<u8>>>, u64);

impl std::io::Read for Shared {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let data = self.0.borrow();
        let from = usize::try_from(self.1).unwrap().min(data.len());
        let n = buf.len().min(data.len() - from);
        buf[..n].copy_from_slice(&data[from..from + n]);
        self.1 += n as u64;
        Ok(n)
    }
}

impl std::io::Seek for Shared {
    fn seek(&mut self, to: std::io::SeekFrom) -> std::io::Result<u64> {
        let len = self.0.borrow().len() as u64;
        self.1 = match to {
            std::io::SeekFrom::Start(n) => n,
            std::io::SeekFrom::End(n) => len.saturating_add_signed(n),
            std::io::SeekFrom::Current(n) => self.1.saturating_add_signed(n),
        };
        Ok(self.1)
    }
}

#[test]
fn a_sealed_source_refuses_an_archive_that_changed_between_passes() {
    let key = SaveKey::from_bytes(&[3; 32]).unwrap();
    let header = new_header(&key, &Fixed).unwrap();
    let archive = std::rc::Rc::new(std::cell::RefCell::new(vec![7_u8; CHUNK + 600]));
    let mut source =
        lantern_protocol::e2e::SealedSource::new(&key, &header, Shared(archive.clone(), 0))
            .unwrap();
    let digest = source.sha256_hex().unwrap(); // the digest's pass
    let size = usize::try_from(source.size()).unwrap();
    let first = source.read_at(0, size).unwrap(); // the sending's pass, the same bytes
    assert_eq!(sha256_hex(&first), digest);
    archive.borrow_mut()[CHUNK + 5] = 8; // the last chunk changes
    // The first chunk is as it was; the second is refused, not sealed again.
    assert!(source.read_at(0, 100).is_ok());
    let error = source.read_at(0, size).unwrap_err();
    assert!(error.to_string().contains("archive changed"), "{error}");
}
