//! The server's families beside `library`, without a network: `titles`,
//! `changes`, `sections`, `homebrew` and `cheats` (SPEC.md §§ 6.4, 6.5, 7, 8,
//! 10), the approval page that pairs a device, and the Rust client reading
//! them back.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::assigning_clones,
    clippy::panic
)]

mod common;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Duration;

use common::demo;
use lantern_protocol::client::{Client, ClientOptions, Entropy};
use lantern_protocol::error::Result;
use lantern_protocol::generated::models::{CheatWrite, PairingCode, PairingToken, Title};
use lantern_protocol::server::{
    AccountInfo, Approver, Auth, Library, MemoryAccounts, MemoryLibrary, MemoryTokens, Options,
    Reply, Request, Server,
};
use lantern_protocol::transport::{Headers, Request as ClientRequest, Response, Transport};
use serde_json::{Value, json};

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

const NOW: i64 = 1_796_400_000;

/// Whoever sends the cookie `session=<account>` is signed in as that account.
struct Cookie;
impl Approver for Cookie {
    fn account(&self, request: &Request) -> Option<String> {
        request
            .headers
            .get("Cookie")?
            .split(';')
            .find_map(|pair| pair.trim().strip_prefix("session=").map(str::to_owned))
    }
}

struct Rig {
    library: Arc<MemoryLibrary>,
    server: Server,
    clock: Arc<AtomicI64>,
}

/// A server over the demo library; with `auth`, one that pairs, with an approval page.
fn rig(auth: bool) -> Rig {
    let library = Arc::new(demo::library(Arc::new(Counter)).unwrap());
    let clock = Arc::new(AtomicI64::new(NOW));
    let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
    options.base = demo::BASE.to_owned();
    let at = Arc::clone(&clock);
    options.clock = Arc::new(move || at.load(Ordering::SeqCst));
    if auth {
        let accounts = Arc::new(MemoryAccounts::new());
        accounts.insert(AccountInfo::new(
            "lea",
            &["library", "cheats.write", "saves"],
        ));
        accounts.insert(AccountInfo::new("kid", &["library"]));
        let mut auth = Auth::new(accounts, Arc::new(MemoryTokens::new()), Arc::new(Counter));
        auth.approver = Some(Arc::new(Cookie));
        auth.fingerprint = Some("3F9A 1C07 B2E4 55D0".to_owned());
        options.auth = Some(auth);
    }
    let server = Server::new(Arc::clone(&library) as Arc<dyn Library>, options).unwrap();
    Rig {
        library,
        server,
        clock,
    }
}

impl Rig {
    fn send(&self, method: &str, target: &str, headers: &[(&str, &str)], body: &[u8]) -> Reply {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let mut set = Headers::new();
        set.set("Host", "shelf.example.org");
        for (name, value) in headers {
            set.set(name, *value);
        }
        self.server.handle(&Request {
            method: method.to_owned(),
            path: path.to_owned(),
            query: query.to_owned(),
            headers: set,
            body: body.to_vec(),
            secure: true,
            remote: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20))),
        })
    }

    fn get(&self, target: &str) -> Reply {
        self.send("GET", target, &[], b"")
    }

    fn json(&self, target: &str) -> Value {
        let reply = self.get(target);
        assert_eq!(reply.status, 200, "{target}");
        serde_json::from_slice(&reply.into_bytes().unwrap()).unwrap()
    }

    fn code_of(&self, target: &str) -> (u16, String) {
        let reply = self.get(target);
        let status = reply.status;
        let doc: Value = serde_json::from_slice(&reply.into_bytes().unwrap()).unwrap();
        (status, doc["code"].as_str().unwrap_or("").to_owned())
    }

    /// Pairs a device, signs `account` in on the page and approves it there; gives its token.
    fn token_of(&self, account: &str, scopes: &[&str]) -> String {
        let code = self.start("Test device", scopes);
        let cookie = format!("session={account}");
        let page = text(self.send(
            "GET",
            &format!("/pair?code={}", code.code),
            &[("Cookie", &cookie)],
            b"",
        ));
        let form = form_token(&page);
        let body = format!(
            "form={form}&action=approve{}",
            scopes
                .iter()
                .map(|s| format!("&scope={s}"))
                .collect::<Vec<_>>()
                .concat()
        );
        let done = self.send(
            "POST",
            "/pair",
            &[
                ("Cookie", &cookie),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            body.as_bytes(),
        );
        let status = done.status;
        assert_eq!(status, 200, "{}", text(done));
        let polled = self.send("GET", &code.poll, &[], b"");
        assert_eq!(polled.status, 200);
        let token: PairingToken = serde_json::from_slice(&polled.into_bytes().unwrap()).unwrap();
        token.token
    }

    fn start(&self, device: &str, scopes: &[&str]) -> PairingCode {
        let body =
            serde_json::to_vec(&json!({"schema": 1, "device": device, "scopes": scopes})).unwrap();
        let reply = self.send(
            "POST",
            "/api/lantern/v1/pairing",
            &[("Content-Type", "application/json")],
            &body,
        );
        let status = reply.status;
        assert_eq!(status, 200, "{}", text(reply));
        serde_json::from_slice(&reply.into_bytes().unwrap()).unwrap()
    }

    fn write(&self, method: &str, target: &str, token: &str, body: &Value) -> Reply {
        let authorization = format!("Bearer {token}");
        self.send(
            method,
            target,
            &[
                ("Authorization", &authorization),
                ("Content-Type", "application/json"),
            ],
            &serde_json::to_vec(body).unwrap(),
        )
    }
}

fn text(reply: Reply) -> String {
    String::from_utf8_lossy(&reply.into_bytes().unwrap()).into_owned()
}

fn form_token(page: &str) -> String {
    let at = page.find("name=\"form\" value=\"").unwrap() + "name=\"form\" value=\"".len();
    page[at..].split('"').next().unwrap().to_owned()
}

const ATMOSPHERE: &str = "[Endless lamp oil]\n04000000 0123ABCD 00000063\n";

fn cheat(text: &str) -> Value {
    json!({
        "schema": 1, "platform": "switch", "title_id": "0100CD3400020000",
        "build_id": "0123456789ABCDEF", "source": "My list", "note": "Moth wings",
        "text": text
    })
}

#[test]
fn titles_come_one_by_one_and_many_at_once() {
    let r = rig(false);
    let one = r.json("/api/lantern/v1/titles/0100AB1200010000");
    assert_eq!(one["schema"], 1);
    assert_eq!(one["name"], "Lumen Drift");
    assert_eq!(one["platform"], "switch");
    assert_eq!(
        r.code_of("/api/lantern/v1/titles/0100FFFF00000000"),
        (404, "not_found".to_owned())
    );

    let many = r.json("/api/lantern/v1/titles?ids=0100CD3400020000,nope,0100AB1200010000,nope");
    let ids: Vec<&str> = many["titles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["title_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["0100AB1200010000", "0100CD3400020000"]);
    assert_eq!(
        many["unknown"],
        json!(["nope"]),
        "an id asked twice is listed once"
    );

    assert_eq!(r.code_of("/api/lantern/v1/titles").0, 400);
    let hundred_and_one = (0..101)
        .map(|n| format!("t{n}"))
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(
        r.code_of(&format!("/api/lantern/v1/titles?ids={hundred_and_one}"))
            .0,
        400
    );
    assert_eq!(r.code_of("/api/lantern/v1/titles?ids=a%20b").0, 400);
    // A platform that has none of them leaves them unknown.
    let other = r.json("/api/lantern/v1/titles?ids=0100AB1200010000&platform=android");
    assert_eq!(other["unknown"], json!(["0100AB1200010000"]));
}

#[test]
fn an_image_of_a_title_is_served_for_a_year_and_no_other_is() {
    let r = rig(false);
    let title = r.json("/api/lantern/v1/titles/0100AB1200010000");
    let url = title["icon"]["url"].as_str().unwrap().to_owned();
    assert!(url.starts_with("/api/lantern/v1/media/"));
    let image = r.get(&url);
    assert_eq!(image.status, 200);
    assert_eq!(image.headers.get("Content-Type"), Some("image/png"));
    assert_eq!(
        image.headers.get("Cache-Control"),
        Some("public, max-age=31536000, immutable")
    );
    let name = format!("{}.png", "0".repeat(64));
    assert_eq!(r.get(&format!("/api/lantern/v1/media/{name}")).status, 404);
    // An image no title shows is not served.
    let orphan = r.library.add_media(vec![1, 2, 3], "gif").unwrap();
    assert_eq!(
        r.get(&format!("/api/lantern/v1/media/{orphan}")).status,
        404
    );
}

#[test]
fn title_changes_follow_the_journal_by_token() {
    let r = rig(false);
    let start = r.json("/api/lantern/v1/titles/changes");
    assert_eq!(start["titles"], json!([]));
    assert_eq!(start["more"], false);
    let token = start["since"].as_str().unwrap().to_owned();
    assert_eq!(
        r.json(&format!("/api/lantern/v1/titles/changes?since={token}"))["titles"],
        json!([]),
        "nothing changed yet"
    );

    let mut added = Title::default();
    added.platform = "switch".to_owned();
    added.title_id = "0100EF5600030000".to_owned();
    added.name = "Quiet Tide".to_owned();
    r.library.add_title(added).unwrap();
    r.library.remove_title("switch", "0100AA7800040000");
    let changed = r.json(&format!("/api/lantern/v1/titles/changes?since={token}"));
    assert_eq!(changed["titles"][0]["title_id"], "0100EF5600030000");
    assert_eq!(
        changed["removed"],
        json!([{"platform": "switch", "title_id": "0100AA7800040000"}])
    );
    let next = changed["since"].as_str().unwrap();
    assert_ne!(next, token);
    assert_eq!(
        r.json(&format!("/api/lantern/v1/titles/changes?since={next}"))["titles"],
        json!([])
    );
    // A platform that has none of the changes sees none.
    let android = r.json(&format!(
        "/api/lantern/v1/titles/changes?since={token}&platform=android"
    ));
    assert_eq!(android["titles"], json!([]));

    // A token the server never gave is 400; an app token is not a title token.
    assert_eq!(
        r.code_of("/api/lantern/v1/titles/changes?since=junk").0,
        400
    );
    let apps = r.json("/api/lantern/v1/changes")["since"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        r.code_of(&format!("/api/lantern/v1/titles/changes?since={apps}"))
            .0,
        400
    );
    // A token another server gave, from another journal, is too old.
    let other = rig(false);
    let foreign = other.json("/api/lantern/v1/titles/changes")["since"]
        .as_str()
        .unwrap()
        .to_owned();
    // Sealed by another secret: this server never gave it.
    assert_eq!(
        r.code_of(&format!("/api/lantern/v1/titles/changes?since={foreign}"))
            .0,
        400
    );
}

#[test]
fn app_changes_say_what_was_added_and_removed() {
    let r = rig(false);
    let start = r.json("/api/lantern/v1/changes");
    assert_eq!(start["added"], json!([]));
    assert_eq!(start["removed"], json!([]));
    let token = start["since"].as_str().unwrap().to_owned();
    let before = r.json("/api/lantern/v1/apps?platform=android")["items"][0].clone();
    let gone = before["id"].as_str().unwrap().to_owned();

    let mut app = lantern_protocol::generated::models::App::default();
    app.platform = "switch".to_owned();
    app.title_id = "0100EF5600030000".to_owned();
    app.app_id = "0100EF5600030800".to_owned();
    app.r#type = "update".to_owned();
    app.version_code = 65_536;
    app.format = "nsp".to_owned();
    let made = r.library.add_app_bytes(app, vec![7; 100]).unwrap();
    r.library.remove_app(&gone);
    let changed = r.json(&format!("/api/lantern/v1/changes?since={token}"));
    assert_eq!(changed["added"].as_array().unwrap().len(), 1);
    assert_eq!(changed["added"][0]["id"], made.id.as_str());
    assert!(
        changed["added"][0]["file"]
            .as_str()
            .unwrap()
            .starts_with("/api/lantern/v1/files/")
    );
    assert_eq!(changed["removed"], json!([gone]));
    // For one platform.
    let android = r.json(&format!(
        "/api/lantern/v1/changes?since={token}&platform=android"
    ));
    assert_eq!(android["added"], json!([]));
    assert_eq!(android["removed"], json!([gone]));
    assert_eq!(r.code_of("/api/lantern/v1/changes?since=junk").0, 400);
}

#[test]
fn sections_keep_the_apps_of_the_platform_and_drop_empty_shelves() {
    let r = rig(false);
    let all = r.json("/api/lantern/v1/sections");
    assert_eq!(all["sections"][0]["id"], "new");
    assert_eq!(all["sections"][0]["apps"].as_array().unwrap().len(), 1);
    // Its one app is Android's: a Switch reads no shelf of it.
    assert_eq!(
        r.json("/api/lantern/v1/sections?platform=switch")["sections"],
        json!([])
    );
    r.library
        .add_section("ghosts", "Ghosts", &["a_nobody"])
        .unwrap();
    assert_eq!(
        r.json("/api/lantern/v1/sections")["sections"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn homebrew_lists_filters_and_updates() {
    let r = rig(false);
    let list = r.json("/api/lantern/v1/homebrew");
    assert_eq!(list["total"], 3);
    let names: Vec<&str> = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        ["Lumen Pack", "Lumen Pad", "lumen clock"]
            .map(str::to_owned)
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .iter()
            .copied()
            .filter(|_| true)
            .collect::<Vec<_>>()
            .len()
            .checked_sub(0)
            .map(|_| ["lumen clock", "Lumen Pack", "Lumen Pad"])
            .unwrap()
    );
    // A listing has no manifest; the entry's own route has.
    assert!(list["items"][1]["package"].get("manifest").is_none());
    assert!(list["items"][1]["package"]["manifest_sha256"].is_string());
    let entry = r.json("/api/lantern/v1/homebrew/org.example.lumenpack");
    assert_eq!(entry["package"]["manifest"].as_array().unwrap().len(), 2);
    assert_eq!(entry["schema"], 1);

    let overlays = r.json("/api/lantern/v1/homebrew?kind=overlay");
    assert_eq!(overlays["total"], 1);
    assert_eq!(
        r.json("/api/lantern/v1/homebrew?genre=puzzle")["items"][0]["id"],
        "org.example.lumenpack"
    );
    assert_eq!(r.json("/api/lantern/v1/homebrew?q=PAD")["total"], 1);
    assert_eq!(r.json("/api/lantern/v1/homebrew?kind=unheard")["total"], 0);
    assert_eq!(
        r.code_of("/api/lantern/v1/homebrew?kind=Not%20a%20word").0,
        400
    );
    assert_eq!(
        r.code_of("/api/lantern/v1/homebrew/org.example.nothing").0,
        404
    );
    assert_eq!(r.code_of("/api/lantern/v1/homebrew/NotAnId").0, 404);

    // Pages by cursor, without a repeat.
    let first = r.json("/api/lantern/v1/homebrew?page_size=2");
    assert_eq!(first["items"].as_array().unwrap().len(), 2);
    let next = first["next"].as_str().unwrap();
    let second = r.json(&format!(
        "/api/lantern/v1/homebrew?page_size=2&cursor={next}"
    ));
    assert_eq!(second["items"].as_array().unwrap().len(), 1);
    assert!(second["next"].is_null());
    assert_eq!(
        r.code_of(&format!("/api/lantern/v1/homebrew?kind=app&cursor={next}"))
            .0,
        400,
        "a cursor of another listing"
    );

    // Updates: the entries whose build is above the installed one.
    let body = serde_json::to_vec(&json!({"schema": 1, "installed": [
        {"id": "org.example.lumenpad", "build": 1},
        {"id": "org.example.lumenclock", "build": 7},
        {"id": "org.example.unknown", "build": 0}
    ]}))
    .unwrap();
    let updates = r.send(
        "POST",
        "/api/lantern/v1/homebrew/updates?platform=switch",
        &[("Content-Type", "application/json")],
        &body,
    );
    assert_eq!(updates.status, 200);
    let updates: Value = serde_json::from_slice(&updates.into_bytes().unwrap()).unwrap();
    assert_eq!(updates["total"], 1);
    assert_eq!(updates["items"][0]["id"], "org.example.lumenpad");
    let no_platform = r.send(
        "POST",
        "/api/lantern/v1/homebrew/updates",
        &[("Content-Type", "application/json")],
        &body,
    );
    assert_eq!(no_platform.status, 400);
    // The path of an entry is not a route for a POST, and updates is not an entry.
    assert_eq!(r.get("/api/lantern/v1/homebrew/updates").status, 405);
}

#[test]
fn a_homebrew_that_breaks_the_rules_is_not_served() {
    let r = rig(false);
    let mut entry = r.library.homebrew(&[]).unwrap().remove(0);
    let files = |entry: &lantern_protocol::generated::models::Homebrew| {
        vec![(
            "gone".to_owned(),
            lantern_protocol::server::File::from_bytes(vec![
                0;
                usize::try_from(entry.package.size)
                    .unwrap()
            ]),
        )]
    };
    entry.package.file = "gone".to_owned();
    // The file is not the package's.
    assert!(
        r.library
            .add_homebrew(entry.clone(), &files(&entry))
            .is_err()
    );
    // A path outside the profile's roots.
    let mut outside = r.library.homebrew(&[]).unwrap().remove(0);
    outside.package.file = "package".to_owned();
    let path = "/etc/passwd".to_owned();
    let mut manifest = lantern_protocol::generated::models::ManifestEntry::default();
    manifest.path = path.clone();
    manifest.size = outside.package.size;
    manifest.sha256 = outside.package.sha256.clone();
    outside.package.manifest_sha256 =
        lantern_protocol::homebrew::manifest_digest(std::slice::from_ref(&manifest));
    outside.package.manifest = Some(vec![manifest]);
    outside.package.path = Some(path);
    let file = lantern_protocol::server::File::from_bytes(demo::blob(
        "outside",
        usize::try_from(outside.package.size).unwrap(),
    ));
    outside.package.sha256 = file.sha256.clone();
    assert!(
        r.library
            .add_homebrew(outside, &[("package".to_owned(), file)])
            .is_err()
    );
    // An id that is no homebrew's.
    let mut bad = r.library.homebrew(&[]).unwrap().remove(0);
    bad.id = "Not An Id".to_owned();
    assert!(r.library.add_homebrew(bad, &[]).is_err());
}

#[test]
fn cheat_sets_are_listed_filtered_and_read_as_files() {
    let r = rig(false);
    let all = r.json("/api/lantern/v1/cheats");
    assert_eq!(all["cheats"].as_array().unwrap().len(), 1);
    let set = &all["cheats"][0];
    assert_eq!(set["build_id"], "4A1B2C3D4E5F6071");
    let id = set["id"].as_str().unwrap();
    assert_eq!(
        r.json("/api/lantern/v1/cheats?title_id=0100CD3400020000")["cheats"],
        json!([])
    );
    assert_eq!(
        r.json("/api/lantern/v1/cheats?build_id=4A1B2C3D4E5F6071&platform=switch")["cheats"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(r.code_of("/api/lantern/v1/cheats?title_id=a%20b").0, 400);
    let text_reply = r.get(&format!("/api/lantern/v1/cheats/{id}"));
    assert_eq!(text_reply.status, 200);
    assert!(text_reply.headers.contains("Repr-Digest"));
    assert_eq!(
        text(text_reply),
        "[Endless lamp oil]\n04000000 0123ABCD 00000063\n"
    );
    assert_eq!(r.get("/api/lantern/v1/cheats/cs_nobody").status, 404);
    // A server that does not pair takes no write.
    let open = rig(false);
    let refused = open.send(
        "POST",
        "/api/lantern/v1/cheats",
        &[("Content-Type", "application/json")],
        &serde_json::to_vec(&cheat(ATMOSPHERE)).unwrap(),
    );
    let refused_status = refused.status;
    assert_eq!(refused_status, 405, "{}", text(refused));
    assert_eq!(open.get("/api/lantern/v1/cheats").status, 200);
    assert_eq!(refused.headers.get("Allow"), Some("GET, HEAD"));
}

#[test]
fn a_cheat_set_is_written_replaced_and_deleted_with_the_scope() {
    let r = rig(true);
    let writer = r.token_of("lea", &["library", "cheats.write"]);
    let reader = r.token_of("kid", &["library"]);
    // Without the scope: refused. Without a token: refused.
    assert_eq!(
        r.write(
            "POST",
            "/api/lantern/v1/cheats",
            &reader,
            &cheat(ATMOSPHERE)
        )
        .status,
        403
    );
    assert_eq!(
        r.send("POST", "/api/lantern/v1/cheats", &[], b"{}").status,
        401
    );

    let made = r.write(
        "POST",
        "/api/lantern/v1/cheats",
        &writer,
        &cheat(ATMOSPHERE),
    );
    assert_eq!(made.status, 201);
    let made: Value = serde_json::from_slice(&made.into_bytes().unwrap()).unwrap();
    assert_eq!(made["schema"], 1);
    assert_eq!(made["source"], "My list");
    assert_eq!(made["size"], i64::try_from(ATMOSPHERE.len()).unwrap());
    let id = made["id"].as_str().unwrap().to_owned();
    // The same set again is a conflict, which names the one to replace.
    let again = r.write(
        "POST",
        "/api/lantern/v1/cheats",
        &writer,
        &cheat(ATMOSPHERE),
    );
    assert_eq!(again.status, 409);
    assert!(text(again).contains(&id));

    let url = format!("/api/lantern/v1/cheats/{id}");
    let changed = "[Moth wings]\n04000000 0123ABCD 00000064\n";
    assert_eq!(r.write("PUT", &url, &writer, &cheat(changed)).status, 204);
    let authorization = format!("Bearer {writer}");
    assert_eq!(
        text(r.send("GET", &url, &[("Authorization", &authorization)], b"")),
        changed
    );
    // What a PUT keeps cannot change.
    let mut other = cheat(changed);
    other["source"] = json!("Another list");
    assert_eq!(r.write("PUT", &url, &writer, &other).status, 400);
    assert_eq!(
        r.write(
            "PUT",
            "/api/lantern/v1/cheats/cs_nobody",
            &writer,
            &cheat(changed)
        )
        .status,
        404
    );

    assert_eq!(r.write("DELETE", &url, &writer, &json!({})).status, 204);
    assert_eq!(
        r.send("GET", &url, &[("Authorization", &authorization)], b"")
            .status,
        404
    );
}

#[test]
fn a_cheat_set_that_breaks_the_rules_is_refused() {
    let r = rig(true);
    let writer = r.token_of("lea", &["library", "cheats.write"]);
    let post = |body: &Value| {
        r.write("POST", "/api/lantern/v1/cheats", &writer, body)
            .status
    };
    // Not a line of the format.
    assert_eq!(post(&cheat("not a cheat")), 400);
    // No build on a platform whose cheats need one, or a build of another form.
    let mut no_build = cheat(ATMOSPHERE);
    no_build.as_object_mut().unwrap().remove("build_id");
    assert_eq!(post(&no_build), 400);
    let mut bad_build = cheat(ATMOSPHERE);
    bad_build["build_id"] = json!("zz");
    assert_eq!(post(&bad_build), 400);
    // A title id of another platform, a platform without cheats, a source or a note that is not one.
    let mut title = cheat(ATMOSPHERE);
    title["title_id"] = json!("nope");
    assert_eq!(post(&title), 400);
    let mut source = cheat(ATMOSPHERE);
    source["source"] = json!(" bad ");
    assert_eq!(post(&source), 400);
    let mut note = cheat(ATMOSPHERE);
    note["note"] = json!("two\nlines");
    assert_eq!(post(&note), 400);
    let mut control = cheat(ATMOSPHERE);
    control["text"] = json!("[a]\u{0}");
    assert_eq!(post(&control), 400);
    // A set beyond 1 MiB is 413, one of exactly 1 MiB goes.
    let big = format!("[big]\n{}", "#".repeat(0));
    assert_eq!(post(&cheat(&big)), 201);
    let line = "04000000 0123ABCD 00000063\n";
    let mut huge = "[huge]\n".to_owned();
    while huge.len() <= 1 << 20 {
        huge.push_str(line);
    }
    let mut huge_set = cheat(&huge);
    huge_set["source"] = json!("Huge");
    let huge_reply = r.write("POST", "/api/lantern/v1/cheats", &writer, &huge_set);
    let huge_status = huge_reply.status;
    assert_eq!(huge_status, 413, "{}", text(huge_reply));
    let mut exact = "[exact]\n".to_owned();
    while exact.len() + line.len() <= 1 << 20 {
        exact.push_str(line);
    }
    let mut exact_set = cheat(&exact);
    exact_set["source"] = json!("Exact");
    assert_eq!(post(&exact_set), 201);
}

#[test]
fn the_approval_page_approves_for_the_account_signed_in_and_nothing_by_itself() {
    let r = rig(true);
    let code = r.start("Lea's <Switch>", &["library", "saves", "admin"]);
    let target = format!("/pair?code={}", code.code);

    // Not signed in: the device is shown, with no form, and no one is approved.
    let anonymous = text(r.get(&target));
    assert!(anonymous.contains("Lea&#39;s &lt;Switch&gt;"));
    assert!(!anonymous.contains("<form method=\"post\""));
    assert!(anonymous.contains("sign in to this server"));
    assert_eq!(r.server.pairings().len(), 1);

    // Signed in: the form offers what the account holds and the device asked for; opening it approves nothing.
    let cookie = "session=lea";
    let page = text(r.send("GET", &target, &[("Cookie", cookie)], b""));
    assert!(page.contains("Signed in as <b>lea</b>"));
    assert!(page.contains("value=\"library\" checked"));
    assert!(page.contains("value=\"saves\" checked"));
    assert!(
        !page.contains("value=\"admin\""),
        "the account does not hold admin"
    );
    assert_eq!(r.send("GET", &code.poll, &[], b"").status, 202);
    let form = form_token(&page);

    let post = |cookie: &str, body: &str| {
        r.send(
            "POST",
            "/pair",
            &[
                ("Cookie", cookie),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            body.as_bytes(),
        )
    };
    // Not signed in, a form of another account, a forged or an empty one, a wrong type: refused.
    assert_eq!(
        r.send(
            "POST",
            "/pair",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            b"action=approve"
        )
        .status,
        401
    );
    assert_eq!(
        post(
            "session=kid",
            &format!("form={form}&action=approve&scope=library")
        )
        .status,
        403
    );
    assert_eq!(
        post(cookie, "form=forged&action=approve&scope=library").status,
        403
    );
    assert_eq!(
        post(cookie, &format!("form={form}&action=approve")).status,
        400
    );
    assert_eq!(
        post(cookie, &format!("form={form}&action=nothing")).status,
        400
    );
    assert_eq!(
        r.send(
            "POST",
            "/pair",
            &[("Cookie", cookie), ("Content-Type", "application/json")],
            b"{}"
        )
        .status,
        400
    );
    // Nothing was approved: the device keeps waiting (202, or 429 if it asks too fast).
    let waiting = r.send("GET", &code.poll, &[], b"").status;
    assert!(
        matches!(waiting, 202 | 429),
        "nothing was approved: {waiting}"
    );

    // Approving one scope of two: the token holds that one.
    let done = post(cookie, &format!("form={form}&action=approve&scope=saves"));
    assert_eq!(done.status, 200);
    r.clock.fetch_add(60, Ordering::SeqCst);
    assert!(text(done).contains("Approved"));
    let polled = r.send("GET", &code.poll, &[], b"");
    assert_eq!(polled.status, 200);
    let token: PairingToken = serde_json::from_slice(&polled.into_bytes().unwrap()).unwrap();
    assert_eq!(token.scopes, ["saves"]);
    // A form is good once: the pairing is no longer waiting.
    assert_eq!(
        post(cookie, &format!("form={form}&action=approve&scope=saves")).status,
        404
    );
}

#[test]
fn the_approval_page_refuses_a_device_and_its_form_expires() {
    let r = rig(true);
    let code = r.start("Kid's Switch", &["library"]);
    let target = format!("/pair?code={}", code.code);
    let cookie = "session=kid";
    let form = form_token(&text(r.send("GET", &target, &[("Cookie", cookie)], b"")));
    let post = |body: &str| {
        r.send(
            "POST",
            "/pair",
            &[
                ("Cookie", cookie),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            body.as_bytes(),
        )
    };
    r.clock.fetch_add(601, Ordering::SeqCst);
    assert_eq!(
        post(&format!("form={form}&action=refuse")).status,
        403,
        "too old"
    );
    r.clock.fetch_add(0, Ordering::SeqCst);

    let code = r.start("Kid's other Switch", &["library"]);
    let target = format!("/pair?code={}", code.code);
    let form = form_token(&text(r.send("GET", &target, &[("Cookie", cookie)], b"")));
    let done = post(&format!("form={form}&action=refuse"));
    assert_eq!(done.status, 200);
    assert!(text(done).contains("Refused"));
    assert_eq!(r.send("GET", &code.poll, &[], b"").status, 410);
}

#[test]
fn a_server_with_no_approver_has_a_page_that_takes_no_form() {
    let library = Arc::new(demo::library(Arc::new(Counter)).unwrap());
    let accounts = Arc::new(MemoryAccounts::new());
    let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
    options.base = demo::BASE.to_owned();
    options.auth = Some(Auth::new(
        accounts,
        Arc::new(MemoryTokens::new()),
        Arc::new(Counter),
    ));
    let server = Server::new(library, options).unwrap();
    let mut headers = Headers::new();
    headers.set("Content-Type", "application/x-www-form-urlencoded");
    let reply = server.handle(&Request {
        method: "POST".to_owned(),
        path: "/pair".to_owned(),
        query: String::new(),
        headers,
        body: b"action=approve".to_vec(),
        secure: true,
        remote: None,
    });
    assert_eq!(reply.status, 405);
    assert_eq!(reply.headers.get("Allow"), Some("GET, HEAD"));
}

/// A transport that hands the client's requests to the server, in memory.
struct InMemory(Server);

impl Transport for InMemory {
    fn send(&self, request: &ClientRequest, _timeout: Duration) -> Result<Response> {
        let url = url::Url::parse(&request.url).unwrap();
        let mut headers = Headers::new();
        for (name, value) in request.headers.iter() {
            headers.add(name, value);
        }
        let reply = self.0.handle(&Request {
            method: request.method.clone(),
            path: url.path().to_owned(),
            query: url.query().unwrap_or("").to_owned(),
            headers,
            body: request.body.clone(),
            secure: true,
            remote: None,
        });
        Ok(Response {
            status: reply.status,
            headers: reply.headers,
            spki: Some("ab".repeat(32)),
            body: match reply.body {
                lantern_protocol::server::Body::Empty => Box::new(std::io::empty()),
                lantern_protocol::server::Body::Bytes(bytes) => {
                    Box::new(std::io::Cursor::new(bytes))
                }
                lantern_protocol::server::Body::Reader { reader, .. }
                | lantern_protocol::server::Body::Stream { reader, .. } => reader,
            },
        })
    }
}

#[test]
fn the_rust_client_reads_every_family_the_server_serves() {
    let r = rig(false);
    let mut client = Client::new(
        "https://shelf.example.org",
        InMemory(r.server),
        ClientOptions::new(Arc::new(Counter)),
    )
    .unwrap();
    for family in ["titles", "changes", "sections", "homebrew", "cheats"] {
        assert!(client.offers(family).unwrap(), "{family}");
    }
    let title = client.title("0100AB1200010000", Some("switch")).unwrap();
    assert_eq!(title.name, "Lumen Drift");
    let titles = client
        .titles(&["0100AB1200010000", "0100CD3400020000", "missing"], None)
        .unwrap();
    assert_eq!(
        (titles.titles.len(), titles.unknown),
        (2, vec!["missing".to_owned()])
    );
    let start = client.title_changes(None, None).unwrap();
    assert!(start.titles.is_empty());
    let changes = client.changes(None, None).unwrap();
    assert!(changes.added.is_empty() && !changes.since.is_empty());
    assert_eq!(client.sections().unwrap().sections.len(), 1);
    let sets = client
        .cheat_sets("0100AB1200010000", None, Some("switch"))
        .unwrap();
    assert_eq!(sets.cheats.len(), 1);
    assert!(
        client
            .cheat_text(&sets.cheats[0])
            .unwrap()
            .starts_with(b"[Endless")
    );
    let entry = client
        .homebrew("org.example.lumenpack", Some("switch"))
        .unwrap();
    assert_eq!(entry.package.manifest.unwrap().len(), 2);
    let mut write = CheatWrite::default();
    write.platform = "switch".to_owned();
    // Writing is refused by a server that does not pair.
    assert!(client.cheat_add(&write).is_err());
}
