//! The administration API (SPEC.md § 5.7) against a scripted server: what the
//! client sends, what it reads, and what it refuses before sending.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::too_many_lines)]

use std::io::Cursor;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lantern_protocol::client::{
    AdminDevicesOptions, AdminList, AdminRequestsOptions, Approval, Client, ClientOptions, Entropy,
};
use lantern_protocol::error::{Error, Result};
use lantern_protocol::generated::models::InvitationCreate;
use lantern_protocol::problem::ProblemKind;
use lantern_protocol::transport::{Headers, Request, Response, Transport};
use serde_json::{Value, json};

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
    fn requests(&self) -> Vec<Request> {
        self.seen.lock().unwrap().clone()
    }
    /// The requests after the handshake.
    fn calls(&self) -> Vec<Request> {
        self.requests()
            .into_iter()
            .filter(|r| !r.url.ends_with("/.well-known/lantern"))
            .collect()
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

#[allow(clippy::unnecessary_wraps)]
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

fn json_reply(status: u16, value: &Value) -> Result<Response> {
    reply(status, "application/json", value.to_string().as_bytes())
}

fn example(name: &str) -> Value {
    let path = format!(
        "{}/../spec/examples/v1/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

const URL: &str = "https://shelf.example.org";

fn client(fake: &Fake) -> Client<Fake> {
    let mut o = ClientOptions::new(Arc::new(Counter));
    o.clock = Arc::new(|| 0.0);
    o.platform = Some("switch".to_owned());
    let mut client = Client::new(URL, fake.clone(), o).unwrap();
    client.set_token(Some("et_example"), None).unwrap();
    client
}

fn path(r: &Request) -> &str {
    r.url
        .strip_prefix(URL)
        .and_then(|p| p.strip_prefix("/api/lantern/v1"))
        .unwrap_or(&r.url)
}

fn body(r: &Request) -> Value {
    serde_json::from_slice(&r.body).unwrap()
}

fn scripted() -> Fake {
    Fake::new(|r| {
        let p = path(r);
        match (r.method.as_str(), p) {
            _ if r.url.ends_with("/.well-known/lantern") => json_reply(200, &example("handshake")),
            ("GET", p) if p.starts_with("/admin/users") => json_reply(200, &example("admin-users")),
            ("POST", "/admin/users") => json_reply(201, &example("admin-user")),
            ("PATCH", p) if p.starts_with("/admin/users/") => {
                json_reply(200, &example("admin-user"))
            }
            ("GET", p) if p.starts_with("/admin/devices") => {
                json_reply(200, &example("admin-devices"))
            }
            ("GET", p) if p.starts_with("/admin/pairings") => {
                json_reply(200, &example("admin-pairings"))
            }
            ("GET", p) if p.starts_with("/admin/invitations") => {
                json_reply(200, &example("invitations"))
            }
            ("POST", "/admin/invitations") => json_reply(201, &example("invitation")),
            ("GET", p) if p.starts_with("/admin/requests") => {
                json_reply(200, &example("admin-requests"))
            }
            ("POST", p) if p.starts_with("/admin/requests/") => {
                json_reply(200, &example("request"))
            }
            ("POST" | "DELETE", _) => reply(204, "text/plain", b""),
            _ => reply(404, "application/problem+json", b"{}"),
        }
    })
}

#[test]
fn accounts_are_listed_made_changed_and_deleted() {
    let fake = scripted();
    let mut client = client(&fake);
    let page = AdminList {
        page_size: Some(50),
        cursor: None,
    };
    assert!(!client.admin_users(&page).unwrap().items.is_empty());
    let made = client
        .admin_user_create("sam", &["library".to_owned()], Some("frozen"))
        .unwrap();
    assert!(!made.name.is_empty());
    client
        .admin_user_update("sam", Some("active"), None)
        .unwrap();
    client
        .admin_user_update(
            "sam",
            None,
            Some(&["library".to_owned(), "saves".to_owned()]),
        )
        .unwrap();
    client.admin_user_delete("sam", "sam").unwrap();
    let calls = fake.calls();
    assert!(calls[0].url.ends_with("/admin/users?page_size=50"));
    assert_eq!(
        body(&calls[1]),
        json!({"schema": 1, "name": "sam", "scopes": ["library"], "state": "frozen"})
    );
    assert_eq!(calls[2].method, "PATCH");
    assert!(calls[2].url.ends_with("/admin/users/sam"));
    assert_eq!(body(&calls[2]), json!({"schema": 1, "state": "active"}));
    assert_eq!(
        body(&calls[3]),
        json!({"schema": 1, "scopes": ["library", "saves"]})
    );
    assert_eq!(calls[4].method, "DELETE");
    assert!(calls[4].url.ends_with("/admin/users/sam?confirm=sam"));
}

#[test]
fn what_the_protocol_refuses_is_not_sent() {
    let fake = scripted();
    let mut client = client(&fake);
    let lib = ["library".to_owned()];
    assert!(client.admin_user_create("", &lib, None).is_err());
    assert!(client.admin_user_create("a b", &lib, None).is_err());
    assert!(
        client
            .admin_user_create(&"x".repeat(65), &lib, None)
            .is_err()
    );
    assert!(
        client
            .admin_user_create("sam", &["root".to_owned()], None)
            .is_err()
    );
    assert!(
        client
            .admin_user_create("sam", &["library".to_owned(), "library".to_owned()], None)
            .is_err()
    );
    assert!(client.admin_user_create("sam", &lib, Some("gone")).is_err());
    assert!(client.admin_user_update("sam", None, None).is_err());
    assert!(client.admin_user_delete("../x", "x").is_err());
    assert!(client.admin_device_revoke("").is_err());
    assert!(client.admin_pairing_refuse("").is_err());
    assert!(client.admin_request_decline("r_1", Some("")).is_err());
    assert!(
        client
            .admin_request_decline("r_1", Some(&"x".repeat(513)))
            .is_err()
    );
    let bad_status = AdminRequestsOptions {
        status: Some("pending".to_owned()),
        ..AdminRequestsOptions::default()
    };
    assert!(client.admin_requests(&bad_status).is_err());
    let invitation: InvitationCreate =
        serde_json::from_value(example("invitation-create")).unwrap();
    for change in [
        |i: &mut InvitationCreate| i.devices = 0,
        |i: &mut InvitationCreate| i.devices = 101,
        |i: &mut InvitationCreate| i.scopes.clear(),
        |i: &mut InvitationCreate| i.note = Some("n".repeat(121)),
        |i: &mut InvitationCreate| i.user = "no way".to_owned(),
    ] {
        let mut bad = invitation.clone();
        change(&mut bad);
        assert!(client.admin_invitation_create(&bad).is_err());
    }
    assert!(fake.requests().is_empty(), "nothing was sent");
}

#[test]
fn devices_pairings_and_invitations() {
    let fake = scripted();
    let mut client = client(&fake);
    let devices = AdminDevicesOptions {
        user: Some("lea".to_owned()),
        list: AdminList::default(),
    };
    assert!(!client.admin_devices(&devices).unwrap().items.is_empty());
    client.admin_device_revoke("d_9Qx2").unwrap();
    assert!(
        !client
            .admin_pairings(&AdminList::default())
            .unwrap()
            .items
            .is_empty()
    );
    client
        .admin_pairing_approve(
            "pr_1",
            &Approval {
                user: Some("lea".to_owned()),
                scopes: Some(vec!["library".to_owned()]),
                rating_cap: Some(serde_json::from_value(json!({"age": 12})).unwrap()),
            },
        )
        .unwrap();
    client
        .admin_pairing_approve("pr_2", &Approval::default())
        .unwrap();
    client.admin_pairing_refuse("pr_3").unwrap();
    assert!(
        !client
            .admin_invitations(&AdminList::default())
            .unwrap()
            .items
            .is_empty()
    );
    let invitation = serde_json::from_value(example("invitation-create")).unwrap();
    let made = client.admin_invitation_create(&invitation).unwrap();
    assert!(!made.code.is_empty());
    client.admin_invitation_revoke("i_1").unwrap();
    let calls = fake.calls();
    assert!(calls[0].url.ends_with("/admin/devices?user=lea"));
    assert!(calls[1].url.ends_with("/admin/devices/d_9Qx2") && calls[1].method == "DELETE");
    assert_eq!(
        body(&calls[3]),
        json!({"schema": 1, "decision": "approve", "user": "lea", "scopes": ["library"],
               "rating_cap": {"age": 12}})
    );
    assert_eq!(body(&calls[4]), json!({"schema": 1, "decision": "approve"}));
    assert_eq!(body(&calls[5]), json!({"schema": 1, "decision": "refuse"}));
    assert_eq!(body(&calls[7])["note"], "Sam's consoles");
    assert_eq!(body(&calls[7])["schema"], 1);
    assert!(calls[8].url.ends_with("/admin/invitations/i_1") && calls[8].method == "DELETE");
}

#[test]
fn requests_are_filtered_and_decided() {
    let fake = scripted();
    let mut client = client(&fake);
    let options = AdminRequestsOptions {
        status: Some("open".to_owned()),
        user: Some("sam".to_owned()),
        platform: Some("switch".to_owned()),
        list: AdminList {
            page_size: Some(10),
            cursor: None,
        },
    };
    assert_eq!(client.admin_requests(&options).unwrap().items.len(), 2);
    client
        .admin_request_decline("r_14", Some("Not on this shelf"))
        .unwrap();
    client.admin_request_done("r_14").unwrap();
    let calls = fake.calls();
    for part in ["status=open", "user=sam", "platform=switch", "page_size=10"] {
        assert!(calls[0].url.contains(part), "{}", calls[0].url);
    }
    assert!(calls[1].url.ends_with("/admin/requests/r_14"));
    assert_eq!(
        body(&calls[1]),
        json!({"schema": 1, "decision": "decline", "reason": "Not on this shelf"})
    );
    assert_eq!(body(&calls[2]), json!({"schema": 1, "decision": "done"}));
}

fn paged(second_cursor: &'static str) -> Fake {
    Fake::new(move |r| {
        if r.url.ends_with("/.well-known/lantern") {
            return json_reply(200, &example("handshake"));
        }
        let mut page = example("admin-users");
        page["next"] = if r.url.contains("cursor=c1") {
            json!(second_cursor)
        } else if r.url.contains("cursor=c2") {
            Value::Null
        } else {
            json!("c1")
        };
        json_reply(200, &page)
    })
}

#[test]
fn every_page_is_read_and_a_repeated_cursor_is_refused() {
    let fake = paged("c2");
    let mut client = client(&fake);
    let all = client.all_admin_users(&AdminList::default()).unwrap();
    let per_page = example("admin-users")["items"].as_array().unwrap().len();
    assert_eq!(all.len(), 3 * per_page);
    let looping = paged("c1");
    let mut client = self::client(&looping);
    assert!(matches!(
        client.all_admin_users(&AdminList::default()),
        Err(Error::UnexpectedResponse { .. })
    ));
}

#[test]
fn a_server_refusal_is_its_kind_and_a_newer_schema_is_absent() {
    let fake = Fake::new(|r| {
        if r.url.ends_with("/.well-known/lantern") {
            return json_reply(200, &example("handshake"));
        }
        if r.method == "POST" {
            let problem =
                json!({"schema": 1, "status": 409, "code": "conflict", "detail": "taken"});
            return reply(
                409,
                "application/problem+json",
                problem.to_string().as_bytes(),
            );
        }
        if r.url.contains("/admin/users") {
            return json_reply(200, &json!({"schema": 99, "items": [], "next": null}));
        }
        let problem = json!({"schema": 1, "status": 403, "code": "forbidden"});
        reply(
            403,
            "application/problem+json",
            problem.to_string().as_bytes(),
        )
    });
    let mut client = client(&fake);
    match client.admin_user_create("lea", &["library".to_owned()], None) {
        Err(Error::Problem(p)) => assert_eq!(p.kind, ProblemKind::Conflict),
        other => panic!("{other:?}"),
    }
    match client.admin_pairings(&AdminList::default()) {
        Err(Error::Problem(p)) => assert_eq!(p.kind, ProblemKind::Forbidden),
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        client.admin_users(&AdminList::default()),
        Err(Error::NewerSchema { schema: 99, .. })
    ));
}
