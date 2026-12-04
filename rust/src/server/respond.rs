//! How the server writes an answer: a document with its `ETag`, compressed
//! when the client takes gzip (SPEC.md § 2.1, § 14), the query and the
//! platform it names (SPEC.md § 2.4, § 4.3), an error.

use std::collections::HashMap;
use std::io::Write;

use flate2::Compression;
use flate2::write::GzEncoder;
use serde::Serialize;
use sha2::{Digest, Sha256};

use super::problem::PROBLEM_LANGUAGE;
use super::{Body, Problem, Reply, Request};
use crate::bytes::to_hex;
use crate::transport::Headers;
use crate::vocabulary::is_platform;

/// The size from which JSON is compressed: below it, compressing gains nothing.
const COMPRESS_FROM: usize = 512;

/// Sets `Vary` and `Cache-Control` of an answer to `request` (SPEC.md § 14).
pub(crate) fn set_caching(headers: &mut Headers, request: &Request) {
    headers.set("Vary", "Authorization, Lantern-Platform, Accept-Language");
    headers.set(
        "Cache-Control",
        if request.headers.contains("Authorization") {
            "private"
        } else {
            "no-cache"
        },
    );
}

/// Whether `Accept-Encoding` takes gzip (SPEC.md § 2.1). zstd and br are not
/// offered here: a client that asks for them alone gets JSON as it is.
fn accepts_gzip(header: &str) -> bool {
    let mut accepted: HashMap<String, f64> = HashMap::new();
    for part in header.split(',') {
        let (name, params) = part.trim().split_once(';').unwrap_or((part.trim(), ""));
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty() {
            continue;
        }
        let mut q = 1.0;
        for param in params.split(';') {
            if let Some((key, value)) = param.trim().split_once('=')
                && key.trim().eq_ignore_ascii_case("q")
            {
                q = value.trim().parse().unwrap_or(0.0);
            }
        }
        accepted.insert(name, q);
    }
    let q = accepted
        .get("gzip")
        .or_else(|| accepted.get("*"))
        .copied()
        .unwrap_or(0.0);
    q > 0.0
}

/// `If-None-Match` as HTTP says (SPEC.md § 14): `*`, or a tag compared weakly.
fn etag_matches(header: &str, etag: &str) -> bool {
    header.split(',').any(|tag| {
        let tag = tag.trim();
        let tag = tag.strip_prefix("W/").unwrap_or(tag);
        tag == "*" || tag == etag
    })
}

/// An answer with a document: a strong `ETag` on a 200 to GET or HEAD, 304 for
/// an `If-None-Match` that holds it (SPEC.md § 14), compressed with gzip as
/// `Accept-Encoding` asks, with an `ETag` of its own (SPEC.md § 2.1). A
/// document is written as I-JSON: UTF-8, no byte order mark.
pub(crate) fn json_reply<T: Serialize>(
    request: &Request,
    status: u16,
    document: &T,
) -> Result<Reply, Problem> {
    let mut body = serde_json::to_vec(document).map_err(|_| Problem::internal())?;
    let mut headers = Headers::new();
    set_caching(&mut headers, request);
    headers.set(
        "Vary",
        "Authorization, Lantern-Platform, Accept-Language, Accept-Encoding",
    );
    headers.set("Content-Type", "application/json");
    let mut tag: String = to_hex(&Sha256::digest(&body)).chars().take(32).collect();
    if body.len() >= COMPRESS_FROM
        && accepts_gzip(request.headers.get("Accept-Encoding").unwrap_or(""))
    {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::new(6));
        encoder.write_all(&body).map_err(|_| Problem::internal())?;
        body = encoder.finish().map_err(|_| Problem::internal())?;
        headers.set("Content-Encoding", "gzip");
        tag.push_str("-gzip");
    }
    let head = request.method == "HEAD";
    if status == 200 && (request.method == "GET" || head) {
        let etag = format!("\"{tag}\"");
        headers.set("ETag", etag.as_str());
        if etag_matches(request.headers.get("If-None-Match").unwrap_or(""), &etag) {
            headers.remove("Content-Type");
            headers.remove("Content-Encoding");
            headers.set("Content-Length", "0");
            return Ok(Reply {
                status: 304,
                headers,
                body: Body::Empty,
            });
        }
    }
    headers.set("Content-Length", body.len().to_string());
    Ok(Reply {
        status,
        headers,
        body: if head { Body::Empty } else { Body::Bytes(body) },
    })
}

/// An answer with an error: the document, never a 2xx, no body for a HEAD.
pub(crate) fn problem_reply(request: &Request, problem: &Problem) -> Reply {
    let body = serde_json::to_vec(&problem.document())
        .unwrap_or_else(|_| br#"{"schema":1,"status":500,"code":"internal"}"#.to_vec());
    let mut headers = Headers::new();
    set_caching(&mut headers, request);
    for (name, value) in &problem.headers {
        headers.set(name, value.as_str());
    }
    headers.set("Content-Type", "application/problem+json");
    headers.set("Content-Language", PROBLEM_LANGUAGE);
    headers.set("Content-Length", body.len().to_string());
    Reply {
        status: problem.status,
        headers,
        body: if request.method == "HEAD" {
            Body::Empty
        } else {
            Body::Bytes(body)
        },
    }
}

/// The query as SPEC.md § 2.4 reads it: a parameter given twice is a 400, a
/// parameter with an empty value is absent.
pub(crate) fn query(request: &Request) -> Result<HashMap<String, String>, Problem> {
    let mut out = HashMap::new();
    for (key, value) in url::form_urlencoded::parse(request.query.as_bytes()) {
        if out.contains_key(key.as_ref()) {
            return Err(Problem::bad_request("Each query parameter is given once."));
        }
        // An empty value is absent, but a second one of its name still counts.
        out.insert(key.into_owned(), value.into_owned());
    }
    out.retain(|_, value| !value.is_empty());
    Ok(out)
}

/// The platform the client named (SPEC.md § 4.3): `?platform=`, else the
/// `Lantern-Platform` header; `None` for every platform. A name that is not a
/// platform's is a 400, and none where `required`.
pub(crate) fn platform_of(
    request: &Request,
    query: &HashMap<String, String>,
    required: bool,
) -> Result<Option<String>, Problem> {
    let name = query
        .get("platform")
        .cloned()
        .or_else(|| {
            request
                .headers
                .get("Lantern-Platform")
                .map(|v| v.trim().to_owned())
        })
        .filter(|name| !name.is_empty());
    match name {
        None if required => Err(Problem::bad_request(
            "Name a platform: Lantern-Platform or ?platform= (SPEC.md § 4.3).",
        )),
        None => Ok(None),
        Some(name) if is_platform(&name) => Ok(Some(name)),
        Some(_) => Err(Problem::bad_request("That is not a platform's name.")),
    }
}
