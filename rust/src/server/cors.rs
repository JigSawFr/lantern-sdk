//! Browsers (SPEC.md § 2.5): what a preflight may ask for, and what a page may
//! read of an answer; and `Strict-Transport-Security` (L-2-11).

use std::sync::LazyLock;

use regex::Regex;

use super::problem::Problem;
use super::respond::problem_reply;
use super::{Body, Reply, Request, Server};
use crate::transport::Headers;
use crate::vocabulary::pattern;

const METHODS: &str = "GET, HEAD, POST, PUT, PATCH, DELETE";
const MAX_AGE: &str = "600";

const HEADERS: &[&str] = &[
    "Authorization",
    "Content-Type",
    "Content-Digest",
    "Signature",
    "Signature-Input",
    "Accept-Schema",
    "Lantern-Platform",
    "Lantern-Save-Kind",
    "Lantern-Save-Slot",
    "Lantern-Game-Version",
    "Lantern-Profile",
    "Lantern-Note",
    "Lantern-Save-Encryption",
    "Upload-Offset",
    "If-Match",
    "If-None-Match",
    "If-Range",
    "Range",
    "Last-Event-ID",
];

const EXPOSED: &str = "Date, ETag, Content-Range, Accept-Ranges, Repr-Digest, Retry-After, \
WWW-Authenticate, Accept-Signature, Upload-Offset, Upload-Length, Lantern-Chunk-Size, Allow, \
Deprecation, Sunset, Link";

/// An origin as a browser writes it: a scheme, a host and a port, without a path.
pub(crate) static ORIGIN: LazyLock<Regex> = LazyLock::new(|| {
    pattern(
        r"^https?://[A-Za-z0-9.-]+(?::[0-9]{1,5})?$|^https?://\[[0-9A-Fa-f:.]+\](?::[0-9]{1,5})?$",
    )
});

impl Server {
    /// Whether `path` is a route of the text: the handshake, or any below the base.
    pub(crate) fn cors_route(&self, path: &str) -> bool {
        path == "/.well-known/lantern"
            || path
                .strip_prefix(self.base.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
    }

    /// The `Access-Control-Allow-Origin` of a request: `*`, or its `Origin` when
    /// the server allows it; `None` when it does not (or the request has no
    /// `Origin`, or is not to a route of the text).
    fn cors_allow(&self, request: &Request) -> Option<String> {
        let origin = request.headers.get("Origin").map(str::trim)?;
        if self.origins.is_empty() || origin.is_empty() || !self.cors_route(&request.path) {
            return None;
        }
        if self.origins.contains("*") {
            return Some("*".to_owned());
        }
        self.origins.contains(origin).then(|| origin.to_owned())
    }

    /// A browser's preflight (SPEC.md § 2.5, L-2.5-3): 204 with what a page may
    /// send, on any route and without a token. An OPTIONS that is not one, or of
    /// an origin not allowed, is a method no route takes.
    pub(crate) fn preflight(&self, request: &Request) -> Reply {
        if self.cors_allow(request).is_none()
            || request
                .headers
                .get("Access-Control-Request-Method")
                .is_none()
        {
            let methods: Vec<&str> = METHODS.split(", ").collect();
            return problem_reply(request, &Problem::method_not_allowed(&methods));
        }
        let asked = request
            .headers
            .get("Access-Control-Request-Headers")
            .unwrap_or("");
        let mut allowed: Vec<&str> = Vec::new();
        for name in asked.split(',').map(str::trim).filter(|n| !n.is_empty()) {
            for known in HEADERS {
                if name.eq_ignore_ascii_case(known) {
                    allowed.push(known);
                }
            }
        }
        if allowed.is_empty() {
            allowed = HEADERS.to_vec();
        }
        let mut headers = Headers::new();
        headers.set("Access-Control-Allow-Methods", METHODS);
        headers.set("Access-Control-Allow-Headers", allowed.join(", "));
        headers.set("Access-Control-Max-Age", MAX_AGE);
        headers.set("Cache-Control", "no-store");
        headers.set("Vary", "Access-Control-Request-Headers");
        headers.set("Content-Length", "0");
        if request
            .headers
            .get("Access-Control-Request-Private-Network")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
        {
            headers.set("Access-Control-Allow-Private-Network", "true");
        }
        Reply {
            status: 204,
            headers,
            body: Body::Empty,
        }
    }

    /// Adds, to every answer, the headers of an origin the server allows
    /// (L-2.5-2), errors included, and `Strict-Transport-Security` (L-2-11).
    /// Never a credential: no `Access-Control-Allow-Credentials` (L-2.5-5).
    pub(crate) fn decorate(&self, request: &Request, reply: &mut Reply) {
        // Every answer carries `Date`, for the client whose clock is wrong (SPEC.md § 5.4, L-5.4-7).
        reply
            .headers
            .set("Date", super::time::format_http_date(self.now()));
        if let Some(allow) = self.cors_allow(request) {
            reply.headers.set("Access-Control-Allow-Origin", allow);
            if !(reply.status == 204 && request.method == "OPTIONS") {
                reply.headers.set("Access-Control-Expose-Headers", EXPOSED);
            }
        }
        if !self.origins.is_empty() && !self.origins.contains("*") && self.cors_route(&request.path)
        {
            let vary = reply.headers.get("Vary").unwrap_or("").to_owned();
            if vary.is_empty() {
                reply.headers.set("Vary", "Origin");
            } else if !vary
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("origin"))
            {
                reply.headers.set("Vary", format!("{vary}, Origin"));
            }
        }
        if self.hsts || request.secure {
            reply.headers.set(
                "Strict-Transport-Security",
                format!("max-age={}", self.hsts_age),
            );
        }
    }
}
