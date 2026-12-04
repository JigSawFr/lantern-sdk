//! The errors a server answers with (SPEC.md § 12): `application/problem+json`
//! with a status and one of the codes the table of § 12 gives for it.

use std::fmt;

use crate::documents::SCHEMA;
use crate::generated::models::Problem as ProblemDocument;

/// The language of the server's own texts, the titles and details of errors
/// (SPEC.md § 2.2): English.
pub const PROBLEM_LANGUAGE: &str = "en";

const PROBLEM_TYPE: &str = "https://lantern.boreale.dev/errors/";

fn title_of(status: u16) -> Option<&'static str> {
    Some(match status {
        400 => "Bad request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not found",
        405 => "Method not allowed",
        409 => "Conflict",
        410 => "Gone",
        413 => "Too large",
        416 => "Range not satisfiable",
        422 => "Unprocessable",
        429 => "Slow down",
        500 => "Internal error",
        503 => "Unavailable",
        _ => return None,
    })
}

/// An error a handler or a [`Library`](super::Library) answers with: its
/// `status` and its `code`, one the table of SPEC.md § 12 gives for that
/// status. A library returns one to say 404, 410 or 503; any other error it
/// returns is a 500 `internal`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// The HTTP status.
    pub status: u16,
    /// The `code`.
    pub code: String,
    /// The `title`; the status's by default.
    pub title: Option<String>,
    /// What went wrong, for people (empty: none).
    pub detail: String,
    /// Headers added to the answer (`Retry-After`, `Allow`, `WWW-Authenticate`, `Content-Range`).
    pub headers: Vec<(String, String)>,
}

impl Problem {
    /// An error with `status` and `code`, and `detail` for people.
    #[must_use]
    pub fn new(status: u16, code: &str, detail: &str) -> Self {
        Self {
            status,
            code: code.to_owned(),
            title: title_of(status).map(str::to_owned),
            detail: detail.to_owned(),
            headers: Vec::new(),
        }
    }

    /// The 404 a library answers for a file or a route it does not have.
    #[must_use]
    pub fn not_found(detail: &str) -> Self {
        Self::new(404, "not_found", detail)
    }

    /// The 410 for something that expired: a file id, a cursor.
    #[must_use]
    pub fn gone(detail: &str) -> Self {
        Self::new(410, "gone", detail)
    }

    /// The 503 of a server that scans or is in maintenance, with `Retry-After`
    /// in seconds (none when `retry_after` is 0).
    #[must_use]
    pub fn unavailable(detail: &str, retry_after: u32) -> Self {
        let mut problem = Self::new(503, "unavailable", detail);
        if retry_after > 0 {
            problem
                .headers
                .push(("Retry-After".to_owned(), retry_after.to_string()));
        }
        problem
    }

    pub(crate) fn bad_request(detail: &str) -> Self {
        Self::new(400, "bad_request", detail)
    }

    pub(crate) fn internal() -> Self {
        Self::new(500, "internal", "The server failed; try again later.")
    }

    pub(crate) fn unauthorized(detail: &str, invalid_token: bool) -> Self {
        let mut challenge = String::from(r#"Bearer realm="lantern""#);
        if invalid_token {
            challenge.push_str(r#", error="invalid_token""#);
        }
        let mut problem = Self::new(401, "unauthorized", detail);
        problem
            .headers
            .push(("WWW-Authenticate".to_owned(), challenge));
        problem
    }

    pub(crate) fn method_not_allowed(allowed: &[&str]) -> Self {
        let mut problem = Self::new(405, "bad_request", "This route does not take that method.");
        problem
            .headers
            .push(("Allow".to_owned(), allowed.join(", ")));
        problem
    }

    /// The problem document (SPEC.md § 12).
    #[must_use]
    pub fn document(&self) -> ProblemDocument {
        let title = self
            .title
            .clone()
            .or_else(|| title_of(self.status).map(str::to_owned));
        ProblemDocument {
            schema: SCHEMA,
            r#type: Some(format!("{PROBLEM_TYPE}{}", self.code.replace('_', "-"))),
            title,
            status: i64::from(self.status),
            detail: (!self.detail.is_empty()).then(|| self.detail.clone()),
            code: self.code.clone(),
            language: Some(PROBLEM_LANGUAGE.to_owned()),
            extra: serde_json::Map::new(),
        }
    }
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.status, self.code)?;
        if !self.detail.is_empty() {
            write!(f, ": {}", self.detail)?;
        }
        Ok(())
    }
}

impl std::error::Error for Problem {}

/// What a [`Library`](super::Library) fails with: a [`Problem`] it means
/// the client to read (404, 410, 503), or any other error, which the server
/// answers as a 500 `internal` after telling [`Options::on_error`](super::Options::on_error).
#[derive(Debug)]
pub enum LibraryError {
    /// An answer for the client.
    Problem(Problem),
    /// A failure of the library, kept from the client.
    Other(Box<dyn std::error::Error + Send + Sync>),
}

impl From<Problem> for LibraryError {
    fn from(problem: Problem) -> Self {
        Self::Problem(problem)
    }
}

impl From<std::io::Error> for LibraryError {
    fn from(error: std::io::Error) -> Self {
        Self::Other(Box::new(error))
    }
}

impl fmt::Display for LibraryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Problem(problem) => problem.fmt(f),
            Self::Other(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for LibraryError {}
