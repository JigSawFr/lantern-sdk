//! A file's bytes (SPEC.md § 6.6): a strong `ETag`, `Repr-Digest` (the whole
//! file's SHA-256) on every answer, ranged or not and on HEAD, `Accept-Ranges`,
//! a single byte range (206), 416 with `Content-Range` outside the file,
//! `If-Range`, no `Content-Encoding`.

use std::io::{Read, Seek, SeekFrom};
use std::sync::LazyLock;

use regex::Regex;

use super::respond::set_caching;
use super::{Body, File, Problem, Reply, Request, Server};
use crate::digest::format_digest;
use crate::transport::Headers;
use crate::vocabulary::pattern;

static BYTE_RANGE: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"^\s*bytes\s*=\s*(\d*)\s*-\s*(\d*)\s*$"));

/// What a `Range` header asks, within a file of `size` bytes.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Asked {
    /// The header is to be ignored (another unit, several ranges, nonsense).
    Ignored,
    /// A range outside the file.
    Unsatisfiable,
    /// The first and last byte, both within the file.
    Bytes(u64, u64),
}

/// A number of digits; one beyond a `u64` is the largest.
fn number(digits: &str) -> u64 {
    digits.parse().unwrap_or(u64::MAX)
}

pub(crate) fn parse_range(header: &str, size: u64) -> Asked {
    let Some(found) = BYTE_RANGE.captures(header) else {
        return Asked::Ignored;
    };
    let first = found.get(1).map_or("", |m| m.as_str());
    let last = found.get(2).map_or("", |m| m.as_str());
    if first.is_empty() && last.is_empty() {
        return Asked::Ignored;
    }
    if first.is_empty() {
        // A suffix: the last n bytes.
        let n = number(last);
        if n == 0 || size == 0 {
            return Asked::Unsatisfiable;
        }
        return Asked::Bytes(size.saturating_sub(n), size - 1);
    }
    let first = number(first);
    let mut end = size.saturating_sub(1);
    if !last.is_empty() {
        end = number(last);
        if end < first {
            return Asked::Ignored;
        }
    }
    if first >= size {
        return Asked::Unsatisfiable;
    }
    Asked::Bytes(first, end.min(size - 1))
}

impl Server {
    /// Answers a GET or a HEAD of a file as SPEC.md § 6.6 wants it.
    pub(crate) fn serve_file(&self, request: &Request, file: &File) -> Result<Reply, Problem> {
        let digest = format_digest(&file.sha256).ok_or_else(Problem::internal)?;
        let mut headers = Headers::new();
        set_caching(&mut headers, request);
        headers.set(
            "Content-Type",
            if file.content_type.is_empty() {
                "application/octet-stream"
            } else {
                file.content_type.as_str()
            },
        );
        headers.set("Accept-Ranges", "bytes");
        headers.set("ETag", file.etag());
        headers.set("Repr-Digest", digest);
        let mut status = 200;
        let (mut first, mut last) = (0, file.size.saturating_sub(1));
        if let Some(asked) = request.headers.get("Range") {
            let if_range = request.headers.get("If-Range").map_or("", str::trim);
            if if_range.is_empty() || if_range == file.etag() {
                match parse_range(asked, file.size) {
                    Asked::Ignored => {}
                    Asked::Unsatisfiable => {
                        let mut problem = Problem::new(
                            416,
                            "bad_request",
                            &format!("The file is {} bytes.", file.size),
                        );
                        problem
                            .headers
                            .push(("Content-Range".to_owned(), format!("bytes */{}", file.size)));
                        return Err(problem);
                    }
                    Asked::Bytes(a, b) => {
                        status = 206;
                        (first, last) = (a, b);
                        headers.set(
                            "Content-Range",
                            format!("bytes {first}-{last}/{}", file.size),
                        );
                    }
                }
            }
        }
        let length = if file.size > 0 { last - first + 1 } else { 0 };
        headers.set("Content-Length", length.to_string());
        if request.method == "HEAD" || length == 0 {
            return Ok(Reply {
                status,
                headers,
                body: Body::Empty,
            });
        }
        let mut source = (file.open)().map_err(|e| self.failed(request, &e.to_string()))?;
        source
            .seek(SeekFrom::Start(first))
            .map_err(|e| self.failed(request, &e.to_string()))?;
        Ok(Reply {
            status,
            headers,
            body: Body::Reader {
                reader: Box::new(source.take(length)),
                length,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        assert_eq!(parse_range("bytes=0-9", 100), Asked::Bytes(0, 9));
        assert_eq!(parse_range("bytes=90-", 100), Asked::Bytes(90, 99));
        assert_eq!(parse_range("bytes=-10", 100), Asked::Bytes(90, 99));
        assert_eq!(parse_range("bytes=-500", 100), Asked::Bytes(0, 99));
        assert_eq!(parse_range("bytes=50-5000", 100), Asked::Bytes(50, 99));
        assert_eq!(parse_range("bytes=100-", 100), Asked::Unsatisfiable);
        assert_eq!(parse_range("bytes=-0", 100), Asked::Unsatisfiable);
        assert_eq!(parse_range("bytes=0-0", 0), Asked::Unsatisfiable);
        assert_eq!(parse_range("bytes=9-3", 100), Asked::Ignored);
        assert_eq!(parse_range("bytes=0-1,5-6", 100), Asked::Ignored);
        assert_eq!(parse_range("items=0-1", 100), Asked::Ignored);
        assert_eq!(parse_range("bytes=-", 100), Asked::Ignored);
    }
}
