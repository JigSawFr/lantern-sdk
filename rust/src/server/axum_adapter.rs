//! The server over axum (feature `axum`): a [`Router`] an application serves
//! itself, or nests, or wraps in tower layers.
//!
//! ```no_run
//! # use std::sync::Arc;
//! # async fn run(server: lantern_protocol::server::Server) -> std::io::Result<()> {
//! let app = lantern_protocol::server::axum_adapter::router(Arc::new(server), false);
//! let listener = tokio::net::TcpListener::bind("127.0.0.1:8090").await?;
//! axum::serve(listener, app).await
//! # }
//! ```
//!
//! The address of the caller keys the limits on pairing (SPEC.md § 5.2): serve
//! with `app.into_make_service_with_connect_info::<SocketAddr>()` for the
//! server to see it; without it, every caller shares one limit. Behind a proxy,
//! the address is the proxy's.
//!
//! The library and its files are read on tokio's blocking threads, a file in
//! blocks of 64 KiB as it is sent. TLS is the listener's: say so with
//! `secure` when it ends in front of this router, so that the answers carry
//! `Strict-Transport-Security`.

use std::io::Read;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body as AxumBody, Bytes};
use axum::extract::{ConnectInfo, Request as AxumRequest, State};
use axum::http::{HeaderName, HeaderValue, Response, StatusCode};
use futures_util::{StreamExt, stream};

use super::problem::Problem;
use super::respond::problem_reply;
use super::{Body, Request, Server};
use crate::transport::Headers;

/// The size of the blocks a file is sent in.
const BLOCK: usize = 64 * 1024;

#[derive(Clone)]
struct Shared {
    server: Arc<Server>,
    secure: bool,
}

/// A router that answers every request the server owns, and 404 `not_found` to
/// the rest (a router that is nested serves only its own). `secure`: whether
/// the connections come over TLS.
pub fn router(server: Arc<Server>, secure: bool) -> Router {
    Router::new()
        .fallback(handle)
        .with_state(Shared { server, secure })
}

/// Why a request's body was not read.
enum BodyError {
    /// More than the limit.
    TooLarge,
    /// The stream failed before its end.
    Broken,
}

/// The body, at most `limit` bytes of it; it stops reading at the first byte past.
async fn read_body(body: AxumBody, limit: usize) -> Result<Vec<u8>, BodyError> {
    let mut stream = body.into_data_stream();
    let mut bytes = Vec::new();
    while let Some(next) = stream.next().await {
        let chunk = next.map_err(|_| BodyError::Broken)?;
        if chunk.len() > limit.saturating_sub(bytes.len()) {
            return Err(BodyError::TooLarge);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

/// Calls what a stream wants called when nobody reads it any more.
struct Closing(Option<Arc<dyn Fn() + Send + Sync>>);

impl Drop for Closing {
    fn drop(&mut self) {
        if let Some(close) = self.0.take() {
            close();
        }
    }
}

fn stream_of(reader: Box<dyn Read + Send>, close: Option<Arc<dyn Fn() + Send + Sync>>) -> AxumBody {
    let blocks = stream::unfold(
        (Some(reader), Closing(close)),
        |(reader, closing)| async move {
            let mut reader = reader?;
            let (reader, read) = tokio::task::spawn_blocking(move || {
                let mut block = vec![0u8; BLOCK];
                let read = reader.read(&mut block).map(|n| {
                    block.truncate(n);
                    block
                });
                (reader, read)
            })
            .await
            .ok()?;
            match read {
                Ok(block) if block.is_empty() => None,
                Ok(block) => Some((
                    Ok::<Bytes, std::io::Error>(Bytes::from(block)),
                    (Some(reader), closing),
                )),
                Err(error) => Some((Err(error), (None, closing))),
            }
        },
    );
    AxumBody::from_stream(blocks)
}

async fn handle(State(shared): State<Shared>, request: AxumRequest) -> Response<AxumBody> {
    let (parts, body) = request.into_parts();
    let mut headers = Headers::new();
    for (name, value) in &parts.headers {
        if let Ok(value) = value.to_str() {
            headers.add(name.as_str(), value);
        }
    }
    // A body above the limit is given as one byte over it: the server answers 413 without reading it.
    let limit = shared.server.body_limit();
    let (body, broken) = match read_body(body, limit).await {
        Ok(bytes) => (bytes, false),
        Err(BodyError::TooLarge) => (vec![0; limit + 1], false),
        Err(BodyError::Broken) => (Vec::new(), true),
    };
    let remote = parts
        .extensions
        .get::<ConnectInfo<std::net::SocketAddr>>()
        .map(|info| info.0.ip());
    let request = Request {
        method: parts.method.as_str().to_owned(),
        path: parts.uri.path().to_owned(),
        query: parts.uri.query().unwrap_or("").to_owned(),
        headers,
        body,
        secure: shared.secure,
        remote,
    };
    let server = Arc::clone(&shared.server);
    // A body that could not be read (the caller left, the connection broke) is the caller's: 400, not a
    // body "too large", and nothing allocated for it.
    let Ok(reply) = (if broken {
        Ok(problem_reply(
            &request,
            &Problem::bad_request("The request body could not be read."),
        ))
    } else {
        tokio::task::spawn_blocking(move || server.handle(&request)).await
    }) else {
        return Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(AxumBody::empty())
            .unwrap_or_default();
    };
    let mut response = Response::new(match reply.body {
        Body::Empty => AxumBody::empty(),
        Body::Bytes(bytes) => AxumBody::from(bytes),
        Body::Reader { reader, .. } => stream_of(reader, None),
        Body::Stream { reader, close } => stream_of(reader, Some(close)),
    });
    *response.status_mut() =
        StatusCode::from_u16(reply.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    for (name, value) in reply.headers.iter() {
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.to_ascii_lowercase().as_bytes()),
            HeaderValue::from_str(value),
        ) {
            response.headers_mut().append(name, value);
        }
    }
    response
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::{AxumBody, BodyError, Bytes, read_body};
    use futures_util::stream;

    fn body_of(parts: Vec<Result<&'static [u8], &'static str>>) -> AxumBody {
        AxumBody::from_stream(stream::iter(
            parts
                .into_iter()
                .map(|part| part.map(Bytes::from_static).map_err(std::io::Error::other)),
        ))
    }

    #[tokio::test]
    async fn a_body_within_the_limit_is_read() {
        let body = body_of(vec![Ok(b"abc"), Ok(b"de")]);
        assert_eq!(read_body(body, 5).await.ok().unwrap(), b"abcde");
    }

    #[tokio::test]
    async fn a_body_above_the_limit_is_too_large() {
        let body = body_of(vec![Ok(b"abc"), Ok(b"def")]);
        assert!(matches!(read_body(body, 5).await, Err(BodyError::TooLarge)));
    }

    #[tokio::test]
    async fn a_body_that_breaks_is_not_too_large() {
        // A caller that leaves is a failed read, whatever the limit.
        let body = body_of(vec![Ok(b"abc"), Err("connection reset")]);
        assert!(matches!(
            read_body(body, usize::MAX >> 1).await,
            Err(BodyError::Broken)
        ));
    }
}
