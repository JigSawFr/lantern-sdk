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
use axum::body::{Body as AxumBody, Bytes, to_bytes};
use axum::extract::{ConnectInfo, Request as AxumRequest, State};
use axum::http::{HeaderName, HeaderValue, Response, StatusCode};
use futures_util::stream;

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
    let body = match to_bytes(body, limit).await {
        Ok(bytes) => bytes.to_vec(),
        Err(_) => vec![0; limit + 1],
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
    let Ok(reply) = tokio::task::spawn_blocking(move || server.handle(&request)).await else {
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
