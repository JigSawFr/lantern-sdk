//! Mirrors and peers (SPEC.md § 19), on the server's side: the **grant key** the
//! handshake names, and the grants `GET <base>/v1/grants/sha256/{hex}` gives for a
//! file the caller may read, which a paired console (a peer) checks without asking
//! anyone before it serves that file on its network.
//!
//! A mirror is the library's own business: it names, in an app's or a package's
//! `mirrors`, an address that serves the file's exact bytes and holds none of the
//! server's tokens (L-19.2-2); the server reads no more of it than the form (§ 19.2),
//! which [`crate::peers::usable_mirrors`] checks for a client.

use serde_json::Map;

use super::auth::Caller;
use super::respond::{json_reply, platform_of, query};
use super::time::format_rfc3339;
use super::{Problem, Reply, Request, Server};
use crate::documents::SCHEMA;
use crate::error::{Error, Result};
use crate::generated::models::{Grant, HandshakePeers};
use crate::peers::{GRANT_LIFETIME_LIMIT, sign_grant};
use crate::signatures::DeviceKey;
use crate::vocabulary::is_sha256_hex;

/// How long a grant is good by default, in seconds (SPEC.md § 19.3 allows 900 at most).
pub const GRANT_LIFETIME: u32 = 300;

/// What a server needs to give grants (SPEC.md § 19.3): the grant key, which serves
/// grants alone and stays on the server (L-19.3-3), and how long a grant is good.
///
/// The key is an Ed25519 key of its own: never a device key, never the key of
/// anything else the server signs. Its public part, in the handshake's `peers.key`, is
/// the same for every caller; a server changes the key only when it leaks.
#[derive(Clone)]
#[non_exhaustive]
pub struct PeersOptions {
    /// The grant key.
    pub key: DeviceKey,
    /// How many seconds ahead a grant's `exp` is, 1 to 900 ([`GRANT_LIFETIME`] by default).
    pub lifetime: u32,
}

impl PeersOptions {
    /// Grants signed by `key`, good for [`GRANT_LIFETIME`] seconds.
    #[must_use]
    pub fn new(key: DeviceKey) -> Self {
        Self {
            key,
            lifetime: GRANT_LIFETIME,
        }
    }

    /// What is wrong with the options: the field and what it takes.
    pub(super) fn valid(&self) -> Result<()> {
        if self.lifetime < 1 || i64::from(self.lifetime) > GRANT_LIFETIME_LIMIT {
            return Err(Error::field(
                "1 to 900 seconds (SPEC.md § 19.3, L-19.3-2)",
                "peers.lifetime",
            ));
        }
        Ok(())
    }
}

impl std::fmt::Debug for PeersOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The key is a secret: only its public part is told.
        f.debug_struct("PeersOptions")
            .field("key", &self.key.fingerprint())
            .field("lifetime", &self.lifetime)
            .finish()
    }
}

impl Server {
    /// The handshake's `peers`: the grant key's public part and the lifetime of a grant,
    /// the same for every caller (L-19.3-3).
    pub(super) fn peers_document(&self) -> Option<HandshakePeers> {
        self.peers.as_ref().map(|peers| HandshakePeers {
            key: peers.key.public_key_base64(),
            grant_lifetime: i64::from(peers.lifetime),
            extra: Map::new(),
        })
    }

    /// The size of the file of that SHA-256 among the apps and the homebrew packages the
    /// caller may read: of its platform when it named one, within its rating cap (SPEC.md § 5.6).
    fn file_size(
        &self,
        request: &Request,
        caller: &Caller,
        platform: Option<&str>,
        sha256: &str,
    ) -> std::result::Result<Option<i64>, Problem> {
        for app in self.visible_apps(request, caller)? {
            if app.sha256 == sha256 && platform.is_none_or(|p| app.platform == p) {
                return Ok(Some(app.size));
            }
        }
        if self.lib.offers("homebrew") {
            let hider = self.hider(request, caller)?;
            let entries = self.lib.homebrew(&[]).map_err(|e| self.fail(request, e))?;
            for entry in &entries {
                if platform.is_some_and(|p| entry.platform != p) || hider.hides_homebrew(entry) {
                    continue;
                }
                let packages =
                    std::iter::once(&entry.package).chain(entry.packages.iter().flatten());
                for package in packages {
                    if package.sha256 == sha256 {
                        return Ok(Some(package.size));
                    }
                }
            }
        }
        Ok(None)
    }

    /// `GET <base>/v1/grants/sha256/{hex}` (SPEC.md § 19.3): a grant for a file the caller
    /// may read, 404 for any other, as for a file the server does not have (L-19.3-1).
    pub(super) fn handle_grant(
        &self,
        request: &Request,
        caller: &Caller,
        sha256: &str,
    ) -> std::result::Result<Reply, Problem> {
        let peers = self
            .peers
            .as_ref()
            .ok_or_else(|| Problem::not_found("This server does not offer it."))?;
        let q = query(request)?;
        let platform = platform_of(request, &q, false)?;
        // A SHA-256 is lower-case hex (Annex B.5): another spelling names no file.
        if !is_sha256_hex(sha256) {
            return Err(Problem::not_found(
                "A file is named by its SHA-256, in lower-case hex.",
            ));
        }
        let Some(size) = self.file_size(request, caller, platform.as_deref(), sha256)? else {
            return Err(Problem::not_found("No such file for this caller."));
        };
        let exp = self.now().saturating_add(i64::from(peers.lifetime));
        let grant = sign_grant(&peers.key, &self.uid, sha256, size, exp)
            .map_err(|e| self.failed(request, &e.to_string()))?;
        let mut reply = json_reply(
            request,
            200,
            &Grant {
                schema: SCHEMA,
                sha256: sha256.to_owned(),
                size,
                grant,
                expires: format_rfc3339(exp),
                extra: Map::new(),
            },
        )?;
        // A grant is worth one file for a few minutes, for this caller: nobody keeps it.
        reply.headers.remove("ETag");
        reply.headers.set("Cache-Control", "no-store");
        Ok(reply)
    }
}
