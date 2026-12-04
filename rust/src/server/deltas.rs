//! Differential updates (SPEC.md § 22), on the server's side: the chunk index of a file,
//! `GET <base>/v1/chunks/sha256/{hex}`. The index is a document the library wrote once
//! ([`Library::chunk_index`](super::Library::chunk_index)); the chunks it names are ranges of the
//! file, which the file route serves.

use super::auth::Caller;
use super::respond::{platform_of, query};
use super::{Problem, Reply, Request, Server};
use crate::vocabulary::is_sha256_hex;

impl Server {
    /// Whether an app or a package that gives `chunks`, which the caller may read, has the file
    /// of that SHA-256: of the platform when it named one, within its rating cap (§ 5.6).
    fn chunked_and_readable(
        &self,
        request: &Request,
        caller: &Caller,
        platform: Option<&str>,
        sha256: &str,
    ) -> std::result::Result<bool, Problem> {
        for app in self.visible_apps(request, caller)? {
            if app.chunks.is_some()
                && app.sha256 == sha256
                && platform.is_none_or(|p| app.platform == p)
            {
                return Ok(true);
            }
        }
        if !self.lib.offers("homebrew") {
            return Ok(false);
        }
        let hider = self.hider(request, caller)?;
        let entries = self.lib.homebrew(&[]).map_err(|e| self.fail(request, e))?;
        for entry in &entries {
            if platform.is_some_and(|p| entry.platform != p) || hider.hides_homebrew(entry) {
                continue;
            }
            let packages = std::iter::once(&entry.package).chain(entry.packages.iter().flatten());
            for package in packages {
                if package.chunks.is_some() && package.sha256 == sha256 {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// `GET <base>/v1/chunks/sha256/{hex}` (SPEC.md § 22.1): the index of a file the caller may
    /// read and the library gives `chunks` for, 404 for any other, as for a file the server
    /// does not have (L-22.1-2).
    pub(super) fn handle_chunks(
        &self,
        request: &Request,
        caller: &Caller,
        sha256: &str,
    ) -> std::result::Result<Reply, Problem> {
        let q = query(request)?;
        let platform = platform_of(request, &q, false)?;
        // A SHA-256 is lower-case hex (Annex B.5): another spelling names no file.
        if !is_sha256_hex(sha256) {
            return Err(Problem::not_found(
                "A file is named by its SHA-256, in lower-case hex.",
            ));
        }
        if !self.chunked_and_readable(request, caller, platform.as_deref(), sha256)? {
            return Err(Problem::not_found("No chunk index for this file."));
        }
        let index = self
            .lib
            .chunk_index(sha256)
            .map_err(|e| self.fail(request, e))?
            .ok_or_else(|| Problem::not_found("No chunk index for this file."))?;
        let mut reply = self.serve_file(request, &index)?;
        if reply.status < 300 {
            // The index of a file is the same for good: the file's content names it.
            reply.headers.set(
                "Cache-Control",
                if request.headers.contains("Authorization") {
                    "private, max-age=31536000, immutable"
                } else {
                    "public, max-age=31536000, immutable"
                },
            );
        }
        Ok(reply)
    }
}
