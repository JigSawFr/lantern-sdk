//! Save backups (SPEC.md § 9): list, download, delete, upload in one request
//! or resumable, and the encrypted variants (§ 9.4).

use super::{
    Call, Client, DownloadSink, Encryption, Error, Expected, ProblemKind, Result, SCHEMA, Save,
    Saves, Transport, Upload, UploadRequest, check_id, document, quote,
};

/// What a save backup says of itself (SPEC.md § 9.1), all optional.
#[derive(Debug, Clone, Default)]
pub struct SaveMeta {
    /// `account`, `device`, `bcat`, `cache` or `other`.
    pub kind: Option<String>,
    /// Which of the title's save folders (1 to 64 letters, digits, `.`, `_`, `-`).
    pub slot: Option<String>,
    /// The game's `version_code` when it was saved.
    pub game_version_code: Option<i64>,
    /// The profile's name as the device shows it, never an identifier.
    pub profile: Option<String>,
    /// A note, 120 bytes at most.
    pub note: Option<String>,
}

impl SaveMeta {
    fn check(&self) -> Result<()> {
        if let Some(kind) = &self.kind
            && !["account", "device", "bcat", "cache", "other"].contains(&kind.as_str())
        {
            return Err(Error::field(
                "kind is account, device, bcat, cache or other",
                "kind",
            ));
        }
        if let Some(slot) = &self.slot
            && (slot.is_empty()
                || slot.len() > crate::limits::PROFILE
                || !slot
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')))
        {
            return Err(Error::field(
                "a slot is 1 to 64 letters, digits, . _ and -",
                "slot",
            ));
        }
        if self.game_version_code.is_some_and(|c| c < 0) {
            return Err(Error::field(
                "a version code is not negative",
                "game_version_code",
            ));
        }
        for (name, value, cap) in [
            ("profile", &self.profile, crate::limits::PROFILE),
            ("note", &self.note, crate::limits::NOTE),
        ] {
            if value.as_ref().is_some_and(|v| v.len() > cap) {
                return Err(Error::field(format!("{name} is {cap} bytes at most"), name));
            }
        }
        Ok(())
    }
}

/// What a chunk's answer says.
enum Patched {
    Saved(Box<Save>),
    Next(u64),
}

/// Where a resumable upload stands (SPEC.md § 9.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadState {
    /// Bytes the server holds.
    pub offset: u64,
    /// The size announced.
    pub length: u64,
    /// The chunk size to send.
    pub chunk_size: u64,
}

impl<T: Transport> Client<T> {
    fn save_platform(&self, platform: Option<&str>) -> Result<Vec<(String, String)>> {
        if platform.is_none() && self.options.platform.is_none() {
            return Err(Error::field(
                "a save needs a platform (SPEC.md § 4.3)",
                "platform",
            ));
        }
        Ok(Self::platform_query(platform))
    }

    /// The account's backups, newest first per title (SPEC.md § 9.1).
    ///
    /// # Errors
    ///
    /// Any error of the exchange.
    pub fn saves(&mut self, title_id: Option<&str>, platform: Option<&str>) -> Result<Saves> {
        let mut call = Call::get("saves", "/saves");
        call.query = Self::platform_query(platform);
        if let Some(id) = title_id {
            check_id(id, "title_id")?;
            call.query.push(("title_id".to_owned(), id.to_owned()));
        }
        let reply = self.send(&call)?;
        document(&reply.body, "saves")
    }

    /// A backup's archive, checked against its `size` and `sha256`.
    ///
    /// # Errors
    ///
    /// As [`download`](Self::download).
    pub fn save_download(
        &mut self,
        save: &Save,
        sink: &mut dyn DownloadSink,
        resume: bool,
    ) -> Result<()> {
        check_id(&save.title_id, "title_id")?;
        check_id(&save.save_id, "save_id")?;
        let size = u64::try_from(save.size).map_err(|_| Error::field("a negative size", "size"))?;
        if self.base.is_none() {
            self.handshake()?;
        }
        let path = format!("/saves/{}/{}", quote(&save.title_id), quote(&save.save_id));
        let mut url = self.v1(&path)?;
        let query = Self::platform_query(Some(&save.platform));
        if let Some((k, v)) = query.first() {
            url.push('?');
            url.push_str(k);
            url.push('=');
            url.push_str(&quote(v));
        }
        self.download(
            &url,
            sink,
            Expected {
                sha256: &save.sha256,
                size,
            },
            resume,
        )
    }

    /// Removes a backup (`204`).
    ///
    /// # Errors
    ///
    /// Any error of the exchange.
    pub fn save_delete(
        &mut self,
        title_id: &str,
        save_id: &str,
        platform: Option<&str>,
    ) -> Result<()> {
        check_id(title_id, "title_id")?;
        check_id(save_id, "save_id")?;
        let path = format!("/saves/{}/{}", quote(title_id), quote(save_id));
        let mut call = Call::get("save delete", &path);
        call.method = "DELETE";
        call.query = self.save_platform(platform)?;
        call.statuses = &[];
        call.empty_statuses = &[204];
        self.send(&call).map(|_| ())
    }

    /// Sends a backup in one request (SPEC.md § 9.2): the zip as the body,
    /// with its `Content-Digest`.
    ///
    /// # Errors
    ///
    /// When a field of `meta` breaks the specification, or any error of the
    /// exchange (`413` above the server's `limits.save_body`).
    pub fn save_upload(
        &mut self,
        title_id: &str,
        archive: &[u8],
        meta: &SaveMeta,
        platform: Option<&str>,
    ) -> Result<Save> {
        self.save_upload_with(title_id, archive, meta, platform, None)
    }

    fn save_upload_with(
        &mut self,
        title_id: &str,
        archive: &[u8],
        meta: &SaveMeta,
        platform: Option<&str>,
        key_id: Option<&str>,
    ) -> Result<Save> {
        check_id(title_id, "title_id")?;
        meta.check()?;
        let path = format!("/saves/{}", quote(title_id));
        let mut call = Call::get("save upload", &path);
        call.method = "POST";
        call.query = self.save_platform(platform)?;
        call.statuses = &[201];
        call.body = Some(archive.to_vec());
        call.headers
            .push(("Content-Type", "application/zip".to_owned()));
        call.headers
            .push(("Content-Digest", crate::digest::content_digest(archive)));
        if let Some(id) = key_id {
            call.headers.push((
                "Lantern-Save-Encryption",
                format!("{}; key_id={id}", crate::documents::E2E_SCHEME),
            ));
        }
        if let Some(v) = &meta.kind {
            call.headers.push(("Lantern-Save-Kind", v.clone()));
        }
        if let Some(v) = &meta.slot {
            call.headers.push(("Lantern-Save-Slot", v.clone()));
        }
        if let Some(v) = meta.game_version_code {
            call.headers.push(("Lantern-Game-Version", v.to_string()));
        }
        if let Some(v) = &meta.profile {
            call.headers.push(("Lantern-Profile", quote(v)));
        }
        if let Some(v) = &meta.note {
            call.headers.push(("Lantern-Note", quote(v)));
        }
        let reply = self.send(&call)?;
        document(&reply.body, "save upload")
    }

    /// Opens a resumable upload (SPEC.md § 9.3) for `archive`.
    ///
    /// # Errors
    ///
    /// When a field of `meta` breaks the specification, or any error of the
    /// exchange (`413` above the server's `limits.save_size`).
    pub fn upload_start(
        &mut self,
        title_id: &str,
        archive: &[u8],
        meta: &SaveMeta,
        platform: Option<&str>,
    ) -> Result<Upload> {
        let size = archive.len() as u64;
        let sha256 = crate::digest::sha256_hex(archive);
        self.upload_start_with(title_id, size, &sha256, meta, platform, None)
    }

    fn upload_start_with(
        &mut self,
        title_id: &str,
        size: u64,
        sha256: &str,
        meta: &SaveMeta,
        platform: Option<&str>,
        key_id: Option<&str>,
    ) -> Result<Upload> {
        check_id(title_id, "title_id")?;
        meta.check()?;
        let request = UploadRequest {
            schema: SCHEMA,
            size: i64::try_from(size).map_err(|_| Error::field("too large", "size"))?,
            sha256: sha256.to_owned(),
            kind: meta.kind.clone(),
            slot: meta.slot.clone(),
            game_version_code: meta.game_version_code,
            profile: meta.profile.clone(),
            note: meta.note.clone(),
            encryption: key_id.map(|id| Encryption {
                scheme: crate::documents::E2E_SCHEME.to_owned(),
                key_id: id.to_owned(),
                ..Encryption::default()
            }),
            ..UploadRequest::default()
        };
        let path = format!("/saves/{}/uploads", quote(title_id));
        let mut call = Call::get("upload start", &path);
        call.method = "POST";
        call.query = self.save_platform(platform)?;
        call.statuses = &[201];
        call.body = Some(serde_json::to_vec(&request).map_err(|e| Error::document(e.to_string()))?);
        call.json_body = true;
        let reply = self.send(&call)?;
        let upload: Upload = document(&reply.body, "upload start")?;
        // A chunk size or an offset that makes no sense is refused before anything is sent.
        let sane = u64::try_from(upload.chunk_size)
            .is_ok_and(|n| (1..=crate::limits::UPLOAD_CHUNK).contains(&n))
            && u64::try_from(upload.offset).is_ok_and(|n| n <= size);
        if !sane {
            return Err(Error::document(
                "upload start: a chunk size or an offset that makes no sense",
            ));
        }
        // The upload's address is on the server's origin, or it is refused.
        self.on_origin_url(&upload.upload, "upload start")?;
        Ok(upload)
    }

    /// Where an upload stands (`HEAD`): to resume after an interruption.
    ///
    /// # Errors
    ///
    /// When the server's answer lacks `Upload-Offset`, `Upload-Length` or
    /// `Lantern-Chunk-Size`, or any error of the exchange.
    pub fn upload_state(&mut self, upload: &str) -> Result<UploadState> {
        let mut call = Call::get("upload state", "");
        call.method = "HEAD";
        call.url = Some(self.on_origin_url(upload, "upload state")?);
        call.statuses = &[];
        call.empty_statuses = &[204];
        let reply = self.send(&call)?;
        let number = |name: &str| -> Result<u64> {
            reply
                .headers
                .get(name)
                .and_then(|v| v.trim().parse::<u64>().ok())
                .ok_or_else(|| Error::UnexpectedResponse {
                    message: format!("upload state: no {name}"),
                    status: Some(reply.status),
                })
        };
        let state = UploadState {
            offset: number("Upload-Offset")?,
            length: number("Upload-Length")?,
            chunk_size: number("Lantern-Chunk-Size")?,
        };
        if !(1..=crate::limits::UPLOAD_CHUNK).contains(&state.chunk_size)
            || state.offset > state.length
        {
            return Err(Error::UnexpectedResponse {
                message: "upload state: an offset or a chunk size that makes no sense".to_owned(),
                status: Some(reply.status),
            });
        }
        Ok(state)
    }

    /// Sends one chunk at `offset`: `Ok(None)` while the upload goes on (the
    /// server's new offset is past `offset`), the save once the last chunk is
    /// in. A `409` is an offset other than the server's: ask
    /// [`upload_state`](Self::upload_state). The chunk carries its
    /// `Content-Digest`.
    ///
    /// # Errors
    ///
    /// Any error of the exchange, or a `204` whose `Upload-Offset` is missing
    /// or not past `offset`.
    pub fn upload_chunk(
        &mut self,
        upload: &str,
        offset: u64,
        chunk: &[u8],
    ) -> Result<Option<Save>> {
        match self.patch_chunk(upload, offset, chunk)? {
            Patched::Saved(save) => Ok(Some(*save)),
            Patched::Next(_) => Ok(None),
        }
    }

    fn patch_chunk(&mut self, upload: &str, offset: u64, chunk: &[u8]) -> Result<Patched> {
        let mut call = Call::get("upload chunk", "");
        call.method = "PATCH";
        call.url = Some(self.on_origin_url(upload, "upload chunk")?);
        call.statuses = &[201];
        call.empty_statuses = &[204];
        call.body = Some(chunk.to_vec());
        call.headers.push(("Upload-Offset", offset.to_string()));
        call.headers
            .push(("Content-Type", "application/offset+octet-stream".to_owned()));
        call.headers
            .push(("Content-Digest", crate::digest::content_digest(chunk)));
        let reply = self.send(&call)?;
        if reply.status == 201 {
            return document(&reply.body, "upload chunk")
                .map(|save| Patched::Saved(Box::new(save)));
        }
        // A server that does not say how far it is would have the client send the same bytes again.
        let next = reply
            .headers
            .get("Upload-Offset")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|next| *next > offset)
            .ok_or_else(|| Error::UnexpectedResponse {
                message: format!("upload chunk: an Upload-Offset that is not past {offset}"),
                status: Some(reply.status),
            })?;
        Ok(Patched::Next(next))
    }

    /// Abandons an upload (`204`).
    ///
    /// # Errors
    ///
    /// Any error of the exchange.
    pub fn upload_abandon(&mut self, upload: &str) -> Result<()> {
        let mut call = Call::get("upload abandon", "");
        call.method = "DELETE";
        call.url = Some(self.on_origin_url(upload, "upload abandon")?);
        call.statuses = &[];
        call.empty_statuses = &[204];
        self.send(&call).map(|_| ())
    }

    /// Sends a whole backup in chunks that survive a lost connection: opens an
    /// upload, sends from the server's offset, and asks where it stands after
    /// a conflict or a cut connection (at most `retries` times). Returns the
    /// saved entry.
    ///
    /// # Errors
    ///
    /// The last error when it keeps failing, or any other error of the
    /// exchange.
    pub fn save_upload_resumable(
        &mut self,
        title_id: &str,
        archive: &[u8],
        meta: &SaveMeta,
        platform: Option<&str>,
        retries: u32,
    ) -> Result<Save> {
        let size = archive.len() as u64;
        let sha256 = crate::digest::sha256_hex(archive);
        let mut slice = |offset: u64, max: usize| -> Result<Vec<u8>> {
            let from = usize::try_from(offset).unwrap_or(usize::MAX);
            let end = archive.len().min(from.saturating_add(max));
            Ok(archive.get(from..end).unwrap_or_default().to_vec())
        };
        self.save_upload_resumable_with(
            title_id, size, &sha256, &mut slice, meta, platform, retries, None,
        )
    }

    /// The resumable upload, from a function that gives the bytes at an
    /// offset (at most `max` of them): the body is read a chunk at a time.
    #[allow(clippy::too_many_arguments)]
    fn save_upload_resumable_with(
        &mut self,
        title_id: &str,
        size: u64,
        sha256: &str,
        body: &mut dyn FnMut(u64, usize) -> Result<Vec<u8>>,
        meta: &SaveMeta,
        platform: Option<&str>,
        retries: u32,
        key_id: Option<&str>,
    ) -> Result<Save> {
        let started = self.upload_start_with(title_id, size, sha256, meta, platform, key_id)?;
        let chunk_size = usize::try_from(started.chunk_size)
            .ok()
            .filter(|n| *n > 0)
            .ok_or_else(|| Error::document("upload start: chunk_size"))?;
        let mut offset = u64::try_from(started.offset).unwrap_or(0);
        let mut failures = 0;
        loop {
            // What is left, at most one chunk: never a chunk the archive cannot fill, never an empty one.
            let want = usize::try_from(size.saturating_sub(offset))
                .map_or(chunk_size, |n| n.min(chunk_size));
            if want == 0 {
                return Err(Error::UnexpectedResponse {
                    message: "upload chunk: the server did not end the upload with the last chunk"
                        .to_owned(),
                    status: None,
                });
            }
            let chunk = body(offset, want)?;
            if chunk.len() != want {
                return Err(Error::document(
                    "upload: the data is shorter than the upload",
                ));
            }
            let end = offset + want as u64;
            match self.patch_chunk(&started.upload, offset, &chunk) {
                Ok(Patched::Saved(save)) => {
                    if end != size {
                        return Err(Error::UnexpectedResponse {
                            message: "upload chunk: the server ended the upload before its size"
                                .to_owned(),
                            status: Some(201),
                        });
                    }
                    return Ok(*save);
                }
                Ok(Patched::Next(next)) if next <= size => offset = next,
                Ok(Patched::Next(_)) => {
                    return Err(Error::UnexpectedResponse {
                        message: "upload chunk: an Upload-Offset past the upload's size".to_owned(),
                        status: Some(204),
                    });
                }
                Err(e @ (Error::Transport(_) | Error::Problem(_))) => {
                    let retry = match &e {
                        Error::Problem(p) => p.kind == ProblemKind::Conflict,
                        _ => true,
                    };
                    failures += 1;
                    if !retry || failures > retries {
                        return Err(e);
                    }
                    offset = self.upload_state(&started.upload)?.offset.min(size);
                }
                Err(e) => return Err(e),
            }
        }
    }

    // Encrypted backups (SPEC.md § 9.4).

    /// Sends a backup encrypted on the device, in one request: `archive` is
    /// sealed with `key` (a new file key and nonce each time, from the
    /// client's entropy), the bytes and `Content-Digest` are the encrypted
    /// ones, the key id goes in `Lantern-Save-Encryption`. `meta.profile` and
    /// `meta.note` stay in clear: leave them out unless the user wants them
    /// shown (L-9.4-6). The key never leaves the device (L-9.4-2).
    ///
    /// # Errors
    ///
    /// As [`save_upload`](Self::save_upload).
    #[cfg(feature = "e2e")]
    pub fn save_upload_encrypted(
        &mut self,
        title_id: &str,
        archive: &[u8],
        key: &crate::e2e::SaveKey,
        meta: &SaveMeta,
        platform: Option<&str>,
    ) -> Result<Save> {
        let header = crate::e2e::new_header(key, self.options.entropy.as_ref())?;
        let sealed = crate::e2e::encrypt(key, archive, &header)?;
        self.save_upload_with(title_id, &sealed, meta, platform, Some(&key.key_id()))
    }

    /// Sends a backup encrypted on the device by resumable upload (SPEC.md
    /// § 9.3): as [`save_upload_resumable`](Self::save_upload_resumable), on
    /// the encrypted bytes.
    ///
    /// # Errors
    ///
    /// As [`save_upload_resumable`](Self::save_upload_resumable).
    #[cfg(feature = "e2e")]
    pub fn save_upload_encrypted_resumable(
        &mut self,
        title_id: &str,
        archive: &[u8],
        key: &crate::e2e::SaveKey,
        meta: &SaveMeta,
        platform: Option<&str>,
        retries: u32,
    ) -> Result<Save> {
        self.save_upload_encrypted_resumable_from(
            title_id,
            &mut std::io::Cursor::new(archive),
            key,
            meta,
            platform,
            retries,
        )
    }

    /// As [`save_upload_encrypted_resumable`](Self::save_upload_encrypted_resumable),
    /// from a seekable source (a file): the archive is read and sealed one
    /// chunk at a time, so neither it nor the encrypted backup is held whole.
    /// It is read twice, once for the backup's SHA-256 and once to send it.
    ///
    /// # Errors
    ///
    /// As [`save_upload_resumable`](Self::save_upload_resumable), and
    /// [`Error::Io`] when the source cannot be read.
    #[cfg(feature = "e2e")]
    pub fn save_upload_encrypted_resumable_from<R: std::io::Read + std::io::Seek>(
        &mut self,
        title_id: &str,
        source: &mut R,
        key: &crate::e2e::SaveKey,
        meta: &SaveMeta,
        platform: Option<&str>,
        retries: u32,
    ) -> Result<Save> {
        let header = crate::e2e::new_header(key, self.options.entropy.as_ref())?;
        let mut sealed = crate::e2e::SealedSource::new(key, &header, source)?;
        let size = sealed.size();
        let sha256 = sealed.sha256_hex()?;
        let mut body = |offset: u64, max: usize| sealed.read_at(offset, max);
        self.save_upload_resumable_with(
            title_id,
            size,
            &sha256,
            &mut body,
            meta,
            platform,
            retries,
            Some(&key.key_id()),
        )
    }

    /// A backup encrypted on the device: its bytes checked against its
    /// `sha256` and `size`, then opened with `key`. The archive comes back only
    /// when every chunk opened; [`Error::RefusedBackup`] otherwise, and
    /// nothing of it is to be restored (L-9.4-1).
    ///
    /// # Errors
    ///
    /// [`Error::RefusedBackup`] for a backup that is not of this scheme or
    /// this key, or that does not open; any error of
    /// [`save_download`](Self::save_download).
    #[cfg(feature = "e2e")]
    pub fn save_download_encrypted(
        &mut self,
        save: &Save,
        key: &crate::e2e::SaveKey,
    ) -> Result<Vec<u8>> {
        let mut sink = crate::download::MemorySink::new();
        let mut archive = Vec::new();
        self.save_download_encrypted_to(save, key, &mut sink, &mut archive)?;
        Ok(archive)
    }

    /// As [`save_download_encrypted`](Self::save_download_encrypted), with the
    /// encrypted bytes held by `sink` (a [`FileSink`](crate::download::FileSink)
    /// keeps them on disk) and the archive written to `writer` a chunk at a
    /// time: neither is held whole in memory. Returns the archive's size.
    ///
    /// A chunk is written once it opens: when this fails, what `writer` got is
    /// not an archive. Write to a temporary file and keep it only on success
    /// (L-9.4-1).
    ///
    /// # Errors
    ///
    /// As [`save_download_encrypted`](Self::save_download_encrypted), and
    /// [`Error::Io`] when `writer` fails.
    #[cfg(feature = "e2e")]
    pub fn save_download_encrypted_to(
        &mut self,
        save: &Save,
        key: &crate::e2e::SaveKey,
        sink: &mut dyn crate::download::DownloadSink,
        writer: &mut dyn std::io::Write,
    ) -> Result<u64> {
        let Some(encryption) = &save.encryption else {
            return Err(Error::RefusedBackup(
                "not a backup encrypted with lantern-save-e2e-1".to_owned(),
            ));
        };
        if encryption.scheme != crate::e2e::SCHEME {
            return Err(Error::RefusedBackup(format!(
                "the scheme {}, not {}",
                encryption.scheme,
                crate::e2e::SCHEME
            )));
        }
        if encryption.key_id != key.key_id() {
            return Err(Error::RefusedBackup(format!(
                "a backup of the key {}, not of {}",
                encryption.key_id,
                key.key_id()
            )));
        }
        self.save_download(save, sink, false)?;
        let mut held = sink.held()?;
        crate::e2e::decrypt_stream(key, &mut held, writer)
    }
}
