"""Save backups (SPEC.md § 9): the routes `LanternApp` mounts for them."""

from __future__ import annotations

import dataclasses
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from urllib.parse import unquote

from lantern import e2e
from lantern._base import SCHEMA, DocumentError, JSONObject, JSONValue
from lantern._generated.models import (
    Encryption,
    Save,
    UploadRequest,
)
from lantern.digest import digest_sha256, sha256_hex
from lantern.http import media_type
from lantern.limits import NOTE, PROFILE
from lantern.profiles import title_id_ok
from lantern.server.accounts import (
    parse_time,
    utc,
)
from lantern.server.app_base import AppBase
from lantern.server.app_common import KEY_ID, _no_content, check_content_digest
from lantern.server.files import file_response
from lantern.server.http import (
    ProblemError,
    ServerRequest,
    ServerResponse,
    bad_request,
    json_response,
    not_found,
    platform_of,
    read_document,
)
from lantern.server.library import Account
from lantern.server.pairing import slow_down
from lantern.server.saves import (
    SAVE_KINDS,
    SLOT,
    ZIP_STARTS,
    SaveStore,
    UploadSession,
    new_save_id,
    new_upload_id,
)
from lantern.vocabulary import (
    CORE_ID,
    SHA256,
    decimal_text,
)


class SaveRoutes(AppBase):
    """The routes of Save backups (SPEC.md § 9)."""

    # Save backups (SPEC.md § 9, § 9.4).

    def _store(self) -> SaveStore:
        assert self.saves is not None
        return self.saves

    @staticmethod
    def _save_doc(save: Save) -> JSONObject:
        return {"schema": SCHEMA, **save.to_json()}

    def h_saves(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        platform = platform_of(request)
        title_id = request.query.get("title_id")
        if title_id is not None and not CORE_ID.match(title_id):
            raise bad_request("title_id is 1 to 128 letters, digits, '.', '_' and '-'.")
        with self._saves_lock:
            kept = self._store().saves(self.owner(account))
        found = [
            (i, s)
            for i, s in enumerate(kept)
            if (platform is None or s.platform == platform) and (title_id is None or s.title_id == title_id)
        ]
        found.sort(key=lambda p: (p[1].created, p[0]), reverse=True)  # newest first,
        found.sort(key=lambda p: (p[1].platform, p[1].title_id))  # per title (L-9.1-1)
        saves: list[JSONValue] = [s.to_json() for _, s in found]
        return json_response(request, {"schema": SCHEMA, "saves": saves})

    def _save_target(self, request: ServerRequest, title_id: str) -> str:
        """The platform a save is written for (400 without one, L-4.3-4), and its title id in its form."""
        platform = platform_of(request, required=True)
        assert platform is not None
        if not title_id_ok(platform, title_id):
            raise bad_request(f"Not a title id of {platform}.")
        return platform

    def _encryption(self, account: Account, value: Encryption | None) -> Encryption | None:
        """A backup's encryption (SPEC.md § 9.4): of lantern-save-e2e-1, with a key id; 400 for another, and
        for any when the server does not take encrypted backups from this caller (L-9.4-5)."""
        if value is None:
            return None
        if not self._may(account, "encrypted_saves"):
            raise bad_request("This server keeps no encrypted backup (SPEC.md § 9.4).")
        if value.scheme != e2e.SCHEME or not KEY_ID.match(value.key_id):
            raise bad_request(f"encryption is {{scheme: {e2e.SCHEME}, key_id: 16 hex digits}} (SPEC.md § 9.4).")
        return Encryption(scheme=e2e.SCHEME, key_id=value.key_id)

    @staticmethod
    def _text_header(request: ServerRequest, name: str, limit: int) -> str | None:
        raw = request.header(name)
        if raw is None:
            return None
        try:
            value = unquote(raw, errors="strict")
        except UnicodeDecodeError:
            raise bad_request(f"{name} is UTF-8, percent-encoded.") from None
        if len(value.encode()) > limit or any(ord(c) < 32 or ord(c) == 127 for c in value):
            raise bad_request(f"{name}: {limit} bytes at most, without control characters.")
        return value or None

    def _backup(
        self,
        account: Account,
        platform: str,
        title_id: str,
        *,
        size: int,
        sha256: str,
        kind: str | None,
        slot: str | None,
        game_version_code: int | None,
        profile_name: str | None,
        note: str | None,
        encryption: Encryption | None,
    ) -> Save:
        """A backup's document, its fields checked (SPEC.md § 9.1, § 13); its save_id and created given."""
        if kind is not None and kind not in SAVE_KINDS:
            raise bad_request("kind is " + ", ".join(SAVE_KINDS) + ".")
        if slot is not None and not SLOT.match(slot):
            raise bad_request("slot is 1 to 64 letters, digits, '.', '_' and '-'.")
        if game_version_code is not None and game_version_code < 0:
            raise bad_request("game_version_code is an integer, 0 or more.")
        for value, limit, what in ((profile_name, PROFILE, "profile"), (note, NOTE, "note")):
            if value is not None and (len(value.encode()) > limit or any(ord(c) < 32 or ord(c) == 127 for c in value)):
                raise bad_request(f"{what}: {limit} bytes at most, without control characters.")
        return Save(
            platform=platform,
            title_id=title_id,
            save_id=new_save_id(),
            created=utc(),
            size=size,
            sha256=sha256,
            slot=slot,
            kind=kind,
            game_version_code=game_version_code,
            profile=profile_name or None,
            note=note or None,
            device=account.device_name,
            encryption=encryption,
        )

    @staticmethod
    def _check_archive(head: bytes, encryption: Encryption | None) -> None:
        """A backup's first bytes (SPEC.md § 9.1, § 9.4): a zip in clear; encrypted, the header of
        lantern-save-e2e-1 with its key id, nothing more being read of it. 400 otherwise."""
        if encryption is not None:
            if head[:8] != e2e.MAGIC or head[8:16].hex() != encryption.key_id:
                raise bad_request("An encrypted backup begins with LTNE2E01 and its key id (SPEC.md § 9.4).")
        elif not head.startswith(ZIP_STARTS):
            raise bad_request("A save is a zip archive (SPEC.md § 9.1).")

    def _kept(self, account: Account, save: Save) -> None:
        """A backup was kept: the oldest beyond saves_kept_per_title dropped (SPEC.md § 9.1), then its event
        (§ 18.2). Called under the lock of saves."""
        owner = self.owner(account)
        store = self._store()
        same = [s for s in store.saves(owner) if (s.platform, s.title_id) == (save.platform, save.title_id)]
        for old in same[: max(0, len(same) - self.save_limits.kept)]:
            store.drop(owner, old.save_id)
        data: JSONObject = {
            "schema": SCHEMA,
            "platform": save.platform,
            "title_id": save.title_id,
            "save_id": save.save_id,
            "created": save.created,
        }
        if save.device is not None:
            data["device"] = save.device
        self.emit("save", data, user=owner, platform=save.platform, title_id=save.title_id)

    def h_save_post(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        title_id = args[0]
        platform = self._save_target(request, title_id)
        header = request.header("Content-Digest")
        if header is None:
            raise bad_request("Content-Digest: sha-256=:<base64>: is required (SPEC.md § 9.2).")
        announced = digest_sha256(header)
        if announced is None:
            raise bad_request("Content-Digest gives no sha-256 this server reads.")
        version = request.header("Lantern-Game-Version")
        if version is not None and not decimal_text(version.strip()):
            raise bad_request("Lantern-Game-Version is an integer.")
        text = request.header("Lantern-Save-Encryption")
        encryption = None
        if text is not None:
            scheme, _, params = text.partition(";")
            fields = dict(p.strip().partition("=")[::2] for p in params.split(";") if p.strip())
            encryption = self._encryption(
                account, Encryption(scheme=scheme.strip(), key_id=fields.get("key_id", "").strip())
            )
        save = self._backup(
            account,
            platform,
            title_id,
            size=len(request.body),
            sha256=announced,
            kind=request.header("Lantern-Save-Kind"),
            slot=request.header("Lantern-Save-Slot"),
            game_version_code=int(version) if version is not None else None,
            profile_name=self._text_header(request, "Lantern-Profile", PROFILE),
            note=self._text_header(request, "Lantern-Note", NOTE),
            encryption=encryption,
        )
        if len(request.body) > self.save_limits.body:
            raise ProblemError(
                413, "too_large", f"At most {self.save_limits.body} bytes in one request: upload it (SPEC.md § 9.3)."
            )
        if sha256_hex(request.body) != announced:
            raise ProblemError(
                422, "digest_mismatch", "The body does not match its Content-Digest.", title="Digest mismatch"
            )
        self._check_archive(request.body[:16], encryption)
        with self._saves_lock:
            self._store().keep(self.owner(account), save, request.body)
            self._kept(account, save)
        return json_response(request, self._save_doc(save), 201)

    def _purge_uploads(self) -> None:
        """Drops the uploads not finished in time (SPEC.md § 9.3). Called under the lock of saves."""
        now = datetime.now(UTC)
        for s in self._store().uploads():
            expires = parse_time(s.expires)
            if expires is None or expires <= now:
                self._store().abandon(s.id)

    def h_upload_open(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        raw = read_document(request)
        title_id = args[0]
        platform = self._save_target(request, title_id)
        try:
            doc = UploadRequest.from_json(raw, "the body")
        except DocumentError as e:
            raise bad_request(f"An upload is {{schema, size, sha256, kind?, slot?, …}}: {e}") from None
        if doc.size < 0 or not SHA256.match(doc.sha256):
            raise bad_request("size is an integer, 0 or more, and sha256 a lower-case hex SHA-256.")
        if doc.size > self.save_limits.size:
            raise ProblemError(413, "too_large", f"A save is {self.save_limits.size} bytes at most here.")
        save = self._backup(
            account,
            platform,
            title_id,
            size=doc.size,
            sha256=doc.sha256,
            kind=doc.kind,
            slot=doc.slot,
            game_version_code=doc.game_version_code,
            profile_name=doc.profile,
            note=doc.note,
            encryption=self._encryption(account, doc.encryption),
        )
        expires = utc(datetime.now(UTC) + timedelta(hours=self.save_limits.upload_hours))
        session = UploadSession(new_upload_id(), self.owner(account), save, expires)
        with self._saves_lock:
            self._purge_uploads()
            owner = self.owner(account)
            if sum(1 for u in self._store().uploads() if u.user == owner) >= self.save_limits.uploads:
                raise slow_down(
                    60,
                    f"At most {self.save_limits.uploads} uploads open at once for an account: "
                    "finish or abandon one (SPEC.md § 9.3).",
                )
            self._store().open_upload(session)
        address = f"{self.base}/v1/uploads/{session.id}"
        body: JSONObject = {
            "schema": SCHEMA,
            "upload": address,
            "chunk_size": self.save_limits.chunk,
            "offset": 0,
            "expires": expires,
        }
        response = json_response(request, body, 201)
        response.headers["Location"] = address
        response.headers["Cache-Control"] = "no-store"
        return response

    def h_upload(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        """An upload under way (SPEC.md § 9.3): HEAD where it stands, PATCH a chunk, DELETE it. The SHA-256 of
        a finished upload is computed after the lock of saves is released: it reads the whole file."""
        store = self._store()
        with self._saves_lock:
            session = store.upload(args[0])
            expires = parse_time(session.expires) if session is not None else None
            if session is not None and (expires is None or expires <= datetime.now(UTC)):
                store.abandon(session.id)
                session = None
            if session is None or session.user != self.owner(account):
                raise not_found("No such upload: it finished, expired or was abandoned.")
            if request.method == "DELETE":
                store.abandon(session.id)
                return _no_content(request)
            if request.method == "HEAD":
                state = _no_content(request)
                state.headers.update(
                    {
                        "Upload-Offset": str(session.offset),
                        "Upload-Length": str(session.save.size),
                        "Lantern-Chunk-Size": str(self.save_limits.chunk),  # SPEC.md § 9.3
                        "Cache-Control": "no-store",
                    }
                )
                return state
            chunk = self._chunk(request, session)
        if isinstance(chunk, ServerResponse):
            return chunk
        return self._finish_upload(request, account, session, chunk)

    def _chunk(self, request: ServerRequest, session: UploadSession) -> ServerResponse | int:
        """Appends a chunk, under the lock of saves. The response when the upload goes on; the size reached
        when it is complete, to finish outside the lock."""
        store = self._store()
        if media_type(request.header("Content-Type")) != "application/offset+octet-stream":
            raise bad_request("A chunk is application/offset+octet-stream (SPEC.md § 9.3).")
        offset = (request.header("Upload-Offset") or "").strip()
        if not decimal_text(offset):
            raise bad_request("Upload-Offset is the chunk's offset, an integer.")
        if len(request.body) > self.save_limits.chunk:
            raise ProblemError(413, "too_large", f"A chunk is {self.save_limits.chunk} bytes at most here.")
        check_content_digest(request)
        if int(offset) != session.offset:
            raise ProblemError(
                409,
                "conflict",
                f"This upload is at {session.offset}: resume from there.",
                headers={"Upload-Offset": str(session.offset)},
            )
        if session.offset + len(request.body) > session.save.size:
            raise bad_request(f"This chunk goes past the upload's size, {session.save.size} bytes.")
        at = store.append(session.id, request.body)
        if at < session.save.size:
            response = _no_content(request)
            response.headers.update({"Upload-Offset": str(at), "Cache-Control": "no-store"})
            return response
        return at

    def _finish_upload(
        self, request: ServerRequest, account: Account, session: UploadSession, at: int
    ) -> ServerResponse:
        """A complete upload: its SHA-256 (outside the lock of saves: the whole file is read), then kept.
        The upload is gone for good, 404, when its owner abandoned it meanwhile."""
        store = self._store()
        try:
            digest, head = store.upload_digest(session.id)
        except (KeyError, OSError):
            raise not_found("No such upload: it finished, expired or was abandoned.") from None
        try:
            if digest != session.save.sha256:
                raise ProblemError(
                    422,
                    "digest_mismatch",
                    "The archive's SHA-256 is not the one announced; the upload was discarded.",
                    title="Digest mismatch",
                )
            self._check_archive(head, session.save.encryption)
        except ProblemError:
            with self._saves_lock:
                store.abandon(session.id)
            raise
        save = dataclasses.replace(session.save, save_id=new_save_id(), created=utc())
        with self._saves_lock:
            try:
                store.keep_upload(session.id, save)
            except KeyError:
                raise not_found("No such upload: it finished, expired or was abandoned.") from None
            self._kept(account, save)
        response = json_response(request, self._save_doc(save), 201)
        response.headers["Upload-Offset"] = str(at)
        return response

    def h_save_one(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        title_id, save_id = args
        platform = platform_of(request)
        owner = self.owner(account)
        store = self._store()
        with self._saves_lock:
            found = next(
                (
                    s
                    for s in store.saves(owner)
                    if s.save_id == save_id and s.title_id == title_id and (platform is None or s.platform == platform)
                ),
                None,
            )
            if found is None:
                raise not_found("No such save backup.")
            if request.method == "DELETE":
                store.drop(owner, save_id)
                return _no_content(request)
            file = store.archive(owner, save_id)
        if file is None:
            raise not_found("No such save backup.")
        return file_response(request, file)
