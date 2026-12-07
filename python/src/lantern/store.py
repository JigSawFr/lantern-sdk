"""Files a client or a server keeps, by the `schema` rule (SPEC.md § 3.2):

- a file of a newer `schema` than the program knows is read as absent, and
  never written over (save_document() raises NewerOnDisk);
- a file that exists but cannot be read (corrupt, not an object, without a
  `schema`) is read as absent by load_document(), but is never written over
  either (save_document() raises UnreadableOnDisk): it may be the only copy of
  what the user paired, and the operator decides what becomes of it;
- a file written again keeps the keys the program does not know;
- a file is written whole or not at all (a temporary file, then a rename).

    doc = load_document(path)               # None: absent, unreadable or newer
    doc = doc or {"schema": 1, "pins": {}}
    doc["pins"]["switch/org.example.frostline"] = key
    save_document(path, doc)
"""

from __future__ import annotations

import json
from pathlib import Path

from lantern._base import SCHEMA, JSONObject, LanternError
from lantern._files import replace_file
from lantern.documents import M, Model, read
from lantern.limits import load_json


class NewerOnDisk(LanternError):
    """The file holds a newer `schema` than this program writes: it is left as it is."""


class UnreadableOnDisk(NewerOnDisk):
    """The file is there but cannot be read as a document: it is left as it is, not written over."""


def _read_raw(path: Path, *, strict: bool = False) -> JSONObject | None:
    """The file's document; None when it is absent or, unless `strict`, unreadable (strict: UnreadableOnDisk)."""
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as e:
        if strict:
            raise UnreadableOnDisk(f"{path}: {e}: left as it is") from e
        return None
    try:
        doc = load_json(raw, where=str(path))
    except LanternError as e:
        if strict:
            raise UnreadableOnDisk(f"{path}: not readable as a document: left as it is") from e
        return None
    if not isinstance(doc, dict) or not isinstance(doc.get("schema"), int) or isinstance(doc.get("schema"), bool):
        if strict:
            raise UnreadableOnDisk(f"{path}: not a document with a schema: left as it is")
        return None
    return doc


def read_strict(path: str | Path, *, known: int = SCHEMA) -> JSONObject | None:
    """Like load_document(), except that a file which is there but unreadable raises UnreadableOnDisk, rather
    than reading as absent: a store that answers "nothing pinned" from a damaged file answers wrongly."""
    doc = _read_raw(Path(path), strict=True)
    if doc is None:
        return None
    schema = doc["schema"]
    return doc if isinstance(schema, int) and 1 <= schema <= known else None


def load_document(path: str | Path, *, known: int = SCHEMA) -> JSONObject | None:
    """The file's document; None when it is absent, unreadable, without a
    `schema`, or of a newer one than `known`."""
    doc = _read_raw(Path(path))
    if doc is None:
        return None
    schema = doc["schema"]
    return doc if isinstance(schema, int) and 1 <= schema <= known else None


def save_document(path: str | Path, document: JSONObject, *, known: int = SCHEMA) -> None:
    """Write `document` to `path`, atomically, keeping the keys of the file
    already there that `document` lacks. NewerOnDisk when that file is of a
    newer schema than `known`: it is never written over."""
    target = Path(path)
    current = _read_raw(target, strict=True)
    if current is not None:
        schema = current["schema"]
        if isinstance(schema, int) and schema > known:
            raise NewerOnDisk(f"{target}: schema {schema}, newer than {known}: left as it is")
        document = {**{k: v for k, v in current.items() if k not in document}, **document}
    document.setdefault("schema", known)
    replace_file(target, (json.dumps(document, ensure_ascii=False, indent=1) + "\n").encode())


def load_model(model: type[M], path: str | Path, *, known: int = SCHEMA) -> M | None:
    """A model read from a file by the same rule: None when absent, unreadable or newer."""
    doc = _read_raw(Path(path))
    if doc is None:
        return None
    try:
        return read(model, doc, known=known, where=str(path))
    except LanternError:
        return None


def save_model(path: str | Path, model: Model, *, known: int = SCHEMA) -> None:
    """Write a model (its unknown fields included, from `extra`) by save_document()'s rule."""
    save_document(path, model.to_json(), known=known)
