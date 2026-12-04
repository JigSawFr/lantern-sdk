"""Text as SPEC.md § 2.3 compares it."""

from __future__ import annotations

import unicodedata


def caseless(text: str) -> str:
    """The canonical caseless match key of `text` (The Unicode Standard § 3.13, D145: NFD, default case folding,
    NFD): two names are the same when their keys are equal, and a listing sorted by name is sorted by this key.
    `É` and `é`, or `ß` and `ss`, have the same key."""
    return unicodedata.normalize("NFD", unicodedata.normalize("NFD", text).casefold())
