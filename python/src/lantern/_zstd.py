"""zstd (RFC 8878), where this Python can have it: `compression.zstd` of the standard library (Python 3.14), else
`backports.zstd`, the same module for the earlier Pythons (`pip install lantern-protocol[zstd]`). `zstd` is None
when neither is there, and the library then speaks gzip alone (SPEC.md § 2.1)."""

from __future__ import annotations

from typing import Any

__all__ = ["zstd"]


def _find() -> Any:
    try:
        from compression import zstd as found  # type: ignore[import-not-found, unused-ignore]  # Python 3.14
    except ImportError:
        try:
            from backports import zstd as found  # type: ignore[import-not-found, no-redef, unused-ignore]
        except ImportError:
            return None
    return found


zstd: Any = _find()
