"""Seeded fuzzing of what reads bytes from a peer: a JSON document, a Range header, a relative path.

The same targets as the Go library's Fuzz* tests (go/fuzz_test.go, go/static/fuzz_test.go), without a fuzzing
engine: a fixed seed and a mutation of known inputs, so a failure repeats.
"""

from __future__ import annotations

import random
import re

from lantern.canonical import canonical
from lantern.errors import DocumentError
from lantern.limits import load_json
from lantern.server.files import parse_range
from lantern.static import relative_ok

ROUNDS = 4000
JSON_SEEDS = [
    b"{}",
    b'[1,2.5,"x",null,true]',
    b'{"a":{"b":[{}]}}',
    b'{"a":"\xf0\x9f\x98\x80"}',
    b"9007199254740991",
    b'"\\ud800"',
]
RANGE_SEEDS = ["bytes=0-0", "bytes=5-", "bytes=-5", "bytes=0-9,20-29", "bytes=9-0", "items=1-2", "bytes=", "bytes=-0"]
PATH_SEEDS = ["v1/blobs/sha256/ab", "../x", "/x", "a:b", "a/../b", "a\\b", "a?b", "a#b", "", "é/ü", "a/./b"]


def mutate(rng: random.Random, seed: bytes) -> bytes:
    data = bytearray(seed)
    for _ in range(rng.randint(0, 4)):
        op = rng.randrange(4)
        at = rng.randrange(len(data) + 1)
        if op == 0 and data:
            data[min(at, len(data) - 1)] = rng.randrange(256)
        elif op == 1:
            data[at:at] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 4)))
        elif op == 2 and data:
            del data[min(at, len(data) - 1) : min(at, len(data) - 1) + rng.randint(1, 3)]
        else:
            data[at:at] = rng.choice([b"{", b"}", b"[", b"]", b'"', b"\\u", b"1e400", b"-0", b"\xff", b"\\ud800"])
    return bytes(data)


def test_load_json_is_a_document_or_a_document_error() -> None:
    rng = random.Random(0x4C414E54)
    for _ in range(ROUNDS):
        raw = mutate(rng, rng.choice(JSON_SEEDS))
        try:
            value = load_json(raw)
        except DocumentError:
            continue
        # A loaded value has a canonical form, which loads again and is stable.
        first = canonical(value)
        try:
            again = load_json(first)
        except DocumentError as e:
            refusal = str(e)
        else:
            refusal = ""
            assert canonical(again) == first
        assert not refusal or "2**53" in refusal or "2^53" in refusal, f"{first!r} does not load: {refusal}"


def test_parse_range_stays_inside_the_file() -> None:
    rng = random.Random(7)
    for _ in range(ROUNDS):
        header = mutate(rng, rng.choice(RANGE_SEEDS).encode()).decode("latin-1")
        size = rng.choice([0, 1, 10, 2**31, 2**63])
        got = parse_range(header, size)
        if isinstance(got, tuple):
            first, last = got
            assert 0 <= first <= last < size, f"{header!r} of {size}: {got}"
        else:
            assert got is None or got == "unsatisfiable"


def test_relative_ok_never_names_another_address() -> None:
    rng = random.Random(11)
    scheme = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
    for _ in range(ROUNDS):
        path = mutate(rng, rng.choice(PATH_SEEDS).encode()).decode("utf-8", errors="replace")
        if not relative_ok(path):
            continue
        assert not path.startswith("/") and not scheme.match(path), path
        assert ".." not in path.split("/"), path
        assert not any(c in path for c in "\\?#\x00\n\x7f"), path


def test_a_number_beyond_a_double_is_not_a_document() -> None:
    for raw in (b"1e400", b"-1e400", b'{"a":[1e999]}'):
        try:
            load_json(raw)
        except DocumentError:
            continue
        raise AssertionError(f"{raw!r} loaded")
