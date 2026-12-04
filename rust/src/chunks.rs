//! Differential updates (SPEC.md § 22): the chunker `lantern-cdc-1` (§ 22.2),
//! a file's chunk index (§ 22.1), the checks a client makes before it uses one
//! (§ 22.3, L-22.3-1), and the plan of what to take from the bytes the client
//! holds (its seeds) and what to read.
//!
//! The library does no input or output: a client reads the ranges through
//! [`Client::download_with_seeds`](crate::client::Client::download_with_seeds),
//! or through its own `read` callback to [`assemble`] (a mirror, a peer).
//!
//! ```ignore
//! let (list, raw) = build_chunk_index(&file, None)?;              // a server's
//! let index = read_chunk_index(&raw, &app_chunks, &app.sha256, size)?;   // a client's
//! let plan = delta_plan(&index, &[&old_file])?;
//! ```

use std::collections::HashMap;
use std::sync::OnceLock;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::bytes::to_hex;
use crate::canonical::canonical_bytes;
use crate::digest::sha256_hex;
use crate::documents::schema_of;
use crate::error::{Error, Result};
use crate::generated::models::ChunksRef;
use crate::limits::{CHUNK_INDEX, CHUNKS, load_json};
use crate::peers::lower_hex;

/// The chunker this library knows (SPEC.md § 22.2).
pub const CHUNKER_ALGORITHM: &str = "lantern-cdc-1";
/// The `schema` of the chunk indexes this library reads and writes.
pub const CHUNK_INDEX_SCHEMA: i64 = 1;
/// The sizes a chunker may have: the powers of two from 64 KiB to 4 MiB.
pub const CHUNKER_SIZES: [u64; 7] = [
    1 << 16,
    1 << 17,
    1 << 18,
    1 << 19,
    1 << 20,
    1 << 21,
    1 << 22,
];
/// The most a client joins into one range, in bytes: a range is held in
/// memory while its chunks are checked.
pub const RANGE_LIMIT: u64 = 8 << 20;

fn unusable(message: impl Into<String>) -> Error {
    Error::field(
        format!("a chunk index that cannot be used: {}", message.into()),
        "chunks",
    )
}

/// The gear table G of SPEC.md § 22.2: for each byte value, the first 8 bytes,
/// as a big-endian integer, of the SHA-256 of `lantern-cdc-1` followed by the
/// byte.
#[must_use]
pub fn gear() -> &'static [u64; 256] {
    static TABLE: OnceLock<[u64; 256]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = [0u64; 256];
        for (value, slot) in (0..=u8::MAX).zip(table.iter_mut()) {
            let mut input = CHUNKER_ALGORITHM.as_bytes().to_vec();
            input.push(value);
            let sum = Sha256::digest(&input);
            let mut first = [0u8; 8];
            first.copy_from_slice(sum.get(..8).unwrap_or(&[0; 8]));
            *slot = u64::from_be_bytes(first);
        }
        table
    })
}

fn valid_chunker_size(size: u64) -> bool {
    CHUNKER_SIZES.contains(&size)
}

/// A chunker's least and most chunk, and the bits of its mask (SPEC.md § 22.2).
///
/// # Errors
///
/// [`Error::Document`] for a size that is not a power of two from 65,536 to
/// 4,194,304.
pub fn chunk_bounds(size: u64) -> Result<(u64, u64, u32)> {
    if !valid_chunker_size(size) {
        return Err(Error::field(
            format!("a power of two from 65536 to 4194304, not {size}"),
            "size",
        ));
    }
    Ok((size / 4, size * 4, size.trailing_zeros()))
}

/// A chunk of a file: where it starts and how long it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cut {
    /// Its first byte.
    pub offset: u64,
    /// Its length.
    pub length: u64,
}

/// The bytes `offset..offset + length` of `data`, when they are there.
fn span(data: &[u8], offset: u64, length: u64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let end = start.checked_add(usize::try_from(length).ok()?)?;
    data.get(start..end)
}

/// The chunks of `data` for a chunker of `size`, as `lantern-cdc-1` cuts it
/// (SPEC.md § 22.2): a chunk ends at the end of the data, after the first byte
/// from its `min`-th on whose gear hash has its top bits clear, or at its
/// `max`-th.
///
/// # Errors
///
/// [`Error::Document`] for a `size` the chunker does not have.
pub fn cut_file(data: &[u8], size: u64) -> Result<Vec<Cut>> {
    let (min, max, bits) = chunk_bounds(size)?;
    let (min, max) = (
        usize::try_from(min).unwrap_or(usize::MAX),
        usize::try_from(max).unwrap_or(usize::MAX),
    );
    let table = gear();
    let mask = u64::MAX << (64 - bits);
    let mut out = Vec::new();
    let mut start = 0usize;
    while start < data.len() {
        let left = data.len() - start;
        if left <= min {
            out.push(Cut {
                offset: start as u64,
                length: left as u64,
            });
            break;
        }
        let end = start + max.min(left);
        let mut at = end;
        let mut h = 0u64;
        let window = data.get(start + min..end).unwrap_or(&[]);
        for (i, byte) in window.iter().enumerate() {
            h = (h << 1).wrapping_add(table.get(usize::from(*byte)).copied().unwrap_or(0));
            if h & mask == 0 {
                at = start + min + i + 1;
                break;
            }
        }
        out.push(Cut {
            offset: start as u64,
            length: (at - start) as u64,
        });
        start = at;
    }
    Ok(out)
}

/// The chunker's size a server may choose for a file of `length` bytes (SPEC.md
/// § 22.1): the smallest from 64 KiB whose chunks stay about 16,384 and,
/// whatever the bytes, within the limit of 100,000; `None` for a file too
/// large for any.
#[must_use]
pub fn chunk_size_for(length: u64) -> Option<u64> {
    let fits = |size: u64| length / (size / 4 + 1) < CHUNKS as u64;
    CHUNKER_SIZES
        .iter()
        .copied()
        .find(|size| fits(*size) && length <= size * 16_384)
        .or_else(|| CHUNKER_SIZES.last().copied().filter(|size| fits(*size)))
}

/// A chunk of an index: its size and the SHA-256 of its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkEntry {
    /// Its size in bytes.
    pub size: u64,
    /// The SHA-256 of its bytes, lower-case hex.
    pub sha256: String,
}

/// A chunk index (SPEC.md § 22.1), its chunks typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkList {
    /// The SHA-256 of the whole file.
    pub sha256: String,
    /// The file's size.
    pub size: u64,
    /// The chunker's size.
    pub chunker_size: u64,
    /// The chunks, in the file's order.
    pub chunks: Vec<ChunkEntry>,
}

/// A file's chunk index (SPEC.md § 22.1): its document and its canonical bytes
/// (§ 2.3), those whose size and SHA-256 the app's or package's `chunks` gives.
/// `size` is the chunker's, [`chunk_size_for`]'s when `None`.
///
/// # Errors
///
/// [`Error::Document`] for a file too large for an index, or a `size` the
/// chunker does not have.
pub fn build_chunk_index(data: &[u8], size: Option<u64>) -> Result<(ChunkList, Vec<u8>)> {
    let size = match size {
        Some(size) => size,
        None => chunk_size_for(data.len() as u64)
            .ok_or_else(|| Error::document("a file too large for a chunk index"))?,
    };
    let mut list = ChunkList {
        sha256: sha256_hex(data),
        size: data.len() as u64,
        chunker_size: size,
        chunks: Vec::new(),
    };
    for cut in cut_file(data, size)? {
        let piece = span(data, cut.offset, cut.length).unwrap_or(&[]);
        list.chunks.push(ChunkEntry {
            size: cut.length,
            sha256: sha256_hex(piece),
        });
    }
    let chunks: Vec<Value> = list
        .chunks
        .iter()
        .map(|c| json!([c.size, c.sha256]))
        .collect();
    let raw = canonical_bytes(&json!({
        "schema": CHUNK_INDEX_SCHEMA,
        "sha256": list.sha256,
        "size": list.size,
        "chunker": {"alg": CHUNKER_ALGORITHM, "size": size},
        "chunks": chunks,
    }))?;
    Ok((list, raw))
}

/// An app's or package's `chunks`: where the index is, and its size and
/// SHA-256.
#[must_use]
pub fn chunks_ref_for(url: &str, index: &[u8]) -> ChunksRef {
    ChunksRef {
        url: url.to_owned(),
        size: i64::try_from(index.len()).unwrap_or(i64::MAX),
        sha256: sha256_hex(index),
        extra: serde_json::Map::new(),
    }
}

/// The index a client may use for the file of `sha256` and `size`, from the
/// bytes `raw` it read at `reference.url` (SPEC.md § 22.3, L-22.3-1): their
/// size and SHA-256 those of `reference`, a document of `schema` 1 (above it:
/// absent), naming that file, by a chunker it knows, with chunks of 1 byte to
/// the chunker's `max` whose sizes add up to the file's, 100,000 at most, their
/// SHA-256 in lower case.
///
/// # Errors
///
/// [`Error::Document`] for an index a client cannot use: it reads the whole
/// file instead (L-22.3-4).
pub fn read_chunk_index(
    raw: &[u8],
    reference: &ChunksRef,
    sha256: &str,
    size: u64,
) -> Result<ChunkList> {
    if !lower_hex(&reference.sha256) {
        return Err(unusable("no SHA-256 to compare it with"));
    }
    if u64::try_from(reference.size) != Ok(raw.len() as u64) || raw.len() > CHUNK_INDEX {
        return Err(unusable(format!(
            "{} bytes, not the {} the document gives (or above {CHUNK_INDEX})",
            raw.len(),
            reference.size
        )));
    }
    if sha256_hex(raw) != reference.sha256 {
        return Err(unusable("its SHA-256 is not the one the document gives"));
    }
    let doc = load_json(raw, CHUNK_INDEX, "chunk index")?;
    let schema = schema_of(&doc, "chunk index").map_err(|_| unusable("not a document"))?;
    if schema != CHUNK_INDEX_SCHEMA {
        return Err(unusable(format!(
            "schema {schema}, which this client does not read"
        )));
    }
    let chunker = doc.get("chunker");
    let alg = chunker.and_then(|c| c.get("alg")).and_then(Value::as_str);
    let chunker_size = chunker
        .and_then(|c| c.get("size"))
        .and_then(Value::as_u64)
        .filter(|s| valid_chunker_size(*s));
    let (Some(CHUNKER_ALGORITHM), Some(chunker_size)) = (alg, chunker_size) else {
        return Err(unusable("a chunker this client does not know"));
    };
    if doc.get("sha256").and_then(Value::as_str) != Some(sha256)
        || doc.get("size").and_then(Value::as_u64) != Some(size)
    {
        return Err(unusable("the index of another file"));
    }
    let entries = doc
        .get("chunks")
        .and_then(Value::as_array)
        .filter(|c| c.len() <= CHUNKS)
        .ok_or_else(|| unusable(format!("chunks: a list of {CHUNKS} at most")))?;
    let (_, max, _) = chunk_bounds(chunker_size)?;
    let mut chunks = Vec::with_capacity(entries.len());
    let mut total = 0u64;
    for entry in entries {
        let pair = entry
            .as_array()
            .filter(|p| p.len() == 2)
            .ok_or_else(|| unusable("a chunk of another form"))?;
        let (Some(n), Some(hash)) = (
            pair.first().and_then(Value::as_u64),
            pair.get(1).and_then(Value::as_str),
        ) else {
            return Err(unusable("a chunk of another form"));
        };
        if n < 1 || n > max || !lower_hex(hash) {
            return Err(unusable("a chunk of another form"));
        }
        total += n;
        chunks.push(ChunkEntry {
            size: n,
            sha256: hash.to_owned(),
        });
    }
    if total != size {
        return Err(unusable(format!(
            "its chunks add up to {total} bytes, not the file's {size}"
        )));
    }
    Ok(ChunkList {
        sha256: sha256.to_owned(),
        size,
        chunker_size,
        chunks,
    })
}

/// Where a chunk's bytes come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Piece {
    /// From a seed, at an offset in it.
    Seed {
        /// The seed's place in the list.
        seed: usize,
        /// The offset of the chunk in it.
        at: u64,
    },
    /// From a range of the file to read.
    Read,
}

/// A chunk of the index: where its bytes are in the file, and where to take
/// them from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanEntry {
    /// Its first byte in the file.
    pub offset: u64,
    /// Its length.
    pub length: u64,
    /// The SHA-256 of its bytes.
    pub sha256: String,
    /// Where its bytes come from.
    pub piece: Piece,
}

/// Where each chunk of a seed is: SHA-256 to the first place of those bytes.
///
/// # Errors
///
/// [`Error::Document`] for a `size` the chunker does not have.
pub fn seed_chunks(seed: &[u8], size: u64) -> Result<HashMap<String, Cut>> {
    let mut out = HashMap::new();
    for cut in cut_file(seed, size)? {
        let hash = sha256_hex(span(seed, cut.offset, cut.length).unwrap_or(&[]));
        out.entry(hash).or_insert(cut);
    }
    Ok(out)
}

/// What a client takes from where (SPEC.md § 22.3): each chunk of the index,
/// from the first seed that has a chunk of the same size and SHA-256 (cut by
/// the index's chunker), or to read.
///
/// # Errors
///
/// [`Error::Document`] for a chunker size the library does not have.
pub fn delta_plan(index: &ChunkList, seeds: &[&[u8]]) -> Result<Vec<PlanEntry>> {
    let found = seeds
        .iter()
        .map(|seed| seed_chunks(seed, index.chunker_size))
        .collect::<Result<Vec<_>>>()?;
    let mut plan = Vec::with_capacity(index.chunks.len());
    let mut offset = 0u64;
    for chunk in &index.chunks {
        let piece = found
            .iter()
            .enumerate()
            .find_map(|(n, map)| {
                map.get(&chunk.sha256)
                    .filter(|hit| hit.length == chunk.size)
                    .map(|hit| Piece::Seed {
                        seed: n,
                        at: hit.offset,
                    })
            })
            .unwrap_or(Piece::Read);
        plan.push(PlanEntry {
            offset,
            length: chunk.size,
            sha256: chunk.sha256.clone(),
            piece,
        });
        offset += chunk.size;
    }
    Ok(plan)
}

/// A range to read: the file's bytes `start` to `end`, inclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteRange {
    /// The first byte.
    pub start: u64,
    /// The last byte.
    pub end: u64,
}

impl ByteRange {
    /// The `Range` header's value: `bytes=start-end`.
    #[must_use]
    pub fn header(&self) -> String {
        format!("bytes={}-{}", self.start, self.end)
    }
}

/// The ranges a client asks for: the chunks to read, neighbours that touch
/// joined, a range at most `limit` bytes long (0: no limit).
#[must_use]
pub fn ranges_of(plan: &[PlanEntry], limit: u64) -> Vec<ByteRange> {
    let mut out: Vec<ByteRange> = Vec::new();
    for entry in plan.iter().filter(|p| p.piece == Piece::Read) {
        let end = entry.offset + entry.length - 1;
        if let Some(last) = out.last_mut()
            && entry.offset == last.end + 1
            && (limit == 0 || end + 1 - last.start <= limit)
        {
            last.end = end;
            continue;
        }
        out.push(ByteRange {
            start: entry.offset,
            end,
        });
    }
    out
}

fn refused(message: impl Into<String>) -> Error {
    Error::Integrity(format!(
        "a chunk or a file that does not match its index: {}",
        message.into()
    ))
}

/// The bytes of the range `start..=end` of the file, exactly those.
pub type ReadRange<'a> = dyn FnMut(u64, u64) -> Result<Vec<u8>> + 'a;

/// Gives `write` the file an index describes, piece by piece in order: each
/// chunk from a seed or from a range `read` gives, its SHA-256 checked as it
/// comes (L-22.3-2); then the whole file's size and SHA-256, checked against
/// `sha256` and `size`. `write` receives nothing past the file's size
/// (L-22.3-3). `plan` is [`delta_plan`]'s when `None`.
///
/// The file is trusted only when this returns `Ok`.
///
/// # Errors
///
/// [`Error::Integrity`] when a range, a chunk or the file does not match: what
/// was written is to be dropped and the file read whole (L-22.3-4); any error
/// of `read` or `write`.
pub fn assemble(
    index: &ChunkList,
    seeds: &[&[u8]],
    plan: Option<&[PlanEntry]>,
    read: &mut ReadRange<'_>,
    write: &mut dyn FnMut(&[u8]) -> Result<()>,
    sha256: &str,
    size: u64,
) -> Result<()> {
    if index.size != size || index.sha256 != sha256 {
        return Err(refused("the index of another file"));
    }
    let made;
    let plan = if let Some(plan) = plan {
        plan
    } else {
        made = delta_plan(index, seeds)?;
        &made
    };
    let ranges = ranges_of(plan, RANGE_LIMIT);
    let mut ranges = ranges.iter();
    let mut whole = Sha256::new();
    let mut written = 0u64;
    let mut held: Option<(u64, Vec<u8>)> = None;
    for entry in plan {
        let piece: &[u8] = match entry.piece {
            Piece::Seed { seed, at } => seeds
                .get(seed)
                .and_then(|s| span(s, at, entry.length))
                .ok_or_else(|| refused("a chunk outside its seed"))?,
            Piece::Read => {
                let inside = held.as_ref().is_some_and(|(start, data)| {
                    entry.offset >= *start && entry.offset < *start + data.len() as u64
                });
                if !inside {
                    let range = ranges
                        .next()
                        .filter(|r| r.start == entry.offset)
                        .ok_or_else(|| refused("a range that is not the plan's"))?;
                    let data = read(range.start, range.end)?;
                    if data.len() as u64 != range.end - range.start + 1 {
                        return Err(refused(format!(
                            "the range {}-{} gave {} bytes",
                            range.start,
                            range.end,
                            data.len()
                        )));
                    }
                    held = Some((range.start, data));
                }
                held.as_ref()
                    .and_then(|(start, data)| span(data, entry.offset - start, entry.length))
                    .ok_or_else(|| refused("a chunk outside its range"))?
            }
        };
        if piece.len() as u64 != entry.length || sha256_hex(piece) != entry.sha256 {
            return Err(refused(format!(
                "the chunk at {} does not match its SHA-256",
                entry.offset
            )));
        }
        if written + entry.length > size {
            return Err(refused("more bytes than the file's size"));
        }
        whole.update(piece);
        write(piece)?;
        written += entry.length;
    }
    if written != size || to_hex(&whole.finalize()) != sha256.to_ascii_lowercase() {
        return Err(refused(format!(
            "the file put together ({written} bytes) does not match its sha256"
        )));
    }
    Ok(())
}
