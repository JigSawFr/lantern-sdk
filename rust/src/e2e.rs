//! End-to-end encrypted save backups (SPEC.md § 9.4), scheme
//! `lantern-save-e2e-1`: a backup encrypted on the device with a key its
//! user's devices alone hold, so that the server keeps bytes it cannot read.
//!
//! - The save key's **id** and **wrapping key** come from it by HKDF-SHA-256
//!   (RFC 5869); only the id leaves the device (L-9.4-2).
//! - A backup is an 88-byte header (`LTNE2E01`, the key id, the wrap's nonce,
//!   a random file key sealed by the wrapping key), then the archive in
//!   chunks of 64 KiB, each sealed by the file key with XChaCha20-Poly1305:
//!   its index and whether it is the last in its nonce, the header as
//!   additional data (age's STREAM). A chunk cut, moved, dropped or added
//!   never opens.
//! - The key travels as a **recovery phrase** in the pairing alphabet (56
//!   symbols with a 24-bit check, `7KQ2-MZ4P-…`) or a **QR code**'s text
//!   (`LANTERN-SAVE-KEY-1:` and the 56 symbols).
//!
//! Every function is checked byte for byte against the specification's
//! vectors (`vectors/encrypted-saves.json`).

use std::collections::HashMap;
use std::fmt;
use std::io::{Read, Seek, SeekFrom, Write};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::bytes::to_hex;
use crate::client::Entropy;
use crate::error::{Error, Result};

/// The scheme's name, in `Lantern-Save-Encryption` and in a save's `encryption`.
pub const SCHEME: &str = crate::documents::E2E_SCHEME;
/// A backup's first 8 bytes.
pub const MAGIC: &[u8; 8] = b"LTNE2E01";
/// The header: magic 8, key id 8, wrap nonce 24, the wrapped file key 32 and its tag 16.
pub const HEADER: usize = 88;
/// The archive's bytes in a chunk.
pub const CHUNK: usize = 65536;
/// A chunk's authentication tag.
pub const TAG: usize = 16;
/// A key's bytes.
pub const KEY: usize = 32;
/// An `XChaCha20` nonce's bytes.
pub const NONCE: usize = 24;
/// The pairing alphabet (SPEC.md § 5.2): 5 bits a symbol, no 0, O, 1 or I.
pub const ALPHABET: &str = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
/// What a save key's QR code begins with.
pub const QR_PREFIX: &str = "LANTERN-SAVE-KEY-1:";
/// The symbols of a recovery phrase.
pub const SYMBOLS: usize = 56;

const INFO_ID: &[u8] = b"lantern-save-e2e-1 key id";
const INFO_WRAP: &[u8] = b"lantern-save-e2e-1 wrap";
const CHECK: &[u8] = b"lantern-save-key";

fn refused(message: impl Into<String>) -> Error {
    Error::RefusedBackup(message.into())
}

/// HKDF-SHA-256 (RFC 5869), an empty salt being `HashLen` zero bytes.
///
/// # Errors
///
/// When `length` is 0 or over 8160.
pub fn hkdf_sha256(ikm: &[u8], info: &[u8], length: usize) -> Result<Vec<u8>> {
    let mut out = vec![0u8; length];
    Hkdf::<Sha256>::new(None, ikm)
        .expand(info, &mut out)
        .map_err(|_| Error::document("HKDF-SHA-256 gives 1 to 8160 bytes"))?;
    if out.is_empty() {
        return Err(Error::document("HKDF-SHA-256 gives 1 to 8160 bytes"));
    }
    Ok(out)
}

fn cipher(key: &[u8]) -> Result<XChaCha20Poly1305> {
    if key.len() != KEY {
        return Err(Error::document("XChaCha20-Poly1305 takes a 32-byte key"));
    }
    Ok(XChaCha20Poly1305::new(Key::from_slice(key)))
}

fn nonce(nonce: &[u8]) -> Result<&XNonce> {
    if nonce.len() != NONCE {
        return Err(Error::document("XChaCha20-Poly1305 takes a 24-byte nonce"));
    }
    Ok(XNonce::from_slice(nonce))
}

/// The ciphertext, then its 16-byte tag.
///
/// # Errors
///
/// When the key or the nonce is not the right length.
pub fn xchacha20poly1305_seal(
    key: &[u8],
    nonce_bytes: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    cipher(key)?
        .encrypt(
            nonce(nonce_bytes)?,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::document("the data cannot be sealed"))
}

/// The plaintext; `None` when the tag does not match.
///
/// # Errors
///
/// When the key or the nonce is not the right length.
pub fn xchacha20poly1305_open(
    key: &[u8],
    nonce_bytes: &[u8],
    sealed: &[u8],
    aad: &[u8],
) -> Result<Option<Vec<u8>>> {
    Ok(cipher(key)?
        .decrypt(nonce(nonce_bytes)?, Payload { msg: sealed, aad })
        .ok())
}

fn check_bytes(raw: &[u8]) -> [u8; 3] {
    let mut hasher = Sha256::new();
    hasher.update(CHECK);
    hasher.update(raw);
    let digest = hasher.finalize();
    let mut out = [0u8; 3];
    for (slot, byte) in out.iter_mut().zip(digest.iter()) {
        *slot = *byte;
    }
    out
}

/// A user's save key: 32 random bytes, made once by their first device that
/// encrypts, carried to the others by its phrase or QR code, never sent to a
/// server or a peer (L-9.4-2).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SaveKey {
    raw: [u8; KEY],
}

impl PartialEq for SaveKey {
    fn eq(&self, other: &Self) -> bool {
        self.raw.ct_eq(&other.raw).into()
    }
}

impl Eq for SaveKey {}

impl fmt::Debug for SaveKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SaveKey(id={})", self.key_id())
    }
}

impl SaveKey {
    /// A key from its 32 bytes.
    ///
    /// # Errors
    ///
    /// When `raw` is not 32 bytes.
    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        let raw: [u8; KEY] = raw
            .try_into()
            .map_err(|_| Error::document("a save key is 32 bytes"))?;
        Ok(Self { raw })
    }

    /// A new key, from the caller's random bytes.
    #[must_use]
    pub fn generate(entropy: &dyn Entropy) -> Self {
        let mut raw = [0u8; KEY];
        entropy.fill(&mut raw);
        Self { raw }
    }

    /// The key's 32 bytes: for the system's key store, never for a server.
    #[must_use]
    pub fn raw(&self) -> &[u8; KEY] {
        &self.raw
    }

    /// Which key a backup needs, in clear: the first 8 bytes of HKDF (info
    /// `lantern-save-e2e-1 key id`), 16 lower-case hex digits.
    #[must_use]
    pub fn key_id(&self) -> String {
        let mut out = [0u8; 8];
        // 8 bytes is within HKDF's range: the expansion cannot fail.
        let _ = Hkdf::<Sha256>::new(None, &self.raw).expand(INFO_ID, &mut out);
        to_hex(&out)
    }

    /// The wrapping key, from which the file key of each backup is sealed.
    #[must_use]
    pub fn wrapping_key(&self) -> [u8; KEY] {
        let mut out = [0u8; KEY];
        let _ = Hkdf::<Sha256>::new(None, &self.raw).expand(INFO_WRAP, &mut out);
        out
    }

    /// The recovery phrase: the key and 3 bytes of check, 56 symbols in 14
    /// groups of 4. Show it only when the user asks, on the device's own
    /// screen (L-9.4-8).
    #[must_use]
    pub fn phrase(&self) -> String {
        let mut data = Zeroizing::new([0u8; KEY + 3]);
        for (slot, byte) in data
            .iter_mut()
            .zip(self.raw.iter().chain(&check_bytes(&self.raw)))
        {
            *slot = *byte;
        }
        let alphabet = ALPHABET.as_bytes();
        let mut out = String::with_capacity(SYMBOLS + SYMBOLS / 4);
        for symbol in 0..SYMBOLS {
            let mut value = 0usize;
            for bit in 0..5 {
                let at = symbol * 5 + bit;
                let byte = data.get(at / 8).copied().unwrap_or(0);
                value = value << 1 | usize::from((byte >> (7 - at % 8)) & 1);
            }
            if symbol > 0 && symbol % 4 == 0 {
                out.push('-');
            }
            out.push(char::from(alphabet.get(value).copied().unwrap_or(b'2')));
        }
        out
    }

    /// The QR code's text, which its alphanumeric mode holds as it is.
    #[must_use]
    pub fn qr(&self) -> String {
        format!("{QR_PREFIX}{}", self.phrase().replace('-', ""))
    }

    /// The key a phrase gives, case, spaces and dashes ignored.
    ///
    /// # Errors
    ///
    /// When it is not 56 symbols of the alphabet or its check does not match
    /// (L-9.4-7): say so before anything else.
    pub fn from_phrase(text: &str) -> Result<Self> {
        let symbols: Zeroizing<Vec<char>> = Zeroizing::new(
            text.chars()
                .filter(|c| !matches!(c, ' ' | '-' | '\t' | '\r' | '\n'))
                .map(|c| c.to_ascii_uppercase())
                .collect(),
        );
        let bad = || {
            Error::field(
                format!("a recovery phrase is {SYMBOLS} symbols of {ALPHABET}"),
                "phrase",
            )
        };
        if symbols.len() != SYMBOLS {
            return Err(bad());
        }
        let mut data = Zeroizing::new([0u8; KEY + 3]);
        for (symbol, c) in symbols.iter().enumerate() {
            let value = ALPHABET.find(*c).ok_or_else(bad)?;
            for bit in 0..5 {
                let at = symbol * 5 + bit;
                if (value >> (4 - bit)) & 1 == 1
                    && let Some(byte) = data.get_mut(at / 8)
                {
                    *byte |= 1 << (7 - at % 8);
                }
            }
        }
        let (raw, check) = data.split_at(KEY);
        if check != check_bytes(raw) {
            return Err(Error::field(
                "the phrase's check does not match: a symbol is mistyped",
                "phrase",
            ));
        }
        Self::from_bytes(raw)
    }

    /// The key a QR code's text gives.
    ///
    /// # Errors
    ///
    /// As [`from_phrase`](Self::from_phrase), or when the text does not begin
    /// with `LANTERN-SAVE-KEY-1:`.
    pub fn from_qr(text: &str) -> Result<Self> {
        let rest = text.strip_prefix(QR_PREFIX).ok_or_else(|| {
            Error::field(
                format!("a save key's QR code begins with {QR_PREFIX}"),
                "qr",
            )
        })?;
        Self::from_phrase(rest)
    }
}

/// The bytes of the encrypted backup of an archive of `size` bytes: 88 + size
/// + 16 per chunk.
#[must_use]
pub fn encrypted_size(size: u64) -> u64 {
    let chunks = size.div_ceil(CHUNK as u64).max(1);
    HEADER as u64 + size + TAG as u64 * chunks
}

/// Chunk `index`'s nonce: 16 zero bytes, the index on 7 bytes big-endian, then
/// `01` for the last chunk.
#[must_use]
pub fn chunk_nonce(index: u64, last: bool) -> [u8; NONCE] {
    let mut out = [0u8; NONCE];
    let index = index.to_be_bytes();
    if let (Some(slot), Some(tail)) = (out.get_mut(16..23), index.get(1..)) {
        slot.copy_from_slice(tail);
    }
    if let Some(slot) = out.last_mut() {
        *slot = u8::from(last);
    }
    out
}

/// A header from the file key and wrap nonce given: for the vectors; a backup
/// has a new file key and nonce from the secure random source (L-9.4-3), as
/// [`new_header`] draws them.
///
/// # Errors
///
/// When the file key is not 32 bytes or the nonce 24.
pub fn make_header(key: &SaveKey, file_key: &[u8], wrap_nonce: &[u8]) -> Result<Vec<u8>> {
    if file_key.len() != KEY || wrap_nonce.len() != NONCE {
        return Err(Error::document("a file key is 32 bytes, a wrap nonce 24"));
    }
    let mut header = Vec::with_capacity(HEADER);
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&hex_id(&key.key_id())?);
    let start = header.clone();
    header.extend_from_slice(wrap_nonce);
    header.extend(xchacha20poly1305_seal(
        &key.wrapping_key(),
        wrap_nonce,
        file_key,
        &start,
    )?);
    Ok(header)
}

fn hex_id(id: &str) -> Result<Vec<u8>> {
    crate::bytes::from_hex(id).ok_or_else(|| Error::document("a key id is hexadecimal"))
}

/// A new backup's header: a new file key and wrap nonce from `entropy`.
///
/// # Errors
///
/// Never in practice (the lengths are fixed).
pub fn new_header(key: &SaveKey, entropy: &dyn Entropy) -> Result<Vec<u8>> {
    let mut file_key = [0u8; KEY];
    let mut wrap_nonce = [0u8; NONCE];
    entropy.fill(&mut file_key);
    entropy.fill(&mut wrap_nonce);
    make_header(key, &file_key, &wrap_nonce)
}

/// The key id a backup names.
///
/// # Errors
///
/// [`Error::RefusedBackup`] when its bytes do not begin as a backup's.
pub fn key_id_of(header: &[u8]) -> Result<String> {
    match (header.get(..8), header.get(8..16)) {
        (Some(magic), Some(id)) if magic == MAGIC => Ok(to_hex(id)),
        _ => Err(refused(
            "not a lantern-save-e2e-1 backup: no LTNE2E01 header",
        )),
    }
}

/// The file key a header wraps.
///
/// # Errors
///
/// [`Error::RefusedBackup`] for another key's backup or a header changed.
pub fn open_header(key: &SaveKey, header: &[u8]) -> Result<Vec<u8>> {
    let found = key_id_of(header)?;
    if header.len() < HEADER {
        return Err(refused("the header is cut"));
    }
    if found != key.key_id() {
        return Err(refused(format!(
            "a backup of the key {found}, not of {}",
            key.key_id()
        )));
    }
    let (Some(wrap_nonce), Some(wrapped), Some(aad)) =
        (header.get(16..40), header.get(40..HEADER), header.get(..16))
    else {
        return Err(refused("the header is cut"));
    };
    xchacha20poly1305_open(&key.wrapping_key(), wrap_nonce, wrapped, aad)?
        .ok_or_else(|| refused("the file key does not open: another key, or a header changed"))
}

/// Reads into `buffer` until it is full or the source ends; how many bytes.
fn fill(reader: &mut dyn Read, buffer: &mut [u8]) -> Result<usize> {
    let mut have = 0;
    while have < buffer.len() {
        let Some(rest) = buffer.get_mut(have..) else {
            break;
        };
        match reader.read(rest) {
            Ok(0) => break,
            Ok(n) => have += n,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(Error::Io(error.to_string())),
        }
    }
    Ok(have)
}

fn write_all(writer: &mut dyn Write, bytes: &[u8]) -> Result<()> {
    writer
        .write_all(bytes)
        .map_err(|error| Error::Io(error.to_string()))
}

/// The encrypted backup of what `reader` yields, under `header` (from
/// [`new_header`]), written to `writer` one chunk at a time: the archive and
/// the backup are never both held whole. Returns the bytes written.
///
/// # Errors
///
/// [`Error::RefusedBackup`] when the header is not `key`'s; [`Error::Io`] when
/// reading or writing fails.
pub fn encrypt_stream(
    key: &SaveKey,
    header: &[u8],
    reader: &mut dyn Read,
    writer: &mut dyn Write,
) -> Result<u64> {
    let head = header
        .get(..HEADER)
        .ok_or_else(|| refused("the header is cut"))?;
    let file_key = Zeroizing::new(open_header(key, head)?);
    write_all(writer, head)?;
    let mut written = HEADER as u64;
    let mut current = vec![0_u8; CHUNK];
    let mut next = vec![0_u8; CHUNK];
    let mut have = fill(reader, &mut current)?;
    let mut index = 0_u64;
    loop {
        // A full chunk is last only when nothing follows it: look one ahead.
        let ahead = if have == CHUNK {
            fill(reader, &mut next)?
        } else {
            0
        };
        let piece = current.get(..have).unwrap_or_default();
        let sealed =
            xchacha20poly1305_seal(&file_key, &chunk_nonce(index, ahead == 0), piece, head)?;
        write_all(writer, &sealed)?;
        written += sealed.len() as u64;
        if ahead == 0 {
            return Ok(written);
        }
        std::mem::swap(&mut current, &mut next);
        have = ahead;
        index += 1;
    }
}

/// A backup sealed on demand from a seekable archive: its size, its SHA-256
/// and any range of its bytes, one chunk sealed at a time. The same header
/// always gives the same bytes (the nonces come from the chunk index), so a
/// resumed upload sends what the first try would have.
pub struct SealedSource<R: Read + Seek> {
    file_key: Zeroizing<Vec<u8>>,
    head: Vec<u8>,
    reader: R,
    plain: u64,
    /// Each chunk's tag from the first time it was sealed: a chunk's nonce is
    /// its index alone, so the archive must not change (L-9.4-10, L-9.4-11).
    tags: HashMap<u64, [u8; TAG]>,
}

impl<R: Read + Seek> SealedSource<R> {
    /// The source of `reader` sealed under `header` (from [`new_header`]).
    ///
    /// # Errors
    ///
    /// [`Error::RefusedBackup`] when the header is not `key`'s; [`Error::Io`]
    /// when the archive's size cannot be read.
    pub fn new(key: &SaveKey, header: &[u8], mut reader: R) -> Result<Self> {
        let head = header
            .get(..HEADER)
            .ok_or_else(|| refused("the header is cut"))?
            .to_vec();
        let file_key = Zeroizing::new(open_header(key, &head)?);
        let plain = reader
            .seek(SeekFrom::End(0))
            .map_err(|error| Error::Io(error.to_string()))?;
        Ok(Self {
            file_key,
            head,
            reader,
            plain,
            tags: HashMap::new(),
        })
    }

    /// The backup's size.
    #[must_use]
    pub fn size(&self) -> u64 {
        encrypted_size(self.plain)
    }

    /// The backup's SHA-256, hex, in one pass.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] when the archive cannot be read.
    pub fn sha256_hex(&mut self) -> Result<String> {
        let mut hash = Sha256::new();
        let mut offset = 0;
        loop {
            let part = self.read_at(offset, CHUNK + TAG)?;
            if part.is_empty() {
                return Ok(to_hex(&hash.finalize()));
            }
            hash.update(&part);
            offset += part.len() as u64;
        }
    }

    /// Up to `max` bytes of the backup from `offset`; empty at its end. Holds
    /// at most the range and one chunk.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] when the archive cannot be read.
    pub fn read_at(&mut self, offset: u64, max: usize) -> Result<Vec<u8>> {
        let total = self.size();
        let mut out = Vec::with_capacity(max.min(CHUNK + TAG + HEADER));
        let mut at = offset;
        if at < HEADER as u64 {
            let from = usize::try_from(at).unwrap_or(HEADER);
            let part = self.head.get(from..).unwrap_or_default();
            out.extend_from_slice(part.get(..part.len().min(max)).unwrap_or_default());
            at += out.len() as u64;
        }
        let span = (CHUNK + TAG) as u64;
        let chunks = self.plain.div_ceil(CHUNK as u64).max(1);
        while out.len() < max && at < total {
            let index = (at - HEADER as u64) / span;
            let skip = usize::try_from((at - HEADER as u64) % span).unwrap_or(0);
            self.reader
                .seek(SeekFrom::Start(index * CHUNK as u64))
                .map_err(|error| Error::Io(error.to_string()))?;
            let mut piece = vec![0_u8; CHUNK];
            let have = fill(&mut self.reader, &mut piece)?;
            piece.truncate(have);
            let sealed = xchacha20poly1305_seal(
                &self.file_key,
                &chunk_nonce(index, index + 1 == chunks),
                &piece,
                &self.head,
            )?;
            self.check_tag(index, &sealed)?;
            let rest = sealed.get(skip..).unwrap_or_default();
            let take = rest.len().min(max - out.len());
            out.extend_from_slice(rest.get(..take).unwrap_or_default());
            at += take as u64;
        }
        Ok(out)
    }

    /// Keeps the tag of a chunk sealed for the first time, and refuses one
    /// sealed again from other bytes: two plaintexts under one key and one
    /// nonce (L-9.4-10, L-9.4-11). Stop the upload and start another backup.
    fn check_tag(&mut self, index: u64, sealed: &[u8]) -> Result<()> {
        let mut tag = [0_u8; TAG];
        tag.copy_from_slice(
            sealed
                .get(sealed.len().saturating_sub(TAG)..)
                .unwrap_or_default(),
        );
        match self.tags.insert(index, tag) {
            Some(first) if first != tag => Err(Error::Integrity(format!(
                "the archive changed since chunk {index} was first sealed"
            ))),
            _ => Ok(()),
        }
    }
}

/// The encrypted backup of `archive`, under `header` (from [`new_header`]).
///
/// # Errors
///
/// [`Error::RefusedBackup`] when the header is not `key`'s.
pub fn encrypt(key: &SaveKey, archive: &[u8], header: &[u8]) -> Result<Vec<u8>> {
    let mut out =
        Vec::with_capacity(usize::try_from(encrypted_size(archive.len() as u64)).unwrap_or(0));
    let mut source = archive;
    encrypt_stream(key, header, &mut source, &mut out)?;
    Ok(out)
}

/// Opens one chunk, or says why it does not (§ 9.4).
fn open_chunk(
    file_key: &[u8],
    head: &[u8],
    index: u64,
    last: bool,
    sealed: &[u8],
) -> Result<Vec<u8>> {
    if sealed.len() < TAG {
        return Err(refused(format!(
            "chunk {index} is cut, or missing: no last chunk"
        )));
    }
    if let Some(piece) = xchacha20poly1305_open(file_key, &chunk_nonce(index, last), sealed, head)?
    {
        return Ok(piece);
    }
    let marked_otherwise =
        xchacha20poly1305_open(file_key, &chunk_nonce(index, !last), sealed, head)?.is_some();
    Err(refused(match (marked_otherwise, last) {
        (true, true) => {
            format!("chunk {index} ends the backup but is not marked last: chunks were dropped")
        }
        (true, false) => format!("chunk {index} is marked last, but more follows"),
        (false, _) => format!("chunk {index} does not open: changed, moved, or of another backup"),
    }))
}

/// The archive of the encrypted backup `reader` yields, written to `writer`
/// one chunk at a time. Returns the bytes written.
///
/// A chunk is written once it opens: when this fails, what was already written
/// is not an archive. Restore nothing of it (L-9.4-1): write to a temporary
/// file and keep it only on success.
///
/// # Errors
///
/// [`Error::RefusedBackup`] for anything § 9.4 refuses; [`Error::Io`] when
/// reading or writing fails.
pub fn decrypt_stream(key: &SaveKey, reader: &mut dyn Read, writer: &mut dyn Write) -> Result<u64> {
    let mut head = Vec::with_capacity(HEADER);
    (&mut *reader)
        .take(HEADER as u64)
        .read_to_end(&mut head)
        .map_err(|error| Error::Io(error.to_string()))?;
    let got = head.len();
    let head = head.as_slice();
    if got < HEADER {
        key_id_of(head)?;
        return Err(refused("the header is cut"));
    }
    let file_key = Zeroizing::new(open_header(key, head)?);
    let size = CHUNK + TAG;
    let mut current = vec![0_u8; size];
    let mut next = vec![0_u8; size];
    let mut have = fill(reader, &mut current)?;
    let mut index = 0_u64;
    let mut written = 0_u64;
    loop {
        let ahead = if have == size {
            fill(reader, &mut next)?
        } else {
            0
        };
        let sealed = current.get(..have).unwrap_or_default();
        let piece = open_chunk(&file_key, head, index, ahead == 0, sealed)?;
        write_all(writer, &piece)?;
        written += piece.len() as u64;
        if ahead == 0 {
            return Ok(written);
        }
        std::mem::swap(&mut current, &mut next);
        have = ahead;
        index += 1;
    }
}

/// The archive of an encrypted backup.
///
/// # Errors
///
/// [`Error::RefusedBackup`] for anything § 9.4 refuses: another key, a header
/// or a chunk that does not open, a last chunk not marked last, bytes after
/// it. Restore nothing of it (L-9.4-1).
pub fn decrypt(key: &SaveKey, data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len());
    let mut source = data;
    decrypt_stream(key, &mut source, &mut out)?;
    Ok(out)
}

/// `Lantern-Save-Encryption` of a backup sent in one request (SPEC.md § 9.4).
#[must_use]
pub fn encryption_header(key_id: &str) -> String {
    format!("{SCHEME}; key_id={key_id}")
}
