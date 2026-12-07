// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace Lantern;

/// <summary>
/// A save key (SPEC.md § 9.4): 32 random bytes the device keeps and the user writes down. The server never sees it:
/// it holds a backup of the key's <see cref="KeyId"/> and cannot read it.
/// </summary>
public sealed class SaveKey
{
    private readonly byte[] _raw;
    private readonly byte[] _wrapping;

    private SaveKey(byte[] raw, byte[] wrapping, string keyId)
    {
        _raw = raw;
        _wrapping = wrapping;
        KeyId = keyId;
    }

    /// <summary>The key's id: 8 bytes derived from it, in lower-case hex, which the server and the header carry.</summary>
    public string KeyId { get; }

    /// <summary>The 32 bytes of the key.</summary>
    public byte[] Raw => [.. _raw];

    /// <summary>The key that wraps each backup's file key.</summary>
    public byte[] WrappingKey => [.. _wrapping];

    /// <summary>A key from its 32 bytes.</summary>
    /// <exception cref="DocumentException">It is not 32 bytes.</exception>
    public static SaveKey FromBytes(ReadOnlySpan<byte> raw)
    {
        if (raw.Length != E2e.KeySize)
        {
            throw new DocumentException("key", "a save key is 32 bytes");
        }

        var copy = raw.ToArray();
        return new SaveKey(copy, E2e.Hkdf(copy, E2e.InfoWrap, E2e.KeySize), Convert.ToHexStringLower(E2e.Hkdf(copy, E2e.InfoId, 8)));
    }

    /// <summary>A new key from <paramref name="entropy"/> (the system's by default).</summary>
    public static SaveKey Generate(Action<Span<byte>>? entropy = null)
    {
        var raw = new byte[E2e.KeySize];
        (entropy ?? RandomNumberGenerator.Fill)(raw);
        return FromBytes(raw);
    }

    private static byte[] Check(ReadOnlySpan<byte> raw) =>
        SHA256.HashData([.. "lantern-save-key"u8, .. raw])[..3];

    /// <summary>The recovery phrase: 56 symbols of the code alphabet in groups of four (key and 3 check bytes).</summary>
    public string Phrase
    {
        get
        {
            byte[] data = [.. _raw, .. Check(_raw)];
            var text = new StringBuilder();
            for (var symbol = 0; symbol < E2e.Symbols; symbol++)
            {
                var value = 0;
                for (var bit = 0; bit < 5; bit++)
                {
                    var at = (symbol * 5) + bit;
                    value = (value << 1) | ((data[at / 8] >> (7 - (at % 8))) & 1);
                }

                if (symbol > 0 && symbol % 4 == 0)
                {
                    text.Append('-');
                }

                text.Append(Vocabulary.CodeAlphabet[value]);
            }

            return text.ToString();
        }
    }

    /// <summary>The text of the key's QR code.</summary>
    public string Qr => E2e.QrPrefix + Phrase.Replace("-", string.Empty, StringComparison.Ordinal);

    /// <summary>
    /// A key from its recovery phrase (spaces, dashes and case do not matter).
    /// </summary>
    /// <exception cref="DocumentException">The phrase is not 56 symbols of the alphabet, or its check does not match.</exception>
    public static SaveKey FromPhrase(string phrase)
    {
        ArgumentNullException.ThrowIfNull(phrase);
        var bad = new DocumentException("phrase", Text.Format($"a recovery phrase is {E2e.Symbols} symbols of {Vocabulary.CodeAlphabet}"));
        var symbols = phrase.Where(c => c is not (' ' or '-' or '\t' or '\r' or '\n')).Select(char.ToUpperInvariant).ToList();
        if (symbols.Count != E2e.Symbols)
        {
            throw bad;
        }

        var data = new byte[E2e.KeySize + 3];
        for (var symbol = 0; symbol < symbols.Count; symbol++)
        {
            var value = Vocabulary.CodeAlphabet.IndexOf(symbols[symbol], StringComparison.Ordinal);
            if (value < 0)
            {
                throw bad;
            }

            for (var bit = 0; bit < 5; bit++)
            {
                var at = (symbol * 5) + bit;
                if (((value >> (4 - bit)) & 1) == 1)
                {
                    data[at / 8] |= (byte)(1 << (7 - (at % 8)));
                }
            }
        }

        var raw = data.AsSpan(0, E2e.KeySize);
        if (!CryptographicOperations.FixedTimeEquals(data.AsSpan(E2e.KeySize), Check(raw)))
        {
            throw new DocumentException("phrase", "the phrase's check does not match: a symbol is mistyped");
        }

        return FromBytes(raw);
    }

    /// <summary>A key from its QR code's text (<c>LANTERN-SAVE-KEY-1:</c> and the phrase).</summary>
    /// <exception cref="DocumentException">It is not a save key's QR code.</exception>
    public static SaveKey FromQr(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (!text.StartsWith(E2e.QrPrefix, StringComparison.Ordinal))
        {
            throw new DocumentException("qr", "a save key's QR code begins with " + E2e.QrPrefix);
        }

        return FromPhrase(text[E2e.QrPrefix.Length..]);
    }

    /// <summary>The key's id: never the key.</summary>
    public override string ToString() => "SaveKey(id=" + KeyId + ")";

    internal byte[] WrapKey => _wrapping;
}

/// <summary>
/// End-to-end encrypted backups, scheme <c>lantern-save-e2e-1</c> (SPEC.md § 9.4): a header of 88 bytes
/// (<c>LTNE2E01</c>, the key id, a wrap nonce, the file key wrapped by the save key), then the archive in chunks of
/// 64 KiB, each sealed with XChaCha20-Poly1305 under the file key, the header as associated data, and a nonce of
/// the chunk's index and a last-chunk flag.
/// </summary>
public static class E2e
{
    /// <summary>The header's first 8 bytes.</summary>
    public static ReadOnlySpan<byte> Magic => "LTNE2E01"u8;

    /// <summary>The size of the header.</summary>
    public const int HeaderSize = 88;

    /// <summary>The size of a chunk of clear text.</summary>
    public const int ChunkSize = 65536;

    /// <summary>The size of an authentication tag.</summary>
    public const int TagSize = 16;

    /// <summary>The size of a key.</summary>
    public const int KeySize = 32;

    /// <summary>The size of an XChaCha20 nonce.</summary>
    public const int NonceSize = 24;

    /// <summary>What a key's QR code begins with.</summary>
    public const string QrPrefix = "LANTERN-SAVE-KEY-1:";

    /// <summary>The symbols of a recovery phrase.</summary>
    public const int Symbols = 56;

    internal static ReadOnlySpan<byte> InfoId => "lantern-save-e2e-1 key id"u8;

    internal static ReadOnlySpan<byte> InfoWrap => "lantern-save-e2e-1 wrap"u8;

    /// <summary>HKDF-SHA-256 (RFC 5869), <paramref name="length"/> bytes.</summary>
    public static byte[] Hkdf(ReadOnlySpan<byte> ikm, ReadOnlySpan<byte> info, int length, ReadOnlySpan<byte> salt = default)
    {
        var output = new byte[length];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, output, salt, info);
        return output;
    }

    private static XChaCha20Poly1305 Cipher(bool encrypt, byte[] key, byte[] nonce, byte[] aad)
    {
        if (key.Length != KeySize)
        {
            throw new DocumentException("key", "XChaCha20-Poly1305 takes a 32-byte key");
        }

        if (nonce.Length != NonceSize)
        {
            throw new DocumentException("nonce", "XChaCha20-Poly1305 takes a 24-byte nonce");
        }

        var cipher = new XChaCha20Poly1305();
        cipher.Init(encrypt, new AeadParameters(new KeyParameter(key), TagSize * 8, nonce, aad));
        return cipher;
    }

    /// <summary>Seals <paramref name="plaintext"/>: the cipher text and its 16-byte tag.</summary>
    public static byte[] Seal(byte[] key, byte[] nonce, byte[] plaintext, byte[] aad)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        ArgumentNullException.ThrowIfNull(aad);
        var cipher = Cipher(true, key, nonce, aad);
        var output = new byte[cipher.GetOutputSize(plaintext.Length)];
        var done = cipher.ProcessBytes(plaintext, 0, plaintext.Length, output, 0);
        cipher.DoFinal(output, done);
        return output;
    }

    /// <summary>Opens what <see cref="Seal"/> made, or gives <c>null</c> when it was changed or is not of this key.</summary>
    public static byte[]? Open(byte[] key, byte[] nonce, byte[] sealedBytes, byte[] aad)
    {
        ArgumentNullException.ThrowIfNull(sealedBytes);
        ArgumentNullException.ThrowIfNull(aad);
        var cipher = Cipher(false, key, nonce, aad);
        if (sealedBytes.Length < TagSize)
        {
            return null;
        }

        try
        {
            var output = new byte[cipher.GetOutputSize(sealedBytes.Length)];
            var done = cipher.ProcessBytes(sealedBytes, 0, sealedBytes.Length, output, 0);
            return output[..(done + cipher.DoFinal(output, done))];
        }
        catch (InvalidCipherTextException)
        {
            return null;
        }
    }

    /// <summary>The size of the backup of an archive of <paramref name="size"/> bytes.</summary>
    public static long EncryptedSize(long size)
    {
        var chunks = size == 0 ? 1 : (size + ChunkSize - 1) / ChunkSize;
        return HeaderSize + size + (TagSize * chunks);
    }

    /// <summary>The nonce of a chunk: its index (big endian) in the 24 bytes, and the last byte 1 for the last chunk.</summary>
    public static byte[] ChunkNonce(long index, bool last)
    {
        var nonce = new byte[NonceSize];
        for (var i = 0; i < 8; i++)
        {
            nonce[22 - i] = (byte)(index >> (8 * i));
        }

        nonce[NonceSize - 1] = last ? (byte)1 : (byte)0;
        return nonce;
    }

    /// <summary>A header for <paramref name="key"/> with the given file key and wrap nonce.</summary>
    public static byte[] MakeHeader(SaveKey key, byte[] fileKey, byte[] wrapNonce)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (fileKey.Length != KeySize || wrapNonce.Length != NonceSize)
        {
            throw new DocumentException("header", "a file key is 32 bytes, a wrap nonce 24");
        }

        byte[] start = [.. Magic, .. Convert.FromHexString(key.KeyId)];
        return [.. start, .. wrapNonce, .. Seal(key.WrapKey, wrapNonce, fileKey, start)];
    }

    /// <summary>A header for <paramref name="key"/> with a new file key and wrap nonce from <paramref name="entropy"/>.</summary>
    public static byte[] NewHeader(SaveKey key, Action<Span<byte>> entropy)
    {
        ArgumentNullException.ThrowIfNull(entropy);
        var fileKey = new byte[KeySize];
        var wrapNonce = new byte[NonceSize];
        entropy(fileKey);
        entropy(wrapNonce);
        return MakeHeader(key, fileKey, wrapNonce);
    }

    /// <summary>The key id a backup's header names.</summary>
    /// <exception cref="RefusedBackupException">It does not begin with the header of the scheme.</exception>
    public static string KeyIdOf(ReadOnlySpan<byte> header)
    {
        if (header.Length >= 16 && header[..8].SequenceEqual(Magic))
        {
            return Convert.ToHexStringLower(header[8..16]);
        }

        throw new RefusedBackupException("not a lantern-save-e2e-1 backup: no LTNE2E01 header");
    }

    /// <summary>Opens a header's wrapped file key.</summary>
    /// <exception cref="RefusedBackupException">The header is cut, of another key, or changed.</exception>
    public static byte[] OpenHeader(SaveKey key, byte[] header)
    {
        ArgumentNullException.ThrowIfNull(key);
        var found = KeyIdOf(header);
        if (header.Length < HeaderSize)
        {
            throw new RefusedBackupException("the header is cut");
        }

        if (found != key.KeyId)
        {
            throw new RefusedBackupException(Text.Format($"a backup of the key {found}, not of {key.KeyId}"));
        }

        return Open(key.WrapKey, header[16..40], header[40..HeaderSize], header[..16])
            ?? throw new RefusedBackupException("the file key does not open: another key, or a header changed");
    }

    /// <summary>
    /// Reads <paramref name="source"/> until <paramref name="buffer"/> is full or the source ends; how many bytes.
    /// </summary>
    private static int Fill(Stream source, byte[] buffer)
    {
        var have = 0;
        while (have < buffer.Length)
        {
            var read = source.Read(buffer, have, buffer.Length - have);
            if (read == 0)
            {
                break;
            }

            have += read;
        }

        return have;
    }

    /// <summary>
    /// Encrypts what <paramref name="archive"/> yields under the file key of <paramref name="header"/>, one chunk at
    /// a time: the archive and the backup are never both held whole. Returns the bytes written.
    /// </summary>
    /// <exception cref="RefusedBackupException">The header is not <paramref name="key"/>'s.</exception>
    public static long EncryptStream(SaveKey key, Stream archive, Stream output, byte[] header)
    {
        ArgumentNullException.ThrowIfNull(archive);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(header);
        if (header.Length < HeaderSize)
        {
            throw new RefusedBackupException("the header is cut");
        }

        var head = header[..HeaderSize];
        var fileKey = OpenHeader(key, head);
        output.Write(head);
        var written = (long)HeaderSize;
        var current = new byte[ChunkSize];
        var next = new byte[ChunkSize];
        var have = Fill(archive, current);
        long index = 0;
        while (true)
        {
            // A full chunk is last only when nothing follows it: look one ahead.
            var ahead = have == ChunkSize ? Fill(archive, next) : 0;
            var sealedChunk = Seal(fileKey, ChunkNonce(index, ahead == 0), current[..have], head);
            output.Write(sealedChunk);
            written += sealedChunk.Length;
            if (ahead == 0)
            {
                return written;
            }

            (current, next) = (next, current);
            have = ahead;
            index++;
        }
    }

    /// <summary>
    /// A backup sealed on demand from a seekable archive: its size, its SHA-256 and any range of its bytes, one chunk
    /// sealed at a time. The same header always gives the same bytes (the nonces come from the chunk index), so a
    /// resumed upload sends what the first try would have. The archive must stay the same, byte for byte, from the
    /// first read (the digest's pass) to the end of the upload (L-9.4-10): the source keeps each chunk's tag the first
    /// time it seals it and refuses one that seals to another (L-9.4-11).
    /// </summary>
    public sealed class SealedSource
    {
        private readonly byte[] _fileKey;
        private readonly byte[] _head;
        private readonly Stream _archive;
        private readonly long _plain;
        private readonly long _start;
        private readonly Dictionary<long, byte[]> _tags = [];

        /// <summary>The source of <paramref name="archive"/> sealed under <paramref name="header"/>.</summary>
        /// <exception cref="RefusedBackupException">The header is not <paramref name="key"/>'s.</exception>
        public SealedSource(SaveKey key, byte[] header, Stream archive)
        {
            ArgumentNullException.ThrowIfNull(header);
            ArgumentNullException.ThrowIfNull(archive);
            if (!archive.CanSeek)
            {
                throw new ArgumentException("the archive must be seekable", nameof(archive));
            }

            if (header.Length < HeaderSize)
            {
                throw new RefusedBackupException("the header is cut");
            }

            _head = header[..HeaderSize];
            _fileKey = OpenHeader(key, _head);
            _archive = archive;
            _plain = archive.Length - archive.Position;
            _start = archive.Position;
        }

        /// <summary>The backup's size.</summary>
        public long Size => EncryptedSize(_plain);

        /// <summary>The backup's SHA-256, hex, in one pass.</summary>
        public string Sha256Hex()
        {
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            long offset = 0;
            while (true)
            {
                var part = ReadAt(offset, ChunkSize + TagSize);
                if (part.Length == 0)
                {
                    return Convert.ToHexStringLower(hash.GetHashAndReset());
                }

                hash.AppendData(part);
                offset += part.Length;
            }
        }

        /// <summary>Up to <paramref name="max"/> bytes of the backup from <paramref name="offset"/>; empty at its end.</summary>
        /// <exception cref="RefusedBackupException">The archive changed since a chunk was first sealed: stop the upload and
        /// start another backup, with a new file key.</exception>
        public byte[] ReadAt(long offset, int max)
        {
            var total = Size;
            using var output = new MemoryStream(Math.Min(max, ChunkSize + TagSize + HeaderSize));
            var at = offset;
            if (at < HeaderSize && max > 0)
            {
                var take = (int)Math.Min(HeaderSize - at, max);
                output.Write(_head, (int)at, take);
                at += take;
            }

            const long span = ChunkSize + TagSize;
            var chunks = _plain == 0 ? 1 : (_plain + ChunkSize - 1) / ChunkSize;
            while (output.Length < max && at < total)
            {
                var index = (at - HeaderSize) / span;
                var skip = (int)((at - HeaderSize) % span);
                _archive.Position = _start + (index * ChunkSize);
                var piece = new byte[ChunkSize];
                var have = Fill(_archive, piece);
                var sealedChunk = Seal(_fileKey, ChunkNonce(index, index + 1 == chunks), piece[..have], _head);
                CheckTag(index, sealedChunk);
                var take = (int)Math.Min(sealedChunk.Length - skip, max - output.Length);
                output.Write(sealedChunk, skip, take);
                at += take;
            }

            return output.ToArray();
        }

        // A chunk's nonce is its index alone: a chunk sealed again from other bytes would put two plaintexts under
        // one key and one nonce. Its tag, 16 bytes a chunk, tells it.
        private void CheckTag(long index, byte[] sealedChunk)
        {
            var tag = sealedChunk[^TagSize..];
            if (!_tags.TryAdd(index, tag) && !tag.AsSpan().SequenceEqual(_tags[index]))
            {
                throw new RefusedBackupException($"the archive changed since chunk {index} was first sealed");
            }
        }
    }

    /// <summary>Encrypts <paramref name="archive"/> under the file key of <paramref name="header"/>.</summary>
    public static byte[] Encrypt(SaveKey key, byte[] archive, byte[] header)
    {
        ArgumentNullException.ThrowIfNull(archive);
        using var input = new MemoryStream(archive, writable: false);
        using var output = new MemoryStream(checked((int)EncryptedSize(archive.Length)));
        EncryptStream(key, input, output, header);
        return output.ToArray();
    }

    /// <summary>
    /// Decrypts the backup <paramref name="backup"/> yields into <paramref name="output"/>, one chunk at a time.
    /// Returns the bytes written. A chunk is written once it opens: when this throws, what was already written is not
    /// an archive. Restore nothing of it (L-9.4-1): write to a temporary file and keep it only on success.
    /// </summary>
    /// <exception cref="RefusedBackupException">Another key, a chunk changed, moved or cut, or no last chunk.</exception>
    public static long DecryptStream(SaveKey key, Stream backup, Stream output)
    {
        ArgumentNullException.ThrowIfNull(backup);
        ArgumentNullException.ThrowIfNull(output);
        var head = new byte[HeaderSize];
        var got = Fill(backup, head);
        if (got < HeaderSize)
        {
            _ = KeyIdOf(head.AsSpan(0, got));
            throw new RefusedBackupException("the header is cut");
        }

        var fileKey = OpenHeader(key, head);
        const int size = ChunkSize + TagSize;
        var current = new byte[size];
        var next = new byte[size];
        var have = Fill(backup, current);
        long index = 0;
        long written = 0;
        while (true)
        {
            var ahead = have == size ? Fill(backup, next) : 0;
            var last = ahead == 0;
            var chunk = current[..have];
            if (chunk.Length < TagSize)
            {
                throw new RefusedBackupException(Text.Format($"chunk {index} is cut, or missing: no last chunk"));
            }

            var opened = Open(fileKey, ChunkNonce(index, last), chunk, head);
            if (opened is null)
            {
                var other = Open(fileKey, ChunkNonce(index, !last), chunk, head) is not null;
                throw new RefusedBackupException(other
                    ? (last
                        ? Text.Format($"chunk {index} ends the backup but is not marked last: chunks were dropped")
                        : Text.Format($"chunk {index} is marked last, but more follows"))
                    : Text.Format($"chunk {index} does not open: changed, moved, or of another backup"));
            }

            output.Write(opened);
            written += opened.Length;
            if (last)
            {
                return written;
            }

            (current, next) = (next, current);
            have = ahead;
            index++;
        }
    }

    /// <summary>Decrypts a backup: every chunk must open, and the last must be marked last.</summary>
    /// <exception cref="RefusedBackupException">Another key, a chunk changed, moved or cut, or no last chunk.</exception>
    public static byte[] Decrypt(SaveKey key, byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        using var input = new MemoryStream(data, writable: false);
        using var output = new MemoryStream(data.Length);
        DecryptStream(key, input, output);
        return output.ToArray();
    }

    /// <summary>The <c>Lantern-Save-Encryption</c> header's value for a key id.</summary>
    public static string EncryptionHeader(string keyId) => Documents.E2eScheme + "; key_id=" + keyId;
}
