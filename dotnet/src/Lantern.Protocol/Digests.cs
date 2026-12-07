// SPDX-License-Identifier: MIT

using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace Lantern;

/// <summary>SHA-256 and the digest fields built on it (RFC 9530).</summary>
public static partial class Digests
{
    /// <summary>The SHA-256 of <paramref name="data"/>, lower-case hex.</summary>
    public static string Sha256Hex(ReadOnlySpan<byte> data) =>
        Convert.ToHexStringLower(SHA256.HashData(data));

    /// <summary>Reads <paramref name="stream"/> to its end and gives its SHA-256 and its size.</summary>
    public static async Task<Sha256> Sha256StreamAsync(Stream stream, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        var sha = new Sha256();
        var buffer = new byte[81920];
        int read;
        while ((read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
        {
            sha.Write(buffer.AsSpan(0, read));
        }

        return sha;
    }

    /// <summary>
    /// The value of a <c>Repr-Digest</c> or <c>Content-Digest</c> field for a SHA-256 (64 hex digits):
    /// <c>sha-256=:&lt;base64&gt;:</c>.
    /// </summary>
    /// <exception cref="ArgumentException">Not 64 hex digits.</exception>
    public static string FormatDigest(string sha256Hex)
    {
        ArgumentNullException.ThrowIfNull(sha256Hex);
        if (!HexSha().IsMatch(sha256Hex))
        {
            throw new ArgumentException(
                Text.Format($"{Text.Truncate(sha256Hex, 70)} is not a SHA-256 in hex"), nameof(sha256Hex));
        }

        return "sha-256=:" + Convert.ToBase64String(Convert.FromHexString(sha256Hex)) + ":";
    }

    /// <summary>
    /// Reads a <c>Repr-Digest</c> or <c>Content-Digest</c> value (an RFC 8941 dictionary of byte
    /// sequences): each algorithm and its digest. Members that are not a byte sequence, or not base64, are
    /// left out; parameters are ignored.
    /// </summary>
    public static IReadOnlyDictionary<string, byte[]> ParseDigest(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var result = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        foreach (var member in value.Split(','))
        {
            var trimmed = member.Trim();
            var eq = trimmed.IndexOf('=', StringComparison.Ordinal);
            if (eq < 0)
            {
                continue;
            }

            var key = trimmed[..eq].Trim();
            var item = trimmed[(eq + 1)..];
            var semi = item.IndexOf(';', StringComparison.Ordinal);
            if (semi >= 0)
            {
                item = item[..semi];
            }

            item = item.Trim();
            if (!DigestKey().IsMatch(key) || item.Length < 2 || item[0] != ':' || item[^1] != ':')
            {
                continue;
            }

            var base64 = item[1..^1];
            var buffer = new byte[Base64.GetMaxDecodedFromUtf8Length(base64.Length)];
            if (Convert.TryFromBase64String(base64, buffer, out var written) && IsCanonicalBase64(base64))
            {
                result[key] = buffer[..written];
            }
        }

        return result;
    }

    /// <summary>The SHA-256 a digest field gives, lower-case hex; empty without one (or a malformed one).</summary>
    public static string DigestSha256(string value)
    {
        ParseDigest(value).TryGetValue("sha-256", out var raw);
        return raw is { Length: 32 } ? Convert.ToHexStringLower(raw) : string.Empty;
    }

    // Strict base64 as Go's StdEncoding.Strict: padding present and no stray bits.
    private static bool IsCanonicalBase64(string text) =>
        text.Length % 4 == 0 && Convert.ToBase64String(Convert.FromBase64String(text)) == text;

    [GeneratedRegex("^[0-9a-fA-F]{64}\\z", RegexOptions.CultureInvariant)]
    private static partial Regex HexSha();

    [GeneratedRegex("^[a-z*][a-z0-9_\\-.*]*\\z", RegexOptions.CultureInvariant)]
    private static partial Regex DigestKey();
}

/// <summary>A SHA-256 fed as bytes arrive, which counts them too.</summary>
public sealed class Sha256 : IDisposable
{
    private readonly IncrementalHash _hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

    /// <summary>Starts a SHA-256 over <paramref name="data"/>.</summary>
    public Sha256(params ReadOnlyMemory<byte>[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        foreach (var d in data)
        {
            Write(d.Span);
        }
    }

    /// <summary>The number of bytes written.</summary>
    public long Size { get; private set; }

    /// <summary>Adds bytes.</summary>
    public void Write(ReadOnlySpan<byte> data)
    {
        Size += data.Length;
        _hash.AppendData(data);
    }

    /// <summary>The digest of what was written so far, 32 bytes; more can be written after it.</summary>
    public byte[] Sum() => _hash.GetCurrentHash();

    /// <summary>The digest of what was written, lower-case hex.</summary>
    public string Hex() => Convert.ToHexStringLower(Sum());

    /// <inheritdoc/>
    public void Dispose() => _hash.Dispose();

    /// <inheritdoc/>
    public override string ToString() =>
        string.Create(CultureInfo.InvariantCulture, $"Sha256({Size} bytes)");
}
