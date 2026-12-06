// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using System.Text;

namespace Lantern;

/// <summary>
/// The fingerprint of a server's key (SPEC.md § 5.3): the SHA-256 of the DER <c>SubjectPublicKeyInfo</c> of its
/// certificate, whole (to pin) and short (for people to compare). Test vectors: <c>vectors/spki.json</c>.
/// </summary>
public static class Spki
{
    private static CertificateException Bad(string message) => new(message);

    private static (int Tag, int Start, int End) Element(ReadOnlySpan<byte> data, int at)
    {
        if (at + 1 >= data.Length)
        {
            throw Bad("a truncated certificate");
        }

        var tag = data[at];
        var first = data[at + 1];
        var position = at + 2;
        long length = first;
        if ((first & 0x80) != 0)
        {
            var count = first & 0x7f;
            if (count is 0 or > 4)
            {
                throw Bad("a length this reader does not take");
            }

            length = 0;
            for (var i = 0; i < count; i++)
            {
                if (position + i >= data.Length)
                {
                    throw Bad("a truncated certificate");
                }

                length = (length * 256) + data[position + i];
            }

            position += count;
        }

        var end = position + length;
        if (end > data.Length)
        {
            throw Bad("a truncated certificate");
        }

        return (tag, position, (int)end);
    }

    /// <summary>The DER <c>SubjectPublicKeyInfo</c> of a DER certificate, read without parsing the rest of it.</summary>
    /// <exception cref="CertificateException">It is not a certificate.</exception>
    public static byte[] SpkiDer(ReadOnlySpan<byte> certificate)
    {
        var (tag, start, _) = Element(certificate, 0);
        if (tag != 0x30)
        {
            throw Bad("not a certificate");
        }

        var (tbsTag, tbsStart, tbsEnd) = Element(certificate, start);
        if (tbsTag != 0x30)
        {
            throw Bad("not a certificate");
        }

        var fields = new List<(int Tag, int From, int To)>();
        var position = tbsStart;
        while (position < tbsEnd && fields.Count < 7)
        {
            var (t, _, end) = Element(certificate, position);
            fields.Add((t, position, end));
            position = end;
        }

        // [0] version, when present; then serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo.
        var skip = fields.Count > 0 && fields[0].Tag == 0xa0 ? 1 : 0;
        if (fields.Count <= skip + 5)
        {
            throw Bad("no SubjectPublicKeyInfo");
        }

        var (ft, from, to) = fields[skip + 5];
        if (ft != 0x30)
        {
            throw Bad("no SubjectPublicKeyInfo");
        }

        return certificate[from..to].ToArray();
    }

    /// <summary>The DER bytes of a PEM certificate.</summary>
    /// <exception cref="CertificateException">It is not a PEM certificate.</exception>
    public static byte[] PemToDer(string pem)
    {
        ArgumentNullException.ThrowIfNull(pem);
        const string begin = "-----BEGIN CERTIFICATE-----";
        const string end = "-----END CERTIFICATE-----";
        var b = pem.IndexOf(begin, StringComparison.Ordinal);
        if (b < 0)
        {
            throw Bad("not a PEM certificate");
        }

        var rest = pem[(b + begin.Length)..];
        var e = rest.IndexOf(end, StringComparison.Ordinal);
        if (e < 0)
        {
            throw Bad("not a PEM certificate");
        }

        var body = new StringBuilder();
        foreach (var c in rest[..e])
        {
            if (!char.IsWhiteSpace(c))
            {
                body.Append(c);
            }
        }

        var der = new byte[(body.Length / 4 * 3) + 3];
        return Convert.TryFromBase64String(body.ToString(), der, out var written)
            ? der[..written]
            : throw Bad("not a PEM certificate");
    }

    /// <summary>The fingerprint of a DER certificate's key: the SHA-256 of its SPKI, in lower-case hex.</summary>
    public static string Sha256(ReadOnlySpan<byte> certificate) =>
        Convert.ToHexStringLower(SHA256.HashData(SpkiDer(certificate)));

    /// <summary>The fingerprint of a PEM certificate's key.</summary>
    public static string Sha256Pem(string pem) => Sha256(PemToDer(pem));

    /// <summary>Whether <paramref name="text"/> is a whole fingerprint: 64 hex digits.</summary>
    public static bool IsSha256Hex(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        return text.Length == 64 && text.All(char.IsAsciiHexDigit);
    }

    /// <summary>
    /// The short form for people (<c>3F9A 1C07 B2E4 55D0</c>): the first 16 hex digits, upper case, in groups of four;
    /// <c>null</c> when <paramref name="fingerprint"/> is not a whole one.
    /// </summary>
    public static string? ShortFingerprint(string fingerprint)
    {
        ArgumentNullException.ThrowIfNull(fingerprint);
        if (!IsSha256Hex(fingerprint))
        {
            return null;
        }

        var head = fingerprint[..16].ToUpperInvariant();
        return string.Join(' ', Enumerable.Range(0, 4).Select(i => head.Substring(i * 4, 4)));
    }

    /// <summary>Whether the key seen is the one pinned (hex, any case).</summary>
    public static bool CheckPin(string seen, string pinned) =>
        string.Equals(seen, pinned, StringComparison.OrdinalIgnoreCase);
}
