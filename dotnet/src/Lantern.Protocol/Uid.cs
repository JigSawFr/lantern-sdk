// SPDX-License-Identifier: MIT

using System.Buffers.Binary;
using System.Globalization;

namespace Lantern;

/// <summary>
/// A server's <c>uid</c> (SPEC.md § 4.1): a UUID that never changes for the server. The library does no
/// input and output, so the random bytes (and the clock for a version 7) are the caller's.
/// </summary>
public static class Uid
{
    /// <summary>Whether <paramref name="text"/> is a UUID in its canonical form (RFC 9562), either case.</summary>
    public static bool IsUuid(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (text.Length != 36)
        {
            return false;
        }

        for (var i = 0; i < 36; i++)
        {
            var c = text[i];
            if (i is 8 or 13 or 18 or 23)
            {
                if (c != '-')
                {
                    return false;
                }
            }
            else if (!(c is >= '0' and <= '9' or >= 'a' and <= 'f' or >= 'A' and <= 'F'))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>A version 4 UUID from 16 random bytes.</summary>
    public static string V4(ReadOnlySpan<byte> random)
    {
        if (random.Length != 16)
        {
            throw new ArgumentException("needs 16 bytes", nameof(random));
        }

        Span<byte> raw = stackalloc byte[16];
        random.CopyTo(raw);
        raw[6] = (byte)((raw[6] & 0x0f) | 0x40);
        raw[8] = (byte)((raw[8] & 0x3f) | 0x80);
        return Format(raw);
    }

    /// <summary>A version 7 UUID from the time in milliseconds since the Unix epoch (48 bits) and 10 random bytes.</summary>
    public static string V7(long unixMs, ReadOnlySpan<byte> random)
    {
        if (random.Length != 10)
        {
            throw new ArgumentException("needs 10 bytes", nameof(random));
        }

        if (unixMs is < 0 or >= 1L << 48)
        {
            throw new ArgumentOutOfRangeException(nameof(unixMs), unixMs, "needs 48 bits");
        }

        Span<byte> raw = stackalloc byte[16];
        Span<byte> time = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(time, unixMs);
        time[2..].CopyTo(raw);
        random.CopyTo(raw[6..]);
        raw[6] = (byte)((raw[6] & 0x0f) | 0x70);
        raw[8] = (byte)((raw[8] & 0x3f) | 0x80);
        return Format(raw);
    }

    private static string Format(ReadOnlySpan<byte> raw)
    {
        var hex = Convert.ToHexStringLower(raw);
        return string.Create(CultureInfo.InvariantCulture, $"{hex[..8]}-{hex[8..12]}-{hex[12..16]}-{hex[16..20]}-{hex[20..]}");
    }
}
