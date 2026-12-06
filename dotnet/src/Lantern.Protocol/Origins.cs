// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Text;

namespace Lantern;

/// <summary>A scheme, a host and a port: what "the server's own address" means (credentials go nowhere else).</summary>
/// <param name="Scheme"><c>http</c> or <c>https</c>.</param>
/// <param name="Host">The host, lower case; an IPv6 address in brackets.</param>
/// <param name="Port">The port, the scheme's default when the address gave none.</param>
public readonly record struct Origin(string Scheme, string Host, int Port)
{
    /// <inheritdoc />
    public override string ToString() => Text.Format($"{Scheme}://{Host}:{Port}");
}

/// <summary>Addresses, as the protocol reads them (SPEC.md § 2): origins, loopback, escaping and tokens.</summary>
public static class Origins
{
    /// <summary>The <c>Lantern-Platform</c> header.</summary>
    public const string PlatformHeader = "Lantern-Platform";

    /// <summary>The JSON media type.</summary>
    public const string JsonType = "application/json";

    /// <summary>The media type of an error (RFC 9457).</summary>
    public const string ProblemJson = "application/problem+json";

    /// <summary>The origin of an absolute http(s) address.</summary>
    /// <exception cref="DocumentException">It is not one, or it carries credentials.</exception>
    public static Origin OriginOf(string url)
    {
        ArgumentNullException.ThrowIfNull(url);
        if (!Uri.TryCreate(url, UriKind.Absolute, out var parsed))
        {
            throw Bad(url);
        }

        var scheme = parsed.Scheme.ToLowerInvariant();
        if ((scheme != "http" && scheme != "https") || parsed.HostNameType == UriHostNameType.Unknown
            || parsed.Host.Length == 0 || parsed.UserInfo.Length > 0)
        {
            throw Bad(url);
        }

        var host = parsed.HostNameType == UriHostNameType.IPv6
            ? "[" + parsed.Host.Trim('[', ']').ToLowerInvariant() + "]"
            : parsed.Host.ToLowerInvariant();
        return new Origin(scheme, host, parsed.Port > 0 ? parsed.Port : scheme == "https" ? 443 : 80);
    }

    private static DocumentException Bad(string url) => new("url", Text.Clip(url, 100) + " is not an absolute http(s) URL");

    /// <summary>Whether <paramref name="url"/> is on <paramref name="server"/>'s origin.</summary>
    public static bool OnOrigin(string url, Origin server)
    {
        try
        {
            return OriginOf(url) == server;
        }
        catch (DocumentException)
        {
            return false;
        }
    }

    /// <summary>Whether <paramref name="host"/> is <c>localhost</c> or a loopback address (<c>127.0.0.0/8</c>, <c>::1</c>).</summary>
    public static bool IsLoopback(string host)
    {
        ArgumentNullException.ThrowIfNull(host);
        var h = host.ToLowerInvariant();
        if (h.StartsWith('[') && h.EndsWith(']'))
        {
            h = h[1..^1];
        }

        if (h == "localhost")
        {
            return true;
        }

        return h.Contains(':') ? Ipv6Loopback(h) : Ipv4Loopback(h);
    }

    private static bool Ipv4Loopback(string h)
    {
        var parts = h.Split('.');
        if (parts.Length != 4)
        {
            return false;
        }

        var first = -1;
        foreach (var part in parts)
        {
            if (part.Length is 0 or > 3 || !part.All(char.IsAsciiDigit)
                || !int.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out var n) || n > 255)
            {
                return false;
            }

            if (first < 0)
            {
                first = n;
            }
        }

        return first == 127;
    }

    private static bool Ipv6Loopback(string h)
    {
        if (h is "::1" or "0:0:0:0:0:0:0:1")
        {
            return true;
        }

        const string mapped = "::ffff:";
        return h.StartsWith(mapped, StringComparison.Ordinal) && Ipv4Loopback(h[mapped.Length..]);
    }

    /// <summary>Whether the client may talk to <paramref name="url"/>: HTTPS, or plain HTTP to a loopback address.</summary>
    public static bool PlainHttpAllowed(string url)
    {
        var o = OriginOf(url);
        return o.Scheme == "https" || IsLoopback(o.Host);
    }

    /// <summary>The media type of a <c>Content-Type</c>, lower case, without its parameters.</summary>
    public static string MediaType(string? contentType) =>
        (contentType ?? string.Empty).Split(';')[0].Trim().ToLowerInvariant();

    /// <summary>Percent-encodes <paramref name="value"/> (UTF-8) leaving only the unreserved characters of RFC 3986.</summary>
    public static string Quote(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var sb = new StringBuilder();
        foreach (var b in Encoding.UTF8.GetBytes(value))
        {
            if (b is (>= 0x30 and <= 0x39) or (>= 0x41 and <= 0x5a) or (>= 0x61 and <= 0x7a) or 0x2d or 0x5f or 0x2e or 0x7e)
            {
                sb.Append((char)b);
            }
            else
            {
                sb.Append('%').Append(b.ToString("X2", CultureInfo.InvariantCulture));
            }
        }

        return sb.ToString();
    }

    /// <summary>Whether <paramref name="token"/> is opaque text a client may send: no space or control, 4096 bytes at most.</summary>
    public static bool TokenOk(string token)
    {
        ArgumentNullException.ThrowIfNull(token);
        if (token.Length == 0 || Encoding.UTF8.GetByteCount(token) > 4096)
        {
            return false;
        }

        foreach (var c in token)
        {
            if (c <= 0x20 || (c >= 0x7f && c < 0xa0) || c is '\u2028' or '\u2029')
            {
                return false;
            }
        }

        return true;
    }
}
