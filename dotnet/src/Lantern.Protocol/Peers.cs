// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Lantern;

/// <summary>What a grant says (SPEC.md § 19.3).</summary>
/// <param name="Exp">When it ends, in Unix seconds.</param>
/// <param name="Purpose">Always <see cref="PeerRules.GrantPurpose"/>.</param>
/// <param name="Sha256">The file it names, SHA-256 in hex.</param>
/// <param name="Size">The file's size.</param>
/// <param name="Uid">The <c>uid</c> of the server that gave it.</param>
public sealed record GrantPayload(long Exp, string Purpose, string Sha256, long Size, string Uid);

/// <summary>
/// A peer found on the network (SPEC.md § 19.5): where it serves, and whose grants it takes.
/// </summary>
/// <param name="Address">Its address, as text (an IPv4 or an IPv6 address, without brackets).</param>
/// <param name="Port">Its port.</param>
/// <param name="Base">Its <c>base</c> path.</param>
/// <param name="Tls">Whether it speaks HTTPS (with a certificate of its own that nobody pins, § 19.4).</param>
/// <param name="Uid">Its own <c>uid</c> (empty when only DNS-SD told of it).</param>
/// <param name="Name">Its <c>name</c>, bounded and on one line.</param>
/// <param name="Slots">The downloads it serves at once, 1 to 8.</param>
/// <param name="Servers">The <c>uid</c>s of the servers whose grants it takes.</param>
/// <param name="Url"><c>&lt;scheme&gt;://&lt;address&gt;:&lt;port&gt;&lt;base&gt;</c>: where its route is.</param>
public sealed record Peer(string Address, int Port, string Base, bool Tls, string Uid, string Name, int Slots, IReadOnlyList<string> Servers, string Url);

/// <summary>
/// Mirrors, grants and peers (SPEC.md § 19): what a client checks of a mirror's address, what a grant says and whether
/// it verifies, and the addresses a peer is reached at.
/// </summary>
/// <remarks>
/// A file comes from a mirror or a peer only by its hash: whatever they serve is checked by its size and SHA-256
/// before anything is kept (L-19.1-1), and they get no credential of the server (L-19.1-2).
/// </remarks>
public static class PeerRules
{
    /// <summary>A grant's <c>purpose</c> (SPEC.md § 19.3).</summary>
    public const string GrantPurpose = "lantern-grant-1";

    /// <summary>A grant's longest text (SPEC.md § 13).</summary>
    public const int GrantLimit = 1024;

    /// <summary>The longest life of a grant, in seconds (SPEC.md § 19.3).</summary>
    public const int GrantLifetimeLimit = 900;

    /// <summary>A file's mirrors, at most (SPEC.md § 19.2).</summary>
    public const int MirrorsLimit = 8;

    /// <summary>The header a peer reads a grant from (SPEC.md § 19.4).</summary>
    public const string GrantHeader = "Lantern-Grant";

    /// <summary>The DNS-SD service type of peers (SPEC.md § 19.5).</summary>
    public const string PeerService = "_lantern-peer._tcp.local.";

    private const int SignatureText = 86;
    private const int MirrorUrl = 4096;

    /// <summary>Whether <paramref name="text"/> is 64 lower-case hex digits.</summary>
    public static bool LowerHex(string text) => Vocabulary.IsLowerSha256(text);

    /// <summary>
    /// A grant's payload: the UTF-8 bytes of the object with these keys in this order and no space (SPEC.md § 19.3).
    /// </summary>
    /// <exception cref="DocumentException">A <paramref name="sha256"/> that is not 64 lower-case hex digits, or a <paramref name="size"/> or <paramref name="exp"/> that is not an integer from 0 to 2^53-1.</exception>
    public static byte[] MakeGrantPayload(string uid, string sha256, long size, long exp)
    {
        ArgumentNullException.ThrowIfNull(uid);
        ArgumentNullException.ThrowIfNull(sha256);
        if (!LowerHex(sha256))
        {
            throw new DocumentException("sha256", "64 lower-case hex digits");
        }

        if (size is < 0 or > Limits.MaxIJsonInteger || exp is < 0 or > Limits.MaxIJsonInteger)
        {
            throw new DocumentException("size and exp", "integers from 0 to 2^53-1");
        }

        var quoted = Encoding.UTF8.GetString(Canonical.Serialize(JsonValue.Create(uid)));
        return Encoding.UTF8.GetBytes(
            Text.Format($"{{\"exp\":{exp},\"purpose\":\"{GrantPurpose}\",\"sha256\":\"{sha256}\",\"size\":{size},\"uid\":{quoted}}}"));
    }

    /// <summary>A grant signed by a server's grant key: <c>&lt;payload&gt;.&lt;signature&gt;</c>, each in base64url without padding.</summary>
    /// <exception cref="DocumentException">As <see cref="MakeGrantPayload"/>.</exception>
    public static string SignGrant(SigningKey key, string uid, string sha256, long size, long exp)
    {
        ArgumentNullException.ThrowIfNull(key);
        var payload = MakeGrantPayload(uid, sha256, size, exp);
        return Signatures.ToBase64Url(payload) + "." + Signatures.ToBase64Url(key.Sign(payload));
    }

    /// <summary>The bytes of a base64 string with padding in its canonical form; <c>null</c> when it is not one.</summary>
    public static byte[]? FromBase64(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (text.Length % 4 != 0)
        {
            return null;
        }

        try
        {
            var bytes = Convert.FromBase64String(text);
            return Convert.ToBase64String(bytes) == text ? bytes : null;
        }
        catch (FormatException)
        {
            return null;
        }
    }

    /// <summary>The bytes of a base64url string without padding, in its canonical form; <c>null</c> when it is not one.</summary>
    public static byte[]? FromBase64Url(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (text.Length % 4 == 1 || !text.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
        {
            return null;
        }

        var standard = text.Replace('-', '+').Replace('_', '/');
        var bytes = FromBase64(standard.PadRight((standard.Length + 3) / 4 * 4, '='));
        return bytes is not null && Signatures.ToBase64Url(bytes) == text ? bytes : null;
    }

    /// <summary>
    /// A grant's payload as it reads, unverified; <c>null</c> when it is not of a grant's form. Only the canonical
    /// bytes are a grant: another spelling of the same object is not.
    /// </summary>
    public static GrantPayload? GrantContents(string grant)
    {
        ArgumentNullException.ThrowIfNull(grant);
        if (grant.Length > GrantLimit)
        {
            return null;
        }

        var dot = grant.IndexOf('.', StringComparison.Ordinal);
        if (dot < 0)
        {
            return null;
        }

        var body = grant[..dot];
        var signature = grant[(dot + 1)..];
        if (signature.Length != SignatureText)
        {
            return null;
        }

        var payload = FromBase64Url(body);
        if (payload is null || FromBase64Url(signature) is null)
        {
            return null;
        }

        JsonElement document;
        try
        {
            document = LanternJson.Load(payload, new LoadOptions { Limit = GrantLimit, Where = "grant" });
        }
        catch (LanternException)
        {
            return null;
        }

        if (document.ValueKind != JsonValueKind.Object
            || !Integer(document, "exp", out var exp) || !Integer(document, "size", out var size)
            || Text_(document, "purpose") is not { } purpose || Text_(document, "sha256") is not { } sha256
            || Text_(document, "uid") is not { } uid
            || purpose != GrantPurpose || !LowerHex(sha256))
        {
            return null;
        }

        byte[] again;
        try
        {
            again = MakeGrantPayload(uid, sha256, size, exp);
        }
        catch (LanternException)
        {
            return null;
        }

        return again.AsSpan().SequenceEqual(payload) ? new GrantPayload(exp, purpose, sha256, size, uid) : null;
    }

    private static bool Integer(JsonElement document, string name, out long value)
    {
        value = 0;
        return document.TryGetProperty(name, out var found) && found.ValueKind == JsonValueKind.Number && found.TryGetInt64(out value);
    }

    private static string? Text_(JsonElement document, string name) =>
        document.TryGetProperty(name, out var found) && found.ValueKind == JsonValueKind.String ? found.GetString() : null;

    /// <summary>
    /// The payload of a grant that verifies (SPEC.md § 19.4): signed by the grant key of the server whose <c>uid</c> it
    /// names, among <paramref name="keys"/> (<c>uid</c> → the handshake's <c>peers.key</c>, in base64), and not past at
    /// <paramref name="now"/> (Unix seconds); <c>null</c> otherwise. The signature is checked by the strict equation (L-8.4-4).
    /// </summary>
    public static GrantPayload? VerifyGrant(string grant, IReadOnlyDictionary<string, string> keys, long now)
    {
        ArgumentNullException.ThrowIfNull(keys);
        if (GrantContents(grant) is not { } contents)
        {
            return null;
        }

        var key = keys.TryGetValue(contents.Uid, out var text) ? FromBase64(text) : null;
        if (key is null || key.Length != 32 || contents.Exp < now)
        {
            return null;
        }

        var dot = grant.IndexOf('.', StringComparison.Ordinal);
        var body = FromBase64Url(grant[..dot]);
        var signature = FromBase64Url(grant[(dot + 1)..]);
        return body is null || signature is null ? null : Signatures.Ed25519Verify(key, body, signature) ? contents : null;
    }

    /// <summary>The 32 bytes of a handshake's <c>peers.key</c>; <c>null</c> when it is not one.</summary>
    public static byte[]? GrantKey(HandshakePeers peers)
    {
        ArgumentNullException.ThrowIfNull(peers);
        var key = FromBase64(peers.Key);
        return key is { Length: 32 } ? key : null;
    }

    /// <summary>
    /// The bytes of an IP address's text (4 or 16), or <c>null</c> when <paramref name="host"/> is not one. An IPv6
    /// address may be in brackets and carry a <c>%zone</c>.
    /// </summary>
    public static byte[]? IpBytes(string host)
    {
        ArgumentNullException.ThrowIfNull(host);
        var h = host;
        if (h.StartsWith('['))
        {
            h = h[1..];
        }

        if (h.EndsWith(']'))
        {
            h = h[..^1];
        }

        var zone = h.IndexOf('%', StringComparison.Ordinal);
        if (zone >= 0)
        {
            h = h[..zone];
        }

        if (h.Contains(':', StringComparison.Ordinal))
        {
            return IPAddress.TryParse(h, out var v6) && v6.AddressFamily == AddressFamily.InterNetworkV6 ? v6.GetAddressBytes() : null;
        }

        var parts = h.Split('.');
        if (parts.Length != 4)
        {
            return null;
        }

        var bytes = new byte[4];
        for (var i = 0; i < 4; i++)
        {
            var part = parts[i];
            if (part.Length is 0 or > 3 || !part.All(char.IsAsciiDigit) || (part.Length > 1 && part[0] == '0')
                || !byte.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out bytes[i]))
            {
                return null;
            }
        }

        return bytes;
    }

    private static bool PrivateV4(ReadOnlySpan<byte> a) =>
        a[0] == 10 || (a[0] == 172 && a[1] is >= 16 and <= 31) || (a[0] == 192 && a[1] == 168);

    private static bool MappedV4(ReadOnlySpan<byte> a)
    {
        for (var i = 0; i < 10; i++)
        {
            if (a[i] != 0)
            {
                return false;
            }
        }

        return a[10] == 0xff && a[11] == 0xff;
    }

    /// <summary>
    /// Whether <paramref name="host"/> (an address, IPv6 in brackets or not) is of a private network: <c>10.0.0.0/8</c>,
    /// <c>172.16.0.0/12</c>, <c>192.168.0.0/16</c>, <c>fc00::/7</c> or <c>fe80::/10</c> (SPEC.md § 19.2). A name is not:
    /// what it resolves to is not known here.
    /// </summary>
    public static bool IsPrivateAddress(string host)
    {
        if (IpBytes(host) is not { } bytes)
        {
            return false;
        }

        if (bytes.Length == 4)
        {
            return PrivateV4(bytes);
        }

        return MappedV4(bytes)
            ? PrivateV4(bytes.AsSpan(12))
            : (bytes[0] & 0xfe) == 0xfc || (bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80);
    }

    /// <summary>Whether plain HTTP may go to <paramref name="host"/>: a private network's (SPEC.md § 19.2), or loopback (§ 2, for testing).</summary>
    public static bool PlainHttpToPeer(string host) => IsPrivateAddress(host) || Origins.IsLoopback(host);

    /// <summary>
    /// Whether a client may read a mirror at <paramref name="address"/> (SPEC.md § 19.2, L-19.2-1): absolute,
    /// <c>https</c>, or <c>http</c> at an address of a private network (or loopback, as § 2 allows for testing); no
    /// credentials, no fragment.
    /// </summary>
    public static bool MirrorAllowed(string address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.Length > MirrorUrl || address.Any(c => c <= ' ' || c is '\u007f' or '\\' or '#'))
        {
            return false;
        }

        var sep = address.IndexOf("://", StringComparison.Ordinal);
        if (sep < 0)
        {
            return false;
        }

        var scheme = address[..sep].ToLowerInvariant();
        var rest = address[(sep + 3)..];
        var end = rest.AsSpan().IndexOfAny('/', '?');
        var authority = end < 0 ? rest : rest[..end];
        if (authority.Length == 0 || authority.Contains('@', StringComparison.Ordinal))
        {
            return false;
        }

        if (!Uri.TryCreate(address, UriKind.Absolute, out var parsed) || parsed.UserInfo.Length > 0 || parsed.Host.Length == 0)
        {
            return false;
        }

        return scheme switch
        {
            "https" => true,
            "http" => PlainHttpToPeer(parsed.Host),
            _ => false,
        };
    }

    /// <summary>The mirrors of a file a client may read, at most 8 (SPEC.md § 19.2); the others are passed by.</summary>
    public static IReadOnlyList<string> UsableMirrors(IEnumerable<Mirror> mirrors)
    {
        ArgumentNullException.ThrowIfNull(mirrors);
        return [.. mirrors.Take(MirrorsLimit).Where(m => MirrorAllowed(m.Url)).Select(m => m.Url)];
    }

    /// <summary>
    /// An address as the host of a URL; an IPv6 link-local address keeps its zone (the interface it is reached on,
    /// <c>eth0</c>), written <c>%25eth0</c> (RFC 6874). A zone on any other address is dropped, and a character
    /// outside the unreserved ones of a zone is percent-encoded.
    /// </summary>
    public static string ScopedHost(string address, string? zone = null)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (IpBytes(address) is not { Length: 16 } bytes)
        {
            return address;
        }

        var text = address.TrimStart('[').TrimEnd(']').Split('%')[0];
        var linkLocal = bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80;
        if (string.IsNullOrEmpty(zone) || !linkLocal)
        {
            return "[" + text + "]";
        }

        var output = new StringBuilder("[").Append(text).Append("%25");
        foreach (var b in Encoding.UTF8.GetBytes(zone).Take(64))
        {
            if (char.IsAsciiLetterOrDigit((char)b) || b is (byte)'-' or (byte)'.' or (byte)'_' or (byte)'~')
            {
                output.Append((char)b);
            }
            else
            {
                output.Append('%').Append(b.ToString("X2", CultureInfo.InvariantCulture));
            }
        }

        return output.Append(']').ToString();
    }

    /// <summary>A peer's base URL: plain HTTP only at an address of a private network or loopback (L-19.4-6).</summary>
    /// <exception cref="InsecureTransportException">Plain HTTP to another address.</exception>
    public static string PeerUrl(string address, int port, string @base, bool tls) => PeerUrlZone(address, null, port, @base, tls);

    /// <summary><see cref="PeerUrl"/> for an IPv6 link-local address with its <paramref name="zone"/> (<c>eth0</c>): the URL carries it as <c>%25eth0</c> (RFC 6874).</summary>
    /// <exception cref="InsecureTransportException">Plain HTTP to another address.</exception>
    public static string PeerUrlZone(string address, string? zone, int port, string @base, bool tls)
    {
        ArgumentNullException.ThrowIfNull(address);
        ArgumentNullException.ThrowIfNull(@base);
        if (!tls && !PlainHttpToPeer(address))
        {
            throw new InsecureTransportException(address + ": a grant goes over plain HTTP only to a private network (SPEC.md § 19.4)");
        }

        return Text.Format($"{(tls ? "https" : "http")}://{ScopedHost(address, zone)}:{port}{@base.TrimEnd('/')}");
    }

    /// <summary>
    /// The address of a file on a peer: <c>&lt;peer base&gt;/v1/blobs/sha256/&lt;hex&gt;</c>. The peer's own address is
    /// checked again: a grant never goes to an address outside a private network, <c>https</c> or not (L-19.4-6, § 19.5).
    /// </summary>
    /// <exception cref="DocumentException">A <paramref name="sha256"/> that is not 64 lower-case hex digits or an address that is not a peer's.</exception>
    /// <exception cref="InsecureTransportException">An address that is not of a private network.</exception>
    public static string BlobUrl(string peer, string sha256)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(sha256);
        if (!LowerHex(sha256))
        {
            throw new DocumentException("sha256", "64 lower-case hex digits");
        }

        if (peer.Contains('?', StringComparison.Ordinal) || peer.Contains('#', StringComparison.Ordinal)
            || !Uri.TryCreate(peer, UriKind.Absolute, out var parsed)
            || parsed.Host.Length == 0 || parsed.UserInfo.Length > 0 || !peer.Contains("//", StringComparison.Ordinal))
        {
            throw new DocumentException("peer", "not a peer's address");
        }

        if (parsed.Scheme is not ("https" or "http"))
        {
            throw new DocumentException("peer", "not a peer's address");
        }

        // A peer is on the LAN (SPEC.md § 19.5): the grant goes to no name and no public address, `tls=1` or not.
        if (!PlainHttpToPeer(parsed.Host))
        {
            throw new InsecureTransportException(parsed.Host + ": a grant goes only to an address of a private network (SPEC.md § 19.5)");
        }

        return peer.TrimEnd('/') + "/v1/blobs/sha256/" + sha256;
    }
}
