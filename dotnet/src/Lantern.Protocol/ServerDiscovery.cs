// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

namespace Lantern;

/// <summary>A server that answered discovery: a hint, to hand to the client; trust comes from TLS and pairing.</summary>
/// <param name="Address">The reply's source address.</param>
/// <param name="Port">Its HTTPS port.</param>
/// <param name="Uid">Its <c>uid</c>.</param>
/// <param name="Name">Its name.</param>
/// <param name="Base">Its base path.</param>
/// <param name="Versions">The versions it serves (the handshake's, unchecked until the client reads it).</param>
public sealed record FoundServer(string Address, int Port, string Uid, string Name, string Base, IReadOnlyList<int> Versions)
{
    /// <summary>The server's origin, to hand to <see cref="LanternClient"/>.</summary>
    public string Url
    {
        get
        {
            var host = Address.Contains(':', StringComparison.Ordinal) ? "[" + Address + "]" : Address;
            return Port == 443 ? "https://" + host + "/" : Text.Format($"https://{host}:{Port}/");
        }
    }
}

/// <summary>Options of <see cref="ServerDiscovery.DiscoverAsync"/>.</summary>
public sealed record DiscoveryOptions
{
    /// <summary>The UDP port; <see cref="ServerDiscovery.Port"/> by default.</summary>
    public int Port { get; init; } = ServerDiscovery.Port;

    /// <summary>How long it listens; two seconds by default.</summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(2);

    /// <summary>The socket to use, when the program brings its own (for a given interface, or a test); the call makes one otherwise, and closes only that one.</summary>
    public Socket? Socket { get; init; }
}

/// <summary>
/// Finding Lantern servers on the local network (SPEC.md § 4.1): the datagram a client sends on UDP 47115 and the
/// replies it reads, and the TXT record of a DNS-SD (<c>_lantern._tcp</c>) advertisement, which the program's own
/// mDNS library browses. Discovery is a hint: it gives an address and a name, nothing more. A reply proves nothing;
/// the client trusts a server only through TLS and pairing (SPEC.md § 5, L-4.1-5). A reply is read by the schema
/// rule: one of a newer schema is absent, and a reply this library cannot read is left out.
/// </summary>
public static class ServerDiscovery
{
    /// <summary>The UDP port of discovery.</summary>
    public const int Port = 47115;

    /// <summary>The DNS-SD service type of servers (RFC 6763).</summary>
    public const string ServiceType = "_lantern._tcp";

    /// <summary>The datagram a client sends (SPEC.md § 4.1).</summary>
    public static ReadOnlySpan<byte> Request => """{"schema":1,"lantern":"discover"}"""u8;

    /// <summary>
    /// The broadcast address of an IPv4 network (<c>192.168.1.255</c> for <c>192.168.1.20</c>/24): where a client
    /// sends the datagram, since some consoles drop <c>255.255.255.255</c>.
    /// </summary>
    /// <exception cref="DocumentException">It is not an IPv4 network.</exception>
    public static string DirectedBroadcast(string address, int prefix)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (!IPAddress.TryParse(address, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork || prefix is < 0 or > 32)
        {
            throw new DocumentException("network", Text.Format($"\"{Text.Clip(address, 60)}\"/{prefix} is not an IPv4 network"));
        }

        var bytes = ip.GetAddressBytes();
        var mask = prefix == 0 ? 0u : uint.MaxValue << (32 - prefix);
        var value = ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
        value |= ~mask;
        return Text.Format($"{value >> 24}.{(value >> 16) & 255}.{(value >> 8) & 255}.{value & 255}");
    }

    private static bool BaseOk(string path)
    {
        if (!path.StartsWith('/') || path.StartsWith("//", StringComparison.Ordinal) || path.Length > 256 || path.IndexOfAny(['?', '#', '\\', ' ']) >= 0)
        {
            return false;
        }

        return path.All(c => c is > ' ' and < (char)127);
    }

    private static bool Integer(JsonElement v, out long value)
    {
        value = 0;
        return v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out value)
            && v.GetRawText().IndexOfAny(['.', 'e', 'E']) < 0;
    }

    private static string CleanName(string name) =>
        Text.Printable(name, Limits.MaxName).Replace('\n', ' ');

    /// <summary>
    /// Reads a server's reply (SPEC.md § 4.1), or <c>null</c> when it is not one this library reads: above 1200
    /// bytes, not UTF-8 JSON, of a newer schema, not a server's, or with a field not of its form.
    /// </summary>
    public static FoundServer? ReadReply(ReadOnlySpan<byte> data, string address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (data.Length > Limits.MaxDatagram)
        {
            return null;
        }

        JsonElement doc;
        try
        {
            doc = LanternJson.Load(data, new LoadOptions { Limit = Limits.MaxDatagram, Where = "discovery reply" });
        }
        catch (LanternException)
        {
            return null;
        }

        if (doc.ValueKind != JsonValueKind.Object
            || !doc.TryGetProperty("schema", out var schemaElement) || !Integer(schemaElement, out var schema)
            || schema < 1 || schema > Documents.Schema)
        {
            return null;
        }

        string? Str(string key) => doc.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
        var uid = Str("uid");
        var name = Str("name");
        var path = Str("base");
        if (Str("lantern") != "server" || uid is null || uid.Length is < 1 or > 64 || name is null || path is null || !BaseOk(path)
            || !doc.TryGetProperty("port", out var portElement) || !Integer(portElement, out var port) || port is < 1 or > 65535
            || !doc.TryGetProperty("versions", out var versions) || versions.ValueKind != JsonValueKind.Array || versions.GetArrayLength() == 0)
        {
            return null;
        }

        var list = new List<int>();
        foreach (var v in versions.EnumerateArray())
        {
            if (!Integer(v, out var n) || n < 1 || n > int.MaxValue)
            {
                return null;
            }

            list.Add((int)n);
        }

        return new FoundServer(address, (int)port, uid, CleanName(name), path, list);
    }

    /// <summary>
    /// Reads a DNS-SD advertisement (SPEC.md § 4.1: <c>uid=</c>, <c>path=</c>, <c>v=</c>), or <c>null</c> when it is
    /// not one this library reads. <paramref name="txt"/> maps the record's keys to their values; <paramref name="name"/>
    /// is the instance's.
    /// </summary>
    public static FoundServer? FromTxt(string address, int port, IReadOnlyDictionary<string, string> txt, string name)
    {
        ArgumentNullException.ThrowIfNull(address);
        ArgumentNullException.ThrowIfNull(txt);
        ArgumentNullException.ThrowIfNull(name);
        txt.TryGetValue("uid", out var uid);
        txt.TryGetValue("path", out var path);
        txt.TryGetValue("v", out var versions);
        if (string.IsNullOrEmpty(uid) || path is null || !BaseOk(path) || string.IsNullOrEmpty(versions) || port is < 1 or > 65535)
        {
            return null;
        }

        var list = new List<int>();
        foreach (var v in versions.Split(','))
        {
            if (!v.All(char.IsAsciiDigit) || !int.TryParse(v, NumberStyles.None, CultureInfo.InvariantCulture, out var n) || n < 1)
            {
                return null;
            }

            list.Add(n);
        }

        return new FoundServer(address, port, uid, CleanName(name), path, list);
    }

    /// <summary>
    /// Sends the discovery datagram to each of <paramref name="addresses"/> (directed broadcasts, or a server's own
    /// address) and gathers the replies for the time asked; each server once, by uid and address.
    /// </summary>
    public static async Task<IReadOnlyList<FoundServer>> DiscoverAsync(
        IEnumerable<string> addresses,
        DiscoveryOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(addresses);
        options ??= new DiscoveryOptions();
        var socket = options.Socket;
        var own = socket is null;
        socket ??= new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            if (own)
            {
                socket.Bind(new IPEndPoint(IPAddress.Any, 0));
            }

            socket.EnableBroadcast = true;
            foreach (var a in addresses)
            {
                if (!IPAddress.TryParse(a, out var ip))
                {
                    throw new DocumentException("addresses", Text.Format($"\"{Text.Clip(a, 60)}\" is not an IP address"));
                }

                await socket.SendToAsync(Request.ToArray(), SocketFlags.None, new IPEndPoint(ip, options.Port), cancellationToken).ConfigureAwait(false);
            }

            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            deadline.CancelAfter(options.Timeout);
            var found = new List<FoundServer>();
            var seen = new HashSet<(string, string)>();
            var buffer = new byte[Limits.MaxDatagram + 1];
            EndPoint any = new IPEndPoint(IPAddress.Any, 0);
            while (true)
            {
                SocketReceiveFromResult result;
                try
                {
                    result = await socket.ReceiveFromAsync(buffer, SocketFlags.None, any, deadline.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }

                var host = ((IPEndPoint)result.RemoteEndPoint).Address.ToString();
                if (ReadReply(buffer.AsSpan(0, result.ReceivedBytes), host) is { } reply && seen.Add((reply.Uid, reply.Address)))
                {
                    found.Add(reply);
                }
            }

            cancellationToken.ThrowIfCancellationRequested();
            return found;
        }
        finally
        {
            if (own)
            {
                socket.Dispose();
            }
        }
    }

    /// <summary>The addresses of the servers found, each once, in order.</summary>
    public static IReadOnlyList<string> Addresses(IEnumerable<FoundServer> found)
    {
        ArgumentNullException.ThrowIfNull(found);
        return [.. found.Select(f => f.Address).Distinct(StringComparer.Ordinal)];
    }
}
