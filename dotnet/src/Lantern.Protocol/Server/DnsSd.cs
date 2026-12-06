// SPDX-License-Identifier: MIT

using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Lantern.Server;

/// <summary>The address families an announcement uses.</summary>
public enum IpVersion
{
    /// <summary>Both.</summary>
    All,

    /// <summary>IPv4 only.</summary>
    V4,

    /// <summary>IPv6 only.</summary>
    V6,
}

/// <summary>What a server advertises over DNS-SD (RFC 6763): its service, its instance, its host, port, TXT and addresses.</summary>
public sealed record Advertised(string Service, string Instance, string Host, int Port, IReadOnlyDictionary<string, string> Txt, IReadOnlyList<string> Addresses)
{
    /// <summary>The same under another instance name (after a conflict).</summary>
    public Advertised Named(string instance) => this with { Instance = instance };
}

/// <summary>A question of a multicast DNS query.</summary>
public sealed record DnsQuestion(string Name, int Type, bool Unicast);

/// <summary>A multicast DNS query: its id, its questions, and its question section as it came.</summary>
public sealed record DnsQuery(int Id, IReadOnlyList<DnsQuestion> Questions, byte[] Section);

/// <summary>A record of a DNS message.</summary>
public sealed class DnsRecord
{
    private readonly byte[] _message;
    private readonly int _start;

    internal DnsRecord(IReadOnlyList<string> name, int type, long ttl, byte[] data, byte[] message, int start)
    {
        Name = name;
        Type = type;
        Ttl = ttl;
        Data = data;
        _message = message;
        _start = start;
    }

    /// <summary>The owner's labels.</summary>
    public IReadOnlyList<string> Name { get; }

    /// <summary>The record type.</summary>
    public int Type { get; }

    /// <summary>The time to live, seconds.</summary>
    public long Ttl { get; }

    /// <summary>The record data.</summary>
    public byte[] Data { get; }

    /// <summary>The name that starts <paramref name="offset"/> bytes into the data (compression pointers read).</summary>
    public IReadOnlyList<string>? NameAt(int offset) => DnsSd.ReadName(_message, _start + offset)?.Labels;
}

/// <summary>Limits the datagram replies of one address (SPEC.md § 4.1): a count within a window, milliseconds.</summary>
public sealed class DiscoveryLimiter
{
    private readonly Dictionary<string, List<long>> _events = new(StringComparer.Ordinal);
    private readonly Lock _lock = new();
    private long _purged = long.MinValue;

    /// <summary>A limiter: <paramref name="count"/> answers in <paramref name="window"/> milliseconds per address.</summary>
    public DiscoveryLimiter(int count = 5, int window = 1000)
    {
        Count = count;
        Window = window;
    }

    /// <summary>How many answers an address gets in a window.</summary>
    public int Count { get; }

    /// <summary>The window, milliseconds.</summary>
    public int Window { get; }

    /// <summary>Whether <paramref name="address"/> may be answered at <paramref name="now"/> (milliseconds); counts it when it may.</summary>
    public bool Allow(string address, long now)
    {
        lock (_lock)
        {
            // At most once a window: a full table is not walked at every datagram
            if (_events.Count > 10000 && (_purged == long.MinValue || now - _purged >= Window))
            {
                _purged = now;
                foreach (var key in _events.Where(e => now - e.Value[^1] >= Window).Select(e => e.Key).ToList())
                {
                    _events.Remove(key);
                }
            }

            if (!_events.TryGetValue(address, out var times))
            {
                times = [];
                _events[address] = times;
            }

            times.RemoveAll(t => now - t >= Window);
            if (times.Count >= Count)
            {
                return false;
            }

            times.Add(now);
            return true;
        }
    }
}

/// <summary>
/// LAN discovery on the server's side (SPEC.md § 4.1): the answer to a client's datagram, and the answers of DNS-SD
/// (RFC 6763 over RFC 6762), with no socket. The sockets are <see cref="DiscoveryResponder"/> and
/// <see cref="DnssdAdvertiser"/>.
/// </summary>
public static partial class DnsSd
{
    /// <summary>The service type of a server, as DNS writes it.</summary>
    public const string ServerService = "_lantern._tcp.local.";

    /// <summary>The IPv4 group multicast DNS questions go to (RFC 6762 § 3).</summary>
    public const string MdnsAddress = "224.0.0.251";

    /// <summary>Its IPv6 group: link-local, so a zone (an interface) goes with it.</summary>
    public const string MdnsAddress6 = "ff02::fb";

    /// <summary>The port of multicast DNS.</summary>
    public const int MdnsPort = 5353;

    /// <summary>The record type of a service's instances.</summary>
    public const int PointerType = 12;

    /// <summary>Any record: what asks an instance for its SRV and its TXT at once.</summary>
    public const int Any = 255;

    private const int TypeA = 1;
    private const int TypeAaaa = 28;
    private const int TypeTxt = 16;
    private const int TypeSrv = 33;
    private const int MaxMessage = 9000;
    private const int MaxRecords = 512;
    private const int MaxJumps = 64;
    private const int MaxName = 255;

    /// <summary>Whether <paramref name="address"/> is one of a local network: private, loopback, link-local or unique-local, or carrier-grade (SPEC.md § 4.1, L-4.1-3).</summary>
    public static bool IsLocalAddress(string address)
    {
        ArgumentNullException.ThrowIfNull(address);
        var bare = address.Split('%')[0].Trim('[', ']');
        var mapped = MappedV4().Match(bare);
        var plain = mapped.Success ? mapped.Groups[1].Value : bare;
        if (!plain.Contains(':', StringComparison.Ordinal))
        {
            var parts = plain.Split('.');
            if (parts.Length != 4 || !parts.All(p => byte.TryParse(p, out _)))
            {
                return false;
            }

            int a = int.Parse(parts[0], System.Globalization.CultureInfo.InvariantCulture), b = int.Parse(parts[1], System.Globalization.CultureInfo.InvariantCulture);
            return a is 10 or 127 || (a == 172 && b is >= 16 and <= 31) || (a == 192 && b == 168) ||
                   (a == 169 && b == 254) || (a == 100 && b is >= 64 and <= 127);
        }

        var lower = plain.ToLowerInvariant();
        return lower == "::1" || lower.StartsWith("fc", StringComparison.Ordinal) || lower.StartsWith("fd", StringComparison.Ordinal) ||
               (lower.Length >= 3 && lower.StartsWith("fe", StringComparison.Ordinal) && lower[2] is '8' or '9' or 'a' or 'b');
    }

    /// <summary>
    /// The answer to a client's datagram (SPEC.md § 4.1), or <c>null</c> when there is none: a datagram over 1200
    /// bytes, from an address that is not local, that is not a Lantern discovery request of this schema, or from an
    /// address that asked too often.
    /// </summary>
    public static byte[]? DiscoveryReply(string uid, string name, string baseUrl, int port, ReadOnlySpan<byte> data, string address, DiscoveryLimiter limiter, long now)
    {
        ArgumentNullException.ThrowIfNull(limiter);
        if (data.Length > Limits.MaxDatagram || !IsLocalAddress(address))
        {
            return null;
        }

        JsonNode? doc;
        try
        {
            doc = JsonNode.Parse(Encoding.UTF8.GetString(data));
        }
        catch (Exception e) when (e is JsonException or ArgumentException)
        {
            return null;
        }

        if (doc is not JsonObject o ||
            !(o["lantern"] is JsonValue l && l.TryGetValue<string>(out var word) && word == "discover") ||
            !(o["schema"] is JsonValue s && s.TryGetValue<long>(out var schema) && schema == Documents.Schema))
        {
            return null;
        }

        if (!limiter.Allow(address, now))
        {
            return null;
        }

        var raw = Encoding.UTF8.GetBytes(new JsonObject
        {
            ["schema"] = Documents.Schema,
            ["lantern"] = "server",
            ["uid"] = uid,
            ["name"] = Text.Clip(name, Limits.MaxName),
            ["port"] = port,
            ["base"] = baseUrl,
            ["versions"] = new JsonArray(1),
        }.ToJsonString());
        return raw.Length <= Limits.MaxDatagram ? raw : null;
    }

    /// <summary>A query as multicast DNS writes it, or <c>null</c> when it is not one this library reads (a response, another opcode, too many questions, a cut message).</summary>
    public static DnsQuery? ReadQuery(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 12 || bytes.Length > MaxMessage)
        {
            return null;
        }

        var message = bytes.ToArray();
        var flags = BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(2));
        if ((flags & 0x8000) != 0 || (flags & 0x7800) != 0)
        {
            return null;
        }

        var count = BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(4));
        if (count > 16)
        {
            return null;
        }

        var questions = new List<DnsQuestion>();
        var at = 12;
        for (var i = 0; i < count; i++)
        {
            var name = ReadName(message, at);
            if (name is null || name.Next + 4 > message.Length)
            {
                return null;
            }

            var type = BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(name.Next));
            var cls = BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(name.Next + 2));
            if ((cls & 0x7fff) == 1)
            {
                questions.Add(new DnsQuestion(Key(name.Labels), type, (cls & 0x8000) != 0));
            }

            at = name.Next + 4;
        }

        return new DnsQuery(BinaryPrimitives.ReadUInt16BigEndian(message), questions, message[12..at]);
    }

    /// <summary>The records of a DNS response, or <c>null</c> when it is not one this library reads.</summary>
    public static IReadOnlyList<DnsRecord>? ReadMessage(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 12 || bytes.Length > MaxMessage)
        {
            return null;
        }

        var message = bytes.ToArray();
        var flags = BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(2));

        // A response, of the standard query's opcode, with no error
        if ((flags & 0x8000) == 0 || (flags & 0x7800) != 0 || (flags & 0x000f) != 0)
        {
            return null;
        }

        int questions = BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(4));
        var total = BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(6)) + BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(8)) +
                    BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(10));
        if (questions > 16 || total > MaxRecords)
        {
            return null;
        }

        var at = 12;
        for (var i = 0; i < questions; i++)
        {
            var name = ReadName(message, at);
            if (name is null || name.Next + 4 > message.Length)
            {
                return null;
            }

            at = name.Next + 4;
        }

        var records = new List<DnsRecord>();
        for (var i = 0; i < total; i++)
        {
            var name = ReadName(message, at);
            if (name is null || name.Next + 10 > message.Length)
            {
                return null;
            }

            var type = BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(name.Next));
            var ttl = BinaryPrimitives.ReadUInt32BigEndian(message.AsSpan(name.Next + 4));
            var length = BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(name.Next + 8));
            var start = name.Next + 10;
            if (start + length > message.Length)
            {
                return null;
            }

            records.Add(new DnsRecord(name.Labels, type, ttl, message[start..(start + length)], message, start));
            at = start + length;
        }

        return records;
    }

    /// <summary>The four or sixteen bytes of an IP address.</summary>
    /// <exception cref="FormatException">It is not one.</exception>
    public static byte[] PackAddress(string address)
    {
        ArgumentNullException.ThrowIfNull(address);
        var bare = address.Split('%')[0];
        if (!bare.Contains(':', StringComparison.Ordinal))
        {
            var parts = bare.Split('.');
            if (parts.Length == 4 && parts.All(p => p.Length is >= 1 and <= 3 && p.All(char.IsAsciiDigit) && int.Parse(p, System.Globalization.CultureInfo.InvariantCulture) <= 255))
            {
                return [.. parts.Select(p => byte.Parse(p, System.Globalization.CultureInfo.InvariantCulture))];
            }
        }
        else if (IPAddress.TryParse(bare, out var ip) && ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            return ip.GetAddressBytes();
        }

        throw new FormatException(address + ": not an IP address");
    }

    /// <summary>The records of an advertisement: PTR, SRV, TXT, and A and AAAA for its addresses.</summary>
    public static (byte[] Pointer, byte[] Srv, byte[] Txt, IReadOnlyList<byte[]> A, IReadOnlyList<byte[]> Aaaa) Records(Advertised ad, int ttl)
    {
        ArgumentNullException.ThrowIfNull(ad);
        var service = LabelsOf(ad.Service);
        var instance = new List<string> { ad.Instance };
        instance.AddRange(service);
        var host = LabelsOf(ad.Host);
        var pairs = new List<byte>();
        foreach (var (k, v) in ad.Txt)
        {
            var bytes = Encoding.UTF8.GetBytes(k + "=" + v);
            if (bytes.Length > 255)
            {
                throw new FormatException(k + ": a TXT entry is at most 255 bytes");
            }

            pairs.Add((byte)bytes.Length);
            pairs.AddRange(bytes);
        }

        var packed = ad.Addresses.Select(PackAddress).ToList();
        var srv = new List<byte>();
        srv.AddRange(U16(0));
        srv.AddRange(U16(0));
        srv.AddRange(U16(ad.Port));
        srv.AddRange(WriteName(host));
        return (
            Record(service, PointerType, ttl, WriteName(instance), flush: false),
            Record(instance, TypeSrv, ttl, [.. srv], flush: true),
            Record(instance, TypeTxt, ttl, pairs.Count == 0 ? [0] : [.. pairs], flush: true),
            [.. packed.Where(p => p.Length == 4).Select(p => Record(host, TypeA, ttl, p, flush: true))],
            [.. packed.Where(p => p.Length == 16).Select(p => Record(host, TypeAaaa, ttl, p, flush: true))]);
    }

    /// <summary>A response message of <paramref name="records"/>, repeating <paramref name="question"/> when given (a legacy unicast answer).</summary>
    public static byte[] Respond(int id, IEnumerable<byte[]> records, byte[]? question = null)
    {
        ArgumentNullException.ThrowIfNull(records);
        var list = records.ToList();
        var output = new List<byte>();
        output.AddRange(U16(id));
        output.AddRange(U16(0x8400));
        output.AddRange(U16(question is null ? 0 : 1));
        output.AddRange(U16(list.Count));
        output.AddRange(new byte[4]);
        if (question is not null)
        {
            output.AddRange(question);
        }

        foreach (var record in list)
        {
            output.AddRange(record);
        }

        return [.. output];
    }

    /// <summary>The records that answer <paramref name="question"/> for <paramref name="ad"/>: none when it is not about the advertisement.</summary>
    public static IReadOnlyList<byte[]> AnswerTo(Advertised ad, DnsQuestion question, int ttl = 120)
    {
        ArgumentNullException.ThrowIfNull(ad);
        ArgumentNullException.ThrowIfNull(question);
        var r = Records(ad, ttl);
        bool Wants(int wanted) => question.Type == wanted || question.Type == Any;
        var service = Key(LabelsOf(ad.Service));
        var instance = Key([ad.Instance, .. LabelsOf(ad.Service)]);
        var host = Key(LabelsOf(ad.Host));
        List<byte[]> addresses = [.. r.A, .. r.Aaaa];
        if (question.Name == service && Wants(PointerType))
        {
            return [r.Pointer, r.Srv, r.Txt, .. addresses];
        }

        if (question.Name == instance)
        {
            List<byte[]> own = [];
            if (Wants(TypeSrv))
            {
                own.Add(r.Srv);
            }

            if (Wants(TypeTxt))
            {
                own.Add(r.Txt);
            }

            return own.Count == 0 ? [] : [.. own, .. addresses];
        }

        if (question.Name == host)
        {
            List<byte[]> out2 = [];
            if (Wants(TypeA))
            {
                out2.AddRange(r.A);
            }

            if (Wants(TypeAaaa))
            {
                out2.AddRange(r.Aaaa);
            }

            return out2;
        }

        return [];
    }

    /// <summary>A probe for the instance's name (RFC 6762 § 8.1): a question with the records it would claim.</summary>
    public static byte[] Probe(Advertised ad)
    {
        ArgumentNullException.ThrowIfNull(ad);
        var r = Records(ad, 120);
        List<byte> output = [];
        output.AddRange(U16(0));
        output.AddRange(U16(0));
        output.AddRange(U16(1));
        output.AddRange(U16(0));
        output.AddRange(U16(2));
        output.AddRange(U16(0));
        output.AddRange(WriteName([ad.Instance, .. LabelsOf(ad.Service)]));
        output.AddRange(U16(Any));
        output.AddRange(U16(0x8001));
        output.AddRange(r.Srv);
        output.AddRange(r.Txt);
        return [.. output];
    }

    /// <summary>Whether <paramref name="message"/> says another host holds the instance's name with other records (RFC 6762 § 9).</summary>
    public static bool ConflictsWith(Advertised ad, ReadOnlySpan<byte> message)
    {
        ArgumentNullException.ThrowIfNull(ad);
        var answers = ReadMessage(message);
        if (answers is null)
        {
            return false;
        }

        var instance = Key([ad.Instance, .. LabelsOf(ad.Service)]);
        var host = Key(LabelsOf(ad.Host));
        var mine = ad.Txt.ToDictionary(e => e.Key.ToLowerInvariant(), e => e.Value, StringComparer.Ordinal);
        foreach (var a in answers)
        {
            if (a.Ttl == 0 || Key(a.Name) != instance)
            {
                continue;
            }

            if (a.Type == TypeSrv)
            {
                var target = a.Data.Length < 7 ? null : a.NameAt(6);
                var port = a.Data.Length < 7 ? 0 : BinaryPrimitives.ReadUInt16BigEndian(a.Data.AsSpan(4));
                if (target is null || port != ad.Port || Key(target) != host)
                {
                    return true;
                }
            }
            else if (a.Type == TypeTxt)
            {
                var theirs = TextPairs(a.Data);
                var same = theirs.Count == mine.Count && mine.All(e => theirs.TryGetValue(e.Key, out var v) && v == e.Value);
                if (!same)
                {
                    return true;
                }
            }
        }

        return false;
    }

    /// <summary>The key two DNS names are compared by: their labels in lower case, a dot inside a label escaped.</summary>
    internal static string Key(IEnumerable<string> name) =>
        string.Join('.', name.Select(l => l.ToLowerInvariant().Replace(".", "\\.", StringComparison.Ordinal)));

    internal static List<string> LabelsOf(string name) => [.. name.Split('.').Where(l => l.Length > 0)];

    internal sealed record Named(List<string> Labels, int Next);

    internal static Named? ReadName(byte[] message, int at)
    {
        var labels = new List<string>();
        var next = -1;
        var size = 0;
        var jumps = 0;
        var pos = at;
        while (true)
        {
            if (pos >= message.Length)
            {
                return null;
            }

            int length = message[pos];
            if ((length & 0xc0) == 0xc0)
            {
                if (pos + 1 >= message.Length)
                {
                    return null;
                }

                var target = ((length & 0x3f) << 8) | message[pos + 1];
                if (next < 0)
                {
                    next = pos + 2;
                }

                // A pointer goes back, and not for ever: a loop is a message to drop
                if (target >= pos || ++jumps > MaxJumps)
                {
                    return null;
                }

                pos = target;
            }
            else if ((length & 0xc0) != 0)
            {
                return null;
            }
            else if (length == 0)
            {
                return new Named(labels, next < 0 ? pos + 1 : next);
            }
            else
            {
                if (pos + 1 + length > message.Length)
                {
                    return null;
                }

                size += length + 1;
                if (size > MaxName || labels.Count >= 127)
                {
                    return null;
                }

                labels.Add(Encoding.UTF8.GetString(message, pos + 1, length));
                pos += 1 + length;
            }
        }
    }

    private static Dictionary<string, string> TextPairs(byte[] data)
    {
        var pairs = new Dictionary<string, string>(StringComparer.Ordinal);
        var at = 0;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        while (at < data.Length && seen.Count < 64)
        {
            int length = data[at];
            if (at + 1 + length > data.Length || length == 0)
            {
                break;
            }

            var entry = data.AsSpan(at + 1, length);
            at += 1 + length;
            var eq = entry.IndexOf((byte)'=');
            var key = Encoding.UTF8.GetString(eq < 0 ? entry : entry[..eq]).ToLowerInvariant();
            if (key.Length > 0 && seen.Add(key) && eq >= 0)
            {
                try
                {
                    pairs[key] = new UTF8Encoding(false, true).GetString(entry[(eq + 1)..]);
                }
                catch (ArgumentException)
                {
                    // A value that is not text is left out
                }
            }
        }

        return pairs;
    }

    private static byte[] WriteName(IEnumerable<string> labels)
    {
        List<byte> output = [];
        foreach (var label in labels)
        {
            var bytes = Encoding.UTF8.GetBytes(label);
            if (bytes.Length > 63)
            {
                throw new FormatException(label + ": a DNS label is at most 63 bytes");
            }

            output.Add((byte)bytes.Length);
            output.AddRange(bytes);
        }

        output.Add(0);
        return [.. output];
    }

    private static byte[] U16(int n) => [(byte)((n >> 8) & 0xff), (byte)(n & 0xff)];

    private static byte[] Record(IEnumerable<string> owner, int type, int ttl, byte[] data, bool flush)
    {
        List<byte> output = [];
        output.AddRange(WriteName(owner));
        output.AddRange(U16(type));
        output.AddRange(U16(flush ? 0x8001 : 1));
        output.AddRange(U16(ttl >> 16));
        output.AddRange(U16(ttl & 0xffff));
        output.AddRange(U16(data.Length));
        output.AddRange(data);
        return [.. output];
    }

    [GeneratedRegex(@"^::ffff:(\d+\.\d+\.\d+\.\d+)\z", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex MappedV4();
}
