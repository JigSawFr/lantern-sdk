// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Lantern.Server;

/// <summary>
/// Seals a small document with a secret, as the server hands it out and takes it back whole: cursors (SPEC.md
/// § 2.4), the form of the pairing page. The seal is <c>&lt;prefix&gt;_&lt;body&gt;.&lt;mac&gt;</c>, both in base64url:
/// what the sealer gave it takes back; anything else it refuses.
/// </summary>
public sealed class Sealer
{
    private readonly byte[] _secret;

    /// <summary>A sealer with <paramref name="secret"/>.</summary>
    public Sealer(ReadOnlySpan<byte> secret)
    {
        if (secret.IsEmpty)
        {
            throw new ArgumentException("no secret to seal with", nameof(secret));
        }

        _secret = secret.ToArray();
    }

    /// <summary><paramref name="payload"/> sealed under <paramref name="prefix"/>.</summary>
    public string Seal(string prefix, JsonNode payload)
    {
        ArgumentNullException.ThrowIfNull(payload);
        var raw = Encoding.UTF8.GetBytes(payload.ToJsonString());
        return prefix + "_" + Signatures.ToBase64Url(raw) + "." + Signatures.ToBase64Url(Mac(prefix, raw));
    }

    /// <summary>The document inside <paramref name="token"/>, or <c>null</c> when it is not one this sealer gave under <paramref name="prefix"/>.</summary>
    public JsonNode? Open(string prefix, string token)
    {
        ArgumentNullException.ThrowIfNull(token);
        var cut = token.IndexOf('_', StringComparison.Ordinal);
        if (cut < 0 || token.Length > 1024)
        {
            return null;
        }

        var rest = token[(cut + 1)..];
        var dot = rest.IndexOf('.', StringComparison.Ordinal);
        if (token[..cut] != prefix || dot <= 0 || dot == rest.Length - 1)
        {
            return null;
        }

        var raw = PeerRules.FromBase64Url(rest[..dot]);
        var given = PeerRules.FromBase64Url(rest[(dot + 1)..]);
        if (raw is null || given is null || !CryptographicOperations.FixedTimeEquals(given, Mac(prefix, raw)))
        {
            return null;
        }

        try
        {
            return JsonNode.Parse(raw);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private byte[] Mac(string prefix, byte[] raw)
    {
        var message = new byte[prefix.Length + 1 + raw.Length];
        Encoding.UTF8.GetBytes(prefix + ".", message);
        raw.CopyTo(message, prefix.Length + 1);
        return HMACSHA256.HashData(_secret, message)[..16];
    }
}

/// <summary>One page of a listing.</summary>
/// <typeparam name="T">What the listing lists.</typeparam>
public sealed class Page<T>
{
    /// <summary>A page.</summary>
    public Page(IReadOnlyList<T> items, string? next, int total)
    {
        Items = items;
        Next = next;
        Total = total;
    }

    /// <summary>The items.</summary>
    public IReadOnlyList<T> Items { get; }

    /// <summary>The cursor of the next page, <c>null</c> on the last.</summary>
    public string? Next { get; }

    /// <summary>How many items the listing has.</summary>
    public int Total { get; }
}

/// <summary>
/// The key a list is ordered by: integers (<see cref="long"/>) and strings, compared one by one, strings by their
/// UTF-8 bytes.
/// </summary>
public static class SortKeys
{
    /// <summary>How two keys compare.</summary>
    public static int Compare(IReadOnlyList<object> a, IReadOnlyList<object> b)
    {
        ArgumentNullException.ThrowIfNull(a);
        ArgumentNullException.ThrowIfNull(b);
        for (var i = 0; i < a.Count && i < b.Count; i++)
        {
            var c = ComparePart(a[i], b[i]);
            if (c != 0)
            {
                return c;
            }
        }

        return a.Count.CompareTo(b.Count);
    }

    private static int ComparePart(object a, object b)
    {
        if (a is long x && b is long y)
        {
            return x.CompareTo(y);
        }

        if (a is string s && b is string t)
        {
            return Encoding.UTF8.GetBytes(s).AsSpan().SequenceCompareTo(Encoding.UTF8.GetBytes(t));
        }

        return a is long ? -1 : 1;
    }
}

/// <summary>Cursors (SPEC.md § 2.4): sealed, bound to the listing they were given for, good for a while.</summary>
public sealed class Cursors
{
    private readonly Sealer _sealer;
    private readonly int _lifetime;
    private readonly Func<long> _now;

    /// <summary>Cursors sealed by <paramref name="sealer"/>, good for <paramref name="lifetime"/> seconds by <paramref name="now"/>'s clock.</summary>
    public Cursors(Sealer sealer, int lifetime, Func<long> now)
    {
        _sealer = sealer;
        _lifetime = lifetime;
        _now = now;
    }

    /// <summary>
    /// The page of <paramref name="items"/> that follows <paramref name="cursor"/> (the first when it is
    /// <c>null</c>), in the order of <paramref name="key"/>, <paramref name="size"/> items long. <paramref name="scope"/>
    /// names the listing.
    /// </summary>
    public Page<T> Paginate<T>(IReadOnlyList<T> items, Func<T, IReadOnlyList<object>> key, int size, string? cursor, string scope)
    {
        ArgumentNullException.ThrowIfNull(items);
        ArgumentNullException.ThrowIfNull(key);
        var ordered = items.Select(item => (Key: key(item), Item: item)).ToList();
        ordered.Sort((a, b) => SortKeys.Compare(a.Key, b.Key));
        IEnumerable<(IReadOnlyList<object> Key, T Item)> rest = ordered;
        if (cursor is not null)
        {
            var last = After(cursor, scope);
            rest = ordered.SkipWhile(e => SortKeys.Compare(e.Key, last) <= 0);
        }

        var left = rest.ToList();
        string? next = null;
        if (left.Count > size)
        {
            var parts = new JsonArray();
            foreach (var part in left[size - 1].Key)
            {
                parts.Add(part is long n ? JsonValue.Create(n) : JsonValue.Create((string)part));
            }

            next = _sealer.Seal("c", new JsonObject { ["s"] = scope, ["k"] = parts, ["t"] = Issued() });
            left = left.GetRange(0, size);
        }

        return new Page<T>([.. left.Select(e => e.Item)], next, items.Count);
    }

    // Rounded, so that two pages of one listing read at about the same time carry the same cursor.
    private long Issued()
    {
        var step = Math.Max(_lifetime / 60, 1);
        return _now() / step * step;
    }

    private List<object> After(string cursor, string scope)
    {
        var bad = ServerProblemException.BadRequest("Unknown cursor: one this server never gave.");
        if (_sealer.Open("c", cursor) is not JsonObject payload)
        {
            throw bad;
        }

        if (!payload.TryGetPropertyValue("s", out var s) || s is not JsonValue sv || !sv.TryGetValue<string>(out var sealedScope) || sealedScope != scope)
        {
            throw payload.ContainsKey("s")
                ? ServerProblemException.BadRequest("This cursor belongs to another listing.")
                : bad;
        }

        if (!payload.TryGetPropertyValue("t", out var t) || t is not JsonValue tv || !tv.TryGetValue<long>(out var issued))
        {
            throw bad;
        }

        if (_now() - issued > _lifetime)
        {
            throw ServerProblemException.Gone("Cursor expired: read the list again from its start.");
        }

        if (!payload.TryGetPropertyValue("k", out var k) || k is not JsonArray parts)
        {
            throw bad;
        }

        var key = new List<object>();
        foreach (var part in parts)
        {
            if (part is JsonValue v && v.TryGetValue<string>(out var text))
            {
                key.Add(text);
            }
            else if (part is JsonValue w && w.TryGetValue<long>(out var number))
            {
                key.Add(number);
            }
        }

        return key;
    }
}

/// <summary>What a listing's cursor and its page size are made of.</summary>
public static class Listings
{
    /// <summary>A listing's name in a cursor: a digest of what makes it that listing.</summary>
    public static string ScopeOf(JsonNode parts)
    {
        ArgumentNullException.ThrowIfNull(parts);
        return Digests.Sha256Hex(Encoding.UTF8.GetBytes(parts.ToJsonString()))[..16];
    }

    /// <summary><c>page_size</c> (SPEC.md § 2.4): <paramref name="value"/> read, <paramref name="fallback"/> without it, at most <paramref name="limit"/>; 400 when it is not a positive integer.</summary>
    public static int PageSize(string? value, int fallback, int limit)
    {
        if (value is null)
        {
            return Math.Min(fallback, limit);
        }

        if (value.Length == 0 || !value.All(char.IsAsciiDigit))
        {
            throw ServerProblemException.BadRequest("page_size is a positive integer.");
        }

        if (!long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var n))
        {
            return limit;
        }

        return n < 1 ? throw ServerProblemException.BadRequest("page_size is a positive integer.") : (int)Math.Min(n, limit);
    }
}
