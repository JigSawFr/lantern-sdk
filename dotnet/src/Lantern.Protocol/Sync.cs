// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Lantern;

/// <summary>
/// Sync (SPEC.md § 20): a user's wishes, and what each of their devices has installed, kept by their server. This is
/// what a client and a server share: the times of items, the merge rule, the <c>If-Match</c> of a write made from the
/// whole collection, and the <see cref="SyncState"/> a client keeps for one profile and one server. The calls are
/// <see cref="Syncer"/>'s.
/// </summary>
public static class SyncRules
{
    /// <summary>The collections of this version (SPEC.md § 20.2); a later version may add others, which a reader skips.</summary>
    public static IReadOnlyList<string> Collections { get; } = ["wishes", "installed"];

    /// <summary>The items of one write at most (SPEC.md § 13).</summary>
    public const int WriteLimit = 1000;

    /// <summary>How long a server keeps a deletion at least (SPEC.md § 20.5), in days.</summary>
    public const int TombstoneDays = 30;

    private const long MillisPerDay = 86_400_000;

    private static long? Number(string text) =>
        text.Length > 0 && text.All(char.IsAsciiDigit) && long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : null;

    private static bool Leap(long year) => (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;

    private static int DaysInMonth(long year, long month) => month switch
    {
        2 => Leap(year) ? 29 : 28,
        4 or 6 or 9 or 11 => 30,
        _ => 31,
    };

    private static long FloorDiv(long a, long b)
    {
        var q = a / b;
        return a % b != 0 && (a < 0) != (b < 0) ? q - 1 : q;
    }

    // Days since 1970-01-01 of a civil date (Howard Hinnant's algorithm).
    private static long DaysFromCivil(long year, long month, long day)
    {
        var y = month <= 2 ? year - 1 : year;
        var era = FloorDiv(y, 400);
        var yoe = y - (era * 400);
        var doy = (((153 * (month > 2 ? month - 3 : month + 9)) + 2) / 5) + day - 1;
        var doe = (yoe * 365) + (yoe / 4) - (yoe / 100) + doy;
        return (era * 146097) + doe - 719468;
    }

    private static (long Year, long Month, long Day) CivilFromDays(long days)
    {
        var z = days + 719468;
        var era = FloorDiv(z, 146097);
        var doe = z - (era * 146097);
        var yoe = (doe - (doe / 1460) + (doe / 36524) - (doe / 146096)) / 365;
        var doy = doe - ((365 * yoe) + (yoe / 4) - (yoe / 100));
        var mp = ((5 * doy) + 2) / 153;
        var day = doy - (((153 * mp) + 2) / 5) + 1;
        var month = mp < 10 ? mp + 3 : mp - 9;
        var year = yoe + (era * 400) + (month <= 2 ? 1 : 0);
        return (year, month, day);
    }

    /// <summary>
    /// An item's time in milliseconds since the epoch: UTC, to the millisecond at most
    /// (<c>2026-10-30T09:12:03.250Z</c>, SPEC.md § 20.2). <c>null</c> when <paramref name="text"/> is not one, or not a
    /// date that exists.
    /// </summary>
    public static long? ParseTime(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (!text.EndsWith('Z') || text.Length < 20)
        {
            return null;
        }

        var body = text[..^1];
        var main = body[..19];
        var fraction = body[19..];
        if (main.Any(c => c > 0x7f))
        {
            return null;
        }

        (int At, char Separator)[] layout = [(4, '-'), (7, '-'), (10, 'T'), (13, ':'), (16, ':')];
        if (layout.Any(l => main[l.At] != l.Separator))
        {
            return null;
        }

        if (Number(main[..4]) is not { } year || Number(main[5..7]) is not { } month || Number(main[8..10]) is not { } day
            || Number(main[11..13]) is not { } hour || Number(main[14..16]) is not { } minute || Number(main[17..19]) is not { } second)
        {
            return null;
        }

        long millis = 0;
        if (fraction.Length > 0)
        {
            if (fraction[0] != '.' || fraction.Length - 1 > 3 || Number(fraction[1..]) is not { } n)
            {
                return null;
            }

            millis = n * new long[] { 1000, 100, 10, 1 }[fraction.Length - 1];
        }

        return month is < 1 or > 12 || day < 1 || day > DaysInMonth(year, month) || hour > 23 || minute > 59 || second > 59
            ? null
            : (DaysFromCivil(year, month, day) * MillisPerDay) + ((((hour * 60) + minute) * 60) + second) * 1000 + millis;
    }

    /// <summary>A time as items carry it: <c>2026-10-30T09:12:03.250Z</c>.</summary>
    public static string FormatTime(long millis)
    {
        var days = FloorDiv(millis, MillisPerDay);
        var rest = millis - (days * MillisPerDay);
        var (year, month, day) = CivilFromDays(days);
        var second = rest / 1000;
        var ms = rest % 1000;
        return Text.Format($"{year:D4}-{month:D2}-{day:D2}T{second / 3600:D2}:{second / 60 % 60:D2}:{second % 60:D2}.{ms:D3}Z");
    }

    /// <summary>Whether the item is a deletion.</summary>
    public static bool IsDeleted(this SyncItem item)
    {
        ArgumentNullException.ThrowIfNull(item);
        return item.Deleted == true;
    }

    /// <summary>
    /// An item to send: a value at <paramref name="updated"/>, a time in milliseconds (the device's, corrected by its
    /// offset to the server's <c>Date</c>, Annex B.9).
    /// </summary>
    public static SyncItem Value(string key, JsonNode? value, long updated) => new()
    {
        Key = key,
        Value = value,
        Updated = FormatTime(updated),
        Nulls = value is null ? new HashSet<string> { "value" } : Read.NoNulls,
    };

    /// <summary>An item to send that deletes its key at <paramref name="updated"/>.</summary>
    public static SyncItem Deletion(string key, long updated) => new() { Key = key, Deleted = true, Updated = FormatTime(updated) };

    /// <summary>The <c>If-Match</c> of a write made from the whole collection: <c>"&lt;generation&gt;-&lt;rev&gt;"</c> (SPEC.md § 20.4).</summary>
    public static string IfMatch(string generation, long rev) => Text.Format($"\"{generation}-{rev}\"");

    /// <summary>A wish's key: <c>&lt;platform&gt;/&lt;title_id&gt;</c> (SPEC.md § 20.2).</summary>
    public static string WishKey(string platform, string titleId) => platform + "/" + titleId;

    private static long TimeOf(SyncItem item) =>
        ParseTime(item.Updated) ?? throw new DocumentException("updated", "not a UTC time to the millisecond");

    /// <summary>
    /// Whether the item <paramref name="sent"/> replaces the item a server has (SPEC.md § 20.4); <paramref name="have"/>
    /// is <c>null</c> when nothing is kept. The later <c>updated</c> wins; on the same one a deletion wins, and between
    /// two values the greater canonical JSON (§ 2.3); the same item again changes nothing.
    /// </summary>
    /// <exception cref="DocumentException">The <c>updated</c> of the item sent is not a time, or a value cannot be written canonically.</exception>
    public static bool Replaces(SyncItem? have, SyncItem sent)
    {
        ArgumentNullException.ThrowIfNull(sent);
        var sentAt = TimeOf(sent);
        if (have is null || ParseTime(have.Updated) is not { } haveAt)
        {
            return true;
        }

        if (sentAt != haveAt)
        {
            return sentAt > haveAt;
        }

        var sentDeleted = sent.IsDeleted();
        var haveDeleted = have.IsDeleted();
        return sentDeleted || haveDeleted
            ? sentDeleted && !haveDeleted
            : Canonical.Serialize(sent.Value).AsSpan().SequenceCompareTo(Canonical.Serialize(have.Value)) > 0;
    }

    private static SyncItem WithUpdated(SyncItem item, string updated) => new()
    {
        Key = item.Key,
        Value = item.Value,
        Deleted = item.Deleted,
        Updated = updated,
        Rev = item.Rev,
        Extra = item.Extra,
        Nulls = item.Nulls,
    };

    /// <summary>
    /// The item a server keeps of <paramref name="have"/> and <paramref name="sent"/> (SPEC.md § 20.4), at its time
    /// <paramref name="now"/> (milliseconds) with its <paramref name="skew"/> (seconds, <c>auth.skew</c>): <c>sent</c>,
    /// its <c>updated</c> normalized (to the millisecond, and to the server's time when it is more than
    /// <paramref name="skew"/> ahead), when it replaces <paramref name="have"/>; <paramref name="have"/> otherwise. The
    /// second value is whether <c>sent</c> was kept: it then takes the collection's next <c>rev</c>, which is the
    /// caller's to give.
    /// </summary>
    /// <exception cref="DocumentException">As <see cref="Replaces"/>.</exception>
    public static (SyncItem Item, bool Kept) Merge(SyncItem? have, SyncItem sent, long now, long skew)
    {
        ArgumentNullException.ThrowIfNull(sent);
        var at = TimeOf(sent);
        if (at > now + (skew * 1000))
        {
            at = now;
        }

        var normalized = WithUpdated(sent, FormatTime(at));
        return Replaces(have, normalized) ? (normalized, true) : (have ?? normalized, false);
    }
}

/// <summary>
/// What one console profile agreed to sync with one server (SPEC.md § 20.1), and what it last read: the collections
/// by name, each given on its own, the generation and the revisions.
/// </summary>
/// <remarks>
/// The application asks its user, then calls <see cref="Agree"/>; nothing of sync goes before. It is a document of its
/// own <c>schema</c>, kept by the application (a file): read it with <see cref="Read"/>, which keeps what it does not
/// know, so that a state written back loses nothing.
/// </remarks>
public sealed class SyncState
{
    private static readonly HashSet<string> Keys = ["schema", "server", "profile", "consent", "generation", "revs"];

    private SyncState(long schemaVersion, string server, string profile, List<string> consent, string? generation, Dictionary<string, long> revs, Dictionary<string, JsonNode?> extra)
    {
        SchemaVersion = schemaVersion;
        Server = server;
        Profile = profile;
        Consent = consent;
        Generation = generation;
        Revs = revs;
        Extra = extra;
    }

    /// <summary>The version of this document.</summary>
    public long SchemaVersion { get; set; }

    /// <summary>The server, by its <c>uid</c>.</summary>
    public string Server { get; set; }

    /// <summary>The console profile.</summary>
    public string Profile { get; set; }

    /// <summary>The collections the user agreed to sync, by name.</summary>
    public List<string> Consent { get; }

    /// <summary>The generation last read; <c>null</c> when none was.</summary>
    public string? Generation { get; set; }

    /// <summary>The revision of each collection last read.</summary>
    public Dictionary<string, long> Revs { get; }

    /// <summary>The fields this version does not know, kept (SPEC.md § 3.2).</summary>
    public Dictionary<string, JsonNode?> Extra { get; }

    /// <summary>A state of no consent: sync off, for a server (its <c>uid</c>) and a profile.</summary>
    public static SyncState Off(string server, string profile) =>
        new(Documents.Schema, server, profile, [], null, [], []);

    /// <summary>A state from its JSON document.</summary>
    public static SyncState FromJson(JsonElement data, string where = "sync state")
    {
        Lantern.Read.Object(data, where);
        string? generation = null;
        if (data.TryGetProperty("generation", out var g) && g.ValueKind != JsonValueKind.Null)
        {
            generation = Lantern.Read.String(g, where + ".generation");
        }

        return new SyncState(
            Lantern.Read.Required(data, "schema", where, Lantern.Read.Long),
            Lantern.Read.Required(data, "server", where, Lantern.Read.String),
            Lantern.Read.Required(data, "profile", where, Lantern.Read.String),
            [.. Lantern.Read.Required(data, "consent", where, Lantern.Read.List(Lantern.Read.String))],
            generation,
            Lantern.Read.Required(data, "revs", where, Lantern.Read.Map(Lantern.Read.Long)).ToDictionary(e => e.Key, e => e.Value),
            Lantern.Read.Extras(data, Keys).ToDictionary(e => e.Key, e => e.Value));
    }

    /// <summary>
    /// Reads a state as kept, by the schema rule (SPEC.md § 3.2): <c>null</c> when the bytes are absent, of a newer
    /// schema, or not a state, so that the application asks its user again; the stored bytes are never to be written
    /// over.
    /// </summary>
    public static SyncState? Read(ReadOnlySpan<byte> raw)
    {
        if (raw.IsEmpty)
        {
            return null;
        }

        try
        {
            return Documents.Parse(raw, FromJson, where: "sync state");
        }
        catch (LanternException)
        {
            return null;
        }
    }

    /// <summary>The state as a JSON document.</summary>
    public JsonObject ToJson()
    {
        var document = new JsonObject();
        foreach (var (key, value) in Extra)
        {
            document[key] = value?.DeepClone();
        }

        document["schema"] = SchemaVersion;
        document["server"] = Server;
        document["profile"] = Profile;
        document["consent"] = new JsonArray([.. Consent.Select(c => (JsonNode?)JsonValue.Create(c))]);
        document["generation"] = Generation;
        var revs = new JsonObject();
        foreach (var (name, rev) in Revs)
        {
            revs[name] = rev;
        }

        document["revs"] = revs;
        return document;
    }

    /// <summary>The state as bytes to keep.</summary>
    public byte[] ToBytes() => System.Text.Encoding.UTF8.GetBytes(ToJson().ToJsonString());

    /// <summary>Whether the user agreed to sync a collection, by name.</summary>
    public bool Allows(string collection) => Consent.Contains(collection);

    /// <summary>Records the user's consent to sync a collection (SPEC.md § 20.1).</summary>
    public void Agree(string collection)
    {
        if (!Allows(collection))
        {
            Consent.Add(collection);
        }
    }

    /// <summary>
    /// Turns sync off (L-20.1-3): no consent, nothing read. Whether to delete what the server keeps is the user's to
    /// say (<see cref="Syncer.DeleteAsync"/>).
    /// </summary>
    public void TurnOff()
    {
        Consent.Clear();
        Generation = null;
        Revs.Clear();
    }
}
