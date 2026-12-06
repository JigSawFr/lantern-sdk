// SPDX-License-Identifier: MIT

using System.Text.Json;

namespace Lantern;

/// <summary>
/// Reading a document by the <c>schema</c> rule (SPEC.md § 3.2): a document of a newer <c>schema</c> than the
/// reader knows is absent, not an error, and is never written back; the fields a reader does not know stay on
/// the value it gives, so that a document written back loses none of them. The table of the specification's
/// documents (<c>RoundTrip</c>) is generated.
/// </summary>
public static partial class Documents
{
    /// <summary>The <c>schema</c> this version of the library writes and reads.</summary>
    public const int Schema = 1;

    /// <summary>The scheme of end-to-end encrypted save backups (SPEC.md § 9.4), named in a save's <c>encryption</c> and in <c>Lantern-Save-Encryption</c>.</summary>
    public const string E2eScheme = "lantern-save-e2e-1";

    /// <summary>A document's <c>schema</c>: an integer, 1 or more.</summary>
    /// <exception cref="DocumentException"><paramref name="data"/> is not an object with one.</exception>
    public static long SchemaOf(JsonElement data, string where = "document")
    {
        if (data.ValueKind != JsonValueKind.Object)
        {
            throw new DocumentException(where, "not an object");
        }

        if (!data.TryGetProperty("schema", out var s) || s.ValueKind != JsonValueKind.Number)
        {
            throw new DocumentException(where, "no integer schema");
        }

        long value;
        if (s.TryGetInt64(out var n))
        {
            value = n;
        }
        else if (s.TryGetDouble(out var d) && double.IsFinite(d) && d == Math.Floor(d) && Math.Abs(d) < 1e18)
        {
            value = (long)d;
        }
        else
        {
            throw new DocumentException(where, "no integer schema");
        }

        return value >= 1 ? value : throw new DocumentException(where, "no integer schema");
    }

    /// <summary>Whether a document's <c>schema</c> is above <paramref name="known"/>.</summary>
    public static bool IsNewer(JsonElement data, long known = Schema) => SchemaOf(data) > known;

    /// <summary>
    /// <paramref name="data"/> read by <paramref name="from"/> (a class's <c>FromJson</c>), or <c>null</c> when its
    /// <c>schema</c> is newer than <paramref name="known"/>: the document is absent (SPEC.md § 3.2).
    /// </summary>
    /// <exception cref="DocumentException">It is not a <typeparamref name="T"/>.</exception>
    public static T? Read<T>(JsonElement data, Func<JsonElement, string, T> from, long known = Schema, string where = "document")
        where T : class
    {
        ArgumentNullException.ThrowIfNull(from);
        return SchemaOf(data, where) > known ? null : from(data, where);
    }

    /// <summary>
    /// A JSON document's bytes read by <paramref name="from"/> within SPEC.md § 13's limits; <c>null</c> for a
    /// newer <c>schema</c>.
    /// </summary>
    public static T? Parse<T>(ReadOnlySpan<byte> raw, Func<JsonElement, string, T> from, long known = Schema, string where = "document")
        where T : class =>
        Read(LanternJson.Load(raw, new LoadOptions { Where = where }), from, known, where);
}
