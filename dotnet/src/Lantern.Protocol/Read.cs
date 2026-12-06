// SPDX-License-Identifier: MIT

using System.Text.Json;
using System.Text.Json.Nodes;

namespace Lantern;

/// <summary>How a value of type <typeparamref name="T"/> is read from JSON; <paramref name="where"/> says where in the document it is.</summary>
internal delegate T Reader<out T>(JsonElement value, string where);

/// <summary>
/// The readers the generated models are made of: what a document holds is checked as it is read, and what
/// it does not know is kept (SPEC.md § 3.2). Each fails with a <see cref="DocumentException"/> that names where.
/// </summary>
internal static class Read
{
    internal static readonly IReadOnlyDictionary<string, JsonNode?> NoExtra = new Dictionary<string, JsonNode?>();

    internal static readonly IReadOnlySet<string> NoNulls = new HashSet<string>();

    private static string Kind(JsonElement v) => v.ValueKind switch
    {
        JsonValueKind.Null or JsonValueKind.Undefined => "null",
        JsonValueKind.String => "a string",
        JsonValueKind.True or JsonValueKind.False => "a boolean",
        JsonValueKind.Number => "a number",
        JsonValueKind.Array => "an array",
        JsonValueKind.Object => "an object",
        _ => v.ValueKind.ToString(),
    };

    private static DocumentException Wrong(string want, JsonElement v, string where) =>
        new(where, $"expected {want}, got {Kind(v)}");

    /// <summary>The value as it is: any JSON (<c>null</c> for a JSON null).</summary>
    internal static JsonNode? Any(JsonElement v, string where) =>
        v.ValueKind == JsonValueKind.Null ? null : JsonNode.Parse(v.GetRawText());

    internal static string String(JsonElement v, string where) =>
        v.ValueKind == JsonValueKind.String ? v.GetString()! : throw Wrong("a string", v, where);

    internal static bool Bool(JsonElement v, string where) => v.ValueKind switch
    {
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        _ => throw Wrong("a boolean", v, where),
    };

    /// <summary>An integer: a number with a fraction is refused, as is one beyond I-JSON's 2^53 - 1.</summary>
    internal static long Long(JsonElement v, string where)
    {
        if (v.ValueKind == JsonValueKind.Number)
        {
            if (v.TryGetInt64(out var n))
            {
                return Math.Abs(n) <= Limits.MaxIJsonInteger ? n : throw new DocumentException(where, "an integer beyond 2^53 - 1");
            }

            if (v.TryGetDouble(out var d) && double.IsFinite(d) && d == Math.Floor(d) && Math.Abs(d) <= Limits.MaxIJsonInteger)
            {
                return (long)d;
            }
        }

        throw Wrong("an integer", v, where);
    }

    /// <summary>An object (the value itself, for the fields to be read from).</summary>
    internal static JsonElement Object(JsonElement v, string where) =>
        v.ValueKind == JsonValueKind.Object ? v : throw Wrong("an object", v, where);

    /// <summary>An object of any members.</summary>
    internal static IReadOnlyDictionary<string, JsonNode?> FreeObject(JsonElement v, string where)
    {
        var o = Object(v, where);
        var map = new Dictionary<string, JsonNode?>();
        foreach (var p in o.EnumerateObject())
        {
            map[p.Name] = Any(p.Value, where + "." + p.Name);
        }

        return map;
    }

    /// <summary>An array, each item read by <paramref name="item"/>.</summary>
    internal static Reader<IReadOnlyList<T>> List<T>(Reader<T> item) => (v, where) =>
    {
        if (v.ValueKind != JsonValueKind.Array)
        {
            throw Wrong("an array", v, where);
        }

        var list = new List<T>(v.GetArrayLength());
        var i = 0;
        foreach (var e in v.EnumerateArray())
        {
            list.Add(item(e, $"{where}[{i++}]"));
        }

        return list;
    };

    /// <summary>An object whose members are all read by <paramref name="item"/>.</summary>
    internal static Reader<IReadOnlyDictionary<string, T>> Map<T>(Reader<T> item) => (v, where) =>
    {
        var o = Object(v, where);
        var map = new Dictionary<string, T>();
        foreach (var p in o.EnumerateObject())
        {
            map[p.Name] = item(p.Value, where + "." + p.Name);
        }

        return map;
    };

    /// <summary><c>null</c>, or what <paramref name="item"/> reads.</summary>
    internal static Reader<T?> NullableRef<T>(Reader<T> item)
        where T : class => (v, where) => v.ValueKind == JsonValueKind.Null ? null : item(v, where);

    /// <summary><c>null</c>, or what <paramref name="item"/> reads.</summary>
    internal static Reader<T?> NullableValue<T>(Reader<T> item)
        where T : struct => (v, where) => v.ValueKind == JsonValueKind.Null ? null : item(v, where);

    /// <summary>A field the document must have.</summary>
    internal static T Required<T>(JsonElement o, string key, string where, Reader<T> read) =>
        o.TryGetProperty(key, out var v) ? read(v, where + "." + key) : throw new DocumentException(where, $"the field \"{key}\" is missing");

    /// <summary>A field the document may leave out: <c>null</c> when it does.</summary>
    internal static T? Optional<T>(JsonElement o, string key, string where, Reader<T> read) =>
        o.TryGetProperty(key, out var v) ? read(v, where + "." + key) : default;

    /// <summary>A field of a value type the document may leave out.</summary>
    internal static T? OptionalValue<T>(JsonElement o, string key, string where, Reader<T> read)
        where T : struct => o.TryGetProperty(key, out var v) ? read(v, where + "." + key) : null;

    /// <summary>The members of <paramref name="o"/> a class does not know, to write back.</summary>
    internal static IReadOnlyDictionary<string, JsonNode?> Extras(JsonElement o, HashSet<string> known)
    {
        Dictionary<string, JsonNode?>? map = null;
        foreach (var p in o.EnumerateObject())
        {
            if (!known.Contains(p.Name))
            {
                map ??= [];
                map[p.Name] = Any(p.Value, string.Empty);
            }
        }

        return map ?? NoExtra;
    }

    /// <summary>Which of <paramref name="keys"/> came as <c>null</c>.</summary>
    internal static IReadOnlySet<string> NullKeys(JsonElement o, string[] keys)
    {
        HashSet<string>? set = null;
        foreach (var key in keys)
        {
            if (o.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.Null)
            {
                set ??= [];
                set.Add(key);
            }
        }

        return set ?? NoNulls;
    }
}

/// <summary>The writers the generated models are made of.</summary>
internal static class Write
{
    internal static JsonNode? Any(JsonNode? v) => v?.DeepClone();

    internal static JsonObject FreeObject(IReadOnlyDictionary<string, JsonNode?> v)
    {
        var o = new JsonObject();
        foreach (var (key, value) in v)
        {
            o[key] = value?.DeepClone();
        }

        return o;
    }

    internal static JsonArray List<T>(IEnumerable<T> items, Func<T, JsonNode?> write)
    {
        var a = new JsonArray();
        foreach (var item in items)
        {
            a.Add(write(item));
        }

        return a;
    }

    internal static JsonObject Map<T>(IReadOnlyDictionary<string, T> items, Func<T, JsonNode?> write)
    {
        var o = new JsonObject();
        foreach (var (key, value) in items)
        {
            o[key] = write(value);
        }

        return o;
    }
}
