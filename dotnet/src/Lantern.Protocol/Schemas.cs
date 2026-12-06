// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Lantern;

/// <summary>
/// Checks documents against the specification's JSON Schemas, without a dependency: the subset of JSON Schema
/// 2020-12 that <c>spec/schemas/v1</c> uses (<c>$ref</c>, <c>allOf</c>, <c>anyOf</c>, <c>oneOf</c>, <c>not</c>,
/// <c>if</c>/<c>then</c>/<c>else</c>, <c>properties</c>, <c>required</c>, <c>additionalProperties</c>,
/// <c>propertyNames</c>, <c>items</c>, <c>enum</c>, <c>const</c>, <c>pattern</c>, lengths, bounds,
/// <c>prefixItems</c>, <c>uniqueItems</c>, and the formats <c>date-time</c>, <c>date</c> and <c>uuid</c>).
/// <code>
/// var problems = Schemas.Validate("homebrew", document); // none when valid
/// </code>
/// A server validates what it is about to serve; a client may validate what it reads. A reader stays lenient
/// where the specification says so (an unknown kind or genre, SPEC.md § 8.1, § 7.1): this is the writer's
/// check, the strict one, which every example of the specification passes and every refused one fails. The
/// schemas are a copy of <c>spec/schemas/v1</c>, made by <c>tools/generate.py</c>.
/// </summary>
public static partial class Schemas
{
    private static readonly Lazy<IReadOnlyDictionary<string, JsonElement>> Loaded = new(() =>
    {
        var all = new Dictionary<string, JsonElement>();
        foreach (var (name, text) in GeneratedSchemas.Texts)
        {
            all[name] = JsonDocument.Parse(text).RootElement;
        }

        return all;
    });

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, Pattern> Patterns = new();

    /// <summary>The documents the schemas describe (<c>homebrew</c>, <c>apps</c>…), <c>common</c> aside, sorted.</summary>
    public static IReadOnlyList<string> Names { get; } =
        [.. GeneratedSchemas.Texts.Keys.Where(n => n != "common").Order(StringComparer.Ordinal)];

    /// <summary>The schema of a document (or <c>common</c>), as published; <c>null</c> when there is none.</summary>
    public static string? Raw(string name) => GeneratedSchemas.Texts.GetValueOrDefault(name);

    /// <summary>
    /// Every way <paramref name="document"/> breaks <c>schemas/v1/&lt;name&gt;.json</c>, as <c>$.path: what</c>;
    /// none when it is valid.
    /// </summary>
    /// <exception cref="ArgumentException">There is no such schema.</exception>
    public static IReadOnlyList<string> Validate(string name, JsonElement document)
    {
        if (name == "common" || !Loaded.Value.TryGetValue(name, out var node))
        {
            throw new ArgumentException($"no schema named \"{name}\"", nameof(name));
        }

        return Check(document, node, "$", name);
    }

    /// <summary>Whether <paramref name="document"/> is valid against <c>schemas/v1/&lt;name&gt;.json</c>.</summary>
    public static bool IsValid(string name, JsonElement document) => Validate(name, document).Count == 0;

    /// <summary>Every way <paramref name="value"/> breaks <c>common.json</c>'s definition <paramref name="name"/> (<c>app</c>, <c>homebrew</c>, <c>sha256</c>…).</summary>
    /// <exception cref="ArgumentException">There is no such definition.</exception>
    public static IReadOnlyList<string> Definition(string name, JsonElement value)
    {
        if (!Loaded.Value["common"].GetProperty("$defs").TryGetProperty(name, out _))
        {
            throw new ArgumentException($"no definition named \"{name}\"", nameof(name));
        }

        using var reference = JsonDocument.Parse(Text.Format($"{{\"$ref\":\"common.json#/$defs/{name}\"}}"));
        return Check(value, reference.RootElement, "$", "common");
    }

    private static List<string> Check(JsonElement value, JsonElement schema, string p, string baseName)
    {
        var errors = new List<string>();
        switch (schema.ValueKind)
        {
            case JsonValueKind.False:
                errors.Add(p + ": not allowed");
                break;
            case JsonValueKind.Object:
                Object(value, schema, p, baseName, errors);
                break;
            default:
                break;
        }

        return errors;
    }

    private static (JsonElement Node, string Doc) Resolve(string reference, string baseName)
    {
        var hash = reference.IndexOf('#', StringComparison.Ordinal);
        var target = hash < 0 ? reference : reference[..hash];
        var pointer = hash < 0 ? string.Empty : reference[(hash + 1)..];
        var doc = target.Length == 0 ? baseName : target.Replace(".json", string.Empty, StringComparison.Ordinal);
        var node = Loaded.Value[doc];
        foreach (var part in pointer.Split('/'))
        {
            if (part.Length > 0)
            {
                node = node.GetProperty(part.Replace("~1", "/", StringComparison.Ordinal).Replace("~0", "~", StringComparison.Ordinal));
            }
        }

        return (node, doc);
    }

    private static string Canon(JsonElement x) => Encoding.UTF8.GetString(Canonical.Serialize(x));

    private static bool IsType(JsonElement value, string kind) => kind switch
    {
        "object" => value.ValueKind == JsonValueKind.Object,
        "array" => value.ValueKind == JsonValueKind.Array,
        "string" => value.ValueKind == JsonValueKind.String,
        "boolean" => value.ValueKind is JsonValueKind.True or JsonValueKind.False,
        "null" => value.ValueKind == JsonValueKind.Null,
        "integer" => value.ValueKind == JsonValueKind.Number && value.GetRawText().AsSpan().IndexOfAny(".eE") < 0,
        "number" => value.ValueKind == JsonValueKind.Number,
        _ => false,
    };

    private static void Object(JsonElement value, JsonElement s, string p, string baseName, List<string> errors)
    {
        if (s.TryGetProperty("$ref", out var reference) && reference.ValueKind == JsonValueKind.String)
        {
            var (target, doc) = Resolve(reference.GetString()!, baseName);
            errors.AddRange(Check(value, target, p, doc));
        }

        if (s.TryGetProperty("allOf", out var allOf) && allOf.ValueKind == JsonValueKind.Array)
        {
            foreach (var part in allOf.EnumerateArray())
            {
                errors.AddRange(Check(value, part, p, baseName));
            }
        }

        if (s.TryGetProperty("anyOf", out var anyOf) && anyOf.ValueKind == JsonValueKind.Array
            && !anyOf.EnumerateArray().Any(sub => Check(value, sub, p, baseName).Count == 0))
        {
            errors.Add(p + ": matches none of anyOf");
        }

        if (s.TryGetProperty("oneOf", out var oneOf) && oneOf.ValueKind == JsonValueKind.Array)
        {
            var n = oneOf.EnumerateArray().Count(sub => Check(value, sub, p, baseName).Count == 0);
            if (n != 1)
            {
                errors.Add(Text.Format($"{p}: matches {n} of oneOf, not exactly one"));
            }
        }

        if (s.TryGetProperty("not", out var not) && Check(value, not, p, baseName).Count == 0)
        {
            errors.Add(p + ": matches what is forbidden here");
        }

        if (s.TryGetProperty("if", out var cond))
        {
            var branch = Check(value, cond, p, baseName).Count == 0 ? "then" : "else";
            if (s.TryGetProperty(branch, out var sub))
            {
                errors.AddRange(Check(value, sub, p, baseName));
            }
        }

        if (s.TryGetProperty("type", out var type))
        {
            var kinds = type.ValueKind == JsonValueKind.String
                ? [type.GetString()!]
                : type.EnumerateArray().Select(k => k.GetString()!).ToArray();
            if (!kinds.Any(k => IsType(value, k)))
            {
                errors.Add($"{p}: not of type {string.Join('/', kinds)}");
                return;
            }
        }

        if (s.TryGetProperty("const", out var constant) && Canon(value) != Canon(constant))
        {
            errors.Add($"{p}: not {Canon(constant)}");
        }

        if (s.TryGetProperty("enum", out var members) && members.ValueKind == JsonValueKind.Array)
        {
            var found = members.EnumerateArray().Any(x => Canon(value) == Canon(x));
            if (!found)
            {
                var shown = string.Join(", ", members.EnumerateArray().Select(x => x.ToString()));
                errors.Add($"{p}: {Text.Clip(Canon(value), 60)} is not one of {Text.Clip(shown, 200)}");
            }
        }

        switch (value.ValueKind)
        {
            case JsonValueKind.String:
                Str(value.GetString()!, s, p, errors);
                break;
            case JsonValueKind.Number:
                Number(value, s, p, errors);
                break;
            case JsonValueKind.Array:
                Array(value, s, p, baseName, errors);
                break;
            case JsonValueKind.Object:
                Members(value, s, p, baseName, errors);
                break;
            default:
                break;
        }
    }

    private static void Number(JsonElement value, JsonElement s, string p, List<string> errors)
    {
        var f = value.GetDouble();
        if (s.TryGetProperty("minimum", out var min) && min.ValueKind == JsonValueKind.Number && f < min.GetDouble())
        {
            errors.Add($"{p}: below {min.GetRawText()}");
        }

        if (s.TryGetProperty("maximum", out var max) && max.ValueKind == JsonValueKind.Number && f > max.GetDouble())
        {
            errors.Add($"{p}: above {max.GetRawText()}");
        }
    }

    private static bool Int(JsonElement s, string key, out int n)
    {
        n = 0;
        return s.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out n);
    }

    private static void Str(string value, JsonElement s, string p, List<string> errors)
    {
        var length = value.EnumerateRunes().Count();
        if (Int(s, "minLength", out var min) && length < min)
        {
            errors.Add(Text.Format($"{p}: shorter than {min}"));
        }

        if (Int(s, "maxLength", out var max) && length > max)
        {
            errors.Add(Text.Format($"{p}: longer than {max}"));
        }

        if (s.TryGetProperty("pattern", out var pattern) && pattern.ValueKind == JsonValueKind.String
            && !Patterns.GetOrAdd(pattern.GetString()!, text => new Pattern(text)).Match(value))
        {
            errors.Add($"{p}: \"{Text.Clip(value, 60)}\" does not match {pattern.GetString()}");
        }

        if (s.TryGetProperty("format", out var format) && format.ValueKind == JsonValueKind.String
            && !FormatOk(value, format.GetString()!))
        {
            errors.Add($"{p}: \"{Text.Clip(value, 60)}\" is not a {format.GetString()}");
        }
    }

    [GeneratedRegex(@"^[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:[Zz]|[+-][0-9]{2}:[0-9]{2})\z", RegexOptions.CultureInvariant)]
    private static partial Regex DateTimeForm();

    [GeneratedRegex(@"^[0-9]{4}-[0-9]{2}-[0-9]{2}\z", RegexOptions.CultureInvariant)]
    private static partial Regex DateForm();

    private static bool FormatOk(string value, string format) => format switch
    {
        "date-time" => DateTimeForm().IsMatch(value)
            && DateTimeOffset.TryParse(value.ToUpperInvariant(), CultureInfo.InvariantCulture, DateTimeStyles.None, out _),
        "date" => DateForm().IsMatch(value)
            && DateOnly.TryParseExact(value, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out _),
        "uuid" => Uid.IsUuid(value),
        _ => true,
    };

    private static void Array(JsonElement value, JsonElement s, string p, string baseName, List<string> errors)
    {
        var items = value.EnumerateArray().ToArray();
        if (Int(s, "minItems", out var min) && items.Length < min)
        {
            errors.Add(Text.Format($"{p}: fewer than {min} items"));
        }

        if (Int(s, "maxItems", out var max) && items.Length > max)
        {
            errors.Add(Text.Format($"{p}: more than {max} items"));
        }

        if (s.TryGetProperty("uniqueItems", out var unique) && unique.ValueKind == JsonValueKind.True)
        {
            var seen = new HashSet<string>();
            if (items.Any(e => !seen.Add(Canon(e))))
            {
                errors.Add(p + ": an item twice");
            }
        }

        var prefix = s.TryGetProperty("prefixItems", out var pi) && pi.ValueKind == JsonValueKind.Array ? pi.EnumerateArray().ToArray() : [];
        for (var i = 0; i < prefix.Length && i < items.Length; i++)
        {
            errors.AddRange(Check(items[i], prefix[i], Text.Format($"{p}[{i}]"), baseName));
        }

        if (s.TryGetProperty("items", out var rest))
        {
            for (var i = prefix.Length; i < items.Length; i++)
            {
                errors.AddRange(Check(items[i], rest, Text.Format($"{p}[{i}]"), baseName));
            }
        }
    }

    private static void Members(JsonElement value, JsonElement s, string p, string baseName, List<string> errors)
    {
        if (s.TryGetProperty("required", out var required) && required.ValueKind == JsonValueKind.Array)
        {
            foreach (var key in required.EnumerateArray())
            {
                if (!value.TryGetProperty(key.GetString()!, out _))
                {
                    errors.Add($"{p}: no {key.GetString()}");
                }
            }
        }

        var hasProps = s.TryGetProperty("properties", out var props) && props.ValueKind == JsonValueKind.Object;
        var hasNames = s.TryGetProperty("propertyNames", out var names);
        var hasAdditional = s.TryGetProperty("additionalProperties", out var additional);
        foreach (var member in value.EnumerateObject().OrderBy(m => m.Name, StringComparer.Ordinal))
        {
            var key = member.Name;
            if (hasProps && props.TryGetProperty(key, out var sub))
            {
                errors.AddRange(Check(member.Value, sub, p + "." + key, baseName));
            }
            else if (hasAdditional)
            {
                errors.AddRange(Check(member.Value, additional, p + "." + key, baseName));
            }

            if (hasNames)
            {
                using var name = JsonDocument.Parse(JsonSerializer.Serialize(key));
                foreach (var e in Check(name.RootElement, names, p + "." + key, baseName))
                {
                    var at = $"{p}.{key}:";
                    errors.Add(e.StartsWith(at, StringComparison.Ordinal) ? $"{p}: the key \"{key}\":" + e[at.Length..] : e);
                }
            }
        }
    }

    /// <summary>A JSON Schema pattern, as <c>$</c> ends the text and not before a final line feed.</summary>
    private sealed class Pattern
    {
        private readonly Regex _regex;

        public Pattern(string text) => _regex = new Regex(Anchor(text), RegexOptions.CultureInvariant);

        public bool Match(string value) => _regex.IsMatch(value);

        // `$` outside a character class is `\z`
        private static string Anchor(string text)
        {
            var builder = new StringBuilder(text.Length + 8);
            var inClass = false;
            for (var i = 0; i < text.Length; i++)
            {
                var c = text[i];
                if (c == '\\' && i + 1 < text.Length)
                {
                    builder.Append(c).Append(text[++i]);
                    continue;
                }

                if (c == '[')
                {
                    inClass = true;
                }
                else if (c == ']')
                {
                    inClass = false;
                }

                builder.Append(c == '$' && !inClass ? "\\z" : c.ToString());
            }

            return builder.ToString();
        }
    }
}
