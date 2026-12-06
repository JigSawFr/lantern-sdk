// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Lantern;

/// <summary>What <see cref="LanternJson.Load(ReadOnlySpan{byte}, LoadOptions?)"/> is tuned with. The defaults are SPEC.md § 13's.</summary>
public sealed record LoadOptions
{
    /// <summary>At most this many bytes (<see cref="Limits.MaxJsonDocument"/> by default).</summary>
    public int Limit { get; init; } = Limits.MaxJsonDocument;

    /// <summary>String bounds by key (<see cref="Limits.StringCaps"/> by default).</summary>
    public IReadOnlyDictionary<string, int>? Caps { get; init; }

    /// <summary>The document's name, for errors.</summary>
    public string Where { get; init; } = "document";
}

/// <summary>A JSON reader that keeps to the limits of SPEC.md § 13.</summary>
public static class LanternJson
{
    /// <summary>
    /// Reads a JSON document within SPEC.md § 13: at most <see cref="LoadOptions.Limit"/> bytes, UTF-8,
    /// nested 16 deep at most, I-JSON (no integer beyond 2^53 - 1, no member name twice, no lone
    /// surrogate), its strings within their bounds. A number keeps its text.
    /// </summary>
    /// <exception cref="DocumentException">The document breaks one of these.</exception>
    public static JsonElement Load(ReadOnlySpan<byte> raw, LoadOptions? options = null)
    {
        options ??= new LoadOptions();
        var where = options.Where;
        if (raw.Length > options.Limit)
        {
            throw new DocumentException(where, Text.Format($"{raw.Length} bytes, above {options.Limit}"));
        }

        if (!System.Text.Unicode.Utf8.IsValid(raw))
        {
            throw new DocumentException(where, "not JSON (not UTF-8)");
        }

        if (HasLoneSurrogate(raw))
        {
            throw new DocumentException(where, "not JSON (a lone surrogate)");
        }

        JsonElement value;
        try
        {
            var settings = new JsonDocumentOptions
            {
                MaxDepth = Limits.MaxDepth,
                AllowDuplicateProperties = false,
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
            };
            using var document = JsonDocument.Parse(raw.ToArray(), settings);
            value = document.RootElement.Clone();
        }
        catch (JsonException e)
        {
            throw new DocumentException(where, "not JSON (" + e.Message + ")", e);
        }
        catch (InvalidOperationException e)
        {
            throw new DocumentException(where, "not JSON (" + e.Message + ")", e);
        }

        CheckNumbers(value, where);
        var found = Problems(value, options.Caps);
        if (found.Count > 0)
        {
            throw new DocumentException(
                where, "beyond SPEC.md § 13: " + string.Join("; ", found.Take(3)));
        }

        return value;
    }

    /// <summary>Every way <paramref name="document"/> goes beyond SPEC.md § 13 (none when it does not).</summary>
    public static IReadOnlyList<string> Problems(JsonElement document, IReadOnlyDictionary<string, int>? caps = null)
    {
        caps ??= Limits.StringCaps;
        var output = new List<string>();
        Walk(document, 1, string.Empty, "$");
        return output;

        void Walk(JsonElement v, int depth, string key, string path)
        {
            switch (v.ValueKind)
            {
                case JsonValueKind.Object:
                    if (depth > Limits.MaxDepth)
                    {
                        output.Add(Text.Format($"{path}: nested deeper than {Limits.MaxDepth}"));
                        return;
                    }

                    var members = v.EnumerateObject().OrderBy(m => m.Name, StringComparer.Ordinal).ToList();
                    foreach (var m in members)
                    {
                        Walk(m.Value, depth + 1, m.Name, path + "." + m.Name);
                    }

                    if (key == "port" && v.TryGetProperty("requires_data", out var data) && data.ValueKind == JsonValueKind.Array)
                    {
                        var count = 0;
                        foreach (var d in data.EnumerateArray())
                        {
                            if (d.ValueKind == JsonValueKind.Object && d.TryGetProperty("one_of", out var group)
                                && group.ValueKind == JsonValueKind.Array)
                            {
                                foreach (var g in group.EnumerateArray())
                                {
                                    if (g.ValueKind == JsonValueKind.Array)
                                    {
                                        count += g.GetArrayLength();
                                    }
                                }
                            }
                            else
                            {
                                count++;
                            }
                        }

                        if (count > Limits.MaxRequiredData)
                        {
                            output.Add(Text.Format($"{path}.requires_data: {count} files, above {Limits.MaxRequiredData}"));
                        }
                    }

                    break;
                case JsonValueKind.Array:
                    if (depth > Limits.MaxDepth)
                    {
                        output.Add(Text.Format($"{path}: nested deeper than {Limits.MaxDepth}"));
                        return;
                    }

                    var bound = key switch
                    {
                        "items" => Limits.MaxPageItems,
                        "manifest" => Limits.MaxManifestFiles,
                        "packages" => Limits.MaxPackages,
                        "tags" => Limits.MaxTags,
                        "accept" => Limits.MaxAccept,
                        _ => 0,
                    };
                    var count2 = v.GetArrayLength();
                    if (bound > 0 && count2 > bound)
                    {
                        output.Add(Text.Format($"{path}: {count2} items, above {bound}"));
                    }

                    var item = key == "tags" ? "tag" : key;
                    var i = 0;
                    foreach (var e in v.EnumerateArray())
                    {
                        Walk(e, depth + 1, item, Text.Format($"{path}[{i}]"));
                        i++;
                    }

                    break;
                case JsonValueKind.String:
                    var limit = key == "tag" ? Limits.MaxTag : caps.TryGetValue(key, out var c) ? c : Limits.MaxString;
                    var size = Encoding.UTF8.GetByteCount(v.GetString()!);
                    if (size > limit)
                    {
                        output.Add(Text.Format($"{path}: {size} bytes, above {limit}"));
                    }

                    break;
                default:
                    break;
            }
        }
    }

    private static void CheckNumbers(JsonElement v, string where)
    {
        switch (v.ValueKind)
        {
            case JsonValueKind.Number:
                var text = v.GetRawText();
                if (text.AsSpan().IndexOfAny(".eE") < 0)
                {
                    if (!long.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var n)
                        || n > Limits.MaxIJsonInteger || n < -Limits.MaxIJsonInteger)
                    {
                        throw new DocumentException(
                            where, "not JSON (the integer " + Text.Truncate(text, 20) + " is beyond 2**53 - 1)");
                    }
                }
                else if (!double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out var d)
                    || double.IsInfinity(d))
                {
                    throw new DocumentException(
                        where, "not JSON (the number " + Text.Truncate(text, 20) + " is beyond a double's range)");
                }

                break;
            case JsonValueKind.Array:
                foreach (var e in v.EnumerateArray())
                {
                    CheckNumbers(e, where);
                }

                break;
            case JsonValueKind.Object:
                foreach (var m in v.EnumerateObject())
                {
                    CheckNumbers(m.Value, where);
                }

                break;
            default:
                break;
        }
    }

    // Whether the raw bytes escape a UTF-16 surrogate that has no partner (RFC 7493 § 2.1).
    private static bool HasLoneSurrogate(ReadOnlySpan<byte> raw)
    {
        for (var i = 0; i + 1 < raw.Length; i++)
        {
            if (raw[i] != (byte)'\\')
            {
                continue;
            }

            if (raw[i + 1] != (byte)'u')
            {
                i++; // an escaped character: skip it, so that \\u is not a \u
                continue;
            }

            if (!TryHex4(raw, i + 2, out var unit))
            {
                continue;
            }

            if (unit is >= 0xD800 and < 0xDC00)
            {
                if (i + 11 < raw.Length && raw[i + 6] == (byte)'\\' && raw[i + 7] == (byte)'u'
                    && TryHex4(raw, i + 8, out var low) && low is >= 0xDC00 and < 0xE000)
                {
                    i += 11;
                    continue;
                }

                return true;
            }

            if (unit is >= 0xDC00 and < 0xE000)
            {
                return true;
            }

            i += 5;
        }

        return false;
    }

    private static bool TryHex4(ReadOnlySpan<byte> raw, int at, out int value)
    {
        value = 0;
        if (at + 4 > raw.Length)
        {
            return false;
        }

        return int.TryParse(Encoding.ASCII.GetString(raw.Slice(at, 4)), NumberStyles.AllowHexSpecifier,
            CultureInfo.InvariantCulture, out value);
    }
}
