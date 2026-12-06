// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Lantern;

/// <summary>
/// Canonical JSON (SPEC.md § 2.3): RFC 8785's JSON Canonicalization Scheme. What sync's merge rule
/// compares (§ 20.4) and what a chunk index is written in (§ 22.1) are canonical bytes.
/// </summary>
public static class Canonical
{
    /// <summary>
    /// The canonical JSON of <paramref name="value"/>, in UTF-8: no space; an object's members sorted by
    /// their names as UTF-16 code units; strings with only what JSON must escape escaped; numbers as
    /// ECMAScript writes them (1.0 is 1, -0.0 is 0, 1e21 is 1e+21).
    /// </summary>
    /// <exception cref="ArgumentException">A number beyond a double's range.</exception>
    public static byte[] Serialize(JsonElement value)
    {
        var builder = new StringBuilder();
        Write(builder, value);
        return Encoding.UTF8.GetBytes(builder.ToString());
    }

    /// <summary>The canonical JSON of a JSON tree (<see langword="null"/> is the JSON <c>null</c>).</summary>
    /// <exception cref="ArgumentException">Not JSON: a NaN or an infinity.</exception>
    public static byte[] Serialize(JsonNode? value)
    {
        try
        {
            using var document = JsonDocument.Parse(value is null ? "null" : value.ToJsonString());
            return Serialize(document.RootElement);
        }
        catch (Exception e) when (e is JsonException or ArgumentException)
        {
            throw new ArgumentException("Not JSON: " + e.Message, nameof(value), e);
        }
    }

    /// <summary>
    /// A JSON number as ECMAScript writes it (RFC 8785 § 3.2.2.3): an integer without a fraction or an
    /// exponent, the others in their shortest form that reads back the same.
    /// </summary>
    /// <exception cref="ArgumentException">NaN and an infinity, which I-JSON does not have.</exception>
    public static string Number(double x)
    {
        if (double.IsNaN(x) || double.IsInfinity(x))
        {
            throw new ArgumentException("JSON has no NaN nor infinity", nameof(x));
        }

        if (x == 0)
        {
            return "0";
        }

        var sign = string.Empty;
        if (x < 0)
        {
            sign = "-";
            x = -x;
        }

        // The shortest digits that read back the same ("R"), as the digits and where the point is:
        // the value is 0.<digits> x 10^n.
        var (digits, n) = ShortestDigits(x);
        var k = digits.Length;
        string body;
        if (k <= n && n <= 21)
        {
            body = digits + new string('0', n - k);
        }
        else if (0 < n && n <= 21)
        {
            body = digits[..n] + "." + digits[n..];
        }
        else if (-6 < n && n <= 0)
        {
            body = "0." + new string('0', -n) + digits;
        }
        else
        {
            body = digits[..1] + (k > 1 ? "." + digits[1..] : string.Empty)
                + "e" + (n > 0 ? "+" : "-") + Math.Abs(n - 1).ToString(CultureInfo.InvariantCulture);
        }

        return sign + body;
    }

    private static (string Digits, int N) ShortestDigits(double x)
    {
        var text = x.ToString("R", CultureInfo.InvariantCulture); // "123.45", "1E+21", "1.5E-07"
        var exponent = 0;
        var e = text.IndexOf('E', StringComparison.Ordinal);
        if (e >= 0)
        {
            exponent = int.Parse(text[(e + 1)..], NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture);
            text = text[..e];
        }

        var point = text.IndexOf('.', StringComparison.Ordinal);
        var integerPart = point < 0 ? text : text[..point];
        var fraction = point < 0 ? string.Empty : text[(point + 1)..];
        var all = integerPart + fraction;
        var n = integerPart.Length + exponent;
        var lead = 0;
        while (lead < all.Length - 1 && all[lead] == '0')
        {
            lead++;
        }

        all = all[lead..];
        n -= lead;
        return (all.TrimEnd('0'), n);
    }

    private static void Write(StringBuilder b, JsonElement v)
    {
        switch (v.ValueKind)
        {
            case JsonValueKind.Null or JsonValueKind.Undefined:
                b.Append("null");
                break;
            case JsonValueKind.True:
                b.Append("true");
                break;
            case JsonValueKind.False:
                b.Append("false");
                break;
            case JsonValueKind.String:
                WriteString(b, v.GetString()!);
                break;
            case JsonValueKind.Number:
                b.Append(NumberText(v.GetRawText()));
                break;
            case JsonValueKind.Array:
                b.Append('[');
                var first = true;
                foreach (var item in v.EnumerateArray())
                {
                    if (!first)
                    {
                        b.Append(',');
                    }

                    first = false;
                    Write(b, item);
                }

                b.Append(']');
                break;
            case JsonValueKind.Object:
                var members = v.EnumerateObject().ToList();
                members.Sort((x, y) => string.CompareOrdinal(x.Name, y.Name)); // UTF-16 code units
                b.Append('{');
                for (var i = 0; i < members.Count; i++)
                {
                    if (i > 0)
                    {
                        b.Append(',');
                    }

                    WriteString(b, members[i].Name);
                    b.Append(':');
                    Write(b, members[i].Value);
                }

                b.Append('}');
                break;
            default:
                throw new ArgumentException("Not JSON: " + v.ValueKind);
        }
    }

    private static string NumberText(string text)
    {
        if (text.AsSpan().IndexOfAny(".eE") < 0
            && long.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var n)
            && n <= Limits.MaxIJsonInteger && n >= -Limits.MaxIJsonInteger)
        {
            return n.ToString(CultureInfo.InvariantCulture);
        }

        if (!double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out var d) || double.IsInfinity(d))
        {
            throw new ArgumentException(
                "A number beyond a double's range is not I-JSON: " + Text.Truncate(text, 20));
        }

        return Number(d);
    }

    private static void WriteString(StringBuilder b, string s)
    {
        b.Append('"');
        foreach (var c in s)
        {
            switch (c)
            {
                case '"': b.Append("\\\""); break;
                case '\\': b.Append("\\\\"); break;
                case '\b': b.Append("\\b"); break;
                case '\f': b.Append("\\f"); break;
                case '\n': b.Append("\\n"); break;
                case '\r': b.Append("\\r"); break;
                case '\t': b.Append("\\t"); break;
                default:
                    if (c < 0x20)
                    {
                        b.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                    }
                    else
                    {
                        b.Append(c);
                    }

                    break;
            }
        }

        b.Append('"');
    }
}
