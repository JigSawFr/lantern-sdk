// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Text;

namespace Lantern;

/// <summary>Text from a server, made safe to show.</summary>
public static class Text
{
    /// <summary>Cuts <paramref name="text"/> to <paramref name="limit"/> UTF-8 bytes, on a character's boundary.</summary>
    public static string Clip(string text, int limit)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (Encoding.UTF8.GetByteCount(text) <= limit)
        {
            return text;
        }

        var bytes = 0;
        var end = 0;
        foreach (var rune in text.EnumerateRunes())
        {
            bytes += rune.Utf8SequenceLength;
            if (bytes > limit)
            {
                break;
            }

            end += rune.Utf16SequenceLength;
        }

        return text[..end];
    }

    /// <summary>
    /// <paramref name="text"/> without control characters, within <paramref name="limit"/> bytes: what a
    /// client shows of a server's detail or motd (SPEC.md § 12). Line feeds stay.
    /// </summary>
    public static string Printable(string text, int limit)
    {
        ArgumentNullException.ThrowIfNull(text);
        var builder = new StringBuilder(text.Length);
        foreach (var rune in text.EnumerateRunes())
        {
            var c = rune.Value;
            if (c == '\n' || (c >= 32 && !(c >= 127 && c < 160)))
            {
                builder.Append(rune.ToString());
            }
        }

        return Clip(builder.ToString(), limit);
    }

    internal static string Truncate(string text, int length) =>
        text.Length > length ? text[..length] : text;

    internal static string Format(FormattableString text) => text.ToString(CultureInfo.InvariantCulture);
}
