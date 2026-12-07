// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Text.RegularExpressions;

namespace Lantern.Server;

/// <summary>Dates as the specification writes them: RFC 3339 in the documents, the HTTP date in the headers.</summary>
public static partial class ServerTime
{
    /// <summary>An RFC 3339 date in UTC (<c>2026-10-10T12:00:00Z</c>) from Unix seconds.</summary>
    public static string FormatRfc3339(long unix) =>
        DateTimeOffset.FromUnixTimeSeconds(unix).UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    /// <summary>An HTTP date (RFC 9110 § 5.6.7) from Unix seconds.</summary>
    public static string FormatHttpDate(long unix) =>
        DateTimeOffset.FromUnixTimeSeconds(unix).UtcDateTime.ToString("ddd, dd MMM yyyy HH:mm:ss 'GMT'", CultureInfo.InvariantCulture);

    /// <summary>Unix seconds of an RFC 3339 date, or <c>null</c> when it is not one.</summary>
    public static long? ParseRfc3339(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var m = Rfc3339().Match(text);
        if (!m.Success)
        {
            return null;
        }

        static int N(Group g) => int.Parse(g.Value, CultureInfo.InvariantCulture);
        int month = N(m.Groups[2]), day = N(m.Groups[3]), hour = N(m.Groups[4]), minute = N(m.Groups[5]), second = N(m.Groups[6]);
        if (month is < 1 or > 12 || day is < 1 or > 31 || hour > 23 || minute > 59 || second > 60)
        {
            return null;
        }

        try
        {
            var year = N(m.Groups[1]);
            var days = Math.Min(day, DateTime.DaysInMonth(year, month));
            var start = new DateTimeOffset(year, month, days, hour, minute, Math.Min(second, 59), TimeSpan.Zero);
            var unix = start.ToUnixTimeSeconds() + (day - days) * 86400L + (second == 60 ? 1 : 0);
            if (m.Groups[7].Success)
            {
                var offset = (N(m.Groups[8]) * 3600) + (N(m.Groups[9]) * 60);
                unix -= m.Groups[7].Value == "+" ? offset : -offset;
            }

            return unix;
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    [GeneratedRegex(@"^([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]+)?(?:[Zz]|([+-])([0-9]{2}):([0-9]{2}))\z", RegexOptions.CultureInvariant)]
    private static partial Regex Rfc3339();
}
