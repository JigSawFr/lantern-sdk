// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Text.RegularExpressions;

namespace Lantern.Server;

public sealed partial class LanternServer
{
    private abstract record Asked;

    private sealed record Ignored : Asked;

    private sealed record Unsatisfiable : Asked;

    private sealed record Bytes(long First, long Last) : Asked;

    // A number too large for 64 bits reads as the largest: a range beyond the file.
    private static long Number(string digits) =>
        long.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : long.MaxValue;

    private static Asked ParseRange(string header, long size)
    {
        var m = ByteRange().Match(header);
        if (!m.Success)
        {
            return new Ignored();
        }

        string first = m.Groups[1].Value, last = m.Groups[2].Value;
        if (first.Length == 0 && last.Length == 0)
        {
            return new Ignored();
        }

        if (first.Length == 0)
        {
            // A suffix: the last n bytes.
            var n = Number(last);
            return n == 0 || size == 0 ? new Unsatisfiable() : new Bytes(size > n ? size - n : 0, size - 1);
        }

        var start = Number(first);
        var end = size > 0 ? size - 1 : 0;
        if (last.Length > 0)
        {
            end = Number(last);
            if (end < start)
            {
                return new Ignored();
            }
        }

        return start >= size ? new Unsatisfiable() : new Bytes(start, Math.Min(end, size - 1));
    }

    private static ServerReply ServeFile(ServerRequest request, LibraryFile file)
    {
        string digest;
        try
        {
            digest = Digests.FormatDigest(file.Sha256);
        }
        catch (ArgumentException)
        {
            throw ServerProblemException.Internal();
        }

        var headers = new Headers();
        SetCaching(headers, request);
        headers
            .Set("Content-Type", file.ContentType.Length == 0 ? "application/octet-stream" : file.ContentType)
            .Set("Accept-Ranges", "bytes")
            .Set("ETag", file.ETag)
            .Set("Repr-Digest", digest);
        var status = 200;
        long first = 0;
        var last = file.Size > 0 ? file.Size - 1 : 0;
        var asked = request.Headers["Range"];
        if (asked is not null)
        {
            var ifRange = (request.Headers["If-Range"] ?? string.Empty).Trim();
            if (ifRange.Length == 0 || ifRange == file.ETag)
            {
                switch (ParseRange(asked, file.Size))
                {
                    case Unsatisfiable:
                        throw new ServerProblemException(416, "bad_request", Text.Format($"The file is {file.Size} bytes."))
                            .WithHeader("Content-Range", Text.Format($"bytes */{file.Size}"));
                    case Bytes(var a, var b):
                        status = 206;
                        first = a;
                        last = b;
                        headers.Set("Content-Range", Text.Format($"bytes {first}-{last}/{file.Size}"));
                        break;
                }
            }
        }

        var length = file.Size > 0 ? last - first + 1 : 0;
        headers.Set("Content-Length", Text.Format($"{length}"));
        return request.Method == "HEAD" || length == 0
            ? new ServerReply(status, headers)
            : new ServerReply(status, headers, new StreamBody(file.Open(first, last + 1), length));
    }

    [GeneratedRegex(@"^\s*bytes\s*=\s*(\d*)\s*-\s*(\d*)\s*\z", RegexOptions.CultureInvariant)]
    private static partial Regex ByteRange();
}
