// SPDX-License-Identifier: MIT

using System.IO.Compression;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Lantern.Server;

public sealed partial class LanternServer
{
    private const int CompressFrom = 512;

    private static readonly JsonSerializerOptions Plain = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    /// <summary>Sets <c>Vary</c> and <c>Cache-Control</c> of an answer to <paramref name="request"/> (SPEC.md § 14).</summary>
    private static void SetCaching(Headers headers, ServerRequest request)
    {
        headers.Set("Vary", "Authorization, Lantern-Platform, Accept-Language");
        headers.Set("Cache-Control", request.Headers.Contains("Authorization") ? "private" : "no-cache");
    }

    /// <summary>
    /// The coding <c>Accept-Encoding</c> asks for (SPEC.md § 2.1) among those the server writes: the one with the
    /// highest weight, <c>*</c> standing for the codings not named. <c>null</c> when the client takes none of them,
    /// and JSON is sent as it is.
    /// </summary>
    private static string? ChooseCoding(string header)
    {
        var accepted = new Dictionary<string, double>(StringComparer.Ordinal);
        foreach (var part in header.Split(','))
        {
            var pieces = part.Trim().Split(';');
            var name = pieces[0].Trim().ToLowerInvariant();
            if (name.Length == 0)
            {
                continue;
            }

            var q = 1.0;
            foreach (var param in pieces.Skip(1))
            {
                var kv = param.Trim().Split('=');
                if (kv.Length == 2 && kv[0].Trim().Equals("q", StringComparison.OrdinalIgnoreCase))
                {
                    q = double.TryParse(kv[1].Trim(), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var weight) ? weight : 0.0;
                }
            }

            accepted[name] = q;
        }

        string? best = null;
        var top = 0.0;
        foreach (var coding in new[] { "gzip" })
        {
            var q = accepted.TryGetValue(coding, out var named) ? named : accepted.GetValueOrDefault("*");
            if (q > top)
            {
                best = coding;
                top = q;
            }
        }

        return best;
    }

    /// <summary><c>If-None-Match</c> as HTTP says (SPEC.md § 14): <c>*</c>, or a tag compared weakly.</summary>
    private static bool ETagMatches(string header, string etag) => header.Split(',').Any(raw =>
    {
        var tag = raw.Trim();
        if (tag.StartsWith("W/", StringComparison.Ordinal))
        {
            tag = tag[2..];
        }

        return tag == "*" || tag == etag;
    });

    /// <summary>
    /// An answer with a document: a strong <c>ETag</c> on a 200 to GET or HEAD, 304 for an <c>If-None-Match</c>
    /// that holds it (SPEC.md § 14), compressed as <c>Accept-Encoding</c> asks, with an <c>ETag</c> of its own
    /// (SPEC.md § 2.1). A document is written as I-JSON: UTF-8, no byte order mark.
    /// </summary>
    private static ServerReply JsonReply(ServerRequest request, int status, JsonNode document)
    {
        var body = Encoding.UTF8.GetBytes(document.ToJsonString(Plain));
        var headers = new Headers();
        SetCaching(headers, request);
        headers.Set("Vary", "Authorization, Lantern-Platform, Accept-Language, Accept-Encoding");
        headers.Set("Content-Type", "application/json");
        var tag = Digests.Sha256Hex(body)[..32];
        if (body.Length >= CompressFrom && ChooseCoding(request.Headers["Accept-Encoding"] ?? string.Empty) == "gzip")
        {
            using var packed = new MemoryStream();
            using (var gzip = new GZipStream(packed, CompressionLevel.Optimal, leaveOpen: true))
            {
                gzip.Write(body);
            }

            body = packed.ToArray();
            headers.Set("Content-Encoding", "gzip");
            tag += "-gzip";
        }

        var head = request.Method == "HEAD";
        if (status == 200 && (request.Method == "GET" || head))
        {
            var etag = "\"" + tag + "\"";
            headers.Set("ETag", etag);
            if (ETagMatches(request.Headers["If-None-Match"] ?? string.Empty, etag))
            {
                headers.Remove("Content-Type");
                headers.Remove("Content-Encoding");
                headers.Set("Content-Length", "0");
                return new ServerReply(304, headers);
            }
        }

        headers.Set("Content-Length", Text.Format($"{body.Length}"));
        return new ServerReply(status, headers, head ? EmptyBody.Instance : new BytesBody(body));
    }

    /// <summary>An answer with an error: the document, never a 2xx, no body for a HEAD.</summary>
    private static ServerReply ProblemReply(ServerRequest request, ServerProblemException problem)
    {
        var body = Encoding.UTF8.GetBytes(problem.ToJson().ToJsonString(Plain));
        var headers = new Headers();
        SetCaching(headers, request);
        foreach (var (name, value) in problem.Headers)
        {
            headers.Set(name, value);
        }

        headers.Set("Content-Type", "application/problem+json");
        headers.Set("Content-Language", ServerProblemException.Language);
        headers.Set("Content-Length", Text.Format($"{body.Length}"));
        return new ServerReply(problem.Status, headers, request.Method == "HEAD" ? EmptyBody.Instance : new BytesBody(body));
    }

    /// <summary>
    /// The query as SPEC.md § 2.4 reads it: a parameter given twice is a 400, a parameter with an empty value is
    /// absent.
    /// </summary>
    private static Dictionary<string, string> Query(ServerRequest request)
    {
        var all = new Dictionary<string, string>(StringComparer.Ordinal);
        if (request.Query.Length > 0)
        {
            foreach (var pair in request.Query.Split('&'))
            {
                if (pair.Length == 0)
                {
                    continue;
                }

                var cut = pair.IndexOf('=', StringComparison.Ordinal);
                var key = PercentDecode(cut < 0 ? pair : pair[..cut], plus: true);
                var value = cut < 0 ? string.Empty : PercentDecode(pair[(cut + 1)..], plus: true);
                if (key is null || value is null)
                {
                    throw ServerProblemException.BadRequest("The query is not percent-encoded text.");
                }

                // An empty value is absent, but a second one of its name still counts.
                if (!all.TryAdd(key, value))
                {
                    throw ServerProblemException.BadRequest("Each query parameter is given once.");
                }
            }
        }

        return all.Where(e => e.Value.Length > 0).ToDictionary(e => e.Key, e => e.Value, StringComparer.Ordinal);
    }

    /// <summary>
    /// The platform the client named (SPEC.md § 4.3): <c>?platform=</c>, else the <c>Lantern-Platform</c> header;
    /// <c>null</c> for every platform. A name that is not a platform's is a 400, and none where
    /// <paramref name="required"/>.
    /// </summary>
    private static string? PlatformOf(ServerRequest request, Dictionary<string, string> query, bool required)
    {
        var name = query.GetValueOrDefault("platform") ?? request.Headers["Lantern-Platform"]?.Trim();
        if (string.IsNullOrEmpty(name))
        {
            return required
                ? throw ServerProblemException.BadRequest("Name a platform: Lantern-Platform or ?platform= (SPEC.md § 4.3).")
                : null;
        }

        return Vocabulary.IsPlatform(name) ? name : throw ServerProblemException.BadRequest("That is not a platform's name.");
    }

    /// <summary>
    /// A request document read as SPEC.md § 3.2 and § 12 say: 413 above the limit, 400 when it is not JSON, beyond
    /// SPEC.md § 13 or without an integer <c>schema</c>, 422 <c>unsupported_schema</c> for a schema this server cannot
    /// read.
    /// </summary>
    private static JsonElement DocumentOf(ServerRequest request, int limit = DocumentLimit)
    {
        var parts = (request.Headers["Content-Type"] ?? string.Empty).Split(';');
        var essence = parts[0].Trim().ToLowerInvariant();
        var charsetOk = true;
        foreach (var param in parts.Skip(1))
        {
            var kv = param.Trim().Split('=');
            if (kv.Length == 2 && kv[0].Trim().Equals("charset", StringComparison.OrdinalIgnoreCase))
            {
                var value = kv[1].Trim();
                if (value.Length >= 2 && value.StartsWith('"') && value.EndsWith('"'))
                {
                    value = value[1..^1];
                }

                charsetOk = value.Equals("utf-8", StringComparison.OrdinalIgnoreCase);
            }
        }

        if (essence != "application/json" || !charsetOk)
        {
            throw ServerProblemException.BadRequest("The body is application/json.");
        }

        if (request.Body.Length > limit)
        {
            throw new ServerProblemException(413, "too_large", Text.Format($"At most {limit} bytes here."));
        }

        JsonElement value2;
        try
        {
            value2 = LanternJson.Load(request.Body.Span, new LoadOptions { Limit = limit, Where = "the body" });
        }
        catch (DocumentException error)
        {
            throw ServerProblemException.BadRequest("The body is not a document this server can read. " + error.Message);
        }

        long version;
        try
        {
            version = Documents.SchemaOf(value2, "the body");
        }
        catch (DocumentException)
        {
            throw ServerProblemException.BadRequest("The body is an object with an integer schema.");
        }

        return version > Documents.Schema
            ? throw new ServerProblemException(
                422,
                "unsupported_schema",
                Text.Format($"This server reads schema {Documents.Schema} here, not {version}."),
                "Unsupported schema")
            : value2;
    }
}
