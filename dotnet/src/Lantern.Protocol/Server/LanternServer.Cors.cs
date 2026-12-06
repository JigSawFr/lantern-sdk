// SPDX-License-Identifier: MIT

using System.Text.RegularExpressions;

namespace Lantern.Server;

public sealed partial class LanternServer
{
    private const string CorsMethods = "GET, HEAD, POST, PUT, PATCH, DELETE";
    private const string CorsMaxAge = "600";

    private const string CorsExposed =
        "Date, ETag, Content-Range, Accept-Ranges, Repr-Digest, Retry-After, WWW-Authenticate, Accept-Signature, " +
        "Upload-Offset, Upload-Length, Lantern-Chunk-Size, Allow, Deprecation, Sunset, Link";

    private static readonly string[] CorsHeaders =
    [
        "Authorization", "Content-Type", "Content-Digest", "Signature", "Signature-Input", "Accept-Schema",
        "Lantern-Platform", "Lantern-Save-Kind", "Lantern-Save-Slot", "Lantern-Game-Version", "Lantern-Profile",
        "Lantern-Note", "Lantern-Save-Encryption", "Upload-Offset", "If-Match", "If-None-Match", "If-Range", "Range",
        "Last-Event-ID",
    ];

    private static readonly Regex OriginForm = OriginPattern();

    private bool CorsRoute(string path) => path == WellKnown || path.StartsWith(Base + "/", StringComparison.Ordinal);

    private string? CorsAllow(ServerRequest request)
    {
        var origin = request.Headers["Origin"]?.Trim();
        if (string.IsNullOrEmpty(origin) || _origins.Count == 0 || !CorsRoute(request.Path))
        {
            return null;
        }

        if (_origins.Contains("*"))
        {
            return "*";
        }

        return _origins.Contains(origin) ? origin : null;
    }

    private ServerReply Preflight(ServerRequest request)
    {
        if (CorsAllow(request) is null || request.Headers["Access-Control-Request-Method"] is null)
        {
            return ProblemReply(request, ServerProblemException.MethodNotAllowed(CorsMethods.Split(", ")));
        }

        var allowed = new List<string>();
        foreach (var raw in (request.Headers["Access-Control-Request-Headers"] ?? string.Empty).Split(','))
        {
            var name = raw.Trim();
            if (name.Length == 0)
            {
                continue;
            }

            allowed.AddRange(CorsHeaders.Where(known => name.Equals(known, StringComparison.OrdinalIgnoreCase)));
        }

        var headers = new Headers()
            .Set("Access-Control-Allow-Methods", CorsMethods)
            .Set("Access-Control-Allow-Headers", string.Join(", ", allowed.Count == 0 ? CorsHeaders : allowed))
            .Set("Access-Control-Max-Age", CorsMaxAge)
            .Set("Cache-Control", "no-store")
            .Set("Vary", "Access-Control-Request-Headers")
            .Set("Content-Length", "0");
        if ((request.Headers["Access-Control-Request-Private-Network"] ?? string.Empty).Trim().Equals("true", StringComparison.OrdinalIgnoreCase))
        {
            headers.Set("Access-Control-Allow-Private-Network", "true");
        }

        return new ServerReply(204, headers);
    }

    private void Decorate(ServerRequest request, ServerReply reply)
    {
        // Every answer carries `Date`, for the client whose clock is wrong (SPEC.md § 5.4, L-5.4-7).
        reply.Headers.Set("Date", ServerTime.FormatHttpDate(Now()));
        var allow = CorsAllow(request);
        if (allow is not null)
        {
            reply.Headers.Set("Access-Control-Allow-Origin", allow);
            if (!(reply.Status == 204 && request.Method == "OPTIONS"))
            {
                reply.Headers.Set("Access-Control-Expose-Headers", CorsExposed);
            }
        }

        if (_origins.Count > 0 && !_origins.Contains("*") && CorsRoute(request.Path))
        {
            var vary = reply.Headers["Vary"] ?? string.Empty;
            if (vary.Length == 0)
            {
                reply.Headers.Set("Vary", "Origin");
            }
            else if (!vary.Split(',').Any(token => token.Trim().Equals("origin", StringComparison.OrdinalIgnoreCase)))
            {
                reply.Headers.Set("Vary", vary + ", Origin");
            }
        }

        if (_hsts || request.Secure)
        {
            reply.Headers.Set("Strict-Transport-Security", Text.Format($"max-age={_hstsAge}"));
        }
    }

    [GeneratedRegex(@"^https?://[A-Za-z0-9.-]+(?::[0-9]{1,5})?\z|^https?://\[[0-9A-Fa-f:.]+\](?::[0-9]{1,5})?\z", RegexOptions.CultureInvariant)]
    private static partial Regex OriginPattern();

    [GeneratedRegex(@"^[0-9a-f]{8}-[0-9a-f]{4}-[47][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z", RegexOptions.CultureInvariant)]
    private static partial Regex UidPattern();
}
