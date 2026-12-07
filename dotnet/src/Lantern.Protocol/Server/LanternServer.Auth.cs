// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.RegularExpressions;

namespace Lantern.Server;

public sealed partial class LanternServer
{
    /// <summary>What <see cref="ServerAuth"/> must be for the server to start: the name of the option and what it takes; <c>null</c> when it is fit.</summary>
    private static (string Name, string Detail)? ValidAuth(ServerAuth auth)
    {
        if (auth.Skew < Signatures.MinSkew || auth.Skew > Signatures.MaxSkew)
        {
            return ("auth.skew", "60 to 900 seconds (SPEC.md § 5.4)");
        }

        if (auth.PairInterval < 1 || auth.PairInterval > 60)
        {
            return ("auth.pair_interval", "1 to 60 seconds (SPEC.md § 5.2)");
        }

        if (auth.PairExpires < 1 || auth.PairExpires > 600)
        {
            return ("auth.pair_expires", "1 to 600 seconds: a code lives 10 minutes at most (SPEC.md § 5.2)");
        }

        if (!auth.PairPath.StartsWith('/') || auth.PairPath.Length < 2)
        {
            return ("auth.pair_path", "a path such as /pair");
        }

        if (auth.PairRate.Count < 1 || auth.PairRate.Window < 1)
        {
            return ("auth.pair_rate", "a count and a window above zero");
        }

        if (auth.PairAttempts.Count < 1 || auth.PairAttempts.Window < 1)
        {
            return ("auth.pair_attempts", "a count and a window above zero");
        }

        if (auth.NonceLimit < 1)
        {
            return ("auth.nonce_limit", "at least one nonce");
        }

        if (auth.Spki is { } spki && !SpkiForm.IsMatch(spki))
        {
            return ("auth.spki", "the 64 hex digits of a SHA-256 (SPEC.md § 5.3)");
        }

        if (auth.TokenLifetime is < 1)
        {
            return ("auth.token_lifetime", "a lifetime above zero");
        }

        return null;
    }

    private static Caller Anonymous(bool isPublic) =>
        new(CallerState.Anonymous, isPublic ? ["library"] : []);

    /// <summary>Who calls (SPEC.md § 5.1, § 5.4), and what they may do.</summary>
    private async Task<Caller> CallerOfAsync(ServerRequest request, CancellationToken ct, bool signed = true)
    {
        var header = request.Headers["Authorization"]?.Trim();
        var present = !string.IsNullOrEmpty(header);
        if (_gate is not { } gate)
        {
            if (!present)
            {
                return Anonymous(true);
            }

            var (scheme, value) = SplitAuthorization(header!);
            if (!scheme.Equals("bearer", StringComparison.OrdinalIgnoreCase) || value.Trim().Length == 0)
            {
                throw ServerProblemException.Unauthorized(
                    "This server takes no token: Authorization: Bearer <token> is the only scheme, and none is needed here.");
            }

            throw ServerProblemException.Unauthorized("Unknown, revoked or expired token.", invalidToken: true);
        }

        if (!present)
        {
            return Anonymous(gate.Auth.Public);
        }

        var (kind, token) = SplitAuthorization(header!);
        token = token.Trim();
        if (!kind.Equals("bearer", StringComparison.OrdinalIgnoreCase) || token.Length == 0)
        {
            throw ServerProblemException.Unauthorized("Send a token from pairing: Authorization: Bearer <token>.");
        }

        var invalid = ServerProblemException.Unauthorized("Unknown, revoked or expired token.", invalidToken: true);
        var record = await gate.Auth.Tokens.FindAsync(TokenStore.Hash(token), ct).ConfigureAwait(false) ?? throw invalid;
        if (record.Expires is { } expires && Now() >= expires)
        {
            throw invalid;
        }

        var account = await gate.Auth.Accounts.AccountAsync(record.Account, ct).ConfigureAwait(false) ?? throw invalid;
        var key = record.Key;
        if (!signed)
        {
            // A stream already open: its request was signed when it opened
        }
        else if (key is { } bound)
        {
            CheckSignature(request, bound, withToken: true);
        }
        else if (!gate.Auth.BearerOnly)
        {
            throw SignatureProblem(
                "signature_required",
                "This server takes only tokens bound to a device key: pair this device again, with a key.",
                withToken: true,
                request,
                default);
        }

        if (signed)
        {
            CheckDigest(request, _bodyMax);
        }

        return new Caller(
            account.Frozen ? CallerState.Frozen : CallerState.Active,
            [.. record.Scopes.Where(account.Scopes.Contains)])
        {
            Name = account.Name,
            Bound = key is not null,
            RatingCap = Ratings.StricterCap(record.RatingCap, account.RatingCap),
            DeviceId = record.Id,
            Device = record.Device,
        };
    }

    private static (string Scheme, string Value) SplitAuthorization(string header)
    {
        var space = header.IndexOf(' ', StringComparison.Ordinal);
        return space < 0 ? (header, string.Empty) : (header[..space], header[(space + 1)..]);
    }

    private static ServerProblemException SignatureProblem(string code, string detail, bool withToken, ServerRequest request, ReadOnlySpan<byte> key)
    {
        var problem = new ServerProblemException(
            401,
            code,
            detail,
            code switch
            {
                "signature_required" => "Signature required",
                "signature_expired" => "Signature expired",
                "signature_replayed" => "Signature replayed",
                _ => "Signature invalid",
            });
        return problem
            .WithHeader("WWW-Authenticate", withToken ? "Bearer realm=\"lantern\", error=\"invalid_token\"" : "Bearer realm=\"lantern\"")
            .WithHeader("Accept-Signature", Signatures.AcceptSignatureHeader(withToken, request.Body.Length > 0, key.IsEmpty ? null : Signatures.KeyId(key)));
    }

    /// <summary>Checks a request's signature by <paramref name="key"/>, in the order of SPEC.md § 5.4.</summary>
    private void CheckSignature(ServerRequest request, ReadOnlySpan<byte> key, bool withToken)
    {
        if (_gate is not { } gate)
        {
            return;
        }

        var host = request.Headers["Host"] ?? string.Empty;
        var target = request.Query.Length == 0 ? request.Path : request.Path + "?" + request.Query;
        string uri;
        try
        {
            uri = Signatures.ReceivedUri(request.Secure ? "https" : "http", host, target);
        }
        catch (DocumentException)
        {
            throw ServerProblemException.BadRequest("A signed request names its host: send Host.");
        }

        try
        {
            Signatures.VerifyRequest(
                request.Method,
                uri,
                new RequestHeaders(
                    request.Headers["Authorization"],
                    request.Headers["Content-Digest"],
                    request.Headers["Signature-Input"],
                    request.Headers["Signature"]),
                key,
                withToken,
                request.Body.Length > 0,
                gate.Nonces,
                Now(),
                gate.Auth.Skew);
        }
        catch (SignatureRefusedException refused)
        {
            throw SignatureProblem(refused.Code, refused.Message[(refused.Code.Length + 2)..], withToken, request, key);
        }
        catch (NonceCacheFullException)
        {
            throw ServerProblemException.SlowDown(1, "Too many signed requests are being tracked; try again in a moment.");
        }
    }

    /// <summary>A body with a <c>Content-Digest</c> that does not match it is a 422 (SPEC.md § 2.2).</summary>
    private static void CheckDigest(ServerRequest request, int limit)
    {
        if (request.Body.IsEmpty || request.Body.Length > limit)
        {
            return;
        }

        var header = request.Headers["Content-Digest"];
        if (header is null)
        {
            return;
        }

        var hex = Digests.DigestSha256(header);
        if (hex.Length > 0 && hex != Digests.Sha256Hex(request.Body.Span))
        {
            throw new ServerProblemException(422, "digest_mismatch", "The body does not match its Content-Digest.");
        }
    }

    [GeneratedRegex("^[0-9a-fA-F]{64}\\z", RegexOptions.CultureInvariant)]
    private static partial Regex SpkiPattern();

    private static readonly Regex SpkiForm = SpkiPattern();

    /// <summary>What the pairing and the signatures keep between requests.</summary>
    private sealed class Gate(ServerAuth auth)
    {
        public ServerAuth Auth { get; } = auth;

        public NonceCache Nonces { get; } = new(keep: 2.0 * auth.Skew, limit: auth.NonceLimit);

        public PairTable Table { get; } = new(auth);
    }

    /// <summary>The bytes of <paramref name="text"/> in UTF-8, for a comparison in constant time.</summary>
    private static byte[] Utf8(string text) => Encoding.UTF8.GetBytes(text);
}
