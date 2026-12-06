// SPDX-License-Identifier: MIT

namespace Lantern.Server;

/// <summary>Grants (SPEC.md § 19.3) and chunk indexes (SPEC.md § 22).</summary>
public sealed partial class LanternServer
{
    /// <summary>
    /// The size of the file with this SHA-256 that the caller may read (an app's or a homebrew package's, of its
    /// platform, within its rating cap: SPEC.md § 5.6); <c>null</c> as for a file the server does not have.
    /// </summary>
    private async Task<long?> VisibleFileAsync(ServerRequest request, Caller caller, string sha, CancellationToken ct)
    {
        if (!Vocabulary.IsLowerSha256(sha))
        {
            return null;
        }

        var q = Query(request);
        var platform = PlatformOf(request, q, required: false);
        var hider = await HiderAsync(caller, ct).ConfigureAwait(false);
        foreach (var a in await AllAppsAsync(ct).ConfigureAwait(false))
        {
            if (a.Sha256 == sha && (platform is null || a.Platform == platform) && !hider.Hides(a.Platform, a.TitleId))
            {
                return a.Size;
            }
        }

        if (_library.Offers("homebrew"))
        {
            foreach (var e in await _library.HomebrewAsync(Languages(request), ct).ConfigureAwait(false))
            {
                if ((platform is not null && e.Platform != platform) || hider.HidesRated(e.Ratings))
                {
                    continue;
                }

                foreach (var p in new[] { e.Package }.Concat(e.Packages ?? []))
                {
                    if (p.Sha256 == sha)
                    {
                        return p.Size;
                    }
                }
            }
        }

        return null;
    }

    /// <summary><c>GET &lt;base&gt;/v1/grants/sha256/{sha}</c> (SPEC.md § 19.3): a grant, signed by the server's key, to read that file from a peer.</summary>
    private async Task<ServerReply> GrantAsync(ServerRequest request, Caller caller, string sha, CancellationToken ct)
    {
        if (!Vocabulary.IsLowerSha256(sha))
        {
            throw ServerProblemException.NotFound("No such file on this server.");
        }

        var size = await VisibleFileAsync(request, caller, sha, ct).ConfigureAwait(false)
            ?? throw ServerProblemException.NotFound("No such file on this server, or not for this caller.");
        var exp = Now() + _grantLifetime;
        var reply = JsonReply(request, 200, new Grant
        {
            Schema = Documents.Schema,
            Sha256 = sha,
            Size = size,
            GrantValue = PeerRules.SignGrant(_grantKey!, Uid, sha, size, exp),
            Expires = ServerTime.FormatRfc3339(exp),
        }.ToJson());
        reply.Headers.Set("Cache-Control", "no-store");
        reply.Headers.Remove("ETag");
        return reply;
    }

    /// <summary><c>GET &lt;base&gt;/v1/chunks/sha256/{sha}</c> (SPEC.md § 22.1): the chunk index of a file the caller may read, as the library keeps it.</summary>
    private async Task<ServerReply> ChunksRouteAsync(ServerRequest request, Caller caller, string sha, CancellationToken ct)
    {
        if (!Vocabulary.IsLowerSha256(sha))
        {
            throw ServerProblemException.NotFound("A file is named by its SHA-256, lower-case hex.");
        }

        if (await VisibleFileAsync(request, caller, sha, ct).ConfigureAwait(false) is null)
        {
            throw ServerProblemException.NotFound("No such file on this server, or not for this caller.");
        }

        var raw = await _library.ChunksAsync(sha, ct).ConfigureAwait(false)
            ?? throw ServerProblemException.NotFound("This file has no chunk index: read it whole.");

        // What an address names by its SHA-256 never changes: a long lifetime and immutable, private when the caller's
        // grants decide who may read it (SPEC.md § 14, L-14-5)
        var reply = BytesReply(request, 200, raw);
        var kind = request.Headers.Contains("Authorization") ? "private" : "public";
        reply.Headers.Set("Cache-Control", kind + ", max-age=31536000, immutable");
        return reply;
    }
}
