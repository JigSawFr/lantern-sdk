// SPDX-License-Identifier: MIT

using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json.Nodes;

namespace Lantern;

/// <summary>What a list of homebrew asks (SPEC.md § 8.5); every option is optional.</summary>
public sealed record HomebrewOptions
{
    /// <summary>The platform, when it is not the client's.</summary>
    public string? Platform { get; init; }

    /// <summary>A text the name or the summary holds.</summary>
    public string? Q { get; init; }

    /// <summary>A kind (a lower-case word).</summary>
    public string? Kind { get; init; }

    /// <summary>A genre (a lower-case word).</summary>
    public string? Genre { get; init; }

    /// <summary>Items per page.</summary>
    public int? PageSize { get; init; }

    /// <summary>The cursor of the page to read.</summary>
    public string? Cursor { get; init; }
}

public sealed partial class LanternClient
{
    private static byte[] Json(JsonNode body) => Encoding.UTF8.GetBytes(body.ToJsonString());

    private async Task<string> ApiUrlAsync(string path, CancellationToken cancellationToken)
    {
        if (_base is null)
        {
            await HandshakeAsync(cancellationToken).ConfigureAwait(false);
        }

        return V1(path);
    }

    private static void CheckWord(string? value, string field)
    {
        if (value is not null && !Vocabulary.WordPattern().IsMatch(value))
        {
            throw new DocumentException(field, "a lower-case word of 1 to 32 letters, digits and _");
        }
    }

    /// <summary>One page of homebrew (SPEC.md § 8.5); <c>Next</c> is the cursor of the following page.</summary>
    /// <exception cref="DocumentException"><c>Kind</c> or <c>Genre</c> is not a word of the vocabulary's shape.</exception>
    public Task<HomebrewPage> HomebrewPageAsync(HomebrewOptions? options = null, CancellationToken cancellationToken = default)
    {
        options ??= new HomebrewOptions();
        CheckWord(options.Kind, "kind");
        CheckWord(options.Genre, "genre");
        var query = PlatformQuery(options.Platform);
        foreach (var (name, value) in new[] { ("q", options.Q), ("kind", options.Kind), ("genre", options.Genre) })
        {
            if (value is not null)
            {
                query.Add((name, value));
            }
        }

        query.AddRange(Listing(options.PageSize, options.Cursor));
        return GetAsync(new Call("homebrew", "/homebrew") { Query = query }, HomebrewPage.FromJson, cancellationToken);
    }

    /// <summary>Every homebrew entry, page by page, as they come.</summary>
    /// <exception cref="UnexpectedResponseException">The server gives the same cursor twice, or never stops giving pages.</exception>
    public async IAsyncEnumerable<Homebrew> HomebrewAsync(
        HomebrewOptions? options = null,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        var current = options ?? new HomebrewOptions();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        while (true)
        {
            if (seen.Count >= Limits.MaxPages)
            {
                throw new UnexpectedResponseException("homebrew: the server gave more pages than a client follows");
            }

            var page = await HomebrewPageAsync(current, cancellationToken).ConfigureAwait(false);
            foreach (var entry in page.Items)
            {
                yield return entry;
            }

            if (page.Next is not { } next)
            {
                yield break;
            }

            if (!seen.Add(next))
            {
                throw new UnexpectedResponseException("homebrew: the server gave the same cursor twice");
            }

            current = current with { Cursor = next };
        }
    }

    /// <summary>One homebrew entry (SPEC.md § 8.5), for <paramref name="platform"/> or the client's own.</summary>
    public Task<Homebrew> HomebrewEntryAsync(string id, string? platform = null, CancellationToken cancellationToken = default)
    {
        CheckId(id, "id");
        var call = new Call("homebrew entry", "/homebrew/" + Origins.Quote(id)) { Query = PlatformQuery(platform) };
        return GetAsync(call, Homebrew.FromJson, cancellationToken);
    }

    /// <summary>
    /// The homebrew with a newer build than the ones installed (SPEC.md § 8.6): <paramref name="installed"/> as
    /// <c>(id, build)</c>.
    /// </summary>
    /// <exception cref="DocumentException">There is no platform, nothing is installed, or an id or a build is wrong.</exception>
    public Task<HomebrewPage> HomebrewUpdatesPageAsync(
        IReadOnlyList<(string Id, long Build)> installed,
        HomebrewOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(installed);
        options ??= new HomebrewOptions();
        if (options.Platform is null && _options.Platform is null)
        {
            throw new DocumentException("platform", "homebrew updates need a platform (SPEC.md § 4.3)");
        }

        if (installed.Count == 0)
        {
            throw new DocumentException("installed", "name what is installed");
        }

        foreach (var (id, build) in installed)
        {
            CheckId(id, "installed");
            if (build < 0)
            {
                throw new DocumentException("installed", "a build is not negative");
            }
        }

        var body = new JsonObject
        {
            ["schema"] = Documents.Schema,
            ["installed"] = new JsonArray([.. installed.Select(i => (JsonNode)new JsonObject { ["id"] = i.Id, ["build"] = i.Build })]),
        };
        var query = PlatformQuery(options.Platform);
        query.AddRange(Listing(options.PageSize, options.Cursor));
        var call = new Call("homebrew updates", "/homebrew/updates") { Method = "POST", Query = query, Body = Json(body), JsonBody = true };
        return GetAsync(call, HomebrewPage.FromJson, cancellationToken);
    }

    /// <summary>Every update, page by page, as it comes (see <see cref="HomebrewUpdatesPageAsync"/>).</summary>
    /// <exception cref="UnexpectedResponseException">The server gives the same cursor twice, or never stops giving pages.</exception>
    public async IAsyncEnumerable<Homebrew> HomebrewUpdatesAsync(
        IReadOnlyList<(string Id, long Build)> installed,
        HomebrewOptions? options = null,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        var current = options ?? new HomebrewOptions();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        while (true)
        {
            if (seen.Count >= Limits.MaxPages)
            {
                throw new UnexpectedResponseException("homebrew updates: the server gave more pages than a client follows");
            }

            var page = await HomebrewUpdatesPageAsync(installed, current, cancellationToken).ConfigureAwait(false);
            foreach (var entry in page.Items)
            {
                yield return entry;
            }

            if (page.Next is not { } next)
            {
                yield break;
            }

            if (!seen.Add(next))
            {
                throw new UnexpectedResponseException("homebrew updates: the server gave the same cursor twice");
            }

            current = current with { Cursor = next };
        }
    }

    /// <summary>
    /// A package's file, once <see cref="HomebrewRules.CheckPackage"/> has checked its manifest and its author's
    /// signature, then checked against the package's <c>sha256</c> and <c>size</c> (SPEC.md § 8.3).
    /// </summary>
    /// <exception cref="IntegrityException">A digest or a signature that does not verify: nothing is downloaded.</exception>
    public Task DownloadPackageAsync(Homebrew entry, Package package, IDownloadSink sink, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(package);
        HomebrewRules.CheckPackage(entry, package);
        if (package.Size < 0)
        {
            throw new DocumentException("size", "a negative size");
        }

        return DownloadAsync(OnOriginUrl(package.File, "download"), sink, new Expected(package.Sha256, package.Size), true, cancellationToken);
    }

    // Cheats (SPEC.md § 10).

    /// <summary>The cheat sets of a title (SPEC.md § 10), for one build when <paramref name="buildId"/> is given.</summary>
    public Task<CheatSets> CheatSetsAsync(string titleId, string? buildId = null, string? platform = null, CancellationToken cancellationToken = default)
    {
        CheckId(titleId, "title_id");
        if (buildId is not null)
        {
            CheckId(buildId, "build_id");
        }

        var query = PlatformQuery(platform);
        query.Add(("title_id", titleId));
        if (buildId is not null)
        {
            query.Add(("build_id", buildId));
        }

        return GetAsync(new Call("cheats", "/cheats") { Query = query }, CheatSets.FromJson, cancellationToken);
    }

    /// <summary>A cheat set's text, checked against its <c>sha256</c> and <c>size</c> (1 MiB at most).</summary>
    /// <exception cref="DocumentException">The size is negative or above 1 MiB.</exception>
    public async Task<byte[]> CheatTextAsync(CheatSet set, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(set);
        if (set.Size < 0)
        {
            throw new DocumentException("size", "a negative size");
        }

        if (set.Size > Limits.MaxCheatSet)
        {
            throw new DocumentException("size", "a cheat set is 1 MiB at most");
        }

        CheckId(set.Id, "id");
        var url = await ApiUrlAsync("/cheats/" + Origins.Quote(set.Id), cancellationToken).ConfigureAwait(false);
        var sink = new MemorySink();
        await DownloadAsync(url, sink, new Expected(set.Sha256, set.Size), false, cancellationToken).ConfigureAwait(false);
        return sink.Bytes;
    }

    private static void CheckCheatWrite(CheatWrite write)
    {
        if (Encoding.UTF8.GetByteCount(write.Text) > Limits.MaxCheatSet)
        {
            throw new DocumentException("text", "a cheat set is 1 MiB at most");
        }

        if (write.Note is { } note && Encoding.UTF8.GetByteCount(note) > Limits.MaxNote)
        {
            throw new DocumentException("note", "a note is 120 bytes at most");
        }

        CheckId(write.TitleId, "title_id");
    }

    /// <summary>Adds a cheat set (SPEC.md § 10, scope <c>cheats.write</c>).</summary>
    public Task<CheatSet> CheatAddAsync(CheatWrite write, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(write);
        CheckCheatWrite(write);
        var call = new Call("cheat add", "/cheats") { Method = "POST", Statuses = [201], Body = Json(write.ToJson()), JsonBody = true };
        return GetAsync(call, CheatSet.FromJson, cancellationToken);
    }

    /// <summary>Replaces a cheat set (SPEC.md § 10, scope <c>cheats.write</c>).</summary>
    public async Task CheatReplaceAsync(string id, CheatWrite write, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(write);
        CheckCheatWrite(write);
        CheckId(id, "id");
        var call = new Call("cheat replace", "/cheats/" + Origins.Quote(id))
        {
            Method = "PUT",
            Statuses = [],
            EmptyStatuses = [204],
            Body = Json(write.ToJson()),
            JsonBody = true,
        };
        await SendAsync(call, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Deletes a cheat set (SPEC.md § 10, scope <c>cheats.write</c>).</summary>
    public async Task CheatDeleteAsync(string id, CancellationToken cancellationToken = default)
    {
        CheckId(id, "id");
        var call = new Call("cheat delete", "/cheats/" + Origins.Quote(id)) { Method = "DELETE", Statuses = [], EmptyStatuses = [204] };
        await SendAsync(call, cancellationToken).ConfigureAwait(false);
    }

    // Requests (SPEC.md § 11).

    /// <summary>The account's requests for titles the server does not have.</summary>
    public Task<TitleRequests> RequestsAsync(string? platform = null, CancellationToken cancellationToken = default) =>
        GetAsync(new Call("requests", "/requests") { Query = PlatformQuery(platform) }, TitleRequests.FromJson, cancellationToken);

    /// <summary>Asks the server for a title (SPEC.md § 11); asking again for an open request gives the same one.</summary>
    public Task<TitleRequest> RequestTitleAsync(string titleId, string? platform = null, CancellationToken cancellationToken = default)
    {
        CheckId(titleId, "title_id");
        var body = new JsonObject { ["schema"] = Documents.Schema, ["title_id"] = titleId };
        if (platform is not null)
        {
            body["platform"] = platform;
        }

        var call = new Call("request", "/requests") { Method = "POST", Statuses = [200, 201], Body = Json(body), JsonBody = true };
        return GetAsync(call, TitleRequest.FromJson, cancellationToken);
    }

    /// <summary>Withdraws a request of the account.</summary>
    public async Task RequestWithdrawAsync(string id, CancellationToken cancellationToken = default)
    {
        CheckId(id, "id");
        var call = new Call("request withdraw", "/requests/" + Origins.Quote(id)) { Method = "DELETE", Statuses = [], EmptyStatuses = [204] };
        await SendAsync(call, cancellationToken).ConfigureAwait(false);
    }
}
