// SPDX-License-Identifier: MIT

using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json.Nodes;

namespace Lantern;

/// <summary>What a list of apps asks (SPEC.md § 6.2); every option is optional.</summary>
public sealed record AppsOptions
{
    /// <summary>The platform, when it is not the client's.</summary>
    public string? Platform { get; init; }

    /// <summary>Items per page.</summary>
    public int? PageSize { get; init; }

    /// <summary>The cursor of the page to read.</summary>
    public string? Cursor { get; init; }

    /// <summary><c>type</c>: <c>base</c>, <c>update</c> or <c>dlc</c>.</summary>
    public string? Type { get; init; }

    /// <summary><c>title_id</c>.</summary>
    public string? TitleId { get; init; }

    /// <summary><c>q</c>, a search.</summary>
    public string? Q { get; init; }

    /// <summary><c>sort</c>: <c>name</c>, <c>added</c> or <c>release</c>.</summary>
    public string? Sort { get; init; }

    /// <summary><c>format</c>.</summary>
    public string? Format { get; init; }
}

/// <summary>What <see cref="LanternClient.MissingPageAsync"/> asks (SPEC.md § 6.3); every option is optional.</summary>
public sealed record MissingOptions
{
    /// <summary>The platform, when it is not the client's.</summary>
    public string? Platform { get; init; }

    /// <summary>Items per page.</summary>
    public int? PageSize { get; init; }

    /// <summary>The cursor of the page to read.</summary>
    public string? Cursor { get; init; }

    /// <summary>The formats the device reads.</summary>
    public IReadOnlyList<string> Formats { get; init; } = [];

    /// <summary>What the device satisfies.</summary>
    public IReadOnlyList<string> Satisfies { get; init; } = [];
}

public sealed partial class LanternClient
{
    private static readonly string[] Sorts = ["name", "added", "release"];
    private static readonly string[] MissingWants = ["base", "update", "dlc"];

    private static List<(string Name, string Value)> PlatformQuery(string? platform) =>
        platform is null ? [] : [("platform", platform)];

    private static List<(string Name, string Value)> Listing(int? pageSize, string? cursor)
    {
        var query = new List<(string, string)>();
        if (pageSize is { } size)
        {
            query.Add(("page_size", Text.Format($"{size}")));
        }

        if (cursor is not null)
        {
            query.Add(("cursor", cursor));
        }

        return query;
    }

    /// <summary>An id that goes in a path or a comma-separated list: not empty, short, no control character, no comma.</summary>
    private static void CheckId(string id, string field)
    {
        ArgumentNullException.ThrowIfNull(id);
        if (id.Length == 0 || Encoding.UTF8.GetByteCount(id) > Limits.MaxString || id.Any(c => c < 0x20 || (c >= 0x7f && c < 0xa0) || c == ','))
        {
            throw new DocumentException(field, "not an id the protocol allows");
        }
    }

    private async Task<T> GetAsync<T>(Call call, Func<System.Text.Json.JsonElement, string, T> from, CancellationToken cancellationToken)
        where T : class
    {
        var reply = await SendAsync(call, cancellationToken).ConfigureAwait(false);
        return Document(reply.Body, call.What, from);
    }

    /// <summary>
    /// What changed in the library since <paramref name="since"/> (SPEC.md § 6.4). Without a token, no apps and the
    /// current token. An old token is a <c>gone</c>: read the library again.
    /// </summary>
    public Task<Changes> ChangesAsync(string? since = null, string? platform = null, CancellationToken cancellationToken = default)
    {
        var call = new Call("changes", "/changes") { Query = [.. PlatformQuery(platform)] };
        if (since is not null)
        {
            call.Query.Add(("since", since));
        }

        return GetAsync(call, Changes.FromJson, cancellationToken);
    }

    /// <summary>The shelves the server curates (SPEC.md § 6.5).</summary>
    public Task<Sections> SectionsAsync(CancellationToken cancellationToken = default) =>
        GetAsync(new Call("sections", "/sections"), Sections.FromJson, cancellationToken);

    /// <summary>One title (SPEC.md § 7.1), for <paramref name="platform"/> or the client's own.</summary>
    /// <exception cref="DocumentException"><paramref name="titleId"/> is not an id.</exception>
    public Task<Title> TitleAsync(string titleId, string? platform = null, CancellationToken cancellationToken = default)
    {
        CheckId(titleId, "title_id");
        var call = new Call("title", "/titles/" + Origins.Quote(titleId)) { Query = PlatformQuery(platform) };
        return GetAsync(call, Title.FromJson, cancellationToken);
    }

    /// <summary>
    /// Many titles at once (SPEC.md § 7.2): the ones the server has and the ids it does not know.
    /// </summary>
    /// <exception cref="DocumentException">There are none, more than 100, or an id is not one.</exception>
    public Task<Titles> TitlesAsync(IReadOnlyList<string> ids, string? platform = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(ids);
        if (ids.Count == 0 || ids.Count > Limits.MaxTitlesAtOnce)
        {
            throw new DocumentException("ids", "titles are asked for 1 to 100 ids at a time (SPEC.md § 7.2)");
        }

        foreach (var id in ids)
        {
            CheckId(id, "ids");
        }

        var call = new Call("titles", "/titles") { Query = [.. PlatformQuery(platform), ("ids", string.Join(',', ids))] };
        return GetAsync(call, Titles.FromJson, cancellationToken);
    }

    /// <summary>
    /// The titles added, changed or removed since <paramref name="since"/> (SPEC.md § 7.3). <c>more</c> says to
    /// ask again with the new token.
    /// </summary>
    public Task<TitleChanges> TitleChangesAsync(string? since = null, string? platform = null, CancellationToken cancellationToken = default)
    {
        var call = new Call("title changes", "/titles/changes") { Query = [.. PlatformQuery(platform)] };
        if (since is not null)
        {
            call.Query.Add(("since", since));
        }

        return GetAsync(call, TitleChanges.FromJson, cancellationToken);
    }

    /// <summary>One page of apps (SPEC.md § 6.2); <c>Next</c> is the cursor of the following page.</summary>
    /// <exception cref="DocumentException"><c>Sort</c> is not <c>name</c>, <c>added</c> or <c>release</c>.</exception>
    public Task<AppsPage> AppsPageAsync(AppsOptions? options = null, CancellationToken cancellationToken = default)
    {
        options ??= new AppsOptions();
        if (options.Sort is { } sort && !Sorts.Contains(sort))
        {
            throw new DocumentException("sort", "sort is name, added or release");
        }

        var query = PlatformQuery(options.Platform);
        query.AddRange(Listing(options.PageSize, options.Cursor));
        foreach (var (name, value) in new[]
        {
            ("type", options.Type),
            ("title_id", options.TitleId),
            ("q", options.Q),
            ("sort", options.Sort),
            ("format", options.Format),
        })
        {
            if (value is not null)
            {
                query.Add((name, value));
            }
        }

        return GetAsync(new Call("apps", "/apps") { Query = query }, AppsPage.FromJson, cancellationToken);
    }

    /// <summary>
    /// Every app, page by page, as they come. An expired cursor is a <c>gone</c>: read the list again from its
    /// start.
    /// </summary>
    /// <exception cref="UnexpectedResponseException">The server gives the same cursor twice, or never stops giving pages.</exception>
    public async IAsyncEnumerable<App> AppsAsync(
        AppsOptions? options = null,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        var current = options ?? new AppsOptions();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        while (true)
        {
            if (seen.Count >= Limits.MaxPages)
            {
                throw new UnexpectedResponseException("apps: the server gave more pages than a client follows");
            }

            var page = await AppsPageAsync(current, cancellationToken).ConfigureAwait(false);
            foreach (var app in page.Items)
            {
                yield return app;
            }

            if (page.Next is not { } next)
            {
                yield break;
            }

            if (!seen.Add(next))
            {
                throw new UnexpectedResponseException("apps: the server gave the same cursor twice");
            }

            current = current with { Cursor = next };
        }
    }

    /// <summary>
    /// What the device is missing (SPEC.md § 6.3): <paramref name="installed"/> as <c>(app_id, version_code)</c>,
    /// <paramref name="want"/> among <c>base</c>, <c>update</c>, <c>dlc</c>.
    /// </summary>
    /// <exception cref="DocumentException">The request is not one the specification allows.</exception>
    public Task<AppsPage> MissingPageAsync(
        IReadOnlyList<(string AppId, long VersionCode)> installed,
        IReadOnlyList<string> want,
        MissingOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(installed);
        ArgumentNullException.ThrowIfNull(want);
        options ??= new MissingOptions();
        if (options.Platform is null && _options.Platform is null)
        {
            throw new DocumentException("platform", "what is missing needs a platform (SPEC.md § 4.3)");
        }

        var wants = want.Distinct(StringComparer.Ordinal).ToList();
        if (wants.Count == 0 || wants.Any(w => !MissingWants.Contains(w)))
        {
            throw new DocumentException("want", "want lists base, update or dlc");
        }

        var body = new JsonObject
        {
            ["schema"] = Documents.Schema,
            ["installed"] = new JsonArray([.. installed.Select(i => (JsonNode)new JsonObject { ["app_id"] = i.AppId, ["version_code"] = i.VersionCode })]),
            ["want"] = new JsonArray([.. wants.Select(w => (JsonNode)JsonValue.Create(w)!)]),
        };
        if (options.Formats.Count > 0)
        {
            body["formats"] = new JsonArray([.. options.Formats.Select(f => (JsonNode)JsonValue.Create(f)!)]);
        }

        if (options.Satisfies.Count > 0)
        {
            body["satisfies"] = new JsonArray([.. options.Satisfies.Select(s => (JsonNode)JsonValue.Create(s)!)]);
        }

        var query = PlatformQuery(options.Platform);
        query.AddRange(Listing(options.PageSize, options.Cursor));
        var call = new Call("missing", "/apps/missing")
        {
            Method = "POST",
            Query = query,
            Body = Encoding.UTF8.GetBytes(body.ToJsonString()),
            JsonBody = true,
        };
        return GetAsync(call, AppsPage.FromJson, cancellationToken);
    }

    /// <summary>Everything the device is missing, page by page, as it comes (see <see cref="MissingPageAsync"/>).</summary>
    /// <exception cref="UnexpectedResponseException">The server gives the same cursor twice, or never stops giving pages.</exception>
    public async IAsyncEnumerable<App> MissingAsync(
        IReadOnlyList<(string AppId, long VersionCode)> installed,
        IReadOnlyList<string> want,
        MissingOptions? options = null,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        var current = options ?? new MissingOptions();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        while (true)
        {
            if (seen.Count >= Limits.MaxPages)
            {
                throw new UnexpectedResponseException("missing: the server gave more pages than a client follows");
            }

            var page = await MissingPageAsync(installed, want, current, cancellationToken).ConfigureAwait(false);
            foreach (var app in page.Items)
            {
                yield return app;
            }

            if (page.Next is not { } next)
            {
                yield break;
            }

            if (!seen.Add(next))
            {
                throw new UnexpectedResponseException("missing: the server gave the same cursor twice");
            }

            current = current with { Cursor = next };
        }
    }
}
