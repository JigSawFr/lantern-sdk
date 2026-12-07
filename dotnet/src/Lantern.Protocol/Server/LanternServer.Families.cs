// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Lantern.Server;

/// <summary>
/// The routes of the families that read the library besides <c>library</c> itself: <c>titles</c> (SPEC.md § 7),
/// <c>changes</c> (§ 6.4), <c>sections</c> (§ 6.5), <c>homebrew</c> (§ 8) and <c>cheats</c> (§ 10), with the images a title
/// shows (§ 7.1). Each of them leaves out what the caller's rating cap hides (SPEC.md § 5.6): a title above it, its apps
/// and cheat sets, a homebrew above it.
/// </summary>
public sealed partial class LanternServer
{
    private static readonly string[] Read = ["GET", "HEAD"];

    /// <summary>The families the handshake offers to a caller that holds their scope, in the order it lists them.</summary>
    private static readonly string[] OfferedFamilies =
    [
        "library", "titles", "changes", "sections", "homebrew", "cheats", "saves", "encrypted_saves", "requests", "admin",
        "events", "sync", "peers", "deltas",
    ];

    // One run of blanks is read by one \s* only: two that share it cost O(N^2) on a line of N blanks then a stray character.
    [GeneratedRegex(@"^\s*(?:(?:\[[^\]]{0,255}\]|\{[^}]{0,255}\}|[0-9A-Fa-f]{8}(?:\s+[0-9A-Fa-f]{8})*)\s*)?\z", RegexOptions.CultureInvariant)]
    private static partial Regex CheatLinePattern();

    [GeneratedRegex(@"^([0-9]{4})(?:-([0-9]{2})(?:-([0-9]{2}))?)?\z", RegexOptions.CultureInvariant)]
    private static partial Regex ReleasePattern();

    /// <summary>The scope a family is read or written with.</summary>
    private static string ScopeOfFamily(string family) => family switch
    {
        "cheats.write" => "cheats.write",
        "saves" or "encrypted_saves" => "saves",
        "requests" => "requests",
        "admin" or "admin.requests" => "admin",
        "events" => "events",
        "sync" => "sync.read",
        _ => "library",
    };

    /// <summary>
    /// Whether the server has the family: the library's, or what the server itself decides (<c>changes</c> needs a
    /// journal, writing cheat sets needs accounts to hold the scope).
    /// </summary>
    private bool Offered(string family) => family switch
    {
        "library" => true,
        "changes" => _library.Journal is not null,
        "cheats.write" => _gate is not null && _library.Offers("cheats") && _library.WritesCheats,
        "saves" => _gate is not null && _saves is not null,
        "encrypted_saves" => _gate is not null && _saves is { Encrypted: true },
        "requests" => _gate is not null && _requests is not null,
        "events" => _hub is not null,
        "sync" => _gate is not null && _sync is not null,
        "peers" => _grantKey is not null,
        "admin" => _gate?.Auth.Admin is not null,
        "admin.requests" => _gate?.Auth.Admin is not null && _requests is not null,
        _ => _library.Offers(family),
    };

    /// <summary>A cheat set's source (SPEC.md § 10): 1 to 64 letters, digits, spaces and <c>. ' ( ) -</c>, a letter or a digit first, no space last.</summary>
    private static bool SourceOk(string text)
    {
        var runes = text.EnumerateRunes().ToList();
        if (runes.Count is 0 or > 64)
        {
            return false;
        }

        static bool Word(Rune r) => Rune.IsLetter(r) || Rune.IsNumber(r);
        return Word(runes[0]) && runes[^1].Value != ' ' && runes.Skip(1).All(r => Word(r) || (r.IsBmp && " .'()-".Contains((char)r.Value, StringComparison.Ordinal)));
    }

    /// <summary>The languages of an <c>Accept-Language</c> header, best first (<c>q=0</c> left out).</summary>
    private static List<string> AcceptLanguages(string? header)
    {
        var found = new List<(double Weight, int Order, string Tag)>();
        var parts = (header ?? string.Empty).Split(',');
        for (var i = 0; i < parts.Length; i++)
        {
            var pieces = parts[i].Trim().Split(';');
            var tag = pieces[0].Trim();
            if (tag.Length == 0 || tag == "*")
            {
                continue;
            }

            var q = 1.0;
            foreach (var param in pieces.Skip(1))
            {
                var at = param.IndexOf('=', StringComparison.Ordinal);
                if (at > 0 && param[..at].Trim().Equals("q", StringComparison.OrdinalIgnoreCase))
                {
                    q = double.TryParse(param[(at + 1)..].Trim(), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var n) && double.IsFinite(n)
                        ? n
                        : 0.0;
                }
            }

            if (q > 0)
            {
                found.Add((-q, i, tag));
            }
        }

        return [.. found.OrderBy(f => f.Weight).ThenBy(f => f.Order).Select(f => f.Tag)];
    }

    private static List<string> Languages(ServerRequest request) => AcceptLanguages(request.Headers["Accept-Language"]);

    /// <summary>
    /// What a rating cap hides (SPEC.md § 5.6): the titles above a token's cap, their apps, their cheat sets and each
    /// homebrew above it, everywhere. A title the library does not describe is unrated.
    /// </summary>
    private sealed class Hider(RatingCap? cap, Dictionary<(string, string), IReadOnlyList<Rating>> rated)
    {
        /// <summary>Whether the title (<paramref name="platform"/>, <paramref name="titleId"/>), its apps and its cheat sets are hidden.</summary>
        public bool Hides(string platform, string titleId) =>
            cap is not null && Ratings.HiddenByCap(rated.GetValueOrDefault((platform, titleId)) ?? [], cap);

        /// <summary>Whether what has <paramref name="ratings"/> (a title's sheet, a homebrew's) is hidden.</summary>
        public bool HidesRated(IReadOnlyList<Rating>? ratings) => Ratings.HiddenByCap(ratings ?? [], cap);

        /// <summary>Whether the homebrew <paramref name="entry"/> is hidden.</summary>
        public bool HidesHomebrew(Homebrew entry) => HidesRated(entry.Ratings);
    }

    private async Task<Hider> HiderAsync(Caller caller, CancellationToken ct)
    {
        var cap = caller.RatingCap;
        var rated = new Dictionary<(string, string), IReadOnlyList<Rating>>();
        if (cap is not null && _library.Offers("titles"))
        {
            foreach (var t in await _library.TitlesAsync([], ct).ConfigureAwait(false))
            {
                rated[(t.Platform, t.TitleId)] = t.Ratings ?? [];
            }
        }

        return new Hider(cap, rated);
    }

    /// <summary>The release of each title that has one, as a number that grows with the date (<c>YYYY</c>, <c>YYYY-MM</c> or <c>YYYY-MM-DD</c>), by platform and title id.</summary>
    private async Task<Dictionary<(string, string), long>> ReleasesAsync(CancellationToken ct)
    {
        var found = new Dictionary<(string, string), long>();
        if (!_library.Offers("titles"))
        {
            return found;
        }

        foreach (var t in await _library.TitlesAsync([], ct).ConfigureAwait(false))
        {
            var m = t.Release is null ? null : ReleasePattern().Match(t.Release);
            if (m is { Success: true })
            {
                found[(t.Platform, t.TitleId)] =
                    (long.Parse(m.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture) * 10000)
                    + (m.Groups[2].Success ? long.Parse(m.Groups[2].Value, System.Globalization.CultureInfo.InvariantCulture) * 100 : 0)
                    + (m.Groups[3].Success ? long.Parse(m.Groups[3].Value, System.Globalization.CultureInfo.InvariantCulture) : 0);
            }
        }

        return found;
    }

    /// <summary>The routes of a path that the library and its families take, empty for any other.</summary>
    private List<Route> Routes(List<string> segments)
    {
        var routes = new List<Route>();
        AddRoute Add = (family, methods, handler) => routes.Add(new Route(family, methods, handler));

        var n = segments.Count;
        var first = n > 0 ? segments[0] : string.Empty;
        if (first == "admin")
        {
            AdminRoutes(segments, Add);
            return routes;
        }

        if (n == 1)
        {
            switch (first)
            {
                case "apps":
                    Add("library", Read, (r, c, _, t) => AppsAsync(r, c, t));
                    break;
                case "events":
                    Add("events", ["GET"], (r, c, _, t) => EventsAsync(r, c, t));
                    break;
                case "sync":
                    Add("sync", ["GET", "HEAD", "DELETE"], (r, c, _, t) => SyncRootAsync(r, c, t));
                    break;
                case "changes":
                    // Long polling is `changes` with `wait`: it needs events, not a journal
                    Add(_library.Journal is not null ? "changes" : "events", Read, (r, c, _, t) => ChangesAsync(r, c, t));
                    break;
                case "titles":
                    Add("titles", Read, (r, c, _, t) => TitlesListAsync(r, c, t));
                    break;
                case "homebrew":
                    Add("homebrew", Read, (r, c, _, t) => HomebrewListAsync(r, c, t));
                    break;
                case "sections":
                    Add("sections", Read, (r, c, _, t) => SectionsRouteAsync(r, c, t));
                    break;
                case "cheats":
                    Add("cheats", Read, (r, c, _, t) => CheatListAsync(r, c, t));
                    Add("cheats.write", ["POST"], (r, _, _, t) => CheatPostAsync(r, t));
                    break;
                case "saves":
                    Add("saves", Read, (r, c, _, t) => SaveListAsync(r, c, t));
                    break;
                case "requests":
                    Add("requests", ["GET", "HEAD", "POST"], (r, c, _, t) => RequestsRouteAsync(r, c, t));
                    break;
            }

            return routes;
        }

        if (n == 2 && segments[1].Length > 0)
        {
            var second = segments[1];
            switch (first)
            {
                case "apps" when second == "missing":
                    Add("library", ["POST"], (r, c, _, t) => MissingAsync(r, c, t));
                    break;
                case "files":
                    Add("library", Read, (r, c, _, t) => FileAsync(r, c, second, t));
                    break;
                case "media":
                    Add("titles", Read, (r, _, _, t) => MediaRouteAsync(r, second, t));
                    break;
                case "sync":
                    Add("sync", ["GET", "HEAD", "PATCH", "DELETE"], (r, c, _, t) => SyncCollectionRouteAsync(r, c, second, t));
                    break;
                case "titles" when second == "changes":
                    Add("titles", Read, (r, c, _, t) => TitleChangesRouteAsync(r, c, t));
                    break;
                case "titles":
                    Add("titles", Read, (r, c, _, t) => TitleOneAsync(r, c, second, t));
                    break;
                case "homebrew" when second == "updates":
                    Add("homebrew", ["POST"], (r, c, _, t) => HomebrewUpdatesAsync(r, c, t));
                    break;
                case "homebrew":
                    Add("homebrew", Read, (r, c, _, t) => HomebrewOneAsync(r, c, second, t));
                    break;
                case "cheats":
                    Add("cheats", Read, (r, c, _, t) => CheatTextAsync(r, c, second, t));
                    Add("cheats.write", ["PUT", "DELETE"], (r, _, _, t) => CheatWriteAsync(r, second, t));
                    break;
                case "saves":
                    Add("saves", ["POST"], (r, c, _, t) => SavePostAsync(r, c, second, t));
                    break;
                case "uploads":
                    Add("saves", ["HEAD", "PATCH", "DELETE"], (r, c, _, t) => UploadRouteAsync(r, c, second, t));
                    break;
                case "requests":
                    Add("requests", ["DELETE"], (r, c, _, t) => RequestDeleteAsync(r, c, second, t));
                    break;
            }

            return routes;
        }

        if (n == 3 && segments[1] == "sha256" && segments[2].Length > 0)
        {
            var sha = segments[2];
            if (first == "grants")
            {
                Add("peers", Read, (r, c, _, t) => GrantAsync(r, c, sha, t));
            }
            else if (first == "chunks")
            {
                Add("deltas", Read, (r, c, _, t) => ChunksRouteAsync(r, c, sha, t));
            }

            return routes;
        }

        if (n >= 3 && first == "saves" && segments[1].Length > 0)
        {
            var title = segments[1];
            if (n == 3 && segments[2] == "uploads")
            {
                Add("saves", ["POST"], (r, c, _, t) => UploadOpenAsync(r, c, title, t));
            }
            else if (n == 3 && segments[2].Length > 0)
            {
                var id = segments[2];
                Add("saves", ["GET", "HEAD", "DELETE"], (r, c, _, t) => SaveOneAsync(r, c, title, id, t));
            }
        }

        return routes;
    }

    private static ServerProblemException NotOffered => ServerProblemException.NotFound("This server does not offer it.");

    private IJournal JournalOf() => _library.Journal ?? throw NotOffered;

    private string SinceToken(string kind, string epoch, int position) =>
        _forms.Seal(kind, new JsonObject { ["e"] = epoch, ["n"] = position });

    /// <summary>The position a token names: 400 when the server never gave it, 410 when it is too old for the journal (another epoch, before <paramref name="oldest"/>, or after <paramref name="current"/>).</summary>
    private int SincePosition(string kind, string token, string epoch, int oldest, int current)
    {
        if (_forms.Open(kind, token) is not JsonObject raw)
        {
            throw ServerProblemException.BadRequest("Unknown since token: one this server never gave.");
        }

        if (raw["n"] is not JsonValue number || !number.TryGetValue<long>(out var position) || position < 0)
        {
            throw ServerProblemException.BadRequest("Unknown since token.");
        }

        var same = raw["e"] is JsonValue e && e.TryGetValue<string>(out var seen) && seen == epoch;
        if (!same || position < oldest || position > current)
        {
            throw ServerProblemException.Gone("Token too old for this server: read them all again.");
        }

        return (int)position;
    }

    // Changes (SPEC.md § 6.4, § 7.3).

    /// <summary><c>GET &lt;base&gt;/v1/changes</c> (SPEC.md § 6.4).</summary>
    private async Task<ServerReply> ChangesAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        var q = Query(request);

        // Long polling (`wait`) is the family `events`' (SPEC.md § 18.3)
        if (q.TryGetValue("wait", out var wait))
        {
            return _hub is null ? throw NotOffered : await LongPollAsync(request, caller, q, wait, ct).ConfigureAwait(false);
        }

        if (_library.Journal is null)
        {
            throw NotOffered;
        }

        var platform = PlatformOf(request, q, required: false);
        var journal = JournalOf();
        var current = journal.Position;
        var token = _hub is null ? SinceToken("s", journal.Epoch, current) : EventToken(_hub.Seq, current);
        IReadOnlyList<App> added = [];
        IReadOnlyList<string> removed = [];
        if (q.TryGetValue("since", out var since))
        {
            var after = SincePosition("s", since, journal.Epoch, journal.Oldest, current);
            var changes = await journal.AppChangesAsync(after, platform, ct).ConfigureAwait(false);
            var hider = await HiderAsync(caller, ct).ConfigureAwait(false);
            added = [.. changes.Added.Where(a => a.Platform != "web" && !hider.Hides(a.Platform, a.TitleId)).Select(Complete)];
            removed = changes.Removed;
        }

        return JsonReply(request, 200, new Changes { Schema = Documents.Schema, Added = added, Removed = removed, Since = token }.ToJson());
    }

    /// <summary><c>GET &lt;base&gt;/v1/titles/changes</c> (SPEC.md § 7.3): § 6.4's rules for titles.</summary>
    private async Task<ServerReply> TitleChangesRouteAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        var q = Query(request);
        var platform = PlatformOf(request, q, required: false);
        var journal = JournalOf();
        var current = journal.Position;
        var token = SinceToken("t", journal.Epoch, current);
        IReadOnlyList<Title> titles = [];
        IReadOnlyList<RemovedTitle> removed = [];
        if (q.TryGetValue("since", out var since))
        {
            var after = SincePosition("t", since, journal.Epoch, journal.Oldest, current);
            var changes = await journal.TitleChangesAsync(after, platform, Languages(request), ct).ConfigureAwait(false);
            var hider = await HiderAsync(caller, ct).ConfigureAwait(false);
            titles = [.. changes.Titles.Where(t => !hider.HidesRated(t.Ratings))];
            removed = changes.Removed;
        }

        return JsonReply(request, 200, new TitleChanges
        {
            Schema = Documents.Schema,
            Titles = titles,
            Removed = removed,
            Since = token,
            More = false,
        }.ToJson());
    }

    // Titles (SPEC.md § 7).

    /// <summary>The titles of the platform the client named, or of every one.</summary>
    private async Task<List<Title>> TitlesOfAsync(ServerRequest request, Caller caller, string? platform, CancellationToken ct)
    {
        var hider = await HiderAsync(caller, ct).ConfigureAwait(false);
        return
        [
            .. (await _library.TitlesAsync(Languages(request), ct).ConfigureAwait(false))
                .Where(t => (platform is null || t.Platform == platform) && !hider.HidesRated(t.Ratings)),
        ];
    }

    /// <summary><c>GET &lt;base&gt;/v1/titles?ids=</c> (SPEC.md § 7.2).</summary>
    private async Task<ServerReply> TitlesListAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        var q = Query(request);
        var platform = PlatformOf(request, q, required: false);
        var ids = q.GetValueOrDefault("ids", string.Empty).Split(',').Where(i => i.Length > 0).ToList();
        if (ids.Count == 0)
        {
            throw ServerProblemException.BadRequest("ids lists the title ids, comma-separated.");
        }

        if (ids.Count > Limits.MaxTitlesAtOnce)
        {
            throw ServerProblemException.BadRequest(Text.Format($"At most {Limits.MaxTitlesAtOnce} ids at once."));
        }

        if (!ids.TrueForAll(i => Vocabulary.CoreIdPattern().IsMatch(i)))
        {
            throw ServerProblemException.BadRequest("A title id is 1 to 128 letters, digits, \".\", \"_\" and \"-\".");
        }

        var titles = (await TitlesOfAsync(request, caller, platform, ct).ConfigureAwait(false))
            .Where(t => ids.Contains(t.TitleId))
            .OrderBy(t => (IReadOnlyList<object>)[t.Platform, t.TitleId], Comparer<IReadOnlyList<object>>.Create(SortKeys.Compare))
            .ToList();
        var unknown = new List<string>();
        foreach (var id in ids)
        {
            if (titles.TrueForAll(t => t.TitleId != id) && !unknown.Contains(id))
            {
                unknown.Add(id);
            }
        }

        return JsonReply(request, 200, new Titles { Schema = Documents.Schema, TitlesValue = titles, Unknown = unknown }.ToJson());
    }

    /// <summary><c>GET &lt;base&gt;/v1/titles/{title_id}</c> (SPEC.md § 7.1).</summary>
    private async Task<ServerReply> TitleOneAsync(ServerRequest request, Caller caller, string id, CancellationToken ct)
    {
        var q = Query(request);
        var platform = PlatformOf(request, q, required: false);
        var found = (await TitlesOfAsync(request, caller, platform, ct).ConfigureAwait(false)).Where(t => t.TitleId == id).ToList();
        return JsonReply(request, 200, Docs.Replied(One(found, "title").ToJson()));
    }

    /// <summary>
    /// <c>GET &lt;base&gt;/v1/media/{name}</c> (SPEC.md § 7.1, L-7.1-2): an image a title shows, content-addressed, with a
    /// long cache lifetime.
    /// </summary>
    private async Task<ServerReply> MediaRouteAsync(ServerRequest request, string name, CancellationToken ct)
    {
        Query(request);
        var suffix = "/v1/media/" + name;
        var shown = (await _library.TitlesAsync([], ct).ConfigureAwait(false)).Any(t =>
            new[] { t.Icon, t.Banner }.Concat(t.Screenshots ?? []).Any(image => image is not null && image.Url.EndsWith(suffix, StringComparison.Ordinal)));
        if (!shown)
        {
            throw ServerProblemException.NotFound("No such image.");
        }

        var reply = ServeFile(request, await _library.MediaAsync(name, ct).ConfigureAwait(false));
        if (reply.Status is 200 or 206 or 304)
        {
            var kind = request.Headers.Contains("Authorization") ? "private" : "public";
            reply.Headers.Set("Cache-Control", kind + ", max-age=31536000, immutable");
        }

        return reply;
    }

    // Sections (SPEC.md § 6.5).

    /// <summary><c>GET &lt;base&gt;/v1/sections</c>.</summary>
    private async Task<ServerReply> SectionsRouteAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        var q = Query(request);
        var platform = PlatformOf(request, q, required: false);
        var apps = await VisibleAppsAsync(caller, ct).ConfigureAwait(false);
        var shelves = new List<Section>();
        foreach (var section in await _library.SectionsAsync(Languages(request), ct).ConfigureAwait(false))
        {
            var ids = new List<string>();
            foreach (var id in section.Apps)
            {
                if (!ids.Contains(id) && apps.Exists(a => a.Id == id && (platform is null || a.Platform == platform)))
                {
                    ids.Add(id);
                }
            }

            // A shelf of nothing this caller sees is left out.
            if (ids.Count > 0)
            {
                shelves.Add(new Section { Id = section.Id, Title = section.Title, Apps = ids, Extra = section.Extra });
            }
        }

        return JsonReply(request, 200, new Sections { Schema = Documents.Schema, SectionsValue = shelves }.ToJson());
    }

    // Homebrew (SPEC.md § 8).

    /// <summary>The homebrew the caller's rating cap does not hide.</summary>
    private async Task<List<Homebrew>> HomebrewOfAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        var hider = await HiderAsync(caller, ct).ConfigureAwait(false);
        return [.. (await _library.HomebrewAsync(Languages(request), ct).ConfigureAwait(false)).Where(e => !hider.HidesHomebrew(e))];
    }

    /// <summary>An entry as a listing shows it: without its manifests (SPEC.md § 8.2).</summary>
    private static Homebrew Listed(Homebrew entry)
    {
        var json = entry.ToJson();
        json.Remove("schema");
        if (json["package"] is JsonObject package)
        {
            package.Remove("manifest");
        }

        if (json["packages"] is JsonArray packages)
        {
            foreach (var p in packages.OfType<JsonObject>())
            {
                p.Remove("manifest");
            }
        }

        return Homebrew.FromJson(JsonSerializer.SerializeToElement(json));
    }

    private static IReadOnlyList<object> HomebrewKey(Homebrew entry) => [HomebrewRules.CaselessKey(entry.Name), entry.Platform, entry.Id];

    /// <summary>An entry's kind as a reader reads it: one it does not know, or none, is <c>app</c> (L-8.1-1).</summary>
    private static string KindOf(Homebrew entry) =>
        entry.Kind is { } kind && Vocabulary.Kinds.Contains(kind) ? kind : "app";

    private ServerReply HomebrewPage(ServerRequest request, Dictionary<string, string> q, IReadOnlyList<Homebrew> entries, string scope)
    {
        var size = Listings.PageSize(q.GetValueOrDefault("page_size"), _size, _limit);
        var page = _cursors.Paginate(entries, HomebrewKey, size, q.GetValueOrDefault("cursor"), scope);
        return JsonReply(request, 200, new HomebrewPage
        {
            Schema = Documents.Schema,
            Total = page.Total,
            Items = [.. page.Items.Select(Listed)],
            Next = page.Next,
        }.ToJson());
    }

    /// <summary><c>GET &lt;base&gt;/v1/homebrew</c> (SPEC.md § 8.5).</summary>
    private async Task<ServerReply> HomebrewListAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        var q = Query(request);
        var platform = PlatformOf(request, q, required: false);
        var text = q.GetValueOrDefault("q");
        var kind = q.GetValueOrDefault("kind");
        var genre = q.GetValueOrDefault("genre");
        if (kind is not null && !Vocabulary.WordPattern().IsMatch(kind))
        {
            throw ServerProblemException.BadRequest("kind is a lower-case word, such as app, game, port or tool.");
        }

        if (genre is not null && !Vocabulary.WordPattern().IsMatch(genre))
        {
            throw ServerProblemException.BadRequest("genre is a lower-case word, such as adventure or puzzle.");
        }

        if (q.GetValueOrDefault("sort", "name") != "name")
        {
            throw ServerProblemException.BadRequest("homebrew is sorted by name.");
        }

        if (text is not null && Encoding.UTF8.GetByteCount(text) > 256)
        {
            throw ServerProblemException.BadRequest("q is 256 bytes at most.");
        }

        var needle = text is null ? null : HomebrewRules.CaselessKey(text);
        var entries = (await HomebrewOfAsync(request, caller, ct).ConfigureAwait(false))
            .Where(e => (platform is null || e.Platform == platform) &&
                        (kind is null || KindOf(e) == kind) &&
                        (genre is null || (e.Genres ?? []).Contains(genre)) &&
                        (needle is null || HomebrewRules.CaselessKey(e.Name).Contains(needle, StringComparison.Ordinal)))
            .ToList();
        return HomebrewPage(request, q, entries, Listings.ScopeOf(new JsonArray("homebrew", platform, text, kind, genre)));
    }

    /// <summary><c>GET &lt;base&gt;/v1/homebrew/{id}</c> (SPEC.md § 8.1): the entry, with its manifests.</summary>
    private async Task<ServerReply> HomebrewOneAsync(ServerRequest request, Caller caller, string id, CancellationToken ct)
    {
        var q = Query(request);
        var platform = PlatformOf(request, q, required: false);
        if (!Vocabulary.IsHomebrewId(id))
        {
            throw ServerProblemException.NotFound("No such homebrew.");
        }

        var found = (await HomebrewOfAsync(request, caller, ct).ConfigureAwait(false))
            .Where(e => e.Id == id && (platform is null || e.Platform == platform))
            .ToList();
        return JsonReply(request, 200, Docs.Replied(One(found, "homebrew").ToJson()));
    }

    /// <summary><c>POST &lt;base&gt;/v1/homebrew/updates</c> (SPEC.md § 8.5): the entries newer than what is installed.</summary>
    private async Task<ServerReply> HomebrewUpdatesAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        var q = Query(request);
        var raw = DocumentOf(request);
        var body = Model("installed is a list of {id, build}.", () => HomebrewUpdatesRequest.FromJson(raw));
        var platform = PlatformOf(request, q, required: true) ?? string.Empty;
        if (body.Installed.Any(i => !Vocabulary.IsHomebrewId(i.Id) || i.Build < 0))
        {
            throw ServerProblemException.BadRequest("installed is a list of {id, build}.");
        }

        var builds = new Dictionary<string, long>(StringComparer.Ordinal);
        foreach (var i in body.Installed)
        {
            builds[i.Id] = builds.TryGetValue(i.Id, out var known) && known >= i.Build ? known : i.Build;
        }

        var listed = builds.OrderBy(b => b.Key, StringComparer.Ordinal).ToList();
        var newer = (await HomebrewOfAsync(request, caller, ct).ConfigureAwait(false))
            .Where(e => e.Platform == platform && builds.TryGetValue(e.Id, out var have) && e.Build > have)
            .ToList();
        var scope = Listings.ScopeOf(new JsonArray(
            "updates",
            platform,
            new JsonArray([.. listed.Select(b => (JsonNode?)new JsonArray(b.Key, b.Value))])));
        return HomebrewPage(request, q, newer, scope);
    }

    // Cheats (SPEC.md § 10).

    /// <summary><c>GET &lt;base&gt;/v1/cheats</c>.</summary>
    private async Task<ServerReply> CheatListAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        var q = Query(request);
        var platform = PlatformOf(request, q, required: false);
        var titleId = q.GetValueOrDefault("title_id");
        var buildId = q.GetValueOrDefault("build_id");
        if (titleId is not null && !Vocabulary.CoreIdPattern().IsMatch(titleId))
        {
            throw ServerProblemException.BadRequest("title_id is 1 to 128 letters, digits, \".\", \"_\" and \"-\".");
        }

        if (buildId is not null && !Vocabulary.BuildIdPattern().IsMatch(buildId))
        {
            throw ServerProblemException.BadRequest("build_id is 1 to 64 letters, digits, \".\", \"_\" and \"-\".");
        }

        var hider = await HiderAsync(caller, ct).ConfigureAwait(false);
        var sets = (await _library.CheatsAsync(ct).ConfigureAwait(false))
            .Where(c => !hider.Hides(c.Platform, c.TitleId) &&
                        (platform is null || c.Platform == platform) &&
                        (titleId is null || c.TitleId == titleId) &&
                        (buildId is null || c.BuildId == buildId))
            .OrderBy(
                c => (IReadOnlyList<object>)[c.Platform, c.TitleId, c.BuildId ?? string.Empty, HomebrewRules.CaselessKey(c.Source ?? string.Empty), c.Id],
                Comparer<IReadOnlyList<object>>.Create(SortKeys.Compare))
            .ToList();
        return JsonReply(request, 200, new CheatSets { Schema = Documents.Schema, Cheats = sets }.ToJson());
    }

    /// <summary><c>GET &lt;base&gt;/v1/cheats/{id}</c>: the set's text, as a file (SPEC.md § 6.6).</summary>
    private async Task<ServerReply> CheatTextAsync(ServerRequest request, Caller caller, string id, CancellationToken ct)
    {
        var q = Query(request);
        var platform = PlatformOf(request, q, required: false);
        var hider = await HiderAsync(caller, ct).ConfigureAwait(false);
        var known = (await _library.CheatsAsync(ct).ConfigureAwait(false))
            .Any(c => c.Id == id && (platform is null || c.Platform == platform) && !hider.Hides(c.Platform, c.TitleId));
        if (!known)
        {
            throw ServerProblemException.NotFound("No such cheat set.");
        }

        return ServeFile(request, await _library.CheatFileAsync(id, ct).ConfigureAwait(false));
    }

    /// <summary>
    /// A cheat set to write, checked (SPEC.md § 10, § 13, Annex A): its platform, title and build in the profile's
    /// forms, its source and note, its text within 1 MiB and in the platform's format.
    /// </summary>
    private static CheatDraft CheatDraftOf(ServerRequest request)
    {
        var raw = DocumentOf(request, BodyLimit);
        var write = Model("A cheat set is {schema, platform, title_id, build_id, text, …}.", () => CheatWrite.FromJson(raw));
        if (!Vocabulary.PlatformPattern().IsMatch(write.Platform))
        {
            throw ServerProblemException.BadRequest("platform is a platform's name (SPEC.md § 4.3).");
        }

        var known = Profiles.Get(write.Platform);
        var cheats = known?.Cheats;
        if (known is not null && cheats is null)
        {
            throw ServerProblemException.BadRequest(Text.Format($"{write.Platform} has no cheats (Annex A)."));
        }

        if (!Profiles.TitleIdOk(write.Platform, write.TitleId))
        {
            throw ServerProblemException.BadRequest(Text.Format($"title_id is not a title id of {write.Platform}."));
        }

        var form = cheats?.BuildId;
        var build = write.BuildId;
        if (form is not null && !(build is not null && form.IsMatch(build)))
        {
            throw ServerProblemException.BadRequest(Text.Format($"build_id is the game's build, in {write.Platform}'s form (Annex A)."));
        }

        if (build is not null && !Vocabulary.BuildIdPattern().IsMatch(build))
        {
            throw ServerProblemException.BadRequest("build_id is 1 to 64 letters, digits, \".\", \"_\" and \"-\".");
        }

        var source = write.Source ?? "Lantern";
        if (!SourceOk(source))
        {
            throw ServerProblemException.BadRequest("source is 1 to 64 letters, digits, spaces and . ' ( ) -, a letter or a digit first.");
        }

        var note = write.Note;
        if (note is not null && (Text.Printable(note, Limits.MaxNote) != note || note.Contains('\n', StringComparison.Ordinal)))
        {
            throw ServerProblemException.BadRequest("note: 120 bytes at most, without control characters.");
        }

        if (Encoding.UTF8.GetByteCount(write.Text) > Limits.MaxCheatSet)
        {
            throw new ServerProblemException(413, "too_large", Text.Format($"A cheat set is {Limits.MaxCheatSet} bytes at most (SPEC.md § 13)."));
        }

        if (write.Text.EnumerateRunes().Any(r => (r.Value < 0x20 && r.Value is not (0x09 or 0x0a or 0x0d)) || r.Value == 0x7f))
        {
            throw ServerProblemException.BadRequest("text has a control character.");
        }

        switch (cheats?.Format)
        {
            case "atmosphere" or "gateshark":
                var lines = write.Text.Split(["\r\n", "\n", "\r"], StringSplitOptions.None);
                var bad = Array.FindIndex(lines, l => !CheatLinePattern().IsMatch(l));
                if (bad >= 0)
                {
                    throw ServerProblemException.BadRequest(
                        Text.Format($"line {bad + 1} is neither a [name] nor words of 8 hex digits (Annex A)."));
                }

                break;
            case "json":
                try
                {
                    using var parsed = JsonDocument.Parse(write.Text);
                }
                catch (JsonException)
                {
                    throw ServerProblemException.BadRequest("text is a set in JSON (Annex A).");
                }

                break;
        }

        return new CheatDraft(write.Platform, write.TitleId, source, write.Text) { BuildId = build, Note = note };
    }

    /// <summary><c>POST &lt;base&gt;/v1/cheats</c> (SPEC.md § 10): 201 with the new set, 409 for one that exists.</summary>
    private async Task<ServerReply> CheatPostAsync(ServerRequest request, CancellationToken ct)
    {
        Query(request);
        var draft = CheatDraftOf(request);

        // Runs when no other write of a cheat set runs, so that two writes cannot both find the set absent.
        return await _cheatsLock.RunAsync(async () =>
        {
            foreach (var c in await _library.CheatsAsync(ct).ConfigureAwait(false))
            {
                if (c.Platform == draft.Platform && c.TitleId == draft.TitleId && c.BuildId == draft.BuildId && c.Source == draft.Source)
                {
                    throw new ServerProblemException(409, "conflict", Text.Format($"This set exists, {c.Id}: PUT replaces it (SPEC.md § 10)."));
                }
            }

            var made = await _library.WriteCheatAsync(draft, null, ct).ConfigureAwait(false);
            return JsonReply(request, 201, Docs.Replied(made.ToJson()));
        }).ConfigureAwait(false);
    }

    private static ServerReply NoContent(ServerRequest request)
    {
        var headers = new Headers();
        SetCaching(headers, request);
        return new ServerReply(204, headers);
    }

    /// <summary><c>PUT</c> and <c>DELETE &lt;base&gt;/v1/cheats/{id}</c> (SPEC.md § 10): 204.</summary>
    private async Task<ServerReply> CheatWriteAsync(ServerRequest request, string id, CancellationToken ct)
    {
        var q = Query(request);
        var platform = PlatformOf(request, q, required: false);
        return await _cheatsLock.RunAsync(async () =>
        {
            var set = (await _library.CheatsAsync(ct).ConfigureAwait(false))
                .FirstOrDefault(c => c.Id == id && (platform is null || c.Platform == platform))
                ?? throw ServerProblemException.NotFound("No such cheat set.");
            if (request.Method == "DELETE")
            {
                await _library.DeleteCheatAsync(set.Id, ct).ConfigureAwait(false);
                return NoContent(request);
            }

            var draft = CheatDraftOf(request);
            if (draft.Platform != set.Platform || draft.TitleId != set.TitleId || draft.BuildId != set.BuildId || draft.Source != set.Source)
            {
                throw ServerProblemException.BadRequest(
                    "PUT replaces a set's text and note; its platform, title, build and source stay.");
            }

            await _library.WriteCheatAsync(draft, set.Id, ct).ConfigureAwait(false);
            return NoContent(request);
        }).ConfigureAwait(false);
    }

    /// <summary>The one item found by id; 404 for none and 400 when several platforms have it (SPEC.md § 4.3).</summary>
    private static T One<T>(IReadOnlyList<T> found, string what) => found.Count switch
    {
        0 => throw ServerProblemException.NotFound(Text.Format($"No such {what} on this server.")),
        1 => found[0],
        _ => throw ServerProblemException.BadRequest("Several platforms have it: name one (Lantern-Platform)."),
    };

    /// <summary>A request's document read as a model: the model's reader says <see cref="DocumentException"/> for what it does not take, and the answer is 400 with <paramref name="shape"/>.</summary>
    private static T Model<T>(string shape, Func<T> read)
    {
        try
        {
            return read();
        }
        catch (Exception error) when (error is DocumentException or FormatException)
        {
            throw ServerProblemException.BadRequest(shape);
        }
    }
}
