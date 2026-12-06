// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Lantern.Server;

public sealed partial class LanternServer
{
    /// <summary><c>GET &lt;base&gt;/v1/apps</c> (SPEC.md § 6.2).</summary>
    private async Task<ServerReply> AppsAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        var q = Query(request);
        var platform = PlatformOf(request, q, required: false);
        var kind = q.GetValueOrDefault("type") ?? string.Empty;
        var titleId = q.GetValueOrDefault("title_id") ?? string.Empty;
        var text = q.GetValueOrDefault("q") ?? string.Empty;
        var format = q.GetValueOrDefault("format") ?? string.Empty;
        if (kind.Length > 0 && !Vocabulary.WordPattern().IsMatch(kind))
        {
            throw ServerProblemException.BadRequest("type is a lower-case word, such as base, update or dlc.");
        }

        if (titleId.Length > 0 && !Vocabulary.CoreIdPattern().IsMatch(titleId))
        {
            throw ServerProblemException.BadRequest("title_id is 1 to 128 letters, digits, \".\", \"_\" and \"-\".");
        }

        if (Encoding.UTF8.GetByteCount(text) > 256)
        {
            throw ServerProblemException.BadRequest("q is 256 bytes at most.");
        }

        var sort = SortOrder.Of(q);
        var needle = HomebrewRules.CaselessKey(text);
        var found = (await VisibleAppsAsync(caller, ct).ConfigureAwait(false))
            .Where(a => (platform is null || a.Platform == platform) &&
                        (kind.Length == 0 || a.Type == kind) &&
                        (format.Length == 0 || a.Format == format) &&
                        (titleId.Length == 0 || a.TitleId == titleId) &&
                        (text.Length == 0 || HomebrewRules.CaselessKey(a.Name ?? string.Empty).Contains(needle, StringComparison.Ordinal)))
            .ToList();
        var scope = Listings.ScopeOf(Parts("apps", platform ?? string.Empty, kind, format, titleId, text, sort.Word));
        return await AppsPageAsync(request, q, found, scope, sort, ct).ConfigureAwait(false);
    }

    /// <summary><c>POST &lt;base&gt;/v1/apps/missing</c> (SPEC.md § 6.3).</summary>
    private async Task<ServerReply> MissingAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        var q = Query(request);
        var raw = DocumentOf(request);
        var formats = Words(raw, "formats", Vocabulary.FormatWordPattern());
        var satisfies = Words(raw, "satisfies", Vocabulary.RequiresTokenPattern());
        MissingRequest wanted;
        try
        {
            wanted = MissingRequest.FromJson(raw);
        }
        catch (DocumentException)
        {
            throw ServerProblemException.BadRequest("installed is a list of {app_id, version_code}, want a list.");
        }

        var platform = PlatformOf(request, q, required: true) ?? string.Empty;
        if (wanted.Installed.Any(i => !Vocabulary.CoreIdPattern().IsMatch(i.AppId) || i.VersionCode < 0))
        {
            throw ServerProblemException.BadRequest("installed is a list of {app_id, version_code}.");
        }

        if (wanted.Want.Count == 0 || wanted.Want.Any(w => w is not ("base" or "update" or "dlc")))
        {
            throw ServerProblemException.BadRequest("want lists base, update or dlc.");
        }

        var sort = SortOrder.Of(q);
        var all = await VisibleAppsAsync(caller, ct).ConfigureAwait(false);
        var found = Missing.Apps(all, platform, wanted.Installed, wanted.Want, formats, satisfies);
        var installed = new JsonArray();
        foreach (var i in wanted.Installed
                     .OrderBy(i => i.AppId, StringComparer.Ordinal).ThenBy(i => i.VersionCode))
        {
            installed.Add(new JsonArray(JsonValue.Create(i.AppId), JsonValue.Create(i.VersionCode)));
        }

        var wants = new JsonArray();
        foreach (var w in wanted.Want.Distinct().Order(StringComparer.Ordinal))
        {
            wants.Add(JsonValue.Create(w));
        }

        var scope = Listings.ScopeOf(new JsonArray(
            "missing", platform, installed, wants, StringsOrNull(formats), StringsOrNull(satisfies), sort.Word));
        return await AppsPageAsync(request, q, found, scope, sort, ct).ConfigureAwait(false);
    }

    /// <summary><c>GET &lt;base&gt;/v1/files/{id}</c> (SPEC.md § 6.6).</summary>
    private async Task<ServerReply> FileAsync(ServerRequest request, Caller caller, string id, CancellationToken ct)
    {
        if (await FileHiddenAsync(caller, id, ct).ConfigureAwait(false))
        {
            throw ServerProblemException.NotFound("No such file.");
        }

        var file = await _library.FileAsync(id, ct).ConfigureAwait(false);
        return ServeFile(request, file);
    }

    private async Task<bool> FileHiddenAsync(Caller caller, string id, CancellationToken ct)
    {
        if (caller.RatingCap is null)
        {
            return false;
        }

        var hider = await HiderAsync(caller, ct).ConfigureAwait(false);
        var tail = "/files/" + id;
        if ((await AllAppsAsync(ct).ConfigureAwait(false)).Exists(a => a.File.EndsWith(tail, StringComparison.Ordinal) && hider.Hides(a.Platform, a.TitleId)))
        {
            return true;
        }

        return _library.Offers("homebrew") &&
               (await _library.HomebrewAsync([], ct).ConfigureAwait(false))
                   .Any(e => hider.HidesHomebrew(e) && PackagesOf(e).Any(p => p.File.EndsWith(tail, StringComparison.Ordinal)));
    }

    private static IEnumerable<Package> PackagesOf(Homebrew entry) => [entry.Package, .. entry.Packages ?? []];

    private static JsonArray Parts(params string[] parts)
    {
        var array = new JsonArray();
        foreach (var part in parts)
        {
            array.Add(JsonValue.Create(part));
        }

        return array;
    }

    private static JsonArray? StringsOrNull(IReadOnlyList<string>? list) =>
        list is null ? null : new JsonArray([.. list.Select(s => (JsonNode?)JsonValue.Create(s))]);

    /// <summary>
    /// An optional array of a missing request (<c>formats</c>, <c>satisfies</c>: SPEC.md § 6.3): <c>null</c> when
    /// absent; 400 when it is not an array of at most 16 words of the form. An empty array is a filter, so it is
    /// not <c>null</c>.
    /// </summary>
    private static List<string>? Words(JsonElement document, string name, System.Text.RegularExpressions.Regex form)
    {
        if (!document.TryGetProperty(name, out var raw))
        {
            return null;
        }

        if (raw.ValueKind != JsonValueKind.Array || raw.GetArrayLength() > Limits.MaxWords)
        {
            throw ServerProblemException.BadRequest(Text.Format($"{name} is an array of at most 16 words."));
        }

        var words = new List<string>();
        foreach (var item in raw.EnumerateArray())
        {
            if (item.ValueKind == JsonValueKind.String && item.GetString() is { } word && form.IsMatch(word))
            {
                words.Add(word);
            }
            else
            {
                throw ServerProblemException.BadRequest(Text.Format($"{name} holds a word that is not of the form \"{name}\" takes."));
            }
        }

        return words;
    }

    /// <summary><paramref name="segment"/> with its <c>%XX</c> escapes read; <c>null</c> for a bad escape or bytes that are not UTF-8.</summary>
    private static string? PercentDecode(string segment, bool plus = false)
    {
        if (!segment.Contains('%', StringComparison.Ordinal) && !(plus && segment.Contains('+', StringComparison.Ordinal)))
        {
            return segment;
        }

        var bytes = new List<byte>(segment.Length);
        for (var i = 0; i < segment.Length; i++)
        {
            var c = segment[i];
            if (c == '%')
            {
                if (i + 2 >= segment.Length)
                {
                    return null;
                }

                if (!byte.TryParse(segment.AsSpan(i + 1, 2), System.Globalization.NumberStyles.AllowHexSpecifier, System.Globalization.CultureInfo.InvariantCulture, out var b) ||
                    !char.IsAsciiHexDigit(segment[i + 1]) || !char.IsAsciiHexDigit(segment[i + 2]))
                {
                    return null;
                }

                bytes.Add(b);
                i += 2;
            }
            else if (plus && c == '+')
            {
                bytes.Add((byte)' ');
            }
            else
            {
                bytes.AddRange(Encoding.UTF8.GetBytes(c.ToString()));
            }
        }

        try
        {
            return new UTF8Encoding(false, true).GetString([.. bytes]);
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    /// <summary>How a list of apps is ordered (SPEC.md § 6.2).</summary>
    private sealed class SortOrder
    {
        private readonly string _word;

        private SortOrder(string word) => _word = word;

        public string Word => _word;

        public static SortOrder Of(Dictionary<string, string> q) => q.GetValueOrDefault("sort") switch
        {
            null or "name" => new SortOrder("name"),
            "added" => new SortOrder("added"),
            "release" => new SortOrder("release"),
            _ => throw ServerProblemException.BadRequest("sort is name, added, release."),
        };

        public IReadOnlyList<object> Key(App app, Dictionary<(string, string), long> releases) => _word switch
        {
            "added" => [-(app.Added is null ? 0L : ServerTime.ParseRfc3339(app.Added) ?? 0L), app.Id],

            // Newest first by the title's release; an app of a title with none comes last, by id.
            "release" => releases.TryGetValue((app.Platform, app.TitleId), out var day) ? [0L, -day, app.Id] : [1L, 0L, app.Id],
            _ => [HomebrewRules.CaselessKey(app.Name ?? string.Empty), app.Id],
        };
    }
}
