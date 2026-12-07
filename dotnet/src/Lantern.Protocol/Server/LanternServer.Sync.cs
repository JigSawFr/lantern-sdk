// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Lantern.Server;

/// <summary>Sync (SPEC.md § 20): each account's wishes and what its devices have installed, merged item by item.</summary>
public sealed partial class LanternServer
{
    private static readonly Regex SyncDeviceKey = SyncDevicePattern();
    private static readonly Regex RevisionForm = RevisionPattern();

    [GeneratedRegex(@"^d_[A-Za-z0-9_-]{1,64}\z", RegexOptions.CultureInvariant)]
    private static partial Regex SyncDevicePattern();

    [GeneratedRegex(@"^[0-9]{1,15}\z", RegexOptions.CultureInvariant)]
    private static partial Regex RevisionPattern();

    private ISyncStore SyncOf() => _sync ?? throw NotOffered;

    /// <summary>Erases an account's sync data (SPEC.md § 5.7, L-20.5-3).</summary>
    private async Task ForgetSyncAsync(string name, CancellationToken ct)
    {
        if (_sync is { } store)
        {
            await store.ForgetAsync(name, ct).ConfigureAwait(false);
        }
    }

    /// <summary>The account that syncs: sync is kept per account (403 for a caller without one), and a write asks for <c>sync.write</c>.</summary>
    private static string SyncUser(Caller caller, bool write)
    {
        if (write && !caller.Scopes.Contains("sync.write"))
        {
            throw new ServerProblemException(403, "forbidden", "This account lacks the scope sync.write.");
        }

        return caller.Name ?? throw new ServerProblemException(403, "forbidden", "Sync is kept per account: this caller has none.");
    }

    /// <summary><c>GET</c> and <c>DELETE &lt;base&gt;/v1/sync</c> (SPEC.md § 20.3, § 20.5).</summary>
    private async Task<ServerReply> SyncRootAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        var store = SyncOf();
        Query(request);
        if (request.Method == "DELETE")
        {
            var owner = SyncUser(caller, write: true);
            await store.EraseAsync(owner, null, ct).ConfigureAwait(false);
            foreach (var collection in SyncRules.Collections)
            {
                Record("sync", new JsonObject { ["collection"] = collection, ["rev"] = 0 }, new EventAudience { User = owner });
            }

            return NoContent(request);
        }

        var user = SyncUser(caller, write: false);
        var overview = await store.OverviewAsync(user, SyncRules.Collections, ct).ConfigureAwait(false);
        var reply = JsonReply(request, 200, new Sync
        {
            Schema = Documents.Schema,
            Generation = overview.Generation,
            Device = caller.DeviceId,
            Collections = overview.Collections.ToDictionary(e => e.Key, e => new SyncSummary { Rev = e.Value.Rev, Items = e.Value.Items }),
        }.ToJson());
        reply.Headers.Set("Cache-Control", "private, no-store");
        return reply;
    }

    /// <summary>An item sent, of its collection's form (SPEC.md § 20.2, § 20.4): 400 otherwise, 403 for another device's.</summary>
    private static SyncItem CheckedSyncItem(string collection, SyncItem item, Caller caller)
    {
        if (SyncRules.ParseTime(item.Updated) is null)
        {
            throw ServerProblemException.BadRequest("updated is a UTC time to the millisecond, such as 2026-10-30T09:12:03.250Z.");
        }

        var hasValue = item.Value is not null || item.Nulls.Contains("value");
        var deleted = item.Deleted == true;
        if ((item.Deleted is not null && !deleted) || deleted == hasValue)
        {
            throw ServerProblemException.BadRequest("An item has a value, or deleted: true, not both.");
        }

        if (item.Key.Length == 0 || Encoding.UTF8.GetByteCount(item.Key) > 512)
        {
            throw ServerProblemException.BadRequest("A key is 1 to 512 bytes.");
        }

        if (collection == "wishes")
        {
            var slash = item.Key.IndexOf('/', StringComparison.Ordinal);
            var platform = slash < 1 ? string.Empty : item.Key[..slash];
            var titleId = slash < 1 ? string.Empty : item.Key[(slash + 1)..];
            if (slash < 1 || !Vocabulary.IsPlatform(platform) || !Vocabulary.CoreIdPattern().IsMatch(titleId))
            {
                throw ServerProblemException.BadRequest("A wish's key is <platform>/<title_id>.");
            }

            if (!deleted && !WishOk(item.Value, platform, titleId))
            {
                throw ServerProblemException.BadRequest("A wish is {platform, title_id, name?, note?}, of its key.");
            }
        }
        else
        {
            if (!SyncDeviceKey.IsMatch(item.Key))
            {
                throw ServerProblemException.BadRequest("An installed item's key is a device's id, d_….");
            }

            if (item.Key != caller.DeviceId)
            {
                throw new ServerProblemException(403, "forbidden", "A device writes its own item of installed only (SPEC.md § 20.4).");
            }

            if (!deleted && !InstalledOk(item.Value))
            {
                throw ServerProblemException.BadRequest("An installed item is {device, platform, apps, homebrew}.");
            }
        }

        return item;
    }

    private static string? Text1(JsonNode? node) => node is JsonValue v && v.TryGetValue<string>(out var text) ? text : null;

    private static bool WishOk(JsonNode? value, string platform, string titleId)
    {
        if (value is not JsonObject wish || Text1(wish["platform"]) != platform || Text1(wish["title_id"]) != titleId ||
            !Profiles.TitleIdOk(platform, titleId))
        {
            return false;
        }

        static bool Optional(JsonNode? node, int limit) =>
            node is null || (Text1(node) is { Length: > 0 } text && Encoding.UTF8.GetByteCount(text) <= limit);

        return Optional(wish["name"], Limits.MaxName) && Optional(wish["note"], Limits.MaxNote);
    }

    private static bool InstalledOk(JsonNode? value)
    {
        if (value is not JsonObject installed)
        {
            return false;
        }

        if (Text1(installed["device"]) is not { Length: > 0 } device || Encoding.UTF8.GetByteCount(device) > Limits.MaxName ||
            Text1(installed["platform"]) is not { } platform || !Vocabulary.IsPlatform(platform))
        {
            return false;
        }

        static bool ListOf(JsonNode? list, string idKey, string numberKey, Func<string, bool> id)
        {
            if (list is null)
            {
                return true;
            }

            if (list is not JsonArray entries)
            {
                return false;
            }

            foreach (var entry in entries)
            {
                if (entry is not JsonObject item || Text1(item[idKey]) is not { } name || !id(name) ||
                    item[numberKey] is not JsonValue number || !number.TryGetValue<long>(out var n) || n < 0 || n > Limits.MaxIJsonInteger)
                {
                    return false;
                }
            }

            return true;
        }

        return ListOf(installed["apps"], "app_id", "version_code", Vocabulary.CoreIdPattern().IsMatch) &&
            ListOf(installed["homebrew"], "id", "build", Vocabulary.IsHomebrewId);
    }

    private static SyncCollection SyncPage(string collection, SyncRead read, IEnumerable<StoredSync> items, string? next) => new()
    {
        Schema = Documents.Schema,
        Collection = collection,
        Generation = read.Generation,
        Rev = read.Rev,
        Items = [.. items.Select(i => i.Item)],
        Next = next,
    };

    /// <summary><c>GET</c>, <c>PATCH</c> and <c>DELETE &lt;base&gt;/v1/sync/{collection}</c> (SPEC.md § 20.3 to § 20.5).</summary>
    private async Task<ServerReply> SyncCollectionRouteAsync(ServerRequest request, Caller caller, string collection, CancellationToken ct)
    {
        var store = SyncOf();
        if (!SyncRules.Collections.Contains(collection))
        {
            throw ServerProblemException.NotFound("No such collection.");
        }

        var q = Query(request);
        if (request.Method == "DELETE")
        {
            var owner = SyncUser(caller, write: true);
            await store.EraseAsync(owner, collection, ct).ConfigureAwait(false);
            Record("sync", new JsonObject { ["collection"] = collection, ["rev"] = 0 }, new EventAudience { User = owner });
            return NoContent(request);
        }

        if (request.Method == "PATCH")
        {
            var owner = SyncUser(caller, write: true);
            var raw = DocumentOf(request);
            if (raw.TryGetProperty("items", out var listed) && listed.ValueKind == System.Text.Json.JsonValueKind.Array &&
                listed.GetArrayLength() > SyncRules.WriteLimit)
            {
                throw new ServerProblemException(413, "too_large", Text.Format($"A write holds {SyncRules.WriteLimit} items at most (SPEC.md § 13)."));
            }

            var write = Model("A write is {schema, generation, items}.", () => SyncWrite.FromJson(raw));
            if (write.Items.Count == 0)
            {
                throw ServerProblemException.BadRequest("items lists the items written.");
            }

            if (write.Items.Select(i => i.Key).Distinct(StringComparer.Ordinal).Count() != write.Items.Count)
            {
                throw ServerProblemException.BadRequest("Each key once in a write.");
            }

            var items = write.Items.Select(i => CheckedSyncItem(collection, i, caller)).ToList();
            var before = (await store.OverviewAsync(owner, [collection], ct).ConfigureAwait(false)).Collections.GetValueOrDefault(collection).Rev;
            var kept = await _syncLock.RunAsync(async () => await store.MergeAsync(
                owner,
                collection,
                write.Generation,
                items,
                request.Headers["If-Match"],
                Now() * 1000, // the server's clock, as the store's deletions are aged by theirs
                _gate?.Auth.Skew ?? 300,
                _syncItems,
                ct).ConfigureAwait(false)).ConfigureAwait(false);
            if (kept.Rev != before)
            {
                Record("sync", new JsonObject { ["collection"] = collection, ["rev"] = kept.Rev }, new EventAudience { User = owner });
            }

            return JsonReply(request, 200, SyncPage(collection, kept, kept.Items, null).ToJson());
        }

        var user = SyncUser(caller, write: false);
        var sinceText = q.GetValueOrDefault("since");
        if (sinceText is not null && !RevisionForm.IsMatch(sinceText))
        {
            throw ServerProblemException.BadRequest("since is a revision, an integer.");
        }

        var read = await store.ReadAsync(
            user, collection, sinceText is null ? null : long.Parse(sinceText, System.Globalization.CultureInfo.InvariantCulture), ct).ConfigureAwait(false);
        var page = _cursors.Paginate(
            read.Items,
            i => [i.Rev, i.Key],
            Listings.PageSize(q.GetValueOrDefault("page_size"), _size, _limit),
            q.GetValueOrDefault("cursor"),
            Listings.ScopeOf(new JsonArray("sync", user, collection, sinceText)));
        var reply = JsonReply(request, 200, SyncPage(collection, read, page.Items, page.Next).ToJson());
        reply.Headers.Set("Cache-Control", "private, no-store");
        return reply;
    }
}
