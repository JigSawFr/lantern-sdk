// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json.Nodes;

namespace Lantern.Server;

/// <summary>
/// The routes of the family <c>requests</c> (SPEC.md § 11): an account asks its server for a game it does not have; its
/// admin adds it, or declines it and says why (<c>admin.requests</c>). The event <c>request</c> (§ 18.2) comes with the
/// family <c>events</c>.
/// </summary>
public sealed partial class LanternServer
{
    /// <summary>The most open requests an account holds.</summary>
    private const int OpenLimit = 1000;

    /// <summary>Requests newest first, the later added first among those of one second (SPEC.md § 11).</summary>
    private static List<StoredRequest> NewestFirst(IReadOnlyList<StoredRequest> found) =>
    [
        .. found
            .Select((request, index) => (Index: index, Request: request))
            .OrderByDescending(e => e.Request.Created)
            .ThenByDescending(e => e.Index)
            .Select(e => e.Request),
    ];

    private IRequestStore RequestsOf() => _requests ?? throw NotOffered;

    /// <summary>Erases an account's requests (SPEC.md § 5.7, L-5.7-7).</summary>
    private async Task ForgetRequestsAsync(string name, CancellationToken ct)
    {
        if (_requests is { } requests)
        {
            await _requestsLock.RunAsync(async () =>
            {
                await requests.ForgetAsync(name, ct).ConfigureAwait(false);
                return 0;
            }).ConfigureAwait(false);
        }
    }

    /// <summary>A title's name: from the library's titles, else its apps.</summary>
    private async Task<string?> TitleNameAsync(string platform, string titleId, CancellationToken ct)
    {
        if (_library.Offers("titles"))
        {
            foreach (var t in await _library.TitlesAsync([], ct).ConfigureAwait(false))
            {
                if (t.Platform == platform && t.TitleId == titleId)
                {
                    return t.Name;
                }
            }
        }

        foreach (var a in await _library.AppsAsync(ct).ConfigureAwait(false))
        {
            if (a.Platform == platform && a.TitleId == titleId && a.Name is not null)
            {
                return a.Name;
            }
        }

        return null;
    }

    /// <summary>The event <c>request</c> (SPEC.md § 18.2): to the account's devices, of the request's platform, and to the administration.</summary>
    private void RequestEvent(StoredRequest r, bool deleted = false)
    {
        var data = new JsonObject { ["id"] = r.Id, ["platform"] = r.Platform, ["title_id"] = r.TitleId };
        if (deleted)
        {
            data["deleted"] = true;
        }
        else
        {
            data["status"] = r.Status;
        }

        Record("request", data, new EventAudience { User = r.User, Platform = r.Platform });
    }

    /// <summary>Marks done the open requests of a title that has arrived in the library (SPEC.md § 11): the server sees it. Called under the requests' lock.</summary>
    private async Task SettleRequestsAsync(IRequestStore store, CancellationToken ct)
    {
        var open = (await store.RequestsAsync(null, ct).ConfigureAwait(false)).Where(q => q.Status == "open").ToList();
        if (open.Count == 0)
        {
            return;
        }

        var have = (await AllAppsAsync(ct).ConfigureAwait(false)).Select(a => (a.Platform, a.TitleId)).ToHashSet();
        foreach (var q in open.Where(q => have.Contains((q.Platform, q.TitleId))))
        {
            var after = await store.SetStatusAsync(q.Id, "done", null, Now(), ct).ConfigureAwait(false);
            RequestEvent(after ?? q);
        }
    }

    /// <summary><c>GET</c> and <c>POST &lt;base&gt;/v1/requests</c> (SPEC.md § 11).</summary>
    private async Task<ServerReply> RequestsRouteAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        var store = RequestsOf();
        var owner = Owner(caller);
        var q = Query(request);
        return await _requestsLock.RunAsync(async () =>
        {
            if (request.Method != "POST")
            {
                var listed = PlatformOf(request, q, required: false);
                await SettleRequestsAsync(store, ct).ConfigureAwait(false);
                var mine = await store.RequestsAsync(owner, ct).ConfigureAwait(false);
                return JsonReply(request, 200, new TitleRequests
                {
                    Schema = Documents.Schema,
                    Requests = [.. NewestFirst(mine).Where(r => listed is null || r.Platform == listed).Select(r => r.Document(withUser: false))],
                }.ToJson());
            }

            var raw = DocumentOf(request);
            var body = Model("A request is {schema, platform?, title_id}.", () => RequestCreate.FromJson(raw));
            var platform = body.Platform ?? PlatformOf(request, q, required: true) ?? string.Empty;
            if (!Vocabulary.IsPlatform(platform) || platform == "web")
            {
                throw ServerProblemException.BadRequest("platform is a platform's name (SPEC.md § 4.3).");
            }

            if (!Profiles.TitleIdOk(platform, body.TitleId))
            {
                throw ServerProblemException.BadRequest(Text.Format($"title_id is not a title id of {platform}."));
            }

            await SettleRequestsAsync(store, ct).ConfigureAwait(false);
            var held = await store.RequestsAsync(owner, ct).ConfigureAwait(false);
            var opened = 0;
            foreach (var existing in held.Where(e => e.Status == "open"))
            {
                if (existing.Platform == platform && existing.TitleId == body.TitleId)
                {
                    return JsonReply(request, 200, existing.Document(withUser: false, Documents.Schema).ToJson());
                }

                opened++;
            }

            if (opened >= OpenLimit)
            {
                throw ServerProblemException.SlowDown(3600, "At most 1000 open requests per account.");
            }

            var made = new StoredRequest(
                "r_" + Signatures.ToBase64Url(Random(PairingGate().Auth.Entropy, 9)), owner, platform, body.TitleId, "open", Now())
            {
                Name = await TitleNameAsync(platform, body.TitleId, ct).ConfigureAwait(false),
            };
            await store.AddAsync(made, ct).ConfigureAwait(false);
            RequestEvent(made);
            return JsonReply(request, 201, made.Document(withUser: false, Documents.Schema).ToJson());
        }).ConfigureAwait(false);
    }

    /// <summary><c>DELETE &lt;base&gt;/v1/requests/{id}</c>: the account withdraws its own request (L-11-2).</summary>
    private async Task<ServerReply> RequestDeleteAsync(ServerRequest request, Caller caller, string id, CancellationToken ct)
    {
        var store = RequestsOf();
        var owner = Owner(caller);
        Query(request);
        return await _requestsLock.RunAsync(async () =>
        {
            var removed = await store.RemoveAsync(owner, id, ct).ConfigureAwait(false)
                ?? throw ServerProblemException.NotFound("No such request of this account.");
            RequestEvent(removed, deleted: true);
            return NoContent(request);
        }).ConfigureAwait(false);
    }

    /// <summary><c>GET &lt;base&gt;/v1/admin/requests?status=&amp;user=&amp;platform=</c> (SPEC.md § 11, § 5.7).</summary>
    private async Task<ServerReply> AdminRequestsAsync(ServerRequest request, CancellationToken ct)
    {
        var store = RequestsOf();
        var q = Query(request);
        var status = q.GetValueOrDefault("status");
        var user = q.GetValueOrDefault("user");
        if (status is not null && status is not ("open" or "done" or "declined"))
        {
            throw ServerProblemException.BadRequest("status is open, done or declined.");
        }

        if (user is not null && (user.Length == 0 || Encoding.UTF8.GetByteCount(user) > 64))
        {
            throw ServerProblemException.BadRequest("user is an account's name.");
        }

        var platform = PlatformOf(request, q, required: false);
        var all = await _requestsLock.RunAsync(async () =>
        {
            await SettleRequestsAsync(store, ct).ConfigureAwait(false);
            return await store.RequestsAsync(user, ct).ConfigureAwait(false);
        }).ConfigureAwait(false);
        var documents = NewestFirst(all)
            .Where(r => (status is null || r.Status == status) && (platform is null || r.Platform == platform))
            .Select(r => r.Document(withUser: true))
            .ToList();

        // A page is newest first: the key counts back from the time.
        var page = AdminPage(
            q,
            documents,
            d => [-(ServerTime.ParseRfc3339(d.Created) ?? 0L), d.Id],
            Listings.ScopeOf(new JsonArray("admin-requests", status, user, platform)));
        return JsonReply(request, 200, new AdminRequests
        {
            Schema = Documents.Schema,
            Items = page.Items,
            Total = page.Total,
            Next = page.Next,
        }.ToJson());
    }

    /// <summary><c>POST &lt;base&gt;/v1/admin/requests/{id}</c> (SPEC.md § 11, L-11-4): decline, with a reason, or done.</summary>
    private async Task<ServerReply> AdminRequestAsync(ServerRequest request, string id, CancellationToken ct)
    {
        var store = RequestsOf();
        Query(request);
        var raw = DocumentOf(request);
        var body = Model("A decision is {schema, decision, reason?}.", () => AdminRequestDecision.FromJson(raw));
        string status;
        if (body.Decision == "decline")
        {
            status = "declined";
        }
        else if (body.Decision == "done" && body.Reason is null)
        {
            status = "done";
        }
        else
        {
            throw ServerProblemException.BadRequest("decision is decline (with a reason, if any) or done; a reason goes with decline only.");
        }

        var reason = body.Reason;
        if (reason is not null && (reason.Length == 0 || Encoding.UTF8.GetByteCount(reason) > 512))
        {
            throw ServerProblemException.BadRequest("reason is 1 to 512 bytes.");
        }

        return await _requestsLock.RunAsync(async () =>
        {
            await SettleRequestsAsync(store, ct).ConfigureAwait(false);
            var found = (await store.RequestsAsync(null, ct).ConfigureAwait(false)).LastOrDefault(q => q.Id == id)
                ?? throw ServerProblemException.NotFound("No such request.");
            if (found.Status != "open")
            {
                throw new ServerProblemException(409, "conflict", Text.Format($"The request is {found.Status}: it is final."));
            }

            var after = await store.SetStatusAsync(id, status, reason, Now(), ct).ConfigureAwait(false)
                ?? throw ServerProblemException.NotFound("No such request.");
            RequestEvent(after);
            return JsonReply(request, 200, after.Document(withUser: true, Documents.Schema).ToJson());
        }).ConfigureAwait(false);
    }
}
