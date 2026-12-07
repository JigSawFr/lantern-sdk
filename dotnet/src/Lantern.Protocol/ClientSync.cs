// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.RegularExpressions;

namespace Lantern;

/// <summary>A collection as read (SPEC.md § 20.3): its generation and revision, and its items.</summary>
/// <param name="Collection">The collection.</param>
/// <param name="Generation">The account's generation.</param>
/// <param name="Rev">The collection's revision when its first page was read.</param>
/// <param name="Items">The items.</param>
/// <param name="Whole">
/// Whether the items are the whole collection (deletions left out), not the changes since a revision: the first read,
/// or after the server no longer kept the deletions that far back.
/// </param>
public sealed record SyncPull(string Collection, string Generation, long Rev, IReadOnlyList<SyncItem> Items, bool Whole);

/// <summary>
/// The syncing of a profile's <see cref="SyncState"/> with one server (SPEC.md § 20): the collections a user agreed to
/// keep on their server, and nothing else.
/// </summary>
/// <remarks>
/// The state is what the client changes: the generation and the revisions last read, and the consent, taken back when
/// the server's generation is no longer the one kept (L-20.3-2). The application keeps it (a file) and writes it back
/// after each call. Nothing of <c>/v1/sync</c> is read or written before the user agreed to the collection by name
/// (L-20.1-1, L-20.1-2).
/// </remarks>
public sealed partial class Syncer
{
    private readonly LanternClient _client;

    internal Syncer(LanternClient client, SyncState state)
    {
        _client = client;
        State = state;
    }

    /// <summary>The profile's state, as the syncer changed it: keep it after each call.</summary>
    public SyncState State { get; }

    [GeneratedRegex("^[a-z0-9_-]{1,64}\\z", RegexOptions.CultureInvariant)]
    private static partial Regex CollectionName();

    private static void CheckCollection(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        if (!CollectionName().IsMatch(name))
        {
            throw new DocumentException(Text.Clip(name, 64), "not a collection name");
        }
    }

    // The cursor rules of a page that is not the last (SPEC.md § 6.2).
    private static void CheckNext(string? next, int items)
    {
        if (next == string.Empty)
        {
            throw new DocumentException("next", "an empty cursor");
        }

        if (next is not null && items == 0)
        {
            throw new DocumentException("items", "an empty page that is not the last");
        }
    }

    private static bool HasValue(SyncItem item) => item.Value is not null || item.Nulls.Contains("value");

    // An item as it goes: a key, a value or a deletion, and a time; a rev the server gave, or a field this version does not know, is not sent.
    private static SyncItem Sent(SyncItem item) => new()
    {
        Key = item.Key,
        Value = item.Value,
        Deleted = item.IsDeleted() ? true : null,
        Updated = item.Updated,
        Nulls = item.Nulls.Contains("value") ? new HashSet<string> { "value" } : Read.NoNulls,
    };

    // Checks the user agreed to sync a collection, by name (L-20.1-1, L-20.1-2): nothing of /v1/sync is read or written before.
    private void Consent(string collection)
    {
        if (!State.Allows(collection))
        {
            throw new ConsentRequiredException(Text.Clip(collection, 64) + " was not agreed to");
        }
    }

    // Notes the generation a read gave. It is the one kept, or the first; another is L-20.3-2: the state is dropped and sync turned off.
    private void Generation(string now)
    {
        if (State.Generation is { } kept && kept != now)
        {
            State.TurnOff();
            throw new GenerationChangedException(kept, now);
        }

        State.Generation = now;
    }

    /// <summary>
    /// What the account keeps (SPEC.md § 20.3): the generation, the caller's device key in <c>installed</c>, and each
    /// collection's revision and count. The user must have agreed to a collection.
    /// </summary>
    /// <exception cref="ConsentRequiredException">Sync is off.</exception>
    /// <exception cref="GenerationChangedException">The account's data was deleted since.</exception>
    public async Task<Sync> InfoAsync(CancellationToken cancellationToken = default)
    {
        if (State.Consent.Count == 0)
        {
            throw new ConsentRequiredException("sync is off");
        }

        var reply = await _client.SendAsync(new LanternClient.Call("sync", "/sync"), cancellationToken).ConfigureAwait(false);
        var info = LanternClient.Document(reply.Body, "sync", Sync.FromJson);
        Generation(info.Generation);
        return info;
    }

    /// <summary>
    /// Reads a collection (SPEC.md § 20.3): its changes since the revision last read, deletions included, or all of it
    /// (without deletions) when none was read, or when the server answers <c>410</c> because it no longer keeps the
    /// deletions that far back (or <c>400</c> for a revision it never gave). The state takes the generation and the
    /// revision.
    /// </summary>
    /// <exception cref="ConsentRequiredException">A collection not agreed to.</exception>
    /// <exception cref="GenerationChangedException">The generation is not the one kept (sync is then off: ask the user again).</exception>
    public async Task<SyncPull> PullAsync(string collection, CancellationToken cancellationToken = default)
    {
        Consent(collection);
        CheckCollection(collection);
        long? since = State.Generation is null ? null : State.Revs.TryGetValue(collection, out var rev) ? rev : null;
        SyncPull output;
        try
        {
            output = await ReadPagesAsync(collection, since, cancellationToken).ConfigureAwait(false);
        }
        catch (ProblemException error) when (since is not null && error.Kind is ProblemKind.Gone or ProblemKind.BadRequest)
        {
            // 410: the deletions that far back are gone; 400: a revision of another generation, or one never given
            // (SPEC.md § 20.3). Read it whole.
            output = await ReadPagesAsync(collection, null, cancellationToken).ConfigureAwait(false);
        }

        Generation(output.Generation);
        State.Revs[collection] = output.Rev;
        return output;
    }

    private async Task<SyncPull> ReadPagesAsync(string collection, long? since, CancellationToken cancellationToken)
    {
        var seen = new HashSet<string>();
        var items = new List<SyncItem>();
        string? cursor = null;
        string? generation = null;
        long rev = 0;
        var first = true;
        while (true)
        {
            if (seen.Count >= Limits.MaxPages)
            {
                throw new UnexpectedResponseException("sync: the server gave more pages than a client follows");
            }

            var call = new LanternClient.Call("sync", "/sync/" + collection);
            if (since is { } at)
            {
                call.Query.Add(("since", Text.Format($"{at}")));
            }

            if (cursor is not null)
            {
                call.Query.Add(("cursor", cursor));
            }

            var reply = await _client.SendAsync(call, cancellationToken).ConfigureAwait(false);
            var page = LanternClient.Document(reply.Body, "sync", SyncCollection.FromJson);
            if (page.Collection != collection)
            {
                throw new DocumentException("sync", Text.Format($"the collection \"{Text.Clip(page.Collection, 64)}\", not \"{collection}\""));
            }

            CheckNext(page.Next, page.Items.Count);
            if (first)
            {
                // rev is the collection's when its first page was read.
                generation = page.Generation;
                rev = page.Rev;
            }
            else if (page.Generation != generation)
            {
                throw new DocumentException("sync", "the generation changed while a collection was read");
            }

            // A whole read carries no deletion.
            items.AddRange(page.Items.Where(item => since is not null || !item.IsDeleted()));
            if (page.Next is not { } next)
            {
                return new SyncPull(collection, page.Generation, rev, items, since is null);
            }

            if (!seen.Add(next))
            {
                throw new DocumentException("next", "a cursor given twice");
            }

            cursor = next;
            first = false;
        }
    }

    /// <summary>
    /// Writes items to a collection (SPEC.md § 20.4) and gives each as the server keeps it, with its <c>rev</c>. The
    /// collection must have been read first (the generation is needed). A write of another generation (<c>409</c>) is
    /// the data deleted since: sync is turned off as for a read, when the server's generation is read to be another.
    /// </summary>
    /// <remarks>
    /// With <paramref name="whole"/>, the items were made from the whole collection as the last pull read it: the write
    /// is then all or nothing (<c>If-Match</c>, L-20.4-3), and a <see cref="ProblemKind.PreconditionFailed"/> means it
    /// changed since, so pull again. It takes <see cref="SyncRules.WriteLimit"/> items at most. Without it the merge
    /// rule of § 20.4 settles each item and the items go as many at a time as a write takes. An error after the first
    /// write leaves the earlier ones taken by the server: pull again.
    /// </remarks>
    /// <exception cref="ConsentRequiredException">A collection not agreed to.</exception>
    /// <exception cref="DocumentException">An item the specification refuses (no key, a deletion with a value, a time that is none).</exception>
    /// <exception cref="GenerationChangedException">The server's generation is another one.</exception>
    public async Task<IReadOnlyList<SyncItem>> PushAsync(string collection, IReadOnlyList<SyncItem> items, bool whole = false, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(items);
        Consent(collection);
        CheckCollection(collection);
        var generation = State.Generation
            ?? throw new DocumentException(string.Empty, "pull the collection before writing to it: the generation is not known");
        if (whole && items.Count > SyncRules.WriteLimit)
        {
            throw new DocumentException(string.Empty, Text.Format($"a write that is all or nothing takes {SyncRules.WriteLimit} items at most"));
        }

        long? rev = State.Revs.TryGetValue(collection, out var known) ? known : null;
        if (whole && rev is null)
        {
            throw new DocumentException(string.Empty, "pull the collection before writing it whole: its revision is not known");
        }

        foreach (var item in items)
        {
            if (item.Key.Length == 0 || (item.IsDeleted() && HasValue(item)) || (!item.IsDeleted() && !HasValue(item)))
            {
                throw new DocumentException(Text.Clip(item.Key, 64), "an item has a key, and a value or a deletion");
            }

            if (SyncRules.ParseTime(item.Updated) is null)
            {
                throw new DocumentException(Text.Clip(item.Key, 64), "updated is not a UTC time to the millisecond");
            }
        }

        var kept = new List<SyncItem>();
        for (var at = 0; at < items.Count; at += SyncRules.WriteLimit)
        {
            var end = Math.Min(at + SyncRules.WriteLimit, items.Count);
            var body = new SyncWrite
            {
                Schema = Documents.Schema,
                Generation = generation,
                Items = [.. items.Skip(at).Take(end - at).Select(Sent)],
            };
            var call = new LanternClient.Call("sync", "/sync/" + collection)
            {
                Method = "PATCH",
                Body = Encoding.UTF8.GetBytes(body.ToJson().ToJsonString()),
                JsonBody = true,
            };
            if (whole && rev is { } revision)
            {
                call.Headers.Add(("If-Match", SyncRules.IfMatch(generation, revision)));
            }

            LanternClient.Reply reply;
            try
            {
                reply = await _client.SendAsync(call, cancellationToken).ConfigureAwait(false);
            }
            catch (ProblemException error) when (error.Kind == ProblemKind.Conflict)
            {
                throw await ConflictAsync(error, cancellationToken).ConfigureAwait(false);
            }

            var page = LanternClient.Document(reply.Body, "sync", SyncCollection.FromJson);
            if (page.Collection != collection)
            {
                throw new DocumentException("sync", Text.Format($"the collection \"{Text.Clip(page.Collection, 64)}\", not \"{collection}\""));
            }

            if (page.Generation != generation)
            {
                Generation(page.Generation);
            }

            kept.AddRange(page.Items);
        }

        return kept;
    }

    // A write the server refused with 409: the data was deleted since (L-20.4-4). The generation is read again to be
    // sure; another one turns sync off.
    private async Task<LanternException> ConflictAsync(LanternException refused, CancellationToken cancellationToken)
    {
        try
        {
            var reply = await _client.SendAsync(new LanternClient.Call("sync", "/sync"), cancellationToken).ConfigureAwait(false);
            var info = LanternClient.Document(reply.Body, "sync", Sync.FromJson);
            try
            {
                Generation(info.Generation);
            }
            catch (GenerationChangedException changed)
            {
                return changed;
            }
        }
        catch (LanternException)
        {
            // the refusal stands
        }

        return refused;
    }

    /// <summary>
    /// Erases the items the server keeps of a collection, or of every one when <paramref name="collection"/> is
    /// <c>null</c>, and gives the account a new generation (SPEC.md § 20.5). It needs no consent: it is what the user
    /// asks when they turn sync off (L-20.1-3). The state forgets the generation and the revisions: read the
    /// collections again.
    /// </summary>
    /// <exception cref="DocumentException"><paramref name="collection"/> is not a name.</exception>
    public async Task DeleteAsync(string? collection = null, CancellationToken cancellationToken = default)
    {
        string path;
        if (collection is null)
        {
            path = "/sync";
        }
        else
        {
            CheckCollection(collection);
            path = "/sync/" + collection;
        }

        var call = new LanternClient.Call("sync", path) { Method = "DELETE", Statuses = [], EmptyStatuses = [204] };
        await _client.SendAsync(call, cancellationToken).ConfigureAwait(false);

        // The account has a new generation: what was read of every collection is gone with it.
        State.Generation = null;
        State.Revs.Clear();
    }
}

public sealed partial class LanternClient
{
    /// <summary>The syncing of a profile's <paramref name="state"/> with this server (SPEC.md § 20).</summary>
    public Syncer Syncer(SyncState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        return new Syncer(this, state);
    }
}
