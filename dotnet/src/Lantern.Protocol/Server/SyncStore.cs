// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using System.Text.Json.Nodes;

namespace Lantern.Server;

/// <summary>An item as kept: its key, its value or its deletion, its time, its revision, and when the server took it.</summary>
/// <param name="Key">The key.</param>
/// <param name="Value">The value; <c>null</c> for a deletion.</param>
/// <param name="Deleted">Whether it is a deletion.</param>
/// <param name="Updated">Its time, as sync writes it (SPEC.md § 20.2).</param>
/// <param name="Rev">Its revision in its collection.</param>
/// <param name="Kept">When the server took it, in milliseconds: how long a deletion has been kept.</param>
public sealed record StoredSync(string Key, JsonNode? Value, bool Deleted, string Updated, long Rev, long Kept)
{
    /// <summary>As a document item.</summary>
    public SyncItem Item => new()
    {
        Key = Key,
        Value = Deleted ? null : Value,
        Deleted = Deleted ? true : null,
        Updated = Updated,
        Rev = Rev,
        Nulls = !Deleted && Value is null ? new HashSet<string> { "value" } : Read.NoNulls,
    };
}

/// <summary>What a read of a collection gives: the account's generation, the collection's revision and its items.</summary>
/// <param name="Generation">The account's generation.</param>
/// <param name="Rev">The collection's revision.</param>
/// <param name="Items">The items, oldest revision first.</param>
public sealed record SyncRead(string Generation, long Rev, IReadOnlyList<StoredSync> Items);

/// <summary>
/// Where a server keeps the sync data of its accounts (SPEC.md § 20): each account's collections, merged by § 20.4's
/// rule item by item, deletions kept 30 days at least, a generation that changes when the account's data is deleted.
/// <see cref="MemorySyncStore"/> is a complete one, in memory. What a store throws makes the server answer 500.
/// </summary>
public interface ISyncStore
{
    /// <summary>The account's generation, and each collection's revision and number of live items.</summary>
    ValueTask<(string Generation, IReadOnlyDictionary<string, (long Rev, long Items)> Collections)> OverviewAsync(
        string user, IReadOnlyList<string> collections, CancellationToken cancellationToken = default);

    /// <summary>
    /// A collection's items: with <paramref name="since"/>, every item whose revision is above it, deletions included;
    /// without, every live item. 410 when its deletions that far back are gone, 400 for a revision it never gave.
    /// </summary>
    ValueTask<SyncRead> ReadAsync(string user, string collection, long? since, CancellationToken cancellationToken = default);

    /// <summary>
    /// Items merged (SPEC.md § 20.4), all or nothing: 409 for another generation, 412 for an <c>If-Match</c> that is
    /// not the collection's, 413 beyond <paramref name="limit"/> items. Each item sent as it is then kept.
    /// </summary>
    ValueTask<SyncRead> MergeAsync(
        string user,
        string collection,
        string generation,
        IReadOnlyList<SyncItem> items,
        string? ifMatch,
        long now,
        long skew,
        int limit,
        CancellationToken cancellationToken = default);

    /// <summary>Erases a collection of the account, or all its data: a new generation (SPEC.md § 20.5).</summary>
    ValueTask EraseAsync(string user, string? collection = null, CancellationToken cancellationToken = default);

    /// <summary>Erases an account's sync data, the account being deleted (SPEC.md § 5.7, L-20.5-3).</summary>
    ValueTask ForgetAsync(string user, CancellationToken cancellationToken = default);
}

/// <summary>An <see cref="ISyncStore"/> in memory, for tests, demos and small servers.</summary>
public sealed class MemorySyncStore : ISyncStore
{
    private readonly Lock _lock = new();
    private readonly Dictionary<string, Account> _accounts = new(StringComparer.Ordinal);
    private readonly Action<Span<byte>> _entropy;
    private readonly Func<long> _clock;
    private readonly long _retention;

    /// <summary>
    /// A store that keeps deletions <paramref name="retentionDays"/> days (30 at least). <paramref name="clock"/> gives
    /// the time in milliseconds, <paramref name="entropy"/> the generations.
    /// </summary>
    /// <exception cref="ArgumentException">Fewer than 30 days.</exception>
    public MemorySyncStore(int retentionDays = SyncRules.TombstoneDays, Func<long>? clock = null, Action<Span<byte>>? entropy = null)
    {
        if (retentionDays < SyncRules.TombstoneDays)
        {
            throw new ArgumentException(Text.Format($"deletions are kept {SyncRules.TombstoneDays} days at least"), nameof(retentionDays));
        }

        _retention = retentionDays * 86_400_000L;
        _entropy = entropy ?? RandomNumberGenerator.Fill;
        _clock = clock ?? (() => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
    }

    private sealed class Kept
    {
        public long Rev { get; set; }

        public long Floor { get; set; }

        public Dictionary<string, StoredSync> Items { get; } = new(StringComparer.Ordinal);
    }

    private sealed class Account(string generation)
    {
        public string Generation { get; set; } = generation;

        public Dictionary<string, Kept> Collections { get; } = new(StringComparer.Ordinal);
    }

    private string Generation()
    {
        var raw = new byte[9];
        _entropy(raw);
        return "g_" + Signatures.ToBase64Url(raw);
    }

    private Account AccountOf(string user)
    {
        if (!_accounts.TryGetValue(user, out var account))
        {
            _accounts[user] = account = new Account(Generation());
        }

        return account;
    }

    private (Account Account, Kept Collection) CollectionOf(string user, string name)
    {
        var account = AccountOf(user);
        if (!account.Collections.TryGetValue(name, out var col))
        {
            account.Collections[name] = col = new Kept();
        }

        // Deletions kept longer than the retention go, and raise the floor
        var limit = _clock() - _retention;
        foreach (var item in col.Items.Values.Where(i => i.Deleted && i.Kept < limit).ToList())
        {
            if (item.Rev > col.Floor)
            {
                col.Floor = item.Rev;
            }

            col.Items.Remove(item.Key);
        }

        return (account, col);
    }

    /// <inheritdoc />
    public ValueTask<(string Generation, IReadOnlyDictionary<string, (long Rev, long Items)> Collections)> OverviewAsync(
        string user, IReadOnlyList<string> collections, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            var found = new Dictionary<string, (long, long)>(StringComparer.Ordinal);
            foreach (var name in collections)
            {
                var (_, col) = CollectionOf(user, name);
                found[name] = (col.Rev, col.Items.Values.Count(i => !i.Deleted));
            }

            return ValueTask.FromResult<(string, IReadOnlyDictionary<string, (long, long)>)>((AccountOf(user).Generation, found));
        }
    }

    /// <inheritdoc />
    public ValueTask<SyncRead> ReadAsync(string user, string collection, long? since, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            var (account, col) = CollectionOf(user, collection);
            List<StoredSync> items;
            if (since is null)
            {
                items = [.. col.Items.Values.Where(i => !i.Deleted)];
            }
            else
            {
                if (since > col.Rev)
                {
                    throw ServerProblemException.BadRequest("This revision was never given: read the collection whole.");
                }

                if (since < col.Floor)
                {
                    throw ServerProblemException.Gone("Its deletions are gone: read the collection whole.");
                }

                items = [.. col.Items.Values.Where(i => i.Rev > since)];
            }

            items.Sort((a, b) => a.Rev.CompareTo(b.Rev));
            return ValueTask.FromResult(new SyncRead(account.Generation, col.Rev, items));
        }
    }

    /// <inheritdoc />
    public ValueTask<SyncRead> MergeAsync(
        string user,
        string collection,
        string generation,
        IReadOnlyList<SyncItem> items,
        string? ifMatch,
        long now,
        long skew,
        int limit,
        CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            var (account, col) = CollectionOf(user, collection);
            if (generation != account.Generation)
            {
                throw new ServerProblemException(409, "conflict", "This sync data was deleted since: ask the user again (SPEC.md § 20.3).");
            }

            if (ifMatch is not null && ifMatch.Trim() != "\"" + account.Generation + "-" + col.Rev.ToString(System.Globalization.CultureInfo.InvariantCulture) + "\"")
            {
                throw new ServerProblemException(
                    412, "precondition_failed", "The collection changed since it was read: read it again.", "Precondition failed");
            }

            var fresh = items.Where(i => !col.Items.ContainsKey(i.Key)).Select(i => i.Key).Distinct(StringComparer.Ordinal).Count();
            if (col.Items.Count + fresh > limit)
            {
                throw new ServerProblemException(413, "too_large", Text.Format($"A collection holds {limit} items at most here."));
            }

            var kept = new List<StoredSync>();
            foreach (var sent in items)
            {
                col.Items.TryGetValue(sent.Key, out var have);
                var (item, replaced) = SyncRules.Merge(have?.Item, sent, now, skew);
                if (replaced)
                {
                    col.Rev++;
                    var stored = new StoredSync(sent.Key, sent.IsDeleted() ? null : sent.Value, sent.IsDeleted(), item.Updated, col.Rev, now);
                    col.Items[sent.Key] = stored;
                    kept.Add(stored);
                }
                else
                {
                    kept.Add(have!);
                }
            }

            return ValueTask.FromResult(new SyncRead(account.Generation, col.Rev, kept));
        }
    }

    /// <inheritdoc />
    public ValueTask EraseAsync(string user, string? collection = null, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            var account = AccountOf(user);
            if (collection is null)
            {
                account.Collections.Clear();
            }
            else
            {
                account.Collections.Remove(collection);
            }

            account.Generation = Generation();
            return ValueTask.CompletedTask;
        }
    }

    /// <inheritdoc />
    public ValueTask ForgetAsync(string user, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            _accounts.Remove(user);
            return ValueTask.CompletedTask;
        }
    }
}
