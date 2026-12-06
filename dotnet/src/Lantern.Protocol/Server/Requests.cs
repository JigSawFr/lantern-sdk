// SPDX-License-Identifier: MIT

namespace Lantern.Server;

/// <summary>A request for a game as an <see cref="IRequestStore"/> keeps it (SPEC.md § 11).</summary>
/// <param name="Id">Its id (<c>r_…</c>).</param>
/// <param name="User">The account that asked.</param>
/// <param name="Platform">The platform's name.</param>
/// <param name="TitleId">The title asked for.</param>
/// <param name="Status"><c>open</c>, <c>done</c> or <c>declined</c>.</param>
/// <param name="Created">When it was made, Unix seconds.</param>
public sealed record StoredRequest(string Id, string User, string Platform, string TitleId, string Status, long Created)
{
    /// <summary>The title's name when the library knows it.</summary>
    public string? Name { get; init; }

    /// <summary>When its status last changed, Unix seconds.</summary>
    public long? Updated { get; init; }

    /// <summary>An admin's words, on a declined request.</summary>
    public string? Reason { get; init; }

    /// <summary>The same request with another status, as an admin sets it.</summary>
    public StoredRequest WithStatus(string status, string? reason, long updated) =>
        this with { Status = status, Reason = reason, Updated = updated };

    /// <summary>The request as the API shows it; <paramref name="withUser"/> adds the account (an admin's view).</summary>
    public TitleRequest Document(bool withUser, long? schema = null) => new()
    {
        Schema = schema,
        Id = Id,
        Platform = Platform,
        TitleId = TitleId,
        Name = Name,
        Status = Status,
        Created = ServerTime.FormatRfc3339(Created),
        Updated = Updated is { } u ? ServerTime.FormatRfc3339(u) : null,
        Reason = Reason,
        User = withUser ? User : null,
    };
}

/// <summary>
/// Where a server keeps the requests of its accounts: it keeps documents and applies none of the protocol's rules,
/// which the server does one request at a time. <see cref="MemoryRequests"/> holds them in memory. What a store throws
/// makes the server answer 500.
/// </summary>
public interface IRequestStore
{
    /// <summary>The requests of <paramref name="user"/>, or of every account when <c>null</c>, the oldest first.</summary>
    ValueTask<IReadOnlyList<StoredRequest>> RequestsAsync(string? user, CancellationToken cancellationToken = default);

    /// <summary>Keeps a new request.</summary>
    ValueTask AddAsync(StoredRequest request, CancellationToken cancellationToken = default);

    /// <summary>Removes the request <paramref name="id"/> of <paramref name="user"/>; <c>null</c> when the account has none.</summary>
    ValueTask<StoredRequest?> RemoveAsync(string user, string id, CancellationToken cancellationToken = default);

    /// <summary>Changes a request's status, with a reason for a declined one; <c>null</c> when there is none of that id.</summary>
    ValueTask<StoredRequest?> SetStatusAsync(string id, string status, string? reason, long updated, CancellationToken cancellationToken = default);

    /// <summary>Erases an account's requests (SPEC.md § 5.7).</summary>
    ValueTask ForgetAsync(string user, CancellationToken cancellationToken = default);
}

/// <summary>An <see cref="IRequestStore"/> in memory, for tests, demos and small servers.</summary>
public sealed class MemoryRequests : IRequestStore
{
    private readonly Lock _lock = new();
    private readonly List<StoredRequest> _items = [];

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<StoredRequest>> RequestsAsync(string? user, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult<IReadOnlyList<StoredRequest>>([.. _items.Where(r => user is null || r.User == user)]);
        }
    }

    /// <inheritdoc />
    public ValueTask AddAsync(StoredRequest request, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            _items.Add(request);
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask<StoredRequest?> RemoveAsync(string user, string id, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            var at = _items.FindIndex(r => r.User == user && r.Id == id);
            if (at < 0)
            {
                return ValueTask.FromResult<StoredRequest?>(null);
            }

            var removed = _items[at];
            _items.RemoveAt(at);
            return ValueTask.FromResult<StoredRequest?>(removed);
        }
    }

    /// <inheritdoc />
    public ValueTask<StoredRequest?> SetStatusAsync(string id, string status, string? reason, long updated, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            var at = _items.FindIndex(r => r.Id == id);
            if (at < 0)
            {
                return ValueTask.FromResult<StoredRequest?>(null);
            }

            return ValueTask.FromResult<StoredRequest?>(_items[at] = _items[at].WithStatus(status, reason, updated));
        }
    }

    /// <inheritdoc />
    public ValueTask ForgetAsync(string user, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            _items.RemoveAll(r => r.User == user);
        }

        return ValueTask.CompletedTask;
    }
}
