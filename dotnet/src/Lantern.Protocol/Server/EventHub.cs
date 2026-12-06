// SPDX-License-Identifier: MIT

using System.Text.Json.Nodes;

namespace Lantern.Server;

/// <summary>
/// The limits of the events a server offers (<see cref="ServerOptions.Events"/>); the defaults are those of SPEC.md
/// § 18.4.
/// </summary>
public sealed record EventOptions
{
    /// <summary>The seconds between two lines on a stream at most (<c>limits.heartbeat</c>, 5 to 60; 15 by default).</summary>
    public int Heartbeat { get; init; } = 15;

    /// <summary>How many streams a token holds at once (<c>limits.event_streams</c>, 1 or more; 2 by default); an anonymous caller, an address.</summary>
    public int Streams { get; init; } = 2;

    /// <summary>The longest wait of a long poll, in seconds (<c>limits.wait</c>, 30 to 300; 60 by default).</summary>
    public int Wait { get; init; } = 60;

    /// <summary>How many events are kept: an id older than the last <see cref="Keep"/> is gone, 410 (10000 by default).</summary>
    public int Keep { get; init; } = 10000;

    /// <summary>How long a stream stays open before the server ends it, in seconds (an hour by default); a client then connects again with the last id it read.</summary>
    public int Lifetime { get; init; } = 3600;

    /// <summary>The seconds a client waits before it connects again, which the stream says (<c>retry</c>, in milliseconds there) and <c>shutdown</c> too (5 by default, 1 to 3600).</summary>
    public int Retry { get; init; } = 5;

    /// <summary>What is wrong with the limits, as (name, rule), or <c>null</c>.</summary>
    internal (string Name, string Rule)? Problem =>
        Heartbeat is < 5 or > 60 ? ("events.heartbeat", "5 to 60 seconds (SPEC.md § 18.4)")
        : Streams < 1 ? ("events.streams", "1 or more (SPEC.md § 18.4)")
        : Wait is < 30 or > 300 ? ("events.wait", "30 to 300 seconds (SPEC.md § 18.4)")
        : Keep < 1 ? ("events.keep", "1 or more")
        : Lifetime < 1 ? ("events.lifetime", "1 second or more")
        : Retry is < 1 or > 3600 ? ("events.retry", "1 to 3600 seconds")
        : null;
}

/// <summary>Who may see an event, beside the scope its type asks for.</summary>
public sealed record EventAudience
{
    /// <summary>The scope a caller needs, when not its type's (an event of the application's own).</summary>
    public string? Scope { get; init; }

    /// <summary>The account it is for (a request's, a backup's, sync's).</summary>
    public string? User { get; init; }

    /// <summary>The platform it is of, when it is of one.</summary>
    public string? Platform { get; init; }

    /// <summary>A title it is of: hidden from a caller whose rating cap hides it (SPEC.md § 5.6).</summary>
    public string? TitleId { get; init; }
}

/// <summary>An event as kept: its place in the journal, its type, its data, and who may see it.</summary>
internal sealed record HubEvent(
    int Seq, string Event, JsonObject Data, EventAudience Audience, IReadOnlyList<LibraryChange> Changes, int Position);

/// <summary>The journal of events, and what streams and long polls wait on.</summary>
internal sealed class EventHub
{
    private readonly object _sync = new();
    private readonly List<HubEvent> _events = [];
    private readonly List<TaskCompletionSource> _waiters = [];
    private int _seq;
    private int _floor;
    private bool _stopping;

    /// <summary>A hub that keeps <paramref name="keep"/> events; <paramref name="entropy"/> draws its epoch.</summary>
    public EventHub(int keep, Action<Span<byte>> entropy)
    {
        Keep = keep;
        var raw = new byte[6];
        entropy(raw);
        Epoch = Signatures.ToBase64Url(raw);
    }

    /// <summary>The most events it keeps.</summary>
    public int Keep { get; }

    /// <summary>Changes each time a hub starts: an id of another epoch is too old (410).</summary>
    public string Epoch { get; }

    /// <summary>The place of the last event.</summary>
    public int Seq
    {
        get
        {
            lock (_sync)
            {
                return _seq;
            }
        }
    }

    /// <summary>The oldest event an id may resume after.</summary>
    public int Floor
    {
        get
        {
            lock (_sync)
            {
                return _floor;
            }
        }
    }

    /// <summary>Whether the server is stopping.</summary>
    public bool Stopping
    {
        get
        {
            lock (_sync)
            {
                return _stopping;
            }
        }
    }

    /// <summary>Records an event; its place.</summary>
    public int Emit(string name, JsonObject data, EventAudience? audience = null, IReadOnlyList<LibraryChange>? changes = null, int position = 0)
    {
        var document = new JsonObject { ["schema"] = Documents.Schema };
        foreach (var (key, value) in data)
        {
            document[key] = value?.DeepClone();
        }

        int seq;
        lock (_sync)
        {
            seq = ++_seq;
            _events.Add(new HubEvent(seq, name, document, audience ?? new EventAudience(), changes ?? [], position));
            if (_events.Count > Keep)
            {
                var dropped = _events.Count - Keep;
                _floor = _events[dropped - 1].Seq;
                _events.RemoveRange(0, dropped);
            }
        }

        Wake();
        return seq;
    }

    /// <summary>The events after <paramref name="seq"/>, in order.</summary>
    public List<HubEvent> After(int seq)
    {
        lock (_sync)
        {
            return [.. _events.Where(e => e.Seq > seq)];
        }
    }

    /// <summary>Wakes every stream and long poll: an event came, or an account changed.</summary>
    public void Wake()
    {
        List<TaskCompletionSource> waiters;
        lock (_sync)
        {
            waiters = [.. _waiters];
            _waiters.Clear();
        }

        foreach (var waiter in waiters)
        {
            waiter.TrySetResult();
        }
    }

    /// <summary>Waits until the next wake, <paramref name="limit"/> at most, or until <paramref name="cancellationToken"/> is cancelled.</summary>
    public async Task WaitAsync(TimeSpan limit, CancellationToken cancellationToken = default)
    {
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        lock (_sync)
        {
            if (_stopping)
            {
                return;
            }

            _waiters.Add(done);
        }

        try
        {
            await done.Task.WaitAsync(limit < TimeSpan.Zero ? TimeSpan.Zero : limit, cancellationToken).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            // The limit ran out: the caller looks again
        }
        catch (OperationCanceledException)
        {
            // The stream was dropped: the caller sees its own token
        }
        finally
        {
            lock (_sync)
            {
                _waiters.Remove(done);
            }
        }
    }

    /// <summary>The server stops: every stream gets <c>shutdown</c>, then ends (SPEC.md § 18.2, L-18.2-2).</summary>
    public void Shutdown(int retry)
    {
        lock (_sync)
        {
            if (_stopping)
            {
                return;
            }
        }

        Emit("shutdown", new JsonObject { ["retry"] = retry });
        lock (_sync)
        {
            _stopping = true;
        }

        Wake();
    }
}
