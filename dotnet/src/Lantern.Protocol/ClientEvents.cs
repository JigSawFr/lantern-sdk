// SPDX-License-Identifier: MIT

using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;

namespace Lantern;

/// <summary>How a stream is opened.</summary>
public sealed record EventsOptions
{
    /// <summary>
    /// Where to resume: an event id, or a token of <c>changes</c> (what was missed in between comes first); the
    /// present when absent.
    /// </summary>
    public string? Since { get; init; }

    /// <summary>The platform whose events are wanted (<c>?platform=</c>).</summary>
    public string? Platform { get; init; }

    /// <summary>Whether to connect again after a cut (and wait out a <c>429</c> or a server's failure). On by default.</summary>
    public bool Reconnect { get; init; } = true;

    /// <summary>How to wait before connecting again; a timer by default (one that a closed stream cancels).</summary>
    public Func<TimeSpan, CancellationToken, Task>? Sleep { get; init; }
}

/// <summary>
/// The events of a server, as <see cref="LanternClient.Events"/> opens them (SPEC.md § 18.1): a stream that connects
/// again by itself after a cut (waiting the server's <c>retry</c>, resuming with <c>Last-Event-ID</c>) and ends only when it is
/// closed, or at a cut with <c>Reconnect</c> off. Hold one per server at most (L-18.4-3).
/// </summary>
/// <remarks>
/// Nothing is sent until <see cref="ReadAsync"/> is iterated, by one reader at a time. An error the exchange cannot
/// mend (a refused token, a document that breaks a bound of § 13, a key that is not the pinned one) is thrown by
/// the iteration, which then ends for good. A <c>410</c> is thrown too, but the stream stays open: iterating again
/// goes on from now (§ 18.1).
/// </remarks>
public sealed class EventSubscription : IDisposable
{
    private readonly LanternClient _client;
    private readonly EventsOptions _options;
    private readonly Backoff _backoff = new();
    private readonly CancellationTokenSource _closing = new();
    private SseParser _parser = new();
    private string? _lastId;
    private long _retry = EventRules.DefaultRetry;
    private double _wait;
    private bool _closed;
    private bool _keepOpen;

    internal EventSubscription(LanternClient client, EventsOptions options)
    {
        _client = client;
        _options = options;
        _lastId = options.Since;
    }

    /// <summary>Where the stream would resume: the last event id it read.</summary>
    public string? LastId => _lastId;

    /// <summary>The milliseconds the server asks a client to wait before it connects again.</summary>
    public long Retry => _retry;

    /// <summary>Whether the stream ended.</summary>
    public bool Closed => _closed;

    /// <summary>Ends the stream: the connection is dropped and the iteration is done.</summary>
    public void Close()
    {
        if (_closed)
        {
            return;
        }

        _closed = true;
        _closing.Cancel();
    }

    /// <inheritdoc />
    public void Dispose()
    {
        Close();
        _closing.Dispose();
    }

    /// <summary>The events, in order.</summary>
    /// <exception cref="DocumentException">The stream broke a bound of § 13.</exception>
    /// <exception cref="ProblemException">The server refused (a token it does not take, <c>410</c> for an id too old).</exception>
    public async IAsyncEnumerable<ServerEvent> ReadAsync([EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        _keepOpen = false;
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _closing.Token);
        var token = linked.Token;
        try
        {
            while (!_closed)
            {
                if (_wait > 0)
                {
                    var seconds = _wait;
                    _wait = 0;
                    if (!await PauseAsync(seconds, cancellationToken, token).ConfigureAwait(false))
                    {
                        break;
                    }

                    continue;
                }

                var response = await ConnectAsync(cancellationToken, token).ConfigureAwait(false);
                if (response is null)
                {
                    continue;
                }

                using (response)
                {
                    var buffer = new byte[16 * 1024];
                    var silence = TimeSpan.FromSeconds(EventRules.ReadTimeout(_client.Hello?.Limits?.Heartbeat));
                    while (true)
                    {
                        var (read, failure) = await ReadChunkAsync(response.Body, buffer, silence, cancellationToken, token).ConfigureAwait(false);
                        if (read < 0)
                        {
                            break; // the stream was closed
                        }

                        if (read == 0)
                        {
                            Dropped();
                            if (failure is not null && !_options.Reconnect)
                            {
                                throw failure;
                            }

                            if (failure is null && !_options.Reconnect)
                            {
                                Close();
                            }

                            break;
                        }

                        var (events, leave, error) = Take(buffer.AsSpan(0, read));
                        foreach (var item in events)
                        {
                            yield return item;
                        }

                        if (error is not null)
                        {
                            throw error; // a bound of § 13 broke: the stream is refused
                        }

                        if (leave)
                        {
                            Dropped();
                            break;
                        }
                    }
                }
            }
        }
        finally
        {
            if (!_keepOpen)
            {
                Close();
            }
        }
    }

    /// <summary>The connection ended: wait before the next, the server's retry at least, more while it fails.</summary>
    private void Dropped()
    {
        _parser = new SseParser();
        _wait = Math.Max(_wait, _backoff.Next(_retry, _client.Jitter()));
    }

    private async Task<bool> PauseAsync(double seconds, CancellationToken caller, CancellationToken token)
    {
        var wait = TimeSpan.FromTicks((long)Math.Round(seconds * TimeSpan.TicksPerSecond));
        try
        {
            await (_options.Sleep is { } custom ? custom(wait, token) : Task.Delay(wait, token)).ConfigureAwait(false);
            return !_closed;
        }
        catch (OperationCanceledException) when (!caller.IsCancellationRequested)
        {
            return false;
        }
    }

    // A connection: its answer, or null when the next try is to wait for.
    private async Task<TransportResponse?> ConnectAsync(CancellationToken caller, CancellationToken token)
    {
        try
        {
            var open = await _client.OpenEventsAsync(_lastId, _options.Platform, _options.Reconnect, token).ConfigureAwait(false);
            if (open.Dropped)
            {
                Dropped();
                return null;
            }

            if (open.Refused is { } refused)
            {
                var gone = refused.Kind == ProblemKind.Gone;
                if (gone)
                {
                    _lastId = null; // the next connection starts from now (§ 18.1)
                }

                var next = _backoff.Next(_retry, _client.Jitter());
                _wait = Math.Max(next, refused.RetryAfter ?? 0);
                if (gone)
                {
                    _keepOpen = true; // the stream goes on, from now
                    throw refused;
                }

                return null;
            }

            return open.Response;
        }
        catch (OperationCanceledException) when (!caller.IsCancellationRequested)
        {
            return null;
        }
    }

    private async Task<(int Read, LanternException? Failure)> ReadChunkAsync(
        Stream body, byte[] buffer, TimeSpan silence, CancellationToken caller, CancellationToken token)
    {
        using var timer = CancellationTokenSource.CreateLinkedTokenSource(token);
        timer.CancelAfter(silence);
        try
        {
            return (await body.ReadAsync(buffer, timer.Token).ConfigureAwait(false), null);
        }
        catch (OperationCanceledException) when (!caller.IsCancellationRequested)
        {
            // closed: -1; silent for too long: connect again
            return _closed ? (-1, null) : (0, null);
        }
        catch (LanternException error)
        {
            return (0, error);
        }
        catch (Exception error) when (error is IOException or HttpRequestException or ObjectDisposedException or TimeoutException)
        {
            return (0, new TransportException("events: the connection failed: " + error.Message, error));
        }
    }

    // Reads the events of a chunk; whether the stream asked to be left (shutdown), and the error of a broken bound.
    private (List<ServerEvent> Events, bool Leave, DocumentException? Error) Take(ReadOnlySpan<byte> chunk)
    {
        var leave = false;
        var events = new List<ServerEvent>();
        List<RawEvent> raws;
        try
        {
            raws = _parser.Feed(chunk);
        }
        catch (DocumentException error)
        {
            return (events, false, error);
        }

        foreach (var raw in raws)
        {
            if (_parser.Retry is { } ms)
            {
                _retry = EventRules.BoundRetry(ms);
            }

            if (_parser.LastId is { } id)
            {
                _lastId = id;
            }

            if (EventRules.Read(raw) is not { } item)
            {
                continue;
            }

            if (item.Event == "ready")
            {
                _backoff.Reset();
            }

            if (item.Event == "shutdown")
            {
                var after = item.Data.TryGetProperty("retry", out var seconds) && seconds.ValueKind == JsonValueKind.Number
                    && seconds.TryGetInt64(out var n) && n > 0 ? Math.Min(n, EventRules.MaxRetry / 1000.0) : 0.0;
                _wait = Math.Max(_retry / 1000.0, after);
                leave = true;
            }

            events.Add(item);
        }

        if (_parser.Retry is { } last)
        {
            _retry = EventRules.BoundRetry(last);
        }

        return (events, leave, _parser.Failed ? _parser.TakeError() : null);
    }
}

/// <summary>What opening a stream gave: an answer, a refusal to wait out, or a connection that failed.</summary>
internal sealed record EventsOpen(TransportResponse? Response, ProblemException? Refused, bool Dropped);

public sealed partial class LanternClient
{
    private const string EventStreamType = "text/event-stream";

    /// <summary>
    /// The server's event stream (SPEC.md § 18.1), from <c>options.Since</c> or from now. Nothing is sent until the
    /// stream is read.
    /// </summary>
    public EventSubscription Events(EventsOptions? options = null) => new(this, options ?? new EventsOptions());

    internal double Jitter()
    {
        Span<byte> one = stackalloc byte[1];
        _options.Entropy(one);
        return one[0] / 255.0;
    }

    private static void CheckToken(string since)
    {
        if (since.Length == 0 || Encoding.UTF8.GetByteCount(since) > 1024 || since.EnumerateRunes().Any(r => r.Value < 0x20 || (r.Value >= 0x7f && r.Value < 0xa0)))
        {
            throw new DocumentException("since", "not a token of /v1/changes");
        }
    }

    internal async Task<EventsOpen> OpenEventsAsync(string? lastId, string? platform, bool reconnect, CancellationToken cancellationToken)
    {
        if (Hello is null)
        {
            await HandshakeAsync(cancellationToken).ConfigureAwait(false);
        }

        var timeout = TimeSpan.FromSeconds(EventRules.ReadTimeout(Hello?.Limits?.Heartbeat));
        var call = new Call("events", "/events") { Query = PlatformQuery(platform) };
        call.Headers.Add(("Accept", EventStreamType));
        call.Headers.Add(("Cache-Control", "no-store"));
        if (lastId is not null)
        {
            CheckToken(lastId);
            call.Headers.Add(("Last-Event-ID", lastId));
        }

        var url = await CallUrlAsync(call, cancellationToken).ConfigureAwait(false);
        for (var attempt = 0; attempt < 2; attempt++)
        {
            var request = Prepare(call, url);
            TransportResponse response;
            try
            {
                response = await Transport.SendAsync(request, timeout, cancellationToken).ConfigureAwait(false);
            }
            catch (TransportException) when (reconnect)
            {
                return new EventsOpen(null, null, Dropped: true);
            }

            lock (_gate)
            {
                _lastSpki = response.Spki;
            }

            var signed = request.Headers.Contains("Signature");
            var headers = response.Headers;
            if (response.Status == 200)
            {
                var found = headers["Content-Type"];
                if (Origins.MediaType(found) != EventStreamType)
                {
                    response.Dispose();
                    throw new UnexpectedResponseException(Text.Format($"events: Content-Type \"{found ?? string.Empty}\", not {EventStreamType}"), 200);
                }

                Note("events", headers);
                return new EventsOpen(response, null, Dropped: false);
            }

            LanternException error;
            using (response)
            {
                byte[] body;
                try
                {
                    body = await Bodies.ReadAsync(response.Body, ErrorBody, "events", cancellationToken).ConfigureAwait(false);
                }
                catch (LanternException)
                {
                    body = [];
                }

                error = Error("events", response.Status, headers, body);
            }

            if (attempt == 0 && signed && error is ProblemException signing && Retry(signing, headers))
            {
                continue;
            }

            if (error is ProblemException problem && (problem.Kind == ProblemKind.Gone
                || (reconnect && (problem.Kind == ProblemKind.SlowDown || problem.Status >= 500))))
            {
                return new EventsOpen(null, problem, Dropped: false);
            }

            throw error;
        }

        throw new DocumentException("events", "the request could not be signed");
    }

    /// <summary>The events of a long poll's document, read by the rules of SPEC.md § 18.1: one of a type this library does not know, or of a newer schema, skipped; <c>ready</c> and <c>shutdown</c> are a stream's alone.</summary>
    public static IReadOnlyList<ServerEvent> EventsOf(Changes changes)
    {
        ArgumentNullException.ThrowIfNull(changes);
        var found = new List<ServerEvent>();
        foreach (var e in changes.Events ?? [])
        {
            using var document = JsonDocument.Parse(e.Data.ToJson().ToJsonString());
            if (EventRules.Of(e.Id, e.EventValue, document.RootElement) is { } item && item.Event is not ("ready" or "shutdown"))
            {
                found.Add(item);
            }
        }

        return found;
    }

    /// <summary>
    /// A long poll (SPEC.md § 18.3): the changes and events after <paramref name="since"/>, answered as soon as one
    /// comes or after <paramref name="wait"/> seconds (lowered to the server's <c>limits.wait</c>).
    /// </summary>
    /// <exception cref="DocumentException"><paramref name="since"/> is not a token.</exception>
    public async Task<Changes> WaitChangesAsync(string since, int wait, string? platform = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(since);
        CheckToken(since);
        if (Hello is null)
        {
            await HandshakeAsync(cancellationToken).ConfigureAwait(false);
        }

        var seconds = Math.Max(wait, 0);
        if (Hello?.Limits?.Wait is { } cap && cap >= 0 && seconds > cap)
        {
            seconds = (int)cap;
        }

        var call = new Call("long poll", "/changes")
        {
            Query = [.. PlatformQuery(platform), ("since", since), ("wait", Text.Format($"{seconds}"))],
            Timeout = _options.Timeout + TimeSpan.FromSeconds(seconds),
        };
        return await GetAsync(call, Changes.FromJson, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// The events of a long poll, read by the rules of § 18.1 (one of a type this library does not know, or of a newer
    /// schema, is skipped), and the token to ask again with, at once.
    /// </summary>
    public async Task<(IReadOnlyList<ServerEvent> Events, string Since)> PollEventsAsync(string since, int wait, string? platform = null, CancellationToken cancellationToken = default)
    {
        var changes = await WaitChangesAsync(since, wait, platform, cancellationToken).ConfigureAwait(false);
        return (EventsOf(changes), changes.Since);
    }
}
