// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Lantern;

/// <summary>An event as the stream gave it: its type (<c>message</c> when none), its data's text, and the last event id the stream set.</summary>
/// <param name="Event">The type.</param>
/// <param name="Data">The data, its lines joined with a line feed.</param>
/// <param name="Id">The last event id the stream set (<c>null</c> when it set none).</param>
public sealed record RawEvent(string Event, string Data, string? Id);

/// <summary>An event of SPEC.md § 18.2.</summary>
/// <param name="Id">A token of <c>/v1/changes</c> to resume from.</param>
/// <param name="Event"><c>ready</c>, <c>library</c>, <c>request</c>, <c>pairing</c>, <c>save</c>, <c>sync</c> or <c>shutdown</c>.</param>
/// <param name="Data">The document, with its <c>schema</c>; the fields this version does not know are kept.</param>
public sealed record ServerEvent(string? Id, string Event, JsonElement Data);

/// <summary>
/// Events (SPEC.md § 18): what a server pushes as it happens, read from its Server-Sent Events stream or from a long
/// poll, without any input or output here.
/// </summary>
/// <remarks>
/// <see cref="SseParser"/> reads a stream's bytes as they arrive (the WHATWG HTML standard's rules: lines ending in CR,
/// LF or CRLF, the fields <c>id</c>, <c>event</c>, <c>data</c> and <c>retry</c>, comments), within bounds: a line, and an
/// event's data, of a few KiB at most (§ 13: an event's <c>data</c> is 4 KiB at most), so that a server cannot make a
/// client hold more. <see cref="Read"/> then applies the rules of § 18.1: <c>data</c> is one JSON document with its
/// <c>schema</c>; an event a reader does not know, or of a newer schema, is skipped (L-18.1-5).
/// </remarks>
public static class EventRules
{
    /// <summary>The events of this version (SPEC.md § 18.2); a later one may add others, which a reader skips.</summary>
    public static IReadOnlyList<string> Known { get; } = ["ready", "library", "request", "pairing", "save", "sync", "shutdown"];

    /// <summary>An event's <c>data</c> (SPEC.md § 13), in bytes.</summary>
    public const int DataLimit = 4096;

    /// <summary>A line of the stream, in bytes.</summary>
    public const int LineLimit = DataLimit + 64;

    /// <summary>The wait before connecting again when the server gave no <c>retry</c>, in milliseconds.</summary>
    public const int DefaultRetry = 5000;

    /// <summary>The longest wait between two attempts to connect (Annex B.2), in seconds.</summary>
    public const double BackoffLimit = 300;

    /// <summary>The shortest wait a server may set with <c>retry</c>: none would reconnect without a pause, in milliseconds.</summary>
    public const long MinRetry = 1000;

    /// <summary>The longest wait a server may set with <c>retry</c> (or a shutdown's): a huge one would silence the stream for good, in milliseconds.</summary>
    public const long MaxRetry = 300_000;

    /// <summary><paramref name="ms"/> (a server's word) within <see cref="MinRetry"/> and <see cref="MaxRetry"/>.</summary>
    public static long BoundRetry(long ms) => Math.Clamp(ms, MinRetry, MaxRetry);

    /// <summary>
    /// An event of SPEC.md § 18 from what the stream gave, or <c>null</c> when a reader skips it: a type it does not
    /// know, data that is not a JSON document with an integer <c>schema</c>, or of a newer schema (L-18.1-5).
    /// </summary>
    public static ServerEvent? Read(RawEvent raw)
    {
        ArgumentNullException.ThrowIfNull(raw);
        return Known.Contains(raw.Event) ? FromBytes(raw.Id, raw.Event, Encoding.UTF8.GetBytes(raw.Data)) : null;
    }

    /// <summary>An event read from its id, type and data's bytes; <c>null</c> when a reader skips it.</summary>
    public static ServerEvent? FromBytes(string? id, string @event, ReadOnlySpan<byte> data)
    {
        ArgumentNullException.ThrowIfNull(@event);
        if (!Known.Contains(@event))
        {
            return null;
        }

        JsonElement document;
        try
        {
            document = LanternJson.Load(data, new LoadOptions { Limit = DataLimit, Where = "event " + @event });
        }
        catch (LanternException)
        {
            return null;
        }

        return Of(id, @event, document);
    }

    /// <summary>An event read from its parts (a stream's, or a long poll's item); <c>null</c> when a reader skips it.</summary>
    public static ServerEvent? Of(string? id, string @event, JsonElement data)
    {
        ArgumentNullException.ThrowIfNull(@event);
        if (!Known.Contains(@event) || data.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        long found;
        try
        {
            found = Documents.SchemaOf(data, "event " + @event);
        }
        catch (DocumentException)
        {
            return null;
        }

        return found > Documents.Schema ? null : new ServerEvent(id, @event, data.Clone());
    }

    /// <summary>
    /// How long a stream may stay silent before the client connects again, in seconds: twice <c>limits.heartbeat</c>
    /// (60 s when the handshake gives none), and a few seconds more for the network.
    /// </summary>
    public static double ReadTimeout(long? heartbeat) => 2.0 * (heartbeat is > 0 ? heartbeat.Value : 60) + 5.0;
}

/// <summary>A Server-Sent Events stream, read as its bytes arrive.</summary>
public sealed class SseParser
{
    private static readonly UTF8Encoding Strict = new(false, true);

    private readonly int _lineLimit;
    private readonly int _dataLimit;
    private readonly List<byte> _buffer = [];
    private readonly List<string> _data = [];
    private DocumentException? _error;
    private bool _cr;
    private bool _first = true;
    private string _event = string.Empty;
    private int _size;

    /// <summary>A parser with the bounds of § 13, or with other bounds, in bytes.</summary>
    public SseParser(int lineLimit = EventRules.LineLimit, int dataLimit = EventRules.DataLimit)
    {
        _lineLimit = lineLimit;
        _dataLimit = dataLimit;
    }

    /// <summary>The last reconnection time the stream gave, in milliseconds.</summary>
    public long? Retry { get; private set; }

    /// <summary>The last event id the stream set.</summary>
    public string? LastId { get; private set; }

    /// <summary>The lines read, comments, heartbeats and blank lines included, so that a reader knows the stream is alive.</summary>
    public int Seen { get; private set; }

    /// <summary>Whether a bound was broken: the stream is then refused.</summary>
    public bool Failed => _error is not null;

    /// <summary>The error a bound broke, once: kept until taken.</summary>
    public DocumentException? TakeError()
    {
        var error = _error;
        _error = null;
        return error;
    }

    /// <summary>
    /// The events <paramref name="chunk"/> completes. A bound that breaks, or a line that is not UTF-8, throws a
    /// <see cref="DocumentException"/>: the events completed before such a line are given first, the error is then
    /// thrown by the next call, and by every later one (a refused stream stays refused).
    /// </summary>
    public List<RawEvent> Feed(ReadOnlySpan<byte> chunk)
    {
        if (_error is { } kept)
        {
            throw kept;
        }

        var output = new List<RawEvent>();
        foreach (var value in chunk)
        {
            if (_cr)
            {
                _cr = false;
                if (value == 0x0a)
                {
                    continue; // CRLF: the CR ended the line already
                }
            }

            if (value is 0x0a or 0x0d)
            {
                _cr = value == 0x0d;
                var line = _buffer.ToArray();
                _buffer.Clear();
                try
                {
                    if (Line(line) is { } completed)
                    {
                        output.Add(completed);
                    }
                }
                catch (DocumentException error)
                {
                    return Broken(error, output);
                }

                continue;
            }

            _buffer.Add(value);
            if (_buffer.Count > _lineLimit)
            {
                return Broken(new DocumentException("events", Text.Format($"a line of the event stream above {_lineLimit} bytes")), output);
            }
        }

        return output;
    }

    private List<RawEvent> Broken(DocumentException error, List<RawEvent> output)
    {
        _buffer.Clear();
        _error = error;
        return output.Count == 0 ? throw error : output;
    }

    private RawEvent? Line(byte[] raw)
    {
        Seen++;
        var bytes = raw.AsSpan();
        if (_first)
        {
            _first = false;
            if (bytes.Length >= 3 && bytes[0] == 0xef && bytes[1] == 0xbb && bytes[2] == 0xbf)
            {
                bytes = bytes[3..];
            }
        }

        string line;
        try
        {
            line = Strict.GetString(bytes);
        }
        catch (ArgumentException)
        {
            throw new DocumentException("events", "a line of the event stream that is not UTF-8");
        }

        if (line.Length == 0)
        {
            return Dispatch();
        }

        if (line[0] == ':')
        {
            return null;
        }

        var colon = line.IndexOf(':', StringComparison.Ordinal);
        string name;
        var value = string.Empty;
        if (colon < 0)
        {
            name = line;
        }
        else
        {
            name = line[..colon];
            value = line[(colon + 1)..];
            if (value.StartsWith(' '))
            {
                value = value[1..];
            }
        }

        switch (name)
        {
            case "event":
                _event = value;
                break;
            case "data":
                _size += Encoding.UTF8.GetByteCount(value) + 1;
                if (_size > _dataLimit + 1)
                {
                    throw new DocumentException("events", Text.Format($"an event's data above {_dataLimit} bytes"));
                }

                _data.Add(value);
                break;
            case "id":
                if (!value.Contains('\0', StringComparison.Ordinal))
                {
                    LastId = value.Length == 0 ? null : value;
                }

                break;
            case "retry":
                if (value.Length > 0 && value.All(char.IsAsciiDigit)
                    && long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var ms))
                {
                    Retry = ms;
                }

                break;
            default:
                break;
        }

        return null;
    }

    private RawEvent? Dispatch()
    {
        var data = _data.ToArray();
        var name = _event;
        _data.Clear();
        _event = string.Empty;
        _size = 0;
        return data.Length == 0 ? null : new RawEvent(name.Length == 0 ? "message" : name, string.Join('\n', data), LastId);
    }
}

/// <summary>
/// The waits between attempts to connect (SPEC.md § 18.1, Annex B.2): the server's <c>retry</c> at least, doubled while
/// connecting fails, up to five minutes, with some jitter; back to <c>retry</c> once a stream began.
/// </summary>
public sealed class Backoff
{
    private readonly double _limit;
    private int _failures;

    /// <summary>A backoff that waits <paramref name="limit"/> seconds at most.</summary>
    public Backoff(double limit = EventRules.BackoffLimit) => _limit = limit;

    /// <summary>
    /// The wait before the next attempt, in seconds. <paramref name="jitter"/> is a number from 0 to 1 the caller
    /// draws (the library draws none itself): it adds up to a quarter, from the second failure on.
    /// </summary>
    public double Next(long retryMs, double jitter)
    {
        var baseWait = retryMs / 1000.0;
        var factor = Math.Pow(2, Math.Min(_failures, 16));
        var wait = Math.Min(_limit, Math.Max(baseWait, baseWait * factor));
        _failures++;
        if (_failures > 1)
        {
            var j = double.IsNaN(jitter) ? 0.0 : Math.Clamp(jitter, 0.0, 1.0);
            wait = Math.Min(_limit, wait * (1.0 + (j / 4.0)));
        }

        return Math.Max(wait, baseWait);
    }

    /// <summary>A stream began: the next wait is <c>retry</c> again.</summary>
    public void Reset() => _failures = 0;
}
