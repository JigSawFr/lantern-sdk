// SPDX-License-Identifier: MIT

namespace Lantern.Server;

/// <summary>
/// A request, as whatever listens gives it to the server: the server listens to nothing itself (the ASP.NET Core
/// adapter, or a few lines over any HTTP server, hand it requests).
/// </summary>
public sealed class ServerRequest
{
    /// <summary>A request.</summary>
    public ServerRequest(string method, string path)
    {
        Method = method ?? throw new ArgumentNullException(nameof(method));
        Path = path ?? throw new ArgumentNullException(nameof(path));
    }

    /// <summary><c>GET</c>, <c>POST</c>…</summary>
    public string Method { get; }

    /// <summary>The path as it came, percent-encoded, without the query.</summary>
    public string Path { get; }

    /// <summary>The query as it came, without the <c>?</c>.</summary>
    public string Query { get; init; } = string.Empty;

    /// <summary>The headers.</summary>
    public Headers Headers { get; init; } = new();

    /// <summary>
    /// The body. A body above <see cref="LanternServer.BodyLimit"/> (or <see cref="LanternServer.RequestBodyLimit"/>) may be given as one byte more than the
    /// limit: the server answers 413 without reading further.
    /// </summary>
    public ReadOnlyMemory<byte> Body { get; init; }

    /// <summary>Whether the request came over TLS: the answer then carries <c>Strict-Transport-Security</c>.</summary>
    public bool Secure { get; init; }

    /// <summary>
    /// The address the request came from, when the listener knows it (the key of the limits on pairing, SPEC.md
    /// § 5.2); <c>null</c> puts every caller in one.
    /// </summary>
    public string? Remote { get; init; }
}

/// <summary>The body of a <see cref="ServerReply"/>.</summary>
public abstract class ReplyBody
{
    private protected ReplyBody()
    {
    }
}

/// <summary>No body.</summary>
public sealed class EmptyBody : ReplyBody
{
    /// <summary>The only one.</summary>
    public static EmptyBody Instance { get; } = new();

    private EmptyBody()
    {
    }
}

/// <summary>A body in memory.</summary>
public sealed class BytesBody : ReplyBody
{
    /// <summary>A body in memory.</summary>
    public BytesBody(ReadOnlyMemory<byte> bytes) => Bytes = bytes;

    /// <summary>The bytes.</summary>
    public ReadOnlyMemory<byte> Bytes { get; }
}

/// <summary>A body read as it is sent: a file, or a range of one.</summary>
public sealed class StreamBody : ReplyBody
{
    /// <summary>A body read as it is sent.</summary>
    public StreamBody(Stream stream, long length)
    {
        Stream = stream ?? throw new ArgumentNullException(nameof(stream));
        Length = length;
    }

    /// <summary>The bytes, as they come. Whoever sends them disposes it.</summary>
    public Stream Stream { get; }

    /// <summary>How many there are (the answer's <c>Content-Length</c>).</summary>
    public long Length { get; }
}

/// <summary>
/// A body with no end known, written as it comes: the events of a stream (SPEC.md § 18.1). Whatever listens sends each
/// chunk at once, with no <c>Content-Length</c>, and disposes it when the caller goes away.
/// </summary>
public sealed class LiveBody : ReplyBody, IAsyncDisposable
{
    private readonly Func<CancellationToken, IAsyncEnumerable<ReadOnlyMemory<byte>>> _read;
    private readonly Action? _release;
    private int _released;

    /// <summary>A body written as it comes: <paramref name="read"/> gives its chunks, <paramref name="release"/> is called once, when it ends or is disposed.</summary>
    public LiveBody(Func<CancellationToken, IAsyncEnumerable<ReadOnlyMemory<byte>>> read, Action? release = null)
    {
        _read = read ?? throw new ArgumentNullException(nameof(read));
        _release = release;
    }

    /// <summary>The bytes, as they come, until the stream ends or <paramref name="cancellationToken"/> is cancelled.</summary>
    public async IAsyncEnumerable<ReadOnlyMemory<byte>> ReadAsync([System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        try
        {
            await foreach (var chunk in _read(cancellationToken).WithCancellation(cancellationToken).ConfigureAwait(false))
            {
                yield return chunk;
            }
        }
        finally
        {
            Release();
        }
    }

    /// <summary>Lets go of what the stream holds, once.</summary>
    public ValueTask DisposeAsync()
    {
        Release();
        return default;
    }

    private void Release()
    {
        if (Interlocked.Exchange(ref _released, 1) == 0)
        {
            _release?.Invoke();
        }
    }
}

/// <summary>An answer: its status and headers, and its body.</summary>
public sealed class ServerReply
{
    /// <summary>An answer.</summary>
    public ServerReply(int status, Headers headers, ReplyBody? body = null)
    {
        Status = status;
        Headers = headers ?? throw new ArgumentNullException(nameof(headers));
        Body = body ?? EmptyBody.Instance;
    }

    /// <summary>The status.</summary>
    public int Status { get; }

    /// <summary>The headers.</summary>
    public Headers Headers { get; }

    /// <summary>The body.</summary>
    public ReplyBody Body { get; }

    /// <summary>The body whole, read to the end (for tests and small answers).</summary>
    public async Task<byte[]> BytesAsync(CancellationToken cancellationToken = default)
    {
        switch (Body)
        {
            case BytesBody b:
                return b.Bytes.ToArray();
            case StreamBody s:
                using (var memory = new MemoryStream())
                {
                    await using (s.Stream.ConfigureAwait(false))
                    {
                        await s.Stream.CopyToAsync(memory, cancellationToken).ConfigureAwait(false);
                    }

                    return memory.ToArray();
                }

            case LiveBody live:
                using (var memory = new MemoryStream())
                {
                    await foreach (var chunk in live.ReadAsync(cancellationToken).ConfigureAwait(false))
                    {
                        memory.Write(chunk.Span);
                    }

                    return memory.ToArray();
                }

            default:
                return [];
        }
    }
}
