// SPDX-License-Identifier: MIT

namespace Lantern;

/// <summary>
/// The headers of a request or an answer: names compare without regard to case, a name may repeat, and what was
/// added keeps its order.
/// </summary>
public sealed class Headers
{
    private readonly List<(string Name, string Value)> _items = [];

    /// <summary>The first value of <paramref name="name"/>, or <c>null</c>.</summary>
    public string? this[string name]
    {
        get
        {
            ArgumentNullException.ThrowIfNull(name);
            foreach (var (key, value) in _items)
            {
                if (string.Equals(key, name, StringComparison.OrdinalIgnoreCase))
                {
                    return value;
                }
            }

            return null;
        }
    }

    /// <summary>Every header, in order.</summary>
    public IReadOnlyList<(string Name, string Value)> Entries => _items;

    /// <summary>Headers made of a dictionary.</summary>
    public static Headers Of(IEnumerable<KeyValuePair<string, string>> items)
    {
        ArgumentNullException.ThrowIfNull(items);
        var headers = new Headers();
        foreach (var (name, value) in items)
        {
            headers.Set(name, value);
        }

        return headers;
    }

    /// <summary>Whether a header of that name is there.</summary>
    public bool Contains(string name) => this[name] is not null;

    /// <summary>Sets a header, replacing those of the same name.</summary>
    public Headers Set(string name, string value)
    {
        Remove(name);
        _items.Add((name, value));
        return this;
    }

    /// <summary>Adds a header, keeping those of the same name.</summary>
    public Headers Add(string name, string value)
    {
        _items.Add((name, value));
        return this;
    }

    /// <summary>Removes every header of that name.</summary>
    public void Remove(string name) =>
        _items.RemoveAll(item => string.Equals(item.Name, name, StringComparison.OrdinalIgnoreCase));

    /// <summary>A copy.</summary>
    public Headers Copy()
    {
        var copy = new Headers();
        copy._items.AddRange(_items);
        return copy;
    }

    /// <inheritdoc />
    public override string ToString() => "Headers(" + string.Join(", ", _items.Select(e => e.Name)) + ")";
}

/// <summary>A request, as the client hands it to a transport: absolute address, headers and the whole body.</summary>
/// <param name="Method">The method, in capitals.</param>
/// <param name="Url">The absolute address.</param>
/// <param name="Headers">The headers, <c>Authorization</c> and the signature among them.</param>
/// <param name="Body">The body; empty for none.</param>
public sealed record TransportRequest(string Method, string Url, Headers Headers, ReadOnlyMemory<byte> Body = default);

/// <summary>
/// An answer: its status, headers and a body read as it comes. The body is read once and disposed by the one who
/// takes it.
/// </summary>
public sealed class TransportResponse : IDisposable
{
    /// <summary>An answer.</summary>
    public TransportResponse(int status, Headers headers, Stream body, string? spki = null)
    {
        Status = status;
        Headers = headers;
        Body = body;
        Spki = spki;
    }

    /// <summary>The status.</summary>
    public int Status { get; }

    /// <summary>The headers.</summary>
    public Headers Headers { get; }

    /// <summary>The body, read as it comes.</summary>
    public Stream Body { get; }

    /// <summary>The fingerprint of the key the answer came over (SHA-256, hex), <c>null</c> over plain HTTP.</summary>
    public string? Spki { get; }

    /// <summary>An answer whose body is already in memory (for tests and fakes).</summary>
    public static TransportResponse Bytes(int status, Headers headers, ReadOnlyMemory<byte> body, string? spki = null) =>
        new(status, headers, new MemoryStream(body.ToArray(), writable: false), spki);

    /// <inheritdoc />
    public void Dispose() => Body.Dispose();
}

/// <summary>
/// What carries a request to a server: <see cref="HttpTransport"/> over <c>HttpClient</c>, or whatever a
/// program brings (a fake in a test, an HTTP stack of its own). A transport follows no redirect, decodes no
/// content coding (the client asks for <c>identity</c>), and says the key of the connection it answered over.
/// </summary>
public interface ITransport
{
    /// <summary>Sends a request and gives the answer once its headers are read.</summary>
    /// <param name="request">The request.</param>
    /// <param name="timeout">The wait for the headers, then between two reads of the body.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    /// <exception cref="PinMismatchException">The server's key is not the one pinned.</exception>
    /// <exception cref="TransportException">The connection failed, or there was no answer in time.</exception>
    Task<TransportResponse> SendAsync(TransportRequest request, TimeSpan timeout, CancellationToken cancellationToken = default);

    /// <summary>
    /// Pins <paramref name="spki"/> when the transport trusts what it sees first (trust on first use, SPEC.md § 5.3):
    /// the client calls it when a pairing started over a certificate no CA vouched for.
    /// </summary>
    void PinSeen(string spki);
}

/// <summary>Reads what a body gives, within a limit.</summary>
public static class Bodies
{
    /// <summary>
    /// Reads <paramref name="source"/> to its end, at most <paramref name="limit"/> bytes.
    /// </summary>
    /// <exception cref="DocumentException">There is more than <paramref name="limit"/> bytes.</exception>
    /// <exception cref="TransportException">The connection failed on the way.</exception>
    public static async Task<byte[]> ReadAsync(Stream source, int limit, string what, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        using var output = new MemoryStream();
        var buffer = new byte[16 * 1024];
        try
        {
            while (true)
            {
                var n = await source.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                if (n == 0)
                {
                    break;
                }

                if (output.Length + n > limit)
                {
                    throw new DocumentException(what, Text.Format($"more than {limit} bytes"));
                }

                output.Write(buffer, 0, n);
            }
        }
        catch (LanternException)
        {
            throw;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception error) when (error is IOException or HttpRequestException or ObjectDisposedException or TimeoutException)
        {
            throw new TransportException(what + ": the connection failed: " + error.Message, error);
        }

        return output.ToArray();
    }
}
