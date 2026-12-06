// SPDX-License-Identifier: MIT

namespace Lantern;

/// <summary>Where a static library's files are read from: a web host, a folder.</summary>
public interface IStaticSource
{
    /// <summary>Whether <see cref="RangeAsync"/> works: a source without it reads a file whole (SPEC.md § 22.3, L-22.3-4).</summary>
    bool Ranges { get; }

    /// <summary>What it is, for errors.</summary>
    string Describe();

    /// <summary>A file's bytes, <paramref name="limit"/> at most; <c>null</c> when it is not there.</summary>
    /// <exception cref="DocumentException">More than <paramref name="limit"/> bytes, or a path that is not below the root.</exception>
    /// <exception cref="TransportException">The read failed.</exception>
    Task<byte[]?> ReadAsync(string rel, int limit, CancellationToken cancellationToken = default);

    /// <summary>A file's bytes as a stream, to dispose; <c>null</c> when it is not there. Throws as <see cref="ReadAsync"/>.</summary>
    Task<Stream?> OpenAsync(string rel, CancellationToken cancellationToken = default);

    /// <summary>The bytes <paramref name="start"/> to <paramref name="last"/> (inclusive) of a file, exactly those; <c>null</c> when it is not there.</summary>
    /// <exception cref="UnexpectedResponseException">The source gives anything but those bytes.</exception>
    /// <exception cref="DocumentException">The source gives anything but those bytes, or the path is not below the root.</exception>
    Task<byte[]?> RangeAsync(string rel, long start, long last, CancellationToken cancellationToken = default);
}

/// <summary>
/// A static library over HTTP(S), the requests sent by the caller's <see cref="ITransport"/>: HTTPS, or plain HTTP on
/// loopback (SPEC.md § 2, § 21.3). No credential is sent and no redirect is followed; whatever the
/// <c>Content-Type</c>, a document is read as JSON. The files are asked for without a content coding
/// (<c>Accept-Encoding: identity</c>): a transport that decodes one hands over the bytes decoded, and one that does not
/// gets a file it can check.
/// </summary>
public sealed class HttpStaticSource : IStaticSource
{
    private readonly ITransport _transport;
    private readonly Uri _root;
    private readonly TimeSpan _timeout;
    private readonly string _userAgent;

    /// <summary>The library at <paramref name="root"/> (an address, with or without its last <c>/</c>).</summary>
    /// <exception cref="DocumentException"><paramref name="root"/> is not an absolute http(s) URL or has a query.</exception>
    /// <exception cref="InsecureTransportException">Plain HTTP off loopback.</exception>
    public HttpStaticSource(ITransport transport, string root, TimeSpan? timeout = null, string userAgent = "lantern-protocol/0.5.0 (dotnet)")
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(root);
        _ = Origins.OriginOf(root);
        if (!Uri.TryCreate(root, UriKind.Absolute, out var url))
        {
            throw new DocumentException("root", Text.Clip(root, 100) + " is not an address");
        }

        if (url.Query.Length > 0 || url.Fragment.Length > 0)
        {
            throw new DocumentException("root", "a static library's root has no query");
        }

        if (!Origins.PlainHttpAllowed(root))
        {
            throw new InsecureTransportException(Text.Clip(root, 100) + ": plain HTTP is allowed only to a loopback address (SPEC.md § 2)");
        }

        var path = url.AbsolutePath.EndsWith('/') ? url.AbsolutePath : url.AbsolutePath + "/";
        _root = new UriBuilder(url) { Path = path }.Uri;
        _transport = transport;
        _timeout = timeout ?? TimeSpan.FromSeconds(30);
        _userAgent = userAgent;
    }

    /// <summary>The root, ending in <c>/</c>.</summary>
    public Uri Root => _root;

    /// <inheritdoc />
    public bool Ranges => true;

    /// <inheritdoc />
    public string Describe() => _root.ToString();

    /// <inheritdoc />
    public async Task<byte[]?> ReadAsync(string rel, int limit, CancellationToken cancellationToken = default)
    {
        using var response = await GetAsync(rel, null, 200, cancellationToken).ConfigureAwait(false);
        return response is null ? null : await Bodies.ReadAsync(response.Body, limit, rel, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async Task<Stream?> OpenAsync(string rel, CancellationToken cancellationToken = default)
    {
        var response = await GetAsync(rel, null, 200, cancellationToken).ConfigureAwait(false);
        return response?.Body;
    }

    /// <summary>A 206 whose <c>Content-Range</c> is the one asked for, read up to its length and no more (L-22.3-3).</summary>
    /// <inheritdoc />
    public async Task<byte[]?> RangeAsync(string rel, long start, long last, CancellationToken cancellationToken = default)
    {
        if (start < 0 || last < start)
        {
            throw new DocumentException(rel, "a range that ends before it starts");
        }

        using var response = await GetAsync(rel, (start, last), 206, cancellationToken).ConfigureAwait(false);
        if (response is null)
        {
            return null;
        }

        var given = LanternClient.ContentRange(response.Headers["Content-Range"]);
        if (given is not { } g || g.First != start || g.Last != last)
        {
            throw new UnexpectedResponseException(Text.Format($"{Text.Clip(rel, 80)}: Content-Range is not bytes {start}-{last}"), 206);
        }

        var length = last - start + 1;
        if (length > int.MaxValue)
        {
            throw new DocumentException(rel, "a range beyond 2 GiB");
        }

        byte[] data;
        try
        {
            data = await Bodies.ReadAsync(response.Body, (int)length, rel, cancellationToken).ConfigureAwait(false);
        }
        catch (DocumentException)
        {
            throw new DocumentException(rel, Text.Format($"more than the {length} bytes asked for"));
        }

        return data.Length == length ? data : throw new DocumentException(rel, Text.Format($"{data.Length} bytes for a range of {length}"));
    }

    // The answer to a GET of rel with status ok, to dispose; null for a 404 or a 410.
    private async Task<TransportResponse?> GetAsync(string rel, (long Start, long End)? range, int ok, CancellationToken cancellationToken)
    {
        if (!StaticLayout.RelativeOk(rel))
        {
            throw NotBelow(rel);
        }

        Uri url;
        try
        {
            url = new Uri(_root, rel);
        }
        catch (UriFormatException)
        {
            throw NotBelow(rel);
        }

        var headers = new Headers().Set("User-Agent", _userAgent).Set("Accept", "*/*").Set("Accept-Encoding", "identity");
        if (range is { } r)
        {
            headers.Set("Range", Text.Format($"bytes={r.Start}-{r.End}"));
        }

        var response = await _transport.SendAsync(new TransportRequest("GET", url.AbsoluteUri, headers), _timeout, cancellationToken).ConfigureAwait(false);
        try
        {
            if (response.Status is 404 or 410)
            {
                response.Dispose();
                return null;
            }

            if (response.Status != ok)
            {
                // A redirect is not followed: a static library's files are not routes (§ 2.4).
                throw new UnexpectedResponseException(Text.Format($"{Text.Clip(rel, 80)}: status {response.Status}"), response.Status);
            }

            var coding = response.Headers["Content-Encoding"];
            if (coding is not null && !string.Equals(coding.Trim(), "identity", StringComparison.OrdinalIgnoreCase))
            {
                throw new UnexpectedResponseException(
                    Text.Format($"{Text.Clip(rel, 80)}: served with Content-Encoding \"{Text.Clip(coding, 40)}\""), response.Status);
            }

            return response;
        }
        catch
        {
            response.Dispose();
            throw;
        }
    }

    private static DocumentException NotBelow(string rel) => new("path", Text.Clip(rel, 80) + " is not a path below the root");
}

/// <summary>
/// A static library in a folder: a storage the device reads, with no server. A link leading out of the folder is
/// refused.
/// </summary>
public sealed class FolderSource : IStaticSource
{
    private const int MaxLinks = 40;

    private static readonly StringComparison PathComparison =
        OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

    /// <summary>The library whose root is the folder <paramref name="root"/>.</summary>
    /// <exception cref="TransportException">The folder cannot be read.</exception>
    public FolderSource(string root)
    {
        ArgumentNullException.ThrowIfNull(root);
        if (!Directory.Exists(root))
        {
            throw new TransportException(root + ": no such folder");
        }

        Root = RealPath(root, 0);
    }

    /// <summary>The folder, with its links resolved.</summary>
    public string Root { get; }

    /// <inheritdoc />
    public bool Ranges => true;

    /// <inheritdoc />
    public string Describe() => Root;

    /// <inheritdoc />
    public async Task<byte[]?> ReadAsync(string rel, int limit, CancellationToken cancellationToken = default)
    {
        var file = Locate(rel);
        if (file is null)
        {
            return null;
        }

        try
        {
            await using var stream = OpenFile(file);
            return await Bodies.ReadAsync(stream, limit, rel, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            throw new TransportException(Text.Clip(rel, 80) + ": " + error.Message, error);
        }
    }

    /// <inheritdoc />
    public Task<Stream?> OpenAsync(string rel, CancellationToken cancellationToken = default)
    {
        var file = Locate(rel);
        try
        {
            return Task.FromResult<Stream?>(file is null ? null : OpenFile(file));
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            throw new TransportException(Text.Clip(rel, 80) + ": " + error.Message, error);
        }
    }

    /// <inheritdoc />
    public async Task<byte[]?> RangeAsync(string rel, long start, long last, CancellationToken cancellationToken = default)
    {
        var file = Locate(rel);
        if (file is null)
        {
            return null;
        }

        if (start < 0 || last < start)
        {
            throw new DocumentException(rel, "a range that ends before it starts");
        }

        var length = last - start + 1;
        try
        {
            await using var stream = OpenFile(file);
            if (last >= stream.Length)
            {
                throw new DocumentException(Text.Clip(rel, 80), Text.Format($"{length} bytes from {start}, beyond the file"));
            }

            stream.Seek(start, SeekOrigin.Begin);
            var data = new byte[length];
            await stream.ReadExactlyAsync(data, cancellationToken).ConfigureAwait(false);
            return data;
        }
        catch (EndOfStreamException)
        {
            throw new DocumentException(Text.Clip(rel, 80), Text.Format($"{length} bytes from {start}, fewer read"));
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            throw new TransportException(Text.Clip(rel, 80) + ": " + error.Message, error);
        }
    }

    private static FileStream OpenFile(string path) =>
        new(path, FileMode.Open, FileAccess.Read, FileShare.Read, 16 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan);

    // The path with its links resolved, one part at a time (a link may stand in any part of it).
    private static string RealPath(string path, int depth)
    {
        if (depth > MaxLinks)
        {
            throw new TransportException(path + ": too many links");
        }

        var full = Path.GetFullPath(path);
        var current = Path.GetPathRoot(full) ?? string.Empty;
        foreach (var part in full[current.Length..].Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries))
        {
            current = Path.Combine(current, part);
            FileSystemInfo info = Directory.Exists(current) ? new DirectoryInfo(current) : new FileInfo(current);
            if (info.LinkTarget is not null)
            {
                var target = info.ResolveLinkTarget(returnFinalTarget: true);
                if (target is null)
                {
                    throw new TransportException(path + ": a link that leads nowhere");
                }

                current = RealPath(target.FullName, depth + 1);
            }
        }

        return current;
    }

    // The file, when it is there and below the root.
    private string? Locate(string rel)
    {
        if (!StaticLayout.RelativeOk(rel))
        {
            throw new DocumentException("path", Text.Clip(rel, 80) + " is not a path below the root");
        }

        var path = Path.Combine(Root, rel.Replace('/', Path.DirectorySeparatorChar));
        string resolved;
        try
        {
            if (!File.Exists(path))
            {
                return null;
            }

            resolved = RealPath(path, 0);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            throw new TransportException(Text.Clip(rel, 80) + ": " + error.Message, error);
        }

        if (!resolved.StartsWith(Root + Path.DirectorySeparatorChar, PathComparison))
        {
            throw new DocumentException("path", Text.Clip(rel, 80) + " is not a path below the root");
        }

        return File.Exists(resolved) ? resolved : null;
    }
}
