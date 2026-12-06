// SPDX-License-Identifier: MIT

namespace Lantern;

/// <summary>What a differential download saved (SPEC.md § 22.3).</summary>
/// <param name="Reused">The bytes taken from the seeds.</param>
/// <param name="Read">The bytes read from the server, in <paramref name="Ranges"/> requests.</param>
/// <param name="Ranges">The range requests made.</param>
/// <param name="Size">The file's size.</param>
public sealed record DeltaReport(long Reused, long Read, int Ranges, long Size);

public sealed partial class LanternClient
{
    /// <summary>The bytes of the index <paramref name="chunks"/> names (SPEC.md § 22.1), which <see cref="ChunkRules.ReadChunkIndex"/> then checks. The index is on the server's origin.</summary>
    private async Task<byte[]> ChunkIndexBytesAsync(ChunksRef chunks, CancellationToken cancellationToken)
    {
        var target = OnOriginUrl(chunks.Url, "a chunk index");
        var reply = await SendAsync(new Call("chunk index", string.Empty) { Url = target }, cancellationToken).ConfigureAwait(false);
        return reply.Body.Length > Limits.MaxChunkIndex
            ? throw new DocumentException("chunk index", Text.Format($"more than {Limits.MaxChunkIndex} bytes"))
            : reply.Body;
    }

    /// <summary>
    /// The file's bytes <paramref name="start"/> to <paramref name="end"/>, inclusive, and exactly those: a
    /// <c>Content-Range</c> that is not the one asked for, an encoding, or more or fewer bytes, is refused (L-22.3-3).
    /// </summary>
    private async Task<byte[]> ReadRangeAsync(string target, long size, long start, long end, CancellationToken cancellationToken)
    {
        var want = (int)(end - start + 1);
        var call = new Call("file", string.Empty) { Url = target };
        call.Headers.Add(("Range", Text.Format($"bytes={start}-{end}")));
        call.Headers.Add(("Accept", "*/*"));
        var request = Prepare(call, target);
        using var response = await Transport.SendAsync(request, _options.Timeout, cancellationToken).ConfigureAwait(false);
        lock (_gate)
        {
            _lastSpki = response.Spki;
        }

        IntegrityException Bad(string why) => new(Text.Format($"a range of {target}: {why}"));
        if (response.Status != 206)
        {
            if (response.Status >= 300)
            {
                byte[] error;
                try
                {
                    error = await Bodies.ReadAsync(response.Body, ErrorBody, "file", cancellationToken).ConfigureAwait(false);
                }
                catch (LanternException)
                {
                    error = [];
                }

                throw Error("file", response.Status, response.Headers, error);
            }

            throw Bad(Text.Format($"status {response.Status}, not 206"));
        }

        var encoding = response.Headers["Content-Encoding"];
        if (encoding is not null && !string.Equals(encoding, "identity", StringComparison.OrdinalIgnoreCase))
        {
            throw Bad(Text.Format($"served with Content-Encoding \"{Text.Clip(encoding, 40)}\""));
        }

        var given = response.Headers["Content-Range"] ?? string.Empty;
        if (ContentRange(given) != (start, end, size))
        {
            throw Bad(Text.Format($"Content-Range \"{Text.Clip(given, 80)}\" is not bytes {start}-{end}/{size}"));
        }

        byte[] data;
        try
        {
            data = await Bodies.ReadAsync(response.Body, want, "file", cancellationToken).ConfigureAwait(false);
        }
        catch (DocumentException)
        {
            throw Bad(Text.Format($"more than the {want} bytes asked for"));
        }

        return data.Length == want ? data : throw Bad(Text.Format($"{data.Length} bytes for a range of {want}"));
    }

    /// <summary>
    /// Saves the file at <paramref name="url"/> into <paramref name="sink"/> as <see cref="DownloadAsync"/> does, taking
    /// from <paramref name="seeds"/>, the bytes the caller holds of older versions, each chunk of the file's index
    /// (<paramref name="chunks"/>, SPEC.md § 22.3) it finds there, and reading the others as ranges of the file. Each
    /// chunk, and then the file, is checked before the sink commits.
    /// </summary>
    /// <remarks>
    /// The whole file is read instead (L-22.3-4), and <c>null</c> is returned, when the client cannot use an index: the
    /// file has none, the server withdrew the family, the index is not usable, no chunk was found in the seeds, or a
    /// range or a chunk failed. Nothing of a failed attempt stays in the sink.
    /// </remarks>
    /// <exception cref="PinMismatchException">The server's key is not the pinned one (at once).</exception>
    /// <exception cref="InsecureTransportException">Plain HTTP to an address that is not a loopback one (at once).</exception>
    public async Task<DeltaReport?> DownloadWithSeedsAsync(
        string url,
        ChunksRef? chunks,
        Expected expected,
        IDownloadSink sink,
        IReadOnlyList<byte[]> seeds,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(url);
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(sink);
        ArgumentNullException.ThrowIfNull(seeds);
        if (chunks is null || seeds.Count == 0)
        {
            await DownloadAsync(url, sink, expected, false, cancellationToken).ConfigureAwait(false);
            return null;
        }

        if (Hello is null)
        {
            await HandshakeAsync(cancellationToken).ConfigureAwait(false);
        }

        if (Hello?.Features.TryGetValue("deltas", out var level) == true && level == 0)
        {
            await DownloadAsync(url, sink, expected, false, cancellationToken).ConfigureAwait(false);
            return null;
        }

        try
        {
            if (await DeltaAttemptAsync(url, chunks, expected, sink, seeds, cancellationToken).ConfigureAwait(false) is { } report)
            {
                return report;
            }
        }
        catch (Exception error) when (error is not (PinMismatchException or InsecureTransportException or OperationCanceledException))
#pragma warning disable CA1031 // a source or a chunk failed: what was written is dropped, and the file is read whole (L-22.3-4)
        {
        }
#pragma warning restore CA1031

        await sink.ResetAsync(cancellationToken).ConfigureAwait(false);
        await DownloadAsync(url, sink, expected, false, cancellationToken).ConfigureAwait(false);
        return null;
    }

    // One attempt: null when it finds nothing to reuse.
    private async Task<DeltaReport?> DeltaAttemptAsync(
        string url, ChunksRef chunks, Expected expected, IDownloadSink sink, IReadOnlyList<byte[]> seeds, CancellationToken cancellationToken)
    {
        var raw = await ChunkIndexBytesAsync(chunks, cancellationToken).ConfigureAwait(false);
        var index = ChunkRules.ReadChunkIndex(raw, chunks, expected.Sha256, expected.Size);
        var plan = ChunkRules.DeltaPlan(index, seeds);
        var reused = plan.Where(p => p.Piece.FromSeed).Sum(p => (long)p.Length);
        if (reused == 0)
        {
            return null;
        }

        var target = Join(url, "download");
        await sink.ResetAsync(cancellationToken).ConfigureAwait(false);
        long read = 0;
        var ranges = 0;
        await ChunkRules.Assemble(
            index,
            seeds,
            plan,
            async (start, end) =>
            {
                var data = await ReadRangeAsync(target, expected.Size, start, end, cancellationToken).ConfigureAwait(false);
                ranges++;
                read += data.Length;
                return data;
            },
            async piece => await sink.AppendAsync(piece, cancellationToken).ConfigureAwait(false),
            expected.Sha256,
            expected.Size).ConfigureAwait(false);
        await sink.CommitAsync(cancellationToken).ConfigureAwait(false);
        return new DeltaReport(reused, read, ranges, expected.Size);
    }

    /// <summary>An app's file saved with the chunks <paramref name="seeds"/> hold of an older version (see <see cref="DownloadWithSeedsAsync"/>).</summary>
    public Task<DeltaReport?> DownloadAppWithSeedsAsync(App app, IDownloadSink sink, IReadOnlyList<byte[]> seeds, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(app);
        return app.Size < 0
            ? throw new DocumentException("size", "a negative size")
            : DownloadWithSeedsAsync(app.File, app.Chunks, new Expected(app.Sha256, app.Size), sink, seeds, cancellationToken);
    }

    /// <summary>
    /// A homebrew package's file saved with the chunks <paramref name="seeds"/> hold of an older version, after the
    /// checks of <see cref="HomebrewRules.CheckPackage"/> (manifest, signature) and before a byte is written.
    /// </summary>
    /// <exception cref="DocumentException">A package's check.</exception>
    /// <exception cref="IntegrityException">A package's check.</exception>
    public Task<DeltaReport?> DownloadPackageWithSeedsAsync(Homebrew entry, Package package, IDownloadSink sink, IReadOnlyList<byte[]> seeds, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(package);
        HomebrewRules.CheckPackage(entry, package);
        return package.Size < 0
            ? throw new DocumentException("size", "a negative size")
            : DownloadWithSeedsAsync(package.File, package.Chunks, new Expected(package.Sha256, package.Size), sink, seeds, cancellationToken);
    }
}
