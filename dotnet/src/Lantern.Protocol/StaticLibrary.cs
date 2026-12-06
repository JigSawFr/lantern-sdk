// SPDX-License-Identifier: MIT

using System.Text.Json;
using Lantern.Server;

namespace Lantern;

/// <summary>What an address is (SPEC.md § 21.3, L-21.3-3): a server, or a static library.</summary>
public abstract record Located
{
    private protected Located()
    {
    }
}

/// <summary>The server of the address's origin.</summary>
/// <param name="Root">The origin: <c>scheme://authority</c>.</param>
/// <param name="Handshake">Its handshake.</param>
public sealed record LocatedServer(string Root, Handshake Handshake) : Located;

/// <summary>A static library whose root is the address.</summary>
/// <param name="Root">The root, ending in <c>/</c>.</param>
/// <param name="Library">The library.</param>
public sealed record LocatedStatic(string Root, StaticLibrary Library) : Located;

/// <summary>
/// A static library (SPEC.md § 21): a library served as files, on a web host or on a storage read with no server at
/// all, read as a client reads a server: its handshake, pages, titles, homebrew and cheat sets, and its files checked by
/// their size and SHA-256 (L-21.3-1).
/// </summary>
/// <remarks>
/// What a static library cannot answer, the reader computes from its pages (§ 21.3): what a device is missing (§ 6.3's
/// rules, L-21.3-2) and the updates of homebrew. Its documents are JSON whatever their <c>Content-Type</c>. A document of
/// a newer <c>schema</c> is a <see cref="NewerSchemaException"/>: treat it as absent, and never write over it.
/// </remarks>
public sealed class StaticLibrary
{
    private StaticLibrary(IStaticSource source, Handshake handshake)
    {
        Source = source;
        Handshake = handshake;
    }

    /// <summary>Where its files are read from.</summary>
    public IStaticSource Source { get; }

    /// <summary>Its handshake.</summary>
    public Handshake Handshake { get; }

    /// <summary>When its files were written: a client reads its pages again when this changed (§ 21.3).</summary>
    public string Generated => Handshake.Static?.Generated ?? string.Empty;

    /// <summary>The platforms it holds.</summary>
    public IReadOnlyList<string> Platforms => Handshake.Platforms;

    /// <summary>Reads a static library's <c>lantern.json</c>.</summary>
    /// <exception cref="UnexpectedResponseException">There is none (404).</exception>
    /// <exception cref="DocumentException">A handshake without <c>static</c>, or one that does not follow version 1.</exception>
    /// <exception cref="NewerSchemaException">A handshake of a newer schema.</exception>
    public static async Task<StaticLibrary> OpenAsync(IStaticSource source, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        var hello = await ReadDocumentAsync(source, StaticLayout.HandshakeFile, Handshake.FromJson, cancellationToken).ConfigureAwait(false)
            ?? throw new UnexpectedResponseException(source.Describe() + ": no " + StaticLayout.HandshakeFile, 404);
        if (hello.Static is null)
        {
            throw new DocumentException(StaticLayout.HandshakeFile, "a handshake without static: not a static library");
        }

        return hello.Versions.Contains(1)
            ? new StaticLibrary(source, hello)
            : throw new DocumentException("handshake", "the library does not follow version 1 of the protocol");
    }

    /// <summary>
    /// What lies at an address, looked for in the order of SPEC.md § 21.3 (L-21.3-3): first the origin's
    /// <c>/.well-known/lantern</c>, where a handshake without <c>static</c> is the server of that origin; then
    /// <c>&lt;address&gt;/lantern.json</c>, where a handshake with <c>static</c> is a static library whose root is the
    /// address. An error, a document it cannot read (not JSON, a newer <c>schema</c>) and a document of the other kind
    /// are passed over: a static library's handshake at <c>/.well-known/lantern</c> never makes the origin's root a
    /// library. <c>null</c> when the address is neither. A folder on a storage has no origin: open it with
    /// <see cref="FolderSource"/> and <see cref="OpenAsync"/>.
    /// </summary>
    /// <exception cref="DocumentException">An address that is not an http(s) URL.</exception>
    /// <exception cref="InsecureTransportException">Plain HTTP off loopback.</exception>
    public static async Task<Located?> FindLibraryAsync(
        string address, ITransport transport, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(address);
        ArgumentNullException.ThrowIfNull(transport);
        _ = Origins.OriginOf(address);
        if (!Uri.TryCreate(address, UriKind.Absolute, out var url))
        {
            throw new DocumentException("address", Text.Clip(address, 100) + " is not an address");
        }

        var root = new HttpStaticSource(transport, address, timeout);
        var origin = url.GetLeftPart(UriPartial.Authority);
        var atOrigin = new HttpStaticSource(transport, origin, timeout);
        try
        {
            var hello = await ReadDocumentAsync(atOrigin, ".well-known/lantern", Handshake.FromJson, cancellationToken).ConfigureAwait(false);
            if (hello is not null && hello.Static is null)
            {
                return new LocatedServer(origin, hello);
            }
        }
        catch (LanternException)
        {
            // passed over
        }

        try
        {
            return new LocatedStatic(root.Root.ToString(), await OpenAsync(root, cancellationToken).ConfigureAwait(false));
        }
        catch (LanternException)
        {
            return null;
        }
    }

    /// <summary>
    /// A document of the library: JSON whatever its type, within SPEC.md § 13's limits, of a <c>schema</c> this library
    /// reads. <c>null</c> when the file is not there.
    /// </summary>
    /// <exception cref="NewerSchemaException">A newer <c>schema</c> (treat the document as absent).</exception>
    /// <exception cref="DocumentException">The document is not a <typeparamref name="T"/>.</exception>
    public static async Task<T?> ReadDocumentAsync<T>(
        IStaticSource source, string rel, Func<JsonElement, string, T> from, CancellationToken cancellationToken = default)
        where T : class
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(from);
        var raw = await source.ReadAsync(rel, Limits.MaxJsonDocument, cancellationToken).ConfigureAwait(false);
        return raw is null ? null : LanternClient.Document(raw, rel, from);
    }

    /// <summary>Every app of a platform, in the order of its pages.</summary>
    /// <exception cref="DocumentException">A page that is broken, a chain that is not <c>1, 2, 3…</c> or a <c>file</c> that is not below the root.</exception>
    public async Task<IReadOnlyList<App>> AppsAsync(string platform, CancellationToken cancellationToken = default)
    {
        var apps = await ListingAsync(platform, StaticLayout.Apps, AppsPage.FromJson, p => (p.Items, p.Next), cancellationToken).ConfigureAwait(false);
        foreach (var app in apps)
        {
            CheckFile(app.File, "app " + Text.Clip(app.Id, 80));
        }

        return apps;
    }

    /// <summary>Every title of a platform. Throws as <see cref="AppsAsync"/>.</summary>
    public Task<IReadOnlyList<Title>> TitlesAsync(string platform, CancellationToken cancellationToken = default) =>
        ListingAsync(platform, StaticLayout.Titles, Titles.FromJson, p => (p.TitlesValue, p.Next), cancellationToken);

    /// <summary>A title, or <c>null</c>.</summary>
    /// <exception cref="DocumentException">A file that cannot be used.</exception>
    /// <exception cref="NewerSchemaException">A file that cannot be used.</exception>
    public Task<Title?> TitleAsync(string platform, string titleId, CancellationToken cancellationToken = default) =>
        ReadDocumentAsync(Source, StaticLayout.Title(CheckPlatform(platform), titleId), Title.FromJson, cancellationToken);

    /// <summary>
    /// Every homebrew entry of a platform, as its listing gives it (without manifests: see
    /// <see cref="HomebrewEntryAsync"/>). Throws as <see cref="AppsAsync"/>.
    /// </summary>
    public async Task<IReadOnlyList<Homebrew>> HomebrewAsync(string platform, CancellationToken cancellationToken = default)
    {
        var entries = await ListingAsync(platform, StaticLayout.HomebrewPage, HomebrewPage.FromJson, p => (p.Items, p.Next), cancellationToken).ConfigureAwait(false);
        foreach (var entry in entries)
        {
            CheckEntry(entry);
        }

        return entries;
    }

    /// <summary>A homebrew entry, with its manifests, or <c>null</c>.</summary>
    /// <exception cref="DocumentException">A file that cannot be used.</exception>
    /// <exception cref="NewerSchemaException">A file that cannot be used.</exception>
    public async Task<Homebrew?> HomebrewEntryAsync(string platform, string id, CancellationToken cancellationToken = default)
    {
        var entry = await ReadDocumentAsync(Source, StaticLayout.Homebrew(CheckPlatform(platform), id), Homebrew.FromJson, cancellationToken).ConfigureAwait(false);
        if (entry is not null)
        {
            CheckEntry(entry);
        }

        return entry;
    }

    /// <summary>A title's cheat sets (none when it has no file of them).</summary>
    /// <exception cref="DocumentException">A file that cannot be used.</exception>
    /// <exception cref="NewerSchemaException">A file that cannot be used.</exception>
    public async Task<IReadOnlyList<CheatSet>> CheatsAsync(string platform, string titleId, CancellationToken cancellationToken = default)
    {
        var doc = await ReadDocumentAsync(Source, StaticLayout.Cheats(CheckPlatform(platform), titleId), CheatSets.FromJson, cancellationToken).ConfigureAwait(false);
        return doc?.Cheats ?? [];
    }

    /// <summary>A cheat set's text, checked by its size and SHA-256 (1 MiB at most).</summary>
    /// <exception cref="DocumentException">A set above the limit.</exception>
    /// <exception cref="IntegrityException">The text is not what the set says.</exception>
    public async Task<byte[]> CheatTextAsync(CheatSet set, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(set);
        if (set.Size < 0)
        {
            throw new DocumentException("size", "a negative size");
        }

        if (set.Size > Limits.MaxCheatSet)
        {
            throw new DocumentException("size", "a cheat set is 1 MiB at most");
        }

        var sink = new MemorySink();
        await DownloadAsync(StaticLayout.CheatText(set.Id), new Expected(set.Sha256, set.Size), sink, cancellationToken).ConfigureAwait(false);
        return sink.Bytes;
    }

    /// <summary>
    /// What a device of <paramref name="platform"/> is missing (SPEC.md § 6.3), computed over the whole listing as a
    /// server would (L-21.3-2): see <see cref="Missing.Apps"/> for <paramref name="want"/>, <paramref name="formats"/>
    /// and <paramref name="satisfies"/>. Throws as <see cref="AppsAsync"/>.
    /// </summary>
    public async Task<IReadOnlyList<App>> MissingAsync(
        string platform,
        IReadOnlyList<(string AppId, long VersionCode)> installed,
        IReadOnlyCollection<string> want,
        IReadOnlyCollection<string>? formats = null,
        IReadOnlyCollection<string>? satisfies = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(installed);
        ArgumentNullException.ThrowIfNull(want);
        var apps = await AppsAsync(platform, cancellationToken).ConfigureAwait(false);
        return Missing.Apps(
            apps, platform, [.. installed.Select(i => new InstalledApp { AppId = i.AppId, VersionCode = i.VersionCode })], want, formats, satisfies);
    }

    /// <summary>
    /// The homebrew of <paramref name="platform"/> newer than what is installed (SPEC.md § 8.5), by <c>build</c>:
    /// <paramref name="installed"/> is <c>(id, build)</c>; an entry that is not installed is not an update. Throws as
    /// <see cref="AppsAsync"/>.
    /// </summary>
    public async Task<IReadOnlyList<Homebrew>> HomebrewUpdatesAsync(
        string platform, IReadOnlyList<(string Id, long Build)> installed, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(installed);
        var builds = new Dictionary<string, long>(StringComparer.Ordinal);
        foreach (var (id, build) in installed)
        {
            builds[id] = builds.TryGetValue(id, out var have) && have >= build ? have : build;
        }

        var entries = await HomebrewAsync(platform, cancellationToken).ConfigureAwait(false);
        return [.. entries.Where(e => (builds.TryGetValue(e.Id, out var have) ? have : e.Build) < e.Build)];
    }

    /// <summary>
    /// A file of the library (<paramref name="file"/>, relative to the root) into <paramref name="sink"/>, checked as it
    /// arrives: more bytes than its size, or another SHA-256, is an <see cref="IntegrityException"/> and empties the sink;
    /// it is committed only once whole.
    /// </summary>
    /// <exception cref="DocumentException">A path that is not below the root.</exception>
    /// <exception cref="UnexpectedResponseException">It is not in the library (404).</exception>
    /// <exception cref="IntegrityException">The file is not what its document says.</exception>
    /// <exception cref="TransportException">The read failed.</exception>
    public async Task DownloadAsync(string file, Expected expected, IDownloadSink sink, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(file);
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(sink);
        CheckFile(file, "file");
        await sink.ResetAsync(cancellationToken).ConfigureAwait(false);
        var stream = await Source.OpenAsync(file, cancellationToken).ConfigureAwait(false)
            ?? throw new UnexpectedResponseException(Text.Clip(file, 80) + ": not in the library", 404);
        try
        {
            using var hasher = new Sha256();
            long size = 0;
            await using (stream.ConfigureAwait(false))
            {
                var buffer = new byte[81920];
                int read;
                try
                {
                    while ((read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
                    {
                        size += read;
                        if (size > expected.Size)
                        {
                            throw new IntegrityException(Text.Format($"{file}: more than the {expected.Size} bytes its document says"));
                        }

                        hasher.Write(buffer.AsSpan(0, read));
                        await sink.AppendAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                    }
                }
                catch (Exception error) when (error is IOException or HttpRequestException or ObjectDisposedException or TimeoutException)
                {
                    throw new TransportException(file + ": the read failed: " + error.Message, error);
                }
            }

            if (size != expected.Size)
            {
                throw new IntegrityException(Text.Format($"{file}: {size} bytes, its document says {expected.Size}"));
            }

            var got = hasher.Hex();
            if (!string.Equals(got, expected.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                throw new IntegrityException(file + ": SHA-256 " + got + ", its document says " + expected.Sha256);
            }
        }
        catch
        {
            await sink.ResetAsync(CancellationToken.None).ConfigureAwait(false);
            throw;
        }

        await sink.CommitAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>An app's file. Throws as <see cref="DownloadAsync"/>.</summary>
    public Task DownloadAppAsync(App app, IDownloadSink sink, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(app);
        return app.Size < 0
            ? throw new DocumentException("size", "a negative size")
            : DownloadAsync(app.File, new Expected(app.Sha256, app.Size), sink, cancellationToken);
    }

    /// <summary>
    /// A homebrew package's file, after the checks of <see cref="HomebrewRules.CheckPackage"/> (manifest, signature) and
    /// before a byte is written.
    /// </summary>
    /// <exception cref="DocumentException">A package's check, then as <see cref="DownloadAsync"/>.</exception>
    /// <exception cref="IntegrityException">A package's check, then as <see cref="DownloadAsync"/>.</exception>
    public Task DownloadPackageAsync(Homebrew entry, Package package, IDownloadSink sink, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(package);
        HomebrewRules.CheckPackage(entry, package);
        return package.Size < 0
            ? throw new DocumentException("size", "a negative size")
            : DownloadAsync(package.File, new Expected(package.Sha256, package.Size), sink, cancellationToken);
    }

    /// <summary>
    /// A file's chunk index (SPEC.md § 22.1, § 21.1), its path read below the root and checked as a server's is
    /// (L-22.3-1). <c>null</c> when the file carries none, the index is not there or cannot be used.
    /// </summary>
    /// <exception cref="TransportException">The read fails.</exception>
    public async Task<ChunkList?> ChunkListAsync(ChunksRef? chunks, string sha256, long size, CancellationToken cancellationToken = default)
    {
        if (chunks is null || chunks.Size < 0 || chunks.Size > Limits.MaxChunkIndex || !StaticLayout.RelativeOk(chunks.Url))
        {
            return null;
        }

        var raw = await Source.ReadAsync(chunks.Url, (int)chunks.Size, cancellationToken).ConfigureAwait(false);
        if (raw is null)
        {
            return null;
        }

        try
        {
            return ChunkRules.ReadChunkIndex(raw, chunks, sha256, size);
        }
        catch (DocumentException)
        {
            return null;
        }
    }

    /// <summary>
    /// A file with the bytes the caller holds (its <paramref name="seeds"/>) and only the rest read as ranges (SPEC.md
    /// § 22.3), when the source gives ranges: the same checks as a server's download with seeds, and the file read
    /// whole, with <c>null</c> given, on any failure (L-22.3-4). Nothing of a failed attempt stays in the sink.
    /// </summary>
    /// <exception cref="IntegrityException">As <see cref="DownloadAsync"/>, when the whole file is read.</exception>
    /// <exception cref="UnexpectedResponseException">As <see cref="DownloadAsync"/>, when the whole file is read.</exception>
    public async Task<DeltaReport?> DownloadWithSeedsAsync(
        string file,
        ChunksRef? chunks,
        Expected expected,
        IDownloadSink sink,
        IReadOnlyList<byte[]> seeds,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(file);
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(sink);
        ArgumentNullException.ThrowIfNull(seeds);
        if (chunks is not null && seeds.Count > 0 && Source.Ranges && StaticLayout.RelativeOk(file)
            && !(Handshake.Features.TryGetValue("deltas", out var level) && level == 0))
        {
            try
            {
                if (await DeltaAttemptAsync(file, chunks, expected, sink, seeds, cancellationToken).ConfigureAwait(false) is { } report)
                {
                    return report;
                }
            }
            catch (Exception error) when (error is not OperationCanceledException)
#pragma warning disable CA1031 // a range or a chunk failed: what was written is dropped, and the file is read whole (L-22.3-4)
            {
            }
#pragma warning restore CA1031

            await sink.ResetAsync(cancellationToken).ConfigureAwait(false);
        }

        await DownloadAsync(file, expected, sink, cancellationToken).ConfigureAwait(false);
        return null;
    }

    /// <summary>An app's file with the chunks <paramref name="seeds"/> hold of an older version (see <see cref="DownloadWithSeedsAsync"/>).</summary>
    public Task<DeltaReport?> DownloadAppWithSeedsAsync(App app, IDownloadSink sink, IReadOnlyList<byte[]> seeds, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(app);
        return app.Size < 0
            ? throw new DocumentException("size", "a negative size")
            : DownloadWithSeedsAsync(app.File, app.Chunks, new Expected(app.Sha256, app.Size), sink, seeds, cancellationToken);
    }

    /// <summary>
    /// A homebrew package's file with the chunks <paramref name="seeds"/> hold of an older version, after the checks of
    /// <see cref="HomebrewRules.CheckPackage"/>.
    /// </summary>
    /// <exception cref="DocumentException">A package's check, then as <see cref="DownloadWithSeedsAsync"/>.</exception>
    /// <exception cref="IntegrityException">A package's check, then as <see cref="DownloadWithSeedsAsync"/>.</exception>
    public Task<DeltaReport?> DownloadPackageWithSeedsAsync(
        Homebrew entry, Package package, IDownloadSink sink, IReadOnlyList<byte[]> seeds, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(package);
        HomebrewRules.CheckPackage(entry, package);
        return package.Size < 0
            ? throw new DocumentException("size", "a negative size")
            : DownloadWithSeedsAsync(package.File, package.Chunks, new Expected(package.Sha256, package.Size), sink, seeds, cancellationToken);
    }

    // One attempt: null when it finds nothing to reuse.
    private async Task<DeltaReport?> DeltaAttemptAsync(
        string file, ChunksRef chunks, Expected expected, IDownloadSink sink, IReadOnlyList<byte[]> seeds, CancellationToken cancellationToken)
    {
        var index = await ChunkListAsync(chunks, expected.Sha256, expected.Size, cancellationToken).ConfigureAwait(false);
        if (index is null)
        {
            return null;
        }

        var plan = ChunkRules.DeltaPlan(index, seeds);
        var reused = plan.Where(p => p.Piece.FromSeed).Sum(p => (long)p.Length);
        if (reused == 0)
        {
            return null;
        }

        await sink.ResetAsync(cancellationToken).ConfigureAwait(false);
        long read = 0;
        var ranges = 0;
        await ChunkRules.Assemble(
            index,
            seeds,
            plan,
            async (start, end) =>
            {
                var data = await Source.RangeAsync(file, start, end, cancellationToken).ConfigureAwait(false)
                    ?? throw new UnexpectedResponseException(Text.Clip(file, 80) + ": not in the library", 404);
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

    // Every item of a platform's pages, chained by next (§ 21.1).
    private async Task<IReadOnlyList<TItem>> ListingAsync<TPage, TItem>(
        string platform,
        Func<string, int, string> path,
        Func<JsonElement, string, TPage> from,
        Func<TPage, (IReadOnlyList<TItem> Items, string? Next)> split,
        CancellationToken cancellationToken)
        where TPage : class
    {
        var name = CheckPlatform(platform);
        var output = new List<TItem>();
        if (!Handshake.Platforms.Contains(name))
        {
            return output;
        }

        for (var n = 1; n <= Limits.MaxPages; n++)
        {
            var rel = path(name, n);
            var page = await ReadDocumentAsync(Source, rel, from, cancellationToken).ConfigureAwait(false);
            if (page is null)
            {
                return n == 1
                    ? output // a family it does not have
                    : throw new DocumentException(rel, Text.Format($"page {n - 1} points at page {n}, which is not there"));
            }

            var (items, next) = split(page);
            output.AddRange(items);
            if (next is null)
            {
                return output;
            }

            if (next != Text.Format($"{n + 1}"))
            {
                throw new DocumentException(rel, Text.Format($"next is \"{Text.Clip(next, 40)}\", not \"{n + 1}\""));
            }
        }

        throw new DocumentException(name, "too many pages");
    }

    private static string CheckPlatform(string platform)
    {
        ArgumentNullException.ThrowIfNull(platform);
        return Vocabulary.IsPlatform(platform)
            ? platform
            : throw new DocumentException("platform", Text.Clip(platform, 40) + " is not a platform's name");
    }

    private static void CheckFile(string file, string what)
    {
        if (!StaticLayout.RelativeOk(file))
        {
            throw new DocumentException(what, Text.Clip(file, 80) + " is not a path below the root");
        }
    }

    private static void CheckEntry(Homebrew entry)
    {
        var what = "homebrew " + Text.Clip(entry.Id, 80);
        CheckFile(entry.Package.File, what);
        foreach (var package in entry.Packages ?? [])
        {
            CheckFile(package.File, what);
        }
    }
}
