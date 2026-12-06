// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using System.Text;

namespace Lantern.Server;

/// <summary>
/// A file a library serves: its size, its SHA-256 (which a server never computes while it answers) and a way to
/// read the bytes of a range.
/// </summary>
public sealed class LibraryFile
{
    /// <summary>A file. <paramref name="open"/> reads the bytes from <c>start</c> up to, not including, <c>end</c>.</summary>
    public LibraryFile(long size, string sha256, Func<long, long, Stream> open, string contentType = "")
    {
        ArgumentNullException.ThrowIfNull(open);
        Size = size;
        Sha256 = sha256 ?? throw new ArgumentNullException(nameof(sha256));
        Open = open;
        ContentType = contentType;
    }

    /// <summary>The size in bytes.</summary>
    public long Size { get; }

    /// <summary>The SHA-256 of the whole file, 64 lower-case hex digits.</summary>
    public string Sha256 { get; }

    /// <summary>The media type; <c>application/octet-stream</c> when empty.</summary>
    public string ContentType { get; }

    /// <summary>The bytes from <c>start</c> up to, not including, <c>end</c>; the server disposes the stream.</summary>
    public Func<long, long, Stream> Open { get; }

    /// <summary>The strong <c>ETag</c> of the file: the first 128 bits of its SHA-256.</summary>
    public string ETag => "\"" + Sha256[..32] + "\"";

    /// <summary>A file held in memory.</summary>
    public static LibraryFile FromBytes(ReadOnlyMemory<byte> data, string contentType = "")
    {
        var bytes = data.ToArray();
        return new LibraryFile(
            bytes.Length,
            Digests.Sha256Hex(bytes),
            (start, end) => new MemoryStream(bytes, (int)start, (int)(end - start), writable: false),
            contentType);
    }

    /// <summary>A file on disk, hashed now by reading it once.</summary>
    public static async Task<LibraryFile> FromPathAsync(string path, string contentType = "", CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(path);
        var info = new FileInfo(path);
        string digest;
        var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16, useAsync: true);
        await using (stream.ConfigureAwait(false))
        {
            using var sha = await Digests.Sha256StreamAsync(stream, cancellationToken).ConfigureAwait(false);
            digest = sha.Hex();
        }

        return new LibraryFile(info.Length, digest, (start, end) => Slice(path, start, end), contentType);
    }

    private static LimitedStream Slice(string path, long start, long end)
    {
        var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16, useAsync: true);
        stream.Seek(start, SeekOrigin.Begin);
        return new LimitedStream(stream, end - start);
    }

    private sealed class LimitedStream : Stream
    {
        private readonly Stream _inner;
        private readonly long _length;
        private long _left;

        public LimitedStream(Stream inner, long length)
        {
            _inner = inner;
            _length = length;
            _left = length;
        }

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => _length;

        public override long Position
        {
            get => _length - _left;
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            if (_left <= 0)
            {
                return 0;
            }

            var n = _inner.Read(buffer[..(int)Math.Min(buffer.Length, _left)]);
            _left -= n;
            return n;
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_left <= 0)
            {
                return 0;
            }

            var n = await _inner.ReadAsync(buffer[..(int)Math.Min(buffer.Length, _left)], cancellationToken).ConfigureAwait(false);
            _left -= n;
            return n;
        }

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _inner.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}

/// <summary>
/// What a server serves. A library is asked for what it has when a request needs it; it answers, or throws a
/// <see cref="ServerProblemException"/> to answer with it. Any other error is a 500, told to <see cref="ServerOptions.OnError"/>.
/// </summary>
public abstract class LanternLibrary
{
    /// <summary>
    /// The apps, their <c>file</c> the path of their bytes (<c>&lt;base&gt;/v1/files/&lt;id&gt;</c>) or an id alone, which the
    /// server completes.
    /// </summary>
    public abstract Task<IReadOnlyList<App>> AppsAsync(CancellationToken cancellationToken = default);

    /// <summary>The bytes of the file named by <paramref name="id"/>.</summary>
    public abstract Task<LibraryFile> FileAsync(string id, CancellationToken cancellationToken = default);

    /// <summary>
    /// Whether the library has the family <c>titles</c>, <c>homebrew</c>, <c>cheats</c> or <c>sections</c> to serve
    /// (SPEC.md § 4.2): the handshake offers a family that it has, and the routes of one it has not are 404.
    /// <c>changes</c> is offered when <see cref="Journal"/> gives one.
    /// </summary>
    public virtual bool Offers(string family) => false;

    /// <summary>The titles it knows (SPEC.md § 7), the best sheet it has for each of the <paramref name="languages"/> asked (<c>Accept-Language</c>, best first).</summary>
    public virtual Task<IReadOnlyList<Title>> TitlesAsync(IReadOnlyList<string> languages, CancellationToken cancellationToken = default) =>
        Task.FromResult<IReadOnlyList<Title>>([]);

    /// <summary>The homebrew it offers (SPEC.md § 8), manifests included: the server leaves them out of a listing.</summary>
    public virtual Task<IReadOnlyList<Homebrew>> HomebrewAsync(IReadOnlyList<string> languages, CancellationToken cancellationToken = default) =>
        Task.FromResult<IReadOnlyList<Homebrew>>([]);

    /// <summary>The cheat sets it holds (SPEC.md § 10).</summary>
    public virtual Task<IReadOnlyList<CheatSet>> CheatsAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult<IReadOnlyList<CheatSet>>([]);

    /// <summary>The text of the cheat set <paramref name="id"/>.</summary>
    public virtual Task<LibraryFile> CheatFileAsync(string id, CancellationToken cancellationToken = default) =>
        throw ServerProblemException.NotFound("No such cheat set.");

    /// <summary>The shelves it curates (SPEC.md § 6.5), each with the ids of its apps in order.</summary>
    public virtual Task<IReadOnlyList<Section>> SectionsAsync(IReadOnlyList<string> languages, CancellationToken cancellationToken = default) =>
        Task.FromResult<IReadOnlyList<Section>>([]);

    /// <summary>An image of a title, by the name its <c>url</c> ends with (<c>&lt;sha256&gt;.&lt;extension&gt;</c>, SPEC.md § 7.1).</summary>
    public virtual Task<LibraryFile> MediaAsync(string name, CancellationToken cancellationToken = default) =>
        throw ServerProblemException.NotFound("No such image.");

    /// <summary>The journal of its changes, which <c>changes</c> and the title changes read; none by default.</summary>
    public virtual IJournal? Journal => null;

    /// <summary>
    /// Whether clients may write cheat sets (scope <c>cheats.write</c>, SPEC.md § 10): then <see cref="WriteCheatAsync"/>
    /// and <see cref="DeleteCheatAsync"/> are the library's to implement. A server that does not pair never takes them.
    /// </summary>
    public virtual bool WritesCheats => false;

    /// <summary>
    /// Keeps a cheat set, new, or replacing the set <paramref name="replacing"/> under its own id; the server has
    /// checked the draft (the platform's forms, the size, the format, that a new set does not exist) and the set it replaces.
    /// </summary>
    public virtual Task<CheatSet> WriteCheatAsync(CheatDraft draft, string? replacing, CancellationToken cancellationToken = default) =>
        throw ServerProblemException.MethodNotAllowed(["GET", "HEAD"]);

    /// <summary>Removes the cheat set <paramref name="id"/>; <c>false</c> when there is none.</summary>
    public virtual Task<bool> DeleteCheatAsync(string id, CancellationToken cancellationToken = default) =>
        throw ServerProblemException.MethodNotAllowed(["GET", "HEAD"]);

    /// <summary>
    /// Takes the <paramref name="listener"/> to call at each change of the library, for the event <c>library</c>
    /// (SPEC.md § 18.2); a library that does not tell its changes leaves it as it is, and a server then records none.
    /// </summary>
    public virtual void Subscribe(ChangeListener listener)
    {
    }

    /// <summary>
    /// The chunk index (SPEC.md § 22.1, the bytes of the document) of the file with this SHA-256, or <c>null</c> when
    /// it has none: the family <c>deltas</c> is offered when <see cref="Offers"/> says so, and the server answers 404
    /// for a file without an index.
    /// </summary>
    public virtual Task<byte[]?> ChunksAsync(string sha256, CancellationToken cancellationToken = default) =>
        Task.FromResult<byte[]?>(null);

    /// <summary>The path of a file's bytes under <paramref name="baseUrl"/>.</summary>
    public static string FilePath(string baseUrl, string id) => baseUrl + "/v1/files/" + id;
}

/// <summary>A cheat set a client writes (SPEC.md § 10), checked by the server before the library sees it.</summary>
/// <param name="Platform">The platform's name.</param>
/// <param name="TitleId">The title it is for.</param>
/// <param name="Source">Where it comes from (<c>Lantern</c> when the client gave none).</param>
/// <param name="Text">Its text, in the platform's own format, 1 MiB at most.</param>
public sealed record CheatDraft(string Platform, string TitleId, string Source, string Text)
{
    /// <summary>The build of the game, in the profile's form, where the platform has one.</summary>
    public string? BuildId { get; init; }

    /// <summary>A note for people, on one line.</summary>
    public string? Note { get; init; }
}

/// <summary>
/// Something of a library that changed, for the event <c>library</c> (SPEC.md § 18.2): its family (<c>apps</c>,
/// <c>titles</c>, <c>sections</c>, <c>homebrew</c> or <c>cheats</c>), its platform, and what a rating cap reads it by: the
/// title it is about, or its own ratings (a homebrew entry's).
/// </summary>
/// <param name="Family"><c>apps</c>, <c>titles</c>, <c>sections</c>, <c>homebrew</c> or <c>cheats</c>.</param>
/// <param name="Platform">The platform's name.</param>
/// <param name="TitleId">The title it is about, when it is about one.</param>
/// <param name="Ratings">Its own ratings, when it has them (a homebrew entry).</param>
public sealed record LibraryChange(string Family, string Platform, string? TitleId = null, IReadOnlyList<Rating>? Ratings = null);

/// <summary>What a library calls at each of its changes (<see cref="LanternLibrary.Subscribe"/>).</summary>
/// <param name="changes">What changed.</param>
public delegate void ChangeListener(IReadOnlyList<LibraryChange> changes);

/// <summary>
/// A library's change journal, for <c>GET &lt;base&gt;/v1/changes</c> and <c>GET &lt;base&gt;/v1/titles/changes</c> (SPEC.md
/// § 6.4, § 7.3). Positions grow with each change; the epoch changes when the journal starts over (a token of another
/// epoch is too old).
/// </summary>
public interface IJournal
{
    /// <summary>The journal's epoch.</summary>
    string Epoch { get; }

    /// <summary>The position of the last change.</summary>
    int Position { get; }

    /// <summary>The oldest position the journal still answers from.</summary>
    int Oldest { get; }

    /// <summary>The apps added since <paramref name="after"/> and still there, and the ids of those removed, for <paramref name="platform"/> or for every one.</summary>
    Task<(IReadOnlyList<App> Added, IReadOnlyList<string> Removed)> AppChangesAsync(int after, string? platform, CancellationToken cancellationToken = default);

    /// <summary>The titles added or changed since <paramref name="after"/>, and those removed.</summary>
    Task<(IReadOnlyList<Title> Titles, IReadOnlyList<RemovedTitle> Removed)> TitleChangesAsync(
        int after, string? platform, IReadOnlyList<string> languages, CancellationToken cancellationToken = default);
}

/// <summary>A library held in memory: apps added one by one with their bytes, and the sheets, homebrew, cheat sets and shelves of its families.</summary>
public sealed partial class MemoryLibrary : LanternLibrary, IJournal
{
    private readonly Action<Span<byte>> _entropy;
    private readonly Func<long> _clock;
    private readonly Lock _lock = new();
    private readonly List<App> _apps = [];
    private readonly Dictionary<string, LibraryFile> _files = new(StringComparer.Ordinal);
    private readonly List<string> _families;
    private readonly string _epoch;
    private readonly List<ChangeListener> _listeners = [];
    private readonly Dictionary<string, byte[]> _chunks = new(StringComparer.Ordinal);

    /// <summary>
    /// An empty library for a server whose routes live under <paramref name="baseUrl"/>. <paramref name="entropy"/> draws
    /// the ids, <paramref name="clock"/> (Unix seconds) dates what is added. It offers the families
    /// <see cref="MemoryFamilies"/> unless <paramref name="families"/> names fewer; the journal, which <c>changes</c>
    /// reads, is always kept.
    /// </summary>
    public MemoryLibrary(string baseUrl, Action<Span<byte>>? entropy = null, Func<long>? clock = null, IReadOnlyList<string>? families = null)
    {
        Base = baseUrl ?? throw new ArgumentNullException(nameof(baseUrl));
        _entropy = entropy ?? RandomNumberGenerator.Fill;
        _clock = clock ?? (() => DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        _families = [.. MemoryFamilies.Where(f => families is null || families.Contains(f))];
        _epoch = RandomId(string.Empty, 4);
    }

    /// <summary>The families a <see cref="MemoryLibrary"/> offers unless told otherwise.</summary>
    public static IReadOnlyList<string> MemoryFamilies { get; } = ["titles", "homebrew", "cheats", "sections"];

    /// <summary>The path every route lives under.</summary>
    public string Base { get; }

    /// <summary>
    /// Adds <paramref name="app"/> with its <paramref name="file"/>: the size, the digest and the path of the file are
    /// the file's; an id is made when <paramref name="app"/> has none; <c>added</c> is now unless it is set.
    /// </summary>
    /// <exception cref="ArgumentException">An app SPEC.md does not allow.</exception>
    public App AddApp(App app, LibraryFile file)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(file);
        if (!Vocabulary.IsLowerSha256(file.Sha256))
        {
            throw new ArgumentException("a file needs its SHA-256 (hashed before it is listed) and its bytes", nameof(file));
        }

        if (!Vocabulary.IsPlatform(app.Platform) || app.Platform == "web")
        {
            throw new ArgumentException(Text.Format($"\"{app.Platform}\" is not a platform a server serves (SPEC.md Annex A.7)"), nameof(app));
        }

        foreach (var id in new[] { app.TitleId, app.AppId })
        {
            if (!Vocabulary.CoreIdPattern().IsMatch(id))
            {
                throw new ArgumentException(Text.Format($"\"{id}\" is not a title or app id: 1 to 128 letters, digits, \".\", \"_\" and \"-\""), nameof(app));
            }
        }

        if (!Profiles.TitleIdOk(app.Platform, app.TitleId))
        {
            throw new ArgumentException(Text.Format($"\"{app.TitleId}\" is not a {app.Platform} title id"), nameof(app));
        }

        CheckApp(app);
        App added;
        lock (_lock)
        {
            var fileId = RandomId("f_", 12);
            var id = app.Id.Length == 0 ? RandomId("a_", 9) : app.Id;
            if (_apps.Exists(a => a.Id == id))
            {
                throw new ArgumentException(Text.Format($"the app id {id} is taken"), nameof(app));
            }

            added = AppCopy.With(app, id, file.Size, file.Sha256, FilePath(Base, fileId), app.Added ?? ServerTime.FormatRfc3339(_clock()));
            Record(Change.Added, id, added.Platform);
            _apps.Add(added);
            _files[fileId] = file;
        }

        Announce(new LibraryChange("apps", added.Platform, added.TitleId));
        return added;
    }

    /// <summary><see cref="AddApp"/> with the bytes in memory.</summary>
    public App AddAppBytes(App app, ReadOnlyMemory<byte> data) => AddApp(app, LibraryFile.FromBytes(data));

    /// <summary><see cref="AddApp"/> with a file on disk.</summary>
    public async Task<App> AddAppFileAsync(App app, string path, CancellationToken cancellationToken = default) =>
        AddApp(app, await LibraryFile.FromPathAsync(path, cancellationToken: cancellationToken).ConfigureAwait(false));

    /// <summary>Removes the app with <paramref name="id"/>, and its file.</summary>
    public void RemoveApp(string id)
    {
        App app;
        lock (_lock)
        {
            var at = _apps.FindIndex(a => a.Id == id);
            if (at < 0)
            {
                return;
            }

            app = _apps[at];
            _apps.RemoveAt(at);
            _files.Remove(app.File[(app.File.LastIndexOf('/') + 1)..]);
            Record(Change.Removed, app.Id, app.Platform);
        }

        Announce(new LibraryChange("apps", app.Platform, app.TitleId));
    }

    /// <inheritdoc />
    public override bool Offers(string family)
    {
        lock (_lock)
        {
            return _families.Contains(family) || (family == "deltas" && _chunks.Count > 0);
        }
    }

    /// <inheritdoc />
    public override void Subscribe(ChangeListener listener)
    {
        ArgumentNullException.ThrowIfNull(listener);
        lock (_lock)
        {
            _listeners.Add(listener);
        }
    }

    private void Announce(LibraryChange change)
    {
        ChangeListener[] listeners;
        lock (_lock)
        {
            listeners = [.. _listeners];
        }

        foreach (var listener in listeners)
        {
            listener([change]);
        }
    }

    /// <summary>
    /// Keeps the chunk index <paramref name="index"/> (SPEC.md § 22.1: the document as served, from
    /// <see cref="ChunkRules.BuildChunkIndex"/>) of the file with this <paramref name="sha256"/>; the family
    /// <c>deltas</c> is then offered. The index is not checked: a client does.
    /// </summary>
    public void AddChunks(string sha256, ReadOnlySpan<byte> index)
    {
        ArgumentNullException.ThrowIfNull(sha256);
        lock (_lock)
        {
            _chunks[sha256] = index.ToArray();
        }
    }

    /// <summary>
    /// Writes the chunk index (SPEC.md § 22.1) of the app with <paramref name="id"/>: the file is cut as
    /// <c>lantern-cdc-1</c> cuts it (by <paramref name="chunkerSize"/>, one of the chunker's, else the smallest that
    /// keeps its chunks about 16,384), the app gives its <c>chunks</c>, and the family <c>deltas</c> is offered. The app
    /// as served is returned; an empty file has none.
    /// </summary>
    /// <exception cref="ArgumentException">An app the library does not hold, or a file no index can describe.</exception>
    public async Task<App> AddChunkIndexAsync(string id, int? chunkerSize = null, CancellationToken cancellationToken = default)
    {
        App app;
        LibraryFile? file;
        lock (_lock)
        {
            app = _apps.Find(a => a.Id == id) ?? throw new ArgumentException(Text.Format($"no app {id}"), nameof(id));
            _files.TryGetValue(app.File[(app.File.LastIndexOf('/') + 1)..], out file);
        }

        if (file is null || file.Size == 0)
        {
            return app;
        }

        byte[] data;
        await using (var stream = file.Open(0, file.Size))
        {
            using var memory = new MemoryStream();
            await stream.CopyToAsync(memory, cancellationToken).ConfigureAwait(false);
            data = memory.ToArray();
        }

        byte[] raw;
        try
        {
            raw = ChunkRules.BuildChunkIndex(data, chunkerSize).Raw;
        }
        catch (DocumentException error)
        {
            throw new ArgumentException(error.Message, nameof(id), error);
        }

        lock (_lock)
        {
            _chunks[app.Sha256] = raw;
            var at = _apps.FindIndex(a => a.Id == id);
            if (at < 0)
            {
                return app;
            }

            var indexed = AppCopy.With(_apps[at], chunks: ChunkRules.ChunksRefFor(Base + "/v1/chunks/sha256/" + app.Sha256, raw));
            _apps[at] = indexed;
            return indexed;
        }
    }

    /// <inheritdoc />
    public override Task<byte[]?> ChunksAsync(string sha256, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return Task.FromResult(_chunks.GetValueOrDefault(sha256));
        }
    }

    /// <inheritdoc />
    public override Task<IReadOnlyList<App>> AppsAsync(CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return Task.FromResult<IReadOnlyList<App>>([.. _apps]);
        }
    }

    /// <inheritdoc />
    public override Task<LibraryFile> FileAsync(string id, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return _files.TryGetValue(id, out var file)
                ? Task.FromResult(file)
                : throw ServerProblemException.NotFound("No such file; read the app again.");
        }
    }

    private static void CheckApp(App app)
    {
        if ((app.Requires?.Count ?? 0) > Limits.MaxRequires || (app.Includes?.Count ?? 0) > Limits.MaxIncludes)
        {
            throw new ArgumentException(Text.Format($"an app has {Limits.MaxRequires} requires at most and {Limits.MaxIncludes} includes"), nameof(app));
        }

        if (new[] { app.Name, app.VersionName }.OfType<string>().Any(t => Encoding.UTF8.GetByteCount(t) > Limits.MaxString) ||
            Encoding.UTF8.GetByteCount(app.Format) > Limits.MaxPathPart)
        {
            throw new ArgumentException("a name or a version name is 4096 bytes at most", nameof(app));
        }

        if (app.VersionCode < 0)
        {
            throw new ArgumentException("version_code is not negative", nameof(app));
        }
    }

    internal string RandomId(string prefix, int count)
    {
        var raw = new byte[count];
        _entropy(raw);
        return prefix + Signatures.ToBase64Url(raw);
    }
}

/// <summary>A copy of an app with some of its fields changed.</summary>
internal static class AppCopy
{
    internal static App With(App a, string? id = null, long? size = null, string? sha256 = null, string? file = null, string? added = null, ChunksRef? chunks = null) => new()
    {
        Id = id ?? a.Id,
        Platform = a.Platform,
        TitleId = a.TitleId,
        AppId = a.AppId,
        Type = a.Type,
        VersionCode = a.VersionCode,
        VersionName = a.VersionName,
        Name = a.Name,
        Size = size ?? a.Size,
        Format = a.Format,
        Requires = a.Requires,
        Includes = a.Includes,
        Sha256 = sha256 ?? a.Sha256,
        Added = added ?? a.Added,
        File = file ?? a.File,
        Atlas = a.Atlas,
        InstalledSize = a.InstalledSize,
        Mirrors = a.Mirrors,
        Chunks = chunks ?? a.Chunks,
        Extra = a.Extra,
    };
}
