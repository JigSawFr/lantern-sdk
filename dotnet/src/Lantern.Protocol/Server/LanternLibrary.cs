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

    /// <summary>Whether the library has the family (<c>titles</c>, <c>homebrew</c>…): none yet here.</summary>
    public virtual bool Offers(string family) => false;

    /// <summary>The path of a file's bytes under <paramref name="baseUrl"/>.</summary>
    public static string FilePath(string baseUrl, string id) => baseUrl + "/v1/files/" + id;
}

/// <summary>A library held in memory: apps added one by one with their bytes.</summary>
public sealed class MemoryLibrary : LanternLibrary
{
    private readonly Action<Span<byte>> _entropy;
    private readonly Func<long> _clock;
    private readonly Lock _lock = new();
    private readonly List<App> _apps = [];
    private readonly Dictionary<string, LibraryFile> _files = new(StringComparer.Ordinal);

    /// <summary>
    /// An empty library for a server whose routes live under <paramref name="baseUrl"/>. <paramref name="entropy"/> draws
    /// the ids, <paramref name="clock"/> (Unix seconds) dates what is added.
    /// </summary>
    public MemoryLibrary(string baseUrl, Action<Span<byte>>? entropy = null, Func<long>? clock = null)
    {
        Base = baseUrl ?? throw new ArgumentNullException(nameof(baseUrl));
        _entropy = entropy ?? RandomNumberGenerator.Fill;
        _clock = clock ?? (() => DateTimeOffset.UtcNow.ToUnixTimeSeconds());
    }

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
        lock (_lock)
        {
            var fileId = RandomId("f_", 12);
            var id = app.Id.Length == 0 ? RandomId("a_", 9) : app.Id;
            if (_apps.Exists(a => a.Id == id))
            {
                throw new ArgumentException(Text.Format($"the app id {id} is taken"), nameof(app));
            }

            var added = AppCopy.With(app, id, file.Size, file.Sha256, FilePath(Base, fileId), app.Added ?? ServerTime.FormatRfc3339(_clock()));
            _apps.Add(added);
            _files[fileId] = file;
            return added;
        }
    }

    /// <summary><see cref="AddApp"/> with the bytes in memory.</summary>
    public App AddAppBytes(App app, ReadOnlyMemory<byte> data) => AddApp(app, LibraryFile.FromBytes(data));

    /// <summary><see cref="AddApp"/> with a file on disk.</summary>
    public async Task<App> AddAppFileAsync(App app, string path, CancellationToken cancellationToken = default) =>
        AddApp(app, await LibraryFile.FromPathAsync(path, cancellationToken: cancellationToken).ConfigureAwait(false));

    /// <summary>Removes the app with <paramref name="id"/>, and its file.</summary>
    public void RemoveApp(string id)
    {
        lock (_lock)
        {
            var at = _apps.FindIndex(a => a.Id == id);
            if (at < 0)
            {
                return;
            }

            var app = _apps[at];
            _apps.RemoveAt(at);
            _files.Remove(app.File[(app.File.LastIndexOf('/') + 1)..]);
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

    private string RandomId(string prefix, int count)
    {
        var raw = new byte[count];
        _entropy(raw);
        return prefix + Signatures.ToBase64Url(raw);
    }
}

/// <summary>A copy of an app with some of its fields changed.</summary>
internal static class AppCopy
{
    internal static App With(App a, string? id = null, long? size = null, string? sha256 = null, string? file = null, string? added = null) => new()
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
        Chunks = a.Chunks,
        Extra = a.Extra,
    };
}
