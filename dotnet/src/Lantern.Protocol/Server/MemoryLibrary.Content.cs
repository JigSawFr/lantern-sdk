// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Lantern.Server;

public sealed partial class MemoryLibrary
{
    /// <summary>How many changes the journal keeps.</summary>
    private const int JournalKept = 10000;

    private static readonly Dictionary<string, string> ImageTypes = new(StringComparer.Ordinal)
    {
        ["png"] = "image/png",
        ["jpg"] = "image/jpeg",
        ["webp"] = "image/webp",
        ["gif"] = "image/gif",
    };

    private readonly Dictionary<string, Title> _titles = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Homebrew> _homebrew = new(StringComparer.Ordinal);
    private readonly Dictionary<string, CheatSet> _cheats = new(StringComparer.Ordinal);
    private readonly Dictionary<string, LibraryFile> _cheatFiles = new(StringComparer.Ordinal);
    private readonly List<Section> _sections = [];
    private readonly Dictionary<string, LibraryFile> _media = new(StringComparer.Ordinal);
    private readonly List<Entry> _journal = [];
    private int _position;
    private int _floor;

    /// <summary>What the journal records: an app added or removed, a title changed or removed.</summary>
    private enum Change
    {
        Added,
        Removed,
        Title,
    }

    /// <summary>A change: its position, what it is, its key (an app's id, or <c>platform/title_id</c>) and its platform.</summary>
    private sealed record Entry(int Position, Change Kind, string Key, string Platform);

    /// <summary>The path of the image <paramref name="name"/>, as a title's <c>url</c> gives it (SPEC.md § 7.1).</summary>
    public static string MediaPath(string baseUrl, string name) => baseUrl + "/v1/media/" + name;

    /// <inheritdoc />
    public override IJournal? Journal => this;

    /// <inheritdoc />
    public override bool WritesCheats => true;

    /// <inheritdoc />
    public string Epoch => _epoch;

    /// <inheritdoc />
    public int Position
    {
        get
        {
            lock (_lock)
            {
                return _position;
            }
        }
    }

    /// <inheritdoc />
    public int Oldest
    {
        get
        {
            lock (_lock)
            {
                return _floor;
            }
        }
    }

    private void Record(Change kind, string key, string platform)
    {
        _position++;
        _journal.Add(new Entry(_position, kind, key, platform));
        if (_journal.Count > JournalKept)
        {
            var dropped = _journal.Count - JournalKept;
            _floor = _journal[dropped - 1].Position;
            _journal.RemoveRange(0, dropped);
        }
    }

    private IEnumerable<Entry> Since(int after, Change[] kinds, string? platform) =>
        _journal.Where(e => e.Position > after && kinds.Contains(e.Kind) && (platform is null || e.Platform == platform));

    private static void CheckPlatform(string platform)
    {
        if (!Vocabulary.IsPlatform(platform) || platform == "web")
        {
            throw new ArgumentException(Text.Format($"\"{platform}\" is not a platform a server serves (SPEC.md Annex A.7)"));
        }
    }

    /// <summary>
    /// Adds a title's sheet (SPEC.md § 7.1), or replaces the one of its platform and id.
    /// </summary>
    /// <exception cref="ArgumentException">It breaks SPEC.md § 7.1 or § 13: a platform a server does not serve, an id the platform's profile does not allow, a name that is empty or too long, more than 32 tags or 16 screenshots.</exception>
    public Title AddTitle(Title title)
    {
        ArgumentNullException.ThrowIfNull(title);
        CheckPlatform(title.Platform);
        if (!Vocabulary.CoreIdPattern().IsMatch(title.TitleId) || !Profiles.TitleIdOk(title.Platform, title.TitleId))
        {
            throw new ArgumentException(Text.Format($"\"{title.TitleId}\" is not a {title.Platform} title id"), nameof(title));
        }

        if (title.Name.Length == 0 || Encoding.UTF8.GetByteCount(title.Name) > Limits.MaxString)
        {
            throw new ArgumentException("a title's name is 1 to 4096 bytes", nameof(title));
        }

        if (title.Tags is { } tags && (tags.Count > Limits.MaxTags || tags.Any(t => Encoding.UTF8.GetByteCount(t) > Limits.MaxTag)))
        {
            throw new ArgumentException("a title has 32 tags at most, of 64 bytes", nameof(title));
        }

        if ((title.Screenshots?.Count ?? 0) > 16)
        {
            throw new ArgumentException("a title has 16 screenshots at most", nameof(title));
        }

        var stored = Title.FromJson(Docs.Bare(title.ToJson()));
        lock (_lock)
        {
            var key = stored.Platform + "/" + stored.TitleId;
            Record(Change.Title, key, stored.Platform);
            _titles[key] = stored;
        }

        Announce(new LibraryChange("titles", stored.Platform, stored.TitleId));
        return stored;
    }

    /// <summary>Removes a title's sheet; nothing for one it does not hold.</summary>
    public void RemoveTitle(string platform, string titleId)
    {
        bool removed;
        lock (_lock)
        {
            var key = platform + "/" + titleId;
            removed = _titles.Remove(key);
            if (removed)
            {
                Record(Change.Title, key, platform);
            }
        }

        if (removed)
        {
            Announce(new LibraryChange("titles", platform, titleId));
        }
    }

    /// <summary>
    /// Adds a homebrew entry (SPEC.md § 8), or replaces the one of its platform and id. <paramref name="files"/> gives
    /// each package's file under the name the package's <c>file</c> holds (a placeholder); it is checked against the
    /// package's size and SHA-256, and the package's <c>file</c> becomes its path on this server. The entry as served is returned.
    /// </summary>
    /// <exception cref="ArgumentException">The entry breaks SPEC.md § 8: an id that is not a homebrew's, a manifest with a path that breaks § 8.2 or lies outside the profile's roots, a digest or a signature that does not verify, a package without its file or with another file's size, an <c>arch</c> the platform does not have, a <c>system_id</c> another entry of the platform has.</exception>
    public Homebrew AddHomebrew(Homebrew entry, IReadOnlyDictionary<string, LibraryFile> files)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(files);
        if (!Vocabulary.IsHomebrewId(entry.Id))
        {
            throw new ArgumentException(Text.Format($"\"{entry.Id}\" is not a homebrew id (SPEC.md § 8.1)"), nameof(entry));
        }

        CheckPlatform(entry.Platform);
        var stored = new Dictionary<string, LibraryFile>(StringComparer.Ordinal);
        Package Placed(Package package)
        {
            if (!files.TryGetValue(package.File, out var file))
            {
                throw new ArgumentException(Text.Format($"no file for the package \"{package.File}\""), nameof(files));
            }

            if (file.Size != package.Size || file.Sha256 != package.Sha256)
            {
                throw new ArgumentException(Text.Format($"\"{package.File}\" is not its package's file"), nameof(files));
            }

            var id = RandomId("f_", 12);
            stored[id] = file;
            return Package.FromJson(Docs.With(package.ToJson(), "file", FilePath(Base, id)));
        }

        var own = Placed(entry.Package);
        var others = entry.Packages?.Select(Placed).ToList();
        var json = entry.ToJson();
        json.Remove("schema");
        json["package"] = own.ToJson();
        if (others is not null)
        {
            json["packages"] = new JsonArray([.. others.Select(p => (JsonNode?)p.ToJson())]);
        }

        if (entry.Updated is null)
        {
            json["updated"] = ServerTime.FormatRfc3339(_clock());
        }

        var placed = Homebrew.FromJson(JsonSerializer.SerializeToElement(json));
        CheckEntry(placed);
        lock (_lock)
        {
            if (placed.SystemId is { } systemId &&
                _homebrew.Values.Any(h => h.Platform == placed.Platform && h.Id != placed.Id && h.SystemId == systemId))
            {
                throw new ArgumentException(
                    Text.Format($"another entry of {placed.Platform} has the system_id {systemId} (SPEC.md § 8.3)"), nameof(entry));
            }

            var key = placed.Platform + "/" + placed.Id;
            if (_homebrew.TryGetValue(key, out var old))
            {
                foreach (var p in PackagesOf(old))
                {
                    _files.Remove(p.File[(p.File.LastIndexOf('/') + 1)..]);
                }
            }

            _homebrew[key] = placed;
            foreach (var (id, file) in stored)
            {
                _files[id] = file;
            }
        }

        Announce(new LibraryChange("homebrew", placed.Platform, null, placed.Ratings));
        return placed;
    }

    /// <summary>Removes a homebrew entry and its files; nothing for one it does not hold.</summary>
    public void RemoveHomebrew(string platform, string id)
    {
        Homebrew? old;
        lock (_lock)
        {
            if (_homebrew.Remove(platform + "/" + id, out old))
            {
                foreach (var p in PackagesOf(old))
                {
                    _files.Remove(p.File[(p.File.LastIndexOf('/') + 1)..]);
                }
            }
        }

        if (old is not null)
        {
            Announce(new LibraryChange("homebrew", platform, null, old.Ratings));
        }
    }

    private static IEnumerable<Package> PackagesOf(Homebrew entry) => [entry.Package, .. entry.Packages ?? []];

    /// <summary>Every way <paramref name="entry"/> breaks SPEC.md § 8 for the server: manifests, roots, digests, signatures, arches.</summary>
    private static void CheckEntry(Homebrew entry)
    {
        var platform = entry.Platform;
        var known = Profiles.Get(platform);
        if ((entry.Packages?.Count ?? 0) > Limits.MaxPackages)
        {
            throw new ArgumentException("an entry has 16 packages at most", nameof(entry));
        }

        var roots = known is null ? [] : Profiles.Roots(known, entry.Id) is var (free, consent) ? (string[])[.. free, .. consent] : [];
        foreach (var package in PackagesOf(entry))
        {
            var listed = HomebrewRules.ManifestOf(package);
            if (known is not null)
            {
                foreach (var f in listed)
                {
                    var inside = roots.Any(r =>
                        f.Path.StartsWith(r, StringComparison.Ordinal) ||
                        (r.EndsWith('/') && f.Path == r[..^1]));
                    if (!inside)
                    {
                        throw new ArgumentException(
                            Text.Format($"\"{f.Path}\" lies outside the roots of {platform}'s homebrew (Annex A)"), nameof(entry));
                    }
                }
            }

            if (package.Arch is { } arch)
            {
                if (known is not null && known.Arches is null)
                {
                    throw new ArgumentException(Text.Format($"{platform} has one architecture: no arch"), nameof(entry));
                }

                foreach (var a in arch.Where(a => !Vocabulary.ArchPattern().IsMatch(a)))
                {
                    throw new ArgumentException(Text.Format($"\"{a}\" is not an architecture's name"), nameof(entry));
                }
            }

            try
            {
                HomebrewRules.CheckPackage(entry, package);
            }
            catch (Exception error) when (error is DocumentException or IntegrityException)
            {
                throw new ArgumentException(error.Message, nameof(entry), error);
            }
        }

        if ((entry.Packages ?? []).Any(p => p.Arch is null || (p.Signature is null && entry.Signature is not null)))
        {
            throw new ArgumentException("each package of `packages` has an arch, and a signature when the entry is signed", nameof(entry));
        }
    }

    /// <summary>
    /// Adds a cheat set from its text (SPEC.md § 10): the set as listed.
    /// </summary>
    /// <exception cref="ArgumentException">The platform is not one a server serves, the title id is not one of it, or the text is beyond 1 MiB.</exception>
    public CheatSet AddCheat(CheatDraft draft) => PutCheat(RandomId("cs_", 9), draft);

    private CheatSet PutCheat(string id, CheatDraft draft)
    {
        ArgumentNullException.ThrowIfNull(draft);
        CheckPlatform(draft.Platform);
        if (!Vocabulary.CoreIdPattern().IsMatch(draft.TitleId) || !Profiles.TitleIdOk(draft.Platform, draft.TitleId))
        {
            throw new ArgumentException(Text.Format($"\"{draft.TitleId}\" is not a {draft.Platform} title id"), nameof(draft));
        }

        var bytes = Encoding.UTF8.GetBytes(draft.Text);
        if (bytes.Length > Limits.MaxCheatSet)
        {
            throw new ArgumentException(Text.Format($"a cheat set is {Limits.MaxCheatSet} bytes at most"), nameof(draft));
        }

        var file = LibraryFile.FromBytes(bytes, "text/plain; charset=utf-8");
        var set = new CheatSet
        {
            Id = id,
            Platform = draft.Platform,
            TitleId = draft.TitleId,
            BuildId = draft.BuildId,
            Source = draft.Source,
            Note = draft.Note,
            Updated = ServerTime.FormatRfc3339(_clock()),
            Size = file.Size,
            Sha256 = file.Sha256,
        };
        lock (_lock)
        {
            _cheats[id] = set;
            _cheatFiles[id] = file;
        }

        Announce(new LibraryChange("cheats", set.Platform, set.TitleId));
        return set;
    }

    /// <summary>Adds a shelf the server curates (SPEC.md § 6.5): its id, its title and the ids of its apps in order. A shelf of an id it has is replaced.</summary>
    public Section AddSection(string id, string title, IReadOnlyList<string> apps)
    {
        ArgumentNullException.ThrowIfNull(id);
        ArgumentNullException.ThrowIfNull(title);
        ArgumentNullException.ThrowIfNull(apps);
        if (!Vocabulary.CoreIdPattern().IsMatch(id) || title.Length == 0 || Encoding.UTF8.GetByteCount(title) > Limits.MaxString)
        {
            throw new ArgumentException("a section has an id (1 to 128 letters, digits, \".\", \"_\", \"-\") and a title");
        }

        var section = new Section { Id = id, Title = title, Apps = [.. apps] };
        lock (_lock)
        {
            _sections.RemoveAll(s => s.Id == id);
            _sections.Add(section);
        }

        AnnounceSection(section.Apps);
        return section;
    }

    /// <summary>Removes a shelf; nothing for one it does not hold.</summary>
    public void RemoveSection(string id)
    {
        List<Section> old;
        lock (_lock)
        {
            old = [.. _sections.Where(s => s.Id == id)];
            _sections.RemoveAll(s => s.Id == id);
        }

        foreach (var section in old)
        {
            AnnounceSection(section.Apps);
        }
    }

    // A shelf changed: for each platform of the apps it lists.
    private void AnnounceSection(IReadOnlyList<string> apps)
    {
        string[] platforms;
        lock (_lock)
        {
            platforms = [.. _apps.Where(a => apps.Contains(a.Id)).Select(a => a.Platform).Distinct().Order(StringComparer.Ordinal)];
        }

        foreach (var platform in platforms)
        {
            Announce(new LibraryChange("sections", platform));
        }
    }

    /// <summary>
    /// Serves an image on this library's origin (SPEC.md § 7.1): its name is <c>&lt;sha256&gt;.&lt;extension&gt;</c> (png,
    /// jpg, webp or gif), and a title's image has <see cref="MediaPath"/> of it as its <c>url</c>, with its <c>sha256</c>.
    /// Returns the name.
    /// </summary>
    public string AddMedia(ReadOnlyMemory<byte> data, string extension)
    {
        ArgumentNullException.ThrowIfNull(extension);
        if (!ImageTypes.TryGetValue(extension, out var kind))
        {
            throw new ArgumentException("an image is a png, jpg, webp or gif", nameof(extension));
        }

        var file = LibraryFile.FromBytes(data, kind);
        var name = file.Sha256 + "." + extension;
        lock (_lock)
        {
            _media[name] = file;
        }

        return name;
    }

    /// <inheritdoc />
    public override Task<IReadOnlyList<Title>> TitlesAsync(IReadOnlyList<string> languages, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return Task.FromResult<IReadOnlyList<Title>>([.. _titles.Values]);
        }
    }

    /// <inheritdoc />
    public override Task<IReadOnlyList<Homebrew>> HomebrewAsync(IReadOnlyList<string> languages, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return Task.FromResult<IReadOnlyList<Homebrew>>([.. _homebrew.Values]);
        }
    }

    /// <inheritdoc />
    public override Task<IReadOnlyList<CheatSet>> CheatsAsync(CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return Task.FromResult<IReadOnlyList<CheatSet>>([.. _cheats.Values]);
        }
    }

    /// <inheritdoc />
    public override Task<LibraryFile> CheatFileAsync(string id, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return _cheatFiles.TryGetValue(id, out var file)
                ? Task.FromResult(file)
                : throw ServerProblemException.NotFound("No such cheat set.");
        }
    }

    /// <inheritdoc />
    public override Task<IReadOnlyList<Section>> SectionsAsync(IReadOnlyList<string> languages, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return Task.FromResult<IReadOnlyList<Section>>([.. _sections]);
        }
    }

    /// <inheritdoc />
    public override Task<LibraryFile> MediaAsync(string name, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return _media.TryGetValue(name, out var file)
                ? Task.FromResult(file)
                : throw ServerProblemException.NotFound("No such image.");
        }
    }

    /// <inheritdoc />
    public override Task<CheatSet> WriteCheatAsync(CheatDraft draft, string? replacing, CancellationToken cancellationToken = default) =>
        Task.FromResult(PutCheat(replacing ?? RandomId("cs_", 9), draft));

    /// <inheritdoc />
    public override Task<bool> DeleteCheatAsync(string id, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            _cheatFiles.Remove(id);
            return Task.FromResult(_cheats.Remove(id));
        }
    }

    /// <inheritdoc />
    public Task<(IReadOnlyList<App> Added, IReadOnlyList<string> Removed)> AppChangesAsync(
        int after, string? platform, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            var events = Since(after, [Change.Added, Change.Removed], platform).ToList();
            var added = new List<App>();
            foreach (var e in events.Where(e => e.Kind == Change.Added))
            {
                if (added.TrueForAll(a => a.Id != e.Key) && _apps.Find(a => a.Id == e.Key) is { } app)
                {
                    added.Add(app);
                }
            }

            var removed = events
                .Where(e => e.Kind == Change.Removed && _apps.TrueForAll(a => a.Id != e.Key))
                .Select(e => e.Key)
                .Distinct()
                .Order(StringComparer.Ordinal)
                .ToList();
            return Task.FromResult<(IReadOnlyList<App>, IReadOnlyList<string>)>((added, removed));
        }
    }

    /// <inheritdoc />
    public Task<(IReadOnlyList<Title> Titles, IReadOnlyList<RemovedTitle> Removed)> TitleChangesAsync(
        int after, string? platform, IReadOnlyList<string> languages, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            var keys = Since(after, [Change.Title], platform).Select(e => e.Key).Distinct().Order(StringComparer.Ordinal).ToList();
            var changed = new List<Title>();
            var removed = new List<RemovedTitle>();
            foreach (var key in keys)
            {
                var cut = key.IndexOf('/', StringComparison.Ordinal);
                if (_titles.TryGetValue(key, out var title))
                {
                    changed.Add(title);
                }
                else
                {
                    removed.Add(new RemovedTitle
                    {
                        Platform = cut < 0 ? key : key[..cut],
                        TitleId = cut < 0 ? string.Empty : key[(cut + 1)..],
                    });
                }
            }

            return Task.FromResult<(IReadOnlyList<Title>, IReadOnlyList<RemovedTitle>)>((changed, removed));
        }
    }
}
