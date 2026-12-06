// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Lantern.Server;

/// <summary>What a static library is written from: documents, and a way to copy each file, checked.</summary>
public sealed class StaticInput
{
    /// <summary>The library's <c>uid</c>.</summary>
    public required string Uid { get; init; }

    /// <summary>Its name.</summary>
    public required string Name { get; init; }

    /// <summary>The software that wrote it, when it says.</summary>
    public Software? Software { get; init; }

    /// <summary>The platforms.</summary>
    public required IReadOnlyList<string> Platforms { get; init; }

    /// <summary>The apps.</summary>
    public required IReadOnlyList<App> Apps { get; init; }

    /// <summary>The titles.</summary>
    public required IReadOnlyList<Title> Titles { get; init; }

    /// <summary>The homebrew entries, with their manifests.</summary>
    public required IReadOnlyList<Homebrew> Homebrew { get; init; }

    /// <summary>The cheat sets.</summary>
    public required IReadOnlyList<CheatSet> Cheats { get; init; }

    /// <summary>Writes the file of an app or a package (its <c>file</c>, <c>sha256</c> and <c>size</c>) to a path, checked.</summary>
    public required Func<string, string, long, string, CancellationToken, Task> Copy { get; init; }

    /// <summary>Writes a cheat set's text to a path.</summary>
    public required Func<CheatSet, string, CancellationToken, Task> CheatText { get; init; }

    /// <summary>
    /// The canonical bytes of the chunk index a file carries (SPEC.md § 22.1): those whose size and SHA-256 its
    /// <c>chunks</c> gives. A file whose index is not at hand is written without <c>chunks</c>.
    /// </summary>
    public Func<string, CancellationToken, Task<byte[]?>>? ChunkIndex { get; init; }
}

/// <summary>What a write made.</summary>
/// <param name="Documents">The JSON documents written, the handshake included.</param>
/// <param name="Files">The files copied: apps, packages and cheat texts.</param>
/// <param name="Indexes">The chunk indexes written.</param>
/// <param name="Platforms">The platforms, sorted.</param>
public sealed record StaticSummary(int Documents, int Files, int Indexes, IReadOnlyList<string> Platforms);

/// <summary>
/// Writes a static library (SPEC.md § 21) into a folder: a <see cref="LanternLibrary"/> as files that any HTTP server, a
/// USB key or an SD card can hold, as the reference server's export does. A write replaces the <c>lantern.json</c> and
/// <c>v1/</c> of an earlier one, and nothing else in its folder; the same library gives the same pages. Its texts are in
/// one language; an image is kept only when external or a path below the root (L-21.1-2).
/// </summary>
public sealed class StaticWriter
{
    private static readonly JsonSerializerOptions Plain = new() { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    private readonly string _out;
    private readonly HashSet<string> _written = new(StringComparer.Ordinal);
    private readonly HashSet<string> _indexes = new(StringComparer.Ordinal);
    private int _documents;
    private int _files;

    /// <summary>A writer into <paramref name="folder"/>; <paramref name="pageSize"/> is 1 to 1000.</summary>
    public StaticWriter(string folder, int pageSize = 100, string language = "en")
    {
        ArgumentNullException.ThrowIfNull(folder);
        ArgumentNullException.ThrowIfNull(language);
        ArgumentOutOfRangeException.ThrowIfLessThan(pageSize, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(pageSize, 1000);
        _out = Path.GetFullPath(folder);
        PageSize = pageSize;
        Language = language;
    }

    /// <summary>The items a page holds.</summary>
    public int PageSize { get; }

    /// <summary>The language of its texts.</summary>
    public string Language { get; }

    /// <summary>Writes <paramref name="input"/>; what it wrote. The handshake goes last, so that a reader never sees one before its pages.</summary>
    public async Task<StaticSummary> WriteAsync(StaticInput input, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(input);
        _documents = 0;
        _files = 0;
        _written.Clear();
        _indexes.Clear();
        Directory.CreateDirectory(_out);

        // The earlier export's, replaced whole
        var earlier = Path.Combine(_out, "v1");
        if (Directory.Exists(earlier))
        {
            Directory.Delete(earlier, recursive: true);
        }

        var platforms = input.Platforms.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        foreach (var p in platforms)
        {
            await WritePlatformAsync(p, input, cancellationToken).ConfigureAwait(false);
        }

        var byTitle = new SortedDictionary<string, List<CheatSet>>(StringComparer.Ordinal);
        var sets = input.Cheats
            .Where(c => platforms.Contains(c.Platform))
            .OrderBy(c => c.Platform, StringComparer.Ordinal)
            .ThenBy(c => c.TitleId, StringComparer.Ordinal)
            .ThenBy(c => c.BuildId ?? string.Empty, StringComparer.Ordinal)
            .ThenBy(c => (c.Source ?? string.Empty).ToLowerInvariant(), StringComparer.Ordinal)
            .ThenBy(c => c.Id, StringComparer.Ordinal)
            .ToList();
        foreach (var c in sets)
        {
            var key = c.Platform + "/" + c.TitleId;
            if (!byTitle.TryGetValue(key, out var list))
            {
                byTitle[key] = list = [];
            }

            list.Add(c);
            var target = At(StaticLayout.CheatText(c.Id));
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            await input.CheatText(c, target, cancellationToken).ConfigureAwait(false);
            _files++;
        }

        foreach (var (key, list) in byTitle)
        {
            var slash = key.IndexOf('/', StringComparison.Ordinal);
            await PutAsync(
                StaticLayout.Cheats(key[..slash], key[(slash + 1)..]),
                new JsonObject { ["schema"] = 1, ["cheats"] = new JsonArray([.. list.Select(c => (JsonNode)c.ToJson())]) },
                cancellationToken).ConfigureAwait(false);
        }

        var features = new JsonObject();
        foreach (var family in Vocabulary.Families)
        {
            features[family] = 0;
        }

        features["library"] = 1;
        features["titles"] = 1;
        features["homebrew"] = 1;
        features["cheats"] = byTitle.Count > 0 ? 1 : 0;
        features["deltas"] = _indexes.Count > 0 ? 1 : 0;
        var hello = new JsonObject
        {
            ["schema"] = 1,
            ["uid"] = input.Uid,
            ["name"] = input.Name,
        };
        if (input.Software is { } software)
        {
            hello["software"] = software.ToJson();
        }

        hello["base"] = ".";
        hello["versions"] = new JsonArray(1);
        hello["platforms"] = new JsonArray([.. platforms.Select(p => (JsonNode)JsonValue.Create(p))]);
        hello["language"] = Language;
        hello["account"] = new JsonObject
        {
            ["state"] = "anonymous",
            ["scopes"] = byTitle.Count > 0 ? new JsonArray("library", "cheats") : new JsonArray("library"),
        };
        hello["features"] = features;
        hello["limits"] = new JsonObject { ["page_size"] = PageSize };
        hello["static"] = new JsonObject
        {
            ["generated"] = DateTime.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture),
            ["page_size"] = PageSize,
        };

        // The handshake last, through a temporary file: a reader never sees one before its pages
        var temp = At("." + StaticLayout.HandshakeFile + ".part");
        await File.WriteAllBytesAsync(temp, Encoding.UTF8.GetBytes(hello.ToJsonString(Plain)), cancellationToken).ConfigureAwait(false);
        File.Move(temp, At(StaticLayout.Handshake()), overwrite: true);
        _documents++;
        return new StaticSummary(_documents, _files, _indexes.Count, platforms);
    }

    private static List<List<T>> Pages<T>(List<T> items, int size)
    {
        var output = new List<List<T>>();
        for (var i = 0; i < items.Count; i += size)
        {
            output.Add(items.GetRange(i, Math.Min(size, items.Count - i)));
        }

        return output.Count == 0 ? [[]] : output;
    }

    // The image, when § 21.1 allows it: external, or a path below the root.
    private static bool ImageOk(JsonNode? value) =>
        value is JsonObject o
        && (o["external"] is JsonValue e && e.TryGetValue<bool>(out var external) && external
            || o["url"] is JsonValue u && u.TryGetValue<string>(out var url) && StaticLayout.RelativeOk(url));

    // A title's images kept as § 21.1 allows: external, or below the root.
    private static JsonObject TitleImages(Title title)
    {
        var output = title.ToJson();
        foreach (var key in new[] { "icon", "banner" })
        {
            if (output.ContainsKey(key) && !ImageOk(output[key]))
            {
                output.Remove(key);
            }
        }

        if (output["screenshots"] is JsonArray shots)
        {
            var kept = shots.Where(ImageOk).Select(s => s!.DeepClone()).ToList();
            output.Remove("screenshots");
            if (kept.Count > 0)
            {
                output["screenshots"] = new JsonArray([.. kept]);
            }
        }

        return output;
    }

    // The document without its schema (a page holds documents bare).
    private static JsonObject Bare(JsonObject doc)
    {
        var copy = (JsonObject)doc.DeepClone();
        copy.Remove("schema");
        return copy;
    }

    // schema first, then the document's own keys.
    private static JsonObject Schema1(JsonObject doc)
    {
        var output = new JsonObject { ["schema"] = 1 };
        foreach (var (key, value) in Bare(doc))
        {
            output[key] = value?.DeepClone();
        }

        return output;
    }

    private static JsonObject PageOf(string items, List<JsonObject> chunk, int total, string? next, bool withTotal)
    {
        var page = new JsonObject { ["schema"] = 1, [items] = new JsonArray([.. chunk.Select(c => (JsonNode)c.DeepClone())]) };
        if (withTotal)
        {
            page["total"] = total;
        }

        page["next"] = next;
        return page;
    }

    private string At(string rel) => Path.Combine(_out, rel.Replace('/', Path.DirectorySeparatorChar));

    private async Task PutAsync(string rel, JsonObject doc, CancellationToken cancellationToken)
    {
        var target = At(rel);
        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        await File.WriteAllBytesAsync(target, Encoding.UTF8.GetBytes(doc.ToJsonString(Plain)), cancellationToken).ConfigureAwait(false);
        _documents++;
    }

    private async Task<string> BlobAsync(string file, string sha256, long size, StaticInput input, CancellationToken cancellationToken)
    {
        var rel = StaticLayout.Blob(sha256);
        if (_written.Add(rel))
        {
            var target = At(rel);
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            await input.Copy(file, sha256, size, target, cancellationToken).ConfigureAwait(false);
            _files++;
        }

        return rel;
    }

    // doc's file and chunk index at their paths (SPEC.md § 22.1, § 21.1): the index is written once, by its file's
    // SHA-256; chunks is left out when the index is not at hand or is not what chunks says.
    private async Task<JsonObject> FileAsync(JsonObject doc, StaticInput input, CancellationToken cancellationToken)
    {
        var sha = doc["sha256"]!.GetValue<string>();
        var output = (JsonObject)doc.DeepClone();
        output["file"] = await BlobAsync(doc["file"]!.GetValue<string>(), sha, doc["size"]!.GetValue<long>(), input, cancellationToken).ConfigureAwait(false);
        if (doc["chunks"] is not JsonObject reference)
        {
            return output;
        }

        if (!_indexes.Contains(sha))
        {
            var raw = input.ChunkIndex is null ? null : await input.ChunkIndex(sha, cancellationToken).ConfigureAwait(false);
            if (raw is null || raw.Length != reference["size"]?.GetValue<long>() || Digests.Sha256Hex(raw) != reference["sha256"]?.GetValue<string>())
            {
                output.Remove("chunks");
                return output;
            }

            var target = At(StaticLayout.Chunks(sha));
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            await File.WriteAllBytesAsync(target, raw, cancellationToken).ConfigureAwait(false);
            _indexes.Add(sha);
        }

        var chunks = (JsonObject)reference.DeepClone();
        chunks["url"] = StaticLayout.Chunks(sha);
        output["chunks"] = chunks;
        return output;
    }

    private async Task WritePlatformAsync(string p, StaticInput input, CancellationToken cancellationToken)
    {
        var apps = input.Apps
            .Where(a => a.Platform == p)
            .OrderBy(a => HomebrewRules.CaselessKey(a.Name ?? string.Empty), StringComparer.Ordinal)
            .ThenBy(a => a.Id, StringComparer.Ordinal)
            .ToList();
        var docs = new List<JsonObject>();
        foreach (var a in apps)
        {
            docs.Add(await FileAsync(Bare(a.ToJson()), input, cancellationToken).ConfigureAwait(false));
        }

        var appPages = Pages(docs, PageSize);
        for (var i = 0; i < appPages.Count; i++)
        {
            await PutAsync(
                StaticLayout.Apps(p, i + 1),
                PageOf("items", appPages[i], docs.Count, i + 1 < appPages.Count ? Text.Format($"{i + 2}") : null, withTotal: true),
                cancellationToken).ConfigureAwait(false);
        }

        var titles = input.Titles
            .Where(t => t.Platform == p)
            .OrderBy(t => HomebrewRules.CaselessKey(t.Name), StringComparer.Ordinal)
            .ThenBy(t => t.TitleId, StringComparer.Ordinal)
            .ToList();
        var kept = titles.Select(TitleImages).ToList();
        for (var i = 0; i < titles.Count; i++)
        {
            await PutAsync(StaticLayout.Title(p, titles[i].TitleId), Schema1(kept[i]), cancellationToken).ConfigureAwait(false);
        }

        var titlePages = Pages(kept.Select(Bare).ToList(), PageSize);
        for (var i = 0; i < titlePages.Count; i++)
        {
            var page = PageOf("titles", titlePages[i], 0, null, withTotal: false);
            page["unknown"] = new JsonArray();
            page["next"] = i + 1 < titlePages.Count ? Text.Format($"{i + 2}") : null;
            await PutAsync(StaticLayout.Titles(p, i + 1), page, cancellationToken).ConfigureAwait(false);
        }

        var entries = input.Homebrew
            .Where(e => e.Platform == p)
            .OrderBy(e => HomebrewRules.CaselessKey(e.Name), StringComparer.Ordinal)
            .ThenBy(e => e.Id, StringComparer.Ordinal)
            .ToList();
        var listed = new List<JsonObject>();
        foreach (var e in entries)
        {
            var full = Bare(e.ToJson());
            full["package"] = await FileAsync((JsonObject)full["package"]!, input, cancellationToken).ConfigureAwait(false);
            if (full["packages"] is JsonArray more)
            {
                var files = new List<JsonNode>();
                foreach (var package in more)
                {
                    files.Add(await FileAsync((JsonObject)package!, input, cancellationToken).ConfigureAwait(false));
                }

                full["packages"] = new JsonArray([.. files]);
            }

            await PutAsync(StaticLayout.Homebrew(p, e.Id), Schema1(full), cancellationToken).ConfigureAwait(false);
            var shortEntry = (JsonObject)full.DeepClone();
            ((JsonObject)shortEntry["package"]!).Remove("manifest");
            if (shortEntry["packages"] is JsonArray all)
            {
                foreach (var package in all)
                {
                    ((JsonObject)package!).Remove("manifest");
                }
            }

            listed.Add(shortEntry);
        }

        var brewPages = Pages(listed, PageSize);
        for (var i = 0; i < brewPages.Count; i++)
        {
            await PutAsync(
                StaticLayout.HomebrewPage(p, i + 1),
                PageOf("items", brewPages[i], listed.Count, i + 1 < brewPages.Count ? Text.Format($"{i + 2}") : null, withTotal: true),
                cancellationToken).ConfigureAwait(false);
        }
    }

}

/// <summary>Writes a <see cref="LanternLibrary"/> as a static library (SPEC.md § 21).</summary>
public static partial class StaticExport
{
    private static readonly Regex FileId = FileIdPattern();

    /// <summary>
    /// A <see cref="LanternLibrary"/> as a static library's input: its files copied from where they are, checked by
    /// their SHA-256.
    /// </summary>
    public static async Task<StaticInput> LibraryInputAsync(
        LanternLibrary library,
        string uid,
        string name,
        Software? software = null,
        string language = "en",
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(library);
        IReadOnlyList<string> languages = [language];
        var apps = await library.AppsAsync(cancellationToken).ConfigureAwait(false);
        var titles = library.Offers("titles") ? await library.TitlesAsync(languages, cancellationToken).ConfigureAwait(false) : [];
        var homebrew = library.Offers("homebrew") ? await library.HomebrewAsync(languages, cancellationToken).ConfigureAwait(false) : [];
        var cheats = library.Offers("cheats") ? await library.CheatsAsync(cancellationToken).ConfigureAwait(false) : [];
        var platforms = new HashSet<string>(StringComparer.Ordinal);
        platforms.UnionWith(apps.Select(a => a.Platform));
        platforms.UnionWith(titles.Select(t => t.Platform));
        platforms.UnionWith(homebrew.Select(h => h.Platform));
        platforms.UnionWith(cheats.Select(c => c.Platform));
        return new StaticInput
        {
            Uid = uid,
            Name = name,
            Software = software,
            Platforms = [.. platforms],
            Apps = apps,
            Titles = titles,
            Homebrew = homebrew,
            Cheats = cheats,
            Copy = async (file, sha256, size, dest, ct) =>
            {
                var id = FileId.Match(file) is { Success: true } m ? m.Groups[1].Value : null;
                LibraryFile? reference = null;
                if (id is not null)
                {
                    try
                    {
                        reference = await library.FileAsync(id, ct).ConfigureAwait(false);
                    }
                    catch (Exception error) when (error is not OperationCanceledException)
#pragma warning disable CA1031 // a file the library does not have is the same refusal
                    {
                        reference = null;
                    }
#pragma warning restore CA1031
                }

                if (reference is null || reference.Sha256 != sha256 || reference.Size != size)
                {
                    throw new DocumentException("file", file + ": no file of this library");
                }

                await WriteFileAsync(reference, dest, ct).ConfigureAwait(false);
            },
            CheatText = async (cheat, dest, ct) =>
                await WriteFileAsync(await library.CheatFileAsync(cheat.Id, ct).ConfigureAwait(false), dest, ct).ConfigureAwait(false),
            ChunkIndex = library.Offers("deltas") ? library.ChunksAsync : null,
        };
    }

    /// <summary>Writes <paramref name="library"/> as a static library into <paramref name="folder"/> (SPEC.md § 21).</summary>
    public static async Task<StaticSummary> ExportStaticAsync(
        LanternLibrary library,
        string folder,
        string uid,
        string name,
        Software? software = null,
        string language = "en",
        int pageSize = 100,
        CancellationToken cancellationToken = default)
    {
        var input = await LibraryInputAsync(library, uid, name, software, language, cancellationToken).ConfigureAwait(false);
        return await new StaticWriter(folder, pageSize, language).WriteAsync(input, cancellationToken).ConfigureAwait(false);
    }

    [GeneratedRegex("/files/([^/?#]+)$", RegexOptions.CultureInvariant)]
    private static partial Regex FileIdPattern();

    // A library's file copied to dest, its SHA-256 checked.
    private static async Task WriteFileAsync(LibraryFile reference, string dest, CancellationToken cancellationToken)
    {
        using var hash = new Sha256();
        await using (var source = reference.Open(0, reference.Size))
        await using (var target = new FileStream(dest, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true))
        {
            var buffer = new byte[81920];
            int read;
            while ((read = await source.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
            {
                hash.Write(buffer.AsSpan(0, read));
                await target.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
            }
        }

        if (hash.Hex() != reference.Sha256)
        {
            throw new DocumentException("file", dest + ": not the file's SHA-256");
        }
    }
}
