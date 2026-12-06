// SPDX-License-Identifier: MIT

using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Lantern.Demo;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>
/// Static libraries (SPEC.md § 21): the layout of the vectors, a library written by <see cref="StaticExport"/> and read
/// back from a folder and over a web host, what a reader computes from its pages, and what it refuses.
/// </summary>
public sealed partial class StaticLibraryTests : IClassFixture<StaticLibraryTests.Written>
{
    private const string TitleId = "0100ABCD00010000";

    private static readonly string Sha = new('a', 64);

    private readonly Written _written;

    public StaticLibraryTests(Written written) => _written = written;

    [GeneratedRegex("[0-9a-f]{64}")]
    private static partial Regex Digest();

    private static string Rel(string root, string path) => Path.GetRelativePath(root, path).Replace('\\', '/');

    /// <summary>The demo's library, two large files that share most of their bytes, and its export in a folder.</summary>
    public sealed class Written : IDisposable
    {
        public Written()
        {
            Folder = Path.Combine(Path.GetTempPath(), "lantern-static-" + Guid.NewGuid().ToString("N"));
            Library = DemoLibrary.Create();
            var newer = ChunkTests.Stream("newer", 600000);
            Older = [.. newer[..200000], .. ChunkTests.Stream("an edit", 5000), .. newer[205000..]];
            Newer = newer;
            OlderApp = Add("0100EE9900050000", 1, Older);
            NewerApp = Add("0100EE9900050000", 2, Newer);
            Summary = StaticExport.ExportStaticAsync(Library, Folder, DemoLibrary.Uid, "Demo shelf", pageSize: 2).GetAwaiter().GetResult();
        }

        public string Folder { get; }

        public MemoryLibrary Library { get; }

        public byte[] Older { get; }

        public byte[] Newer { get; }

        public App OlderApp { get; }

        public App NewerApp { get; }

        public StaticSummary Summary { get; }

        public void Dispose() => Directory.Delete(Folder, recursive: true);

        private App Add(string id, long code, byte[] data)
        {
            var app = Library.AddAppBytes(
                new App
                {
                    Id = string.Empty,
                    Platform = "switch",
                    TitleId = id,
                    AppId = id,
                    Type = "base",
                    VersionCode = code,
                    Name = "Big Game",
                    Size = 0,
                    Format = "nsp",
                    Sha256 = string.Empty,
                    File = string.Empty,
                    Added = "2026-11-01T12:00:00Z",
                },
                data);
            return Library.AddChunkIndexAsync(app.Id, 65536).GetAwaiter().GetResult();
        }
    }

    /// <summary>A web host in memory: the files of a folder by path, ranges answered, requests kept.</summary>
    private sealed partial class Host
    {
        private readonly string _folder;
        private readonly string _prefix;

        public Host(string folder, string prefix = "/lib")
        {
            _folder = folder;
            _prefix = prefix;
            Transport = new FakeTransport(Answer);
        }

        public FakeTransport Transport { get; }

        public bool Ranges { get; set; } = true;

        public string? WrongRange { get; set; }

        public int Status { get; set; } = 200;

        public Dictionary<string, string> Extra { get; } = [];

        public HttpStaticSource Source => new(Transport, "http://127.0.0.1:8080" + _prefix);

        private TransportResponse Answer(TransportRequest request)
        {
            var path = new Uri(request.Url).AbsolutePath;
            var headers = new Headers().Set("Content-Type", "text/plain");
            foreach (var (name, value) in Extra)
            {
                headers.Set(name, value);
            }

            var file = path.StartsWith(_prefix + "/", StringComparison.Ordinal) ? Path.Combine(_folder, path[(_prefix.Length + 1)..]) : string.Empty;
            if (file.Length == 0 || !File.Exists(file))
            {
                return TransportResponse.Bytes(404, headers, default);
            }

            if (Status != 200)
            {
                return TransportResponse.Bytes(Status, headers, default);
            }

            var body = File.ReadAllBytes(file);
            if (request.Headers["Range"] is { } range && Ranges)
            {
                var m = RangeHeader().Match(range);
                var start = int.Parse(m.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
                var end = int.Parse(m.Groups[2].Value, System.Globalization.CultureInfo.InvariantCulture);
                headers.Set("Content-Range", WrongRange ?? FormattableString.Invariant($"bytes {start}-{end}/{body.Length}"));
                return TransportResponse.Bytes(206, headers, body.AsMemory(start, end - start + 1));
            }

            return TransportResponse.Bytes(200, headers, body);
        }

        [GeneratedRegex(@"^bytes=(\d+)-(\d+)$")]
        private static partial Regex RangeHeader();
    }

    private static string Folder()
    {
        var folder = Path.Combine(Path.GetTempPath(), "lantern-static-t-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        return folder;
    }

    private static void Put(string folder, string rel, object content)
    {
        var path = Path.Combine(folder, rel);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path, content is byte[] bytes ? bytes : Encoding.UTF8.GetBytes(JsonSerializer.Serialize(content)));
    }

    private static JsonElement Hello(int schema = 1, bool isStatic = true, string[]? platforms = null)
    {
        var o = new JsonObject
        {
            ["schema"] = schema,
            ["uid"] = "6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14",
            ["name"] = "Demo shelf, static",
            ["base"] = ".",
            ["versions"] = new JsonArray(1),
            ["platforms"] = new JsonArray([.. (platforms ?? ["switch"]).Select(p => (JsonNode)JsonValue.Create(p))]),
            ["account"] = new JsonObject { ["state"] = "anonymous", ["scopes"] = new JsonArray("library") },
            ["features"] = new JsonObject { ["library"] = 1 },
        };
        if (isStatic)
        {
            o["static"] = new JsonObject { ["generated"] = "2026-12-04T18:00:00Z", ["page_size"] = 2 };
        }

        return JsonDocument.Parse(o.ToJsonString()).RootElement;
    }

    private static JsonElement AppDoc(string id, string file, string? hash = null, long size = 3) => JsonDocument.Parse(
        new JsonObject
        {
            ["id"] = id,
            ["platform"] = "switch",
            ["title_id"] = TitleId,
            ["app_id"] = TitleId,
            ["type"] = "base",
            ["version_code"] = 0,
            ["size"] = size,
            ["format"] = "nsp",
            ["sha256"] = hash ?? Sha,
            ["file"] = file,
        }.ToJsonString()).RootElement;

    private static Dictionary<string, object?> Page(params object[] items) => new Dictionary<string, object?> { ["schema"] = 1, ["items"] = items, ["next"] = null };

    // ---- the layout

    [Fact]
    public void TheLayoutIsTheOneOfTheVectors()
    {
        var routes = Spec.Vectors("static-layout").GetProperty("routes").EnumerateArray().ToList();
        static string Hex(JsonElement route) => Digest().Match(route.GetProperty("file").GetString()!).Value;
        var by = new Dictionary<string, Func<JsonElement, string>>
        {
            ["The handshake"] = _ => StaticLayout.Handshake(),
            ["Apps of the Switch, page 1"] = _ => StaticLayout.Apps("switch", 1),
            ["Apps of the Switch, the page after cursor 2"] = _ => StaticLayout.Apps("switch", 2),
            ["A title"] = _ => StaticLayout.Title("switch", TitleId),
            ["Every title of Android, page 1"] = _ => StaticLayout.Titles("android", 1),
            ["Homebrew of Linux, page 1"] = _ => StaticLayout.HomebrewPage("linux", 1),
            ["A homebrew entry"] = _ => StaticLayout.Homebrew("switch", "org.example.frostline"),
            ["A title's cheat sets"] = _ => StaticLayout.Cheats("switch", TitleId),
            ["A cheat set's text"] = _ => StaticLayout.CheatText("cs_Jt3Vx0"),
            ["A file"] = r => StaticLayout.Blob(Hex(r)),
            ["A file's chunk index"] = r => StaticLayout.Chunks(Hex(r)),
        };
        foreach (var route in routes)
        {
            var name = route.GetProperty("name").GetString()!;
            Assert.True(by.TryGetValue(name, out var make), "a route without a test: " + name);
            Assert.Equal(route.GetProperty("file").GetString(), make!(route));
        }

        Assert.Equal(by.Keys.Order(StringComparer.Ordinal), routes.Select(r => r.GetProperty("name").GetString()!).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void TheLayoutSaysWhichPathsADocumentMayHold()
    {
        var paths = Spec.Vectors("static-layout").GetProperty("paths").EnumerateArray().ToList();
        Assert.NotEmpty(paths);
        foreach (var p in paths)
        {
            Assert.Equal(p.GetProperty("accepted").GetBoolean(), StaticLayout.RelativeOk(p.GetProperty("path").GetString()!));
        }

        Assert.False(StaticLayout.RelativeOk(string.Empty));
        Assert.False(StaticLayout.RelativeOk(new string('a', 4097)));
        Assert.True(StaticLayout.RelativeOk("v1/a:b"));
        Assert.True(StaticLayout.RelativeOk("1ab:c"));
        Assert.False(StaticLayout.RelativeOk("a/.."));
        Assert.True(StaticLayout.RelativeOk("a..b/c"));
    }

    [Fact]
    public void TheLayoutNeedsWhatARouteIsMadeOf()
    {
        Func<string>[] bad =
        [
            () => StaticLayout.Apps(string.Empty, 1),
            () => StaticLayout.Apps("a/b", 1),
            () => StaticLayout.Apps("..", 1),
            () => StaticLayout.Apps("a\\b", 1),
            () => StaticLayout.Apps("switch", 0),
            () => StaticLayout.Title("switch", string.Empty),
            () => StaticLayout.Title("switch", "."),
            () => StaticLayout.CheatText("a/b"),
            () => StaticLayout.Blob("3a7b"),
            () => StaticLayout.Blob(new string('A', 64)),
            () => StaticLayout.Chunks(new string('x', 64)),
        ];
        foreach (var make in bad)
        {
            Assert.Throws<DocumentException>(make);
        }
    }

    // ---- a library written by the generator

    [Fact]
    public async Task AWrittenLibraryIsReadPageByPage()
    {
        var library = await StaticLibrary.OpenAsync(new FolderSource(_written.Folder));
        Assert.Equal("Demo shelf", library.Handshake.Name);
        Assert.Contains("switch", library.Platforms);
        Assert.Contains("android", library.Platforms);
        Assert.NotEmpty(library.Generated);
        foreach (var family in StaticLayout.NotStatic)
        {
            Assert.Equal(0, library.Handshake.Features[family]);
        }

        Assert.Equal(1, library.Handshake.Features["deltas"]);
        Assert.Equal(1, library.Handshake.Features["cheats"]);

        var apps = await library.AppsAsync("switch");
        var served = (await _written.Library.AppsAsync()).Where(a => a.Platform == "switch").Select(a => a.Id).Order(StringComparer.Ordinal);
        Assert.Equal(served, apps.Select(a => a.Id).Order(StringComparer.Ordinal));
        Assert.True(apps.Count > 2);

        // The pages are chained as the files hold them
        var ids = new List<string>();
        for (var n = 1; ; n++)
        {
            var page = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(_written.Folder, "v1", "apps", "switch", "pages", n + ".json"))).RootElement;
            ids.AddRange(page.GetProperty("items").EnumerateArray().Select(i => i.GetProperty("id").GetString()!));
            if (page.GetProperty("next").ValueKind == JsonValueKind.Null)
            {
                Assert.True(n > 1);
                break;
            }
        }

        Assert.Equal(ids, apps.Select(a => a.Id));
        Assert.Single(await library.AppsAsync("android"));
        Assert.Empty(await library.AppsAsync("psp"));
        Assert.NotEmpty(await library.TitlesAsync("switch"));
        Assert.NotEmpty(await library.HomebrewAsync("switch"));
        Assert.All(apps, a => Assert.StartsWith("v1/blobs/sha256/", a.File, StringComparison.Ordinal));
    }

    [Fact]
    public async Task ATitleAHomebrewEntryAndCheatsAreGiven()
    {
        var library = await StaticLibrary.OpenAsync(new FolderSource(_written.Folder));
        var title = (await library.TitlesAsync("switch"))[0];
        Assert.Equal(title.Name, (await library.TitleAsync("switch", title.TitleId))?.Name);
        Assert.Null(await library.TitleAsync("switch", "0100FFFF00000000"));
        var entries = await library.HomebrewAsync("switch");
        Assert.All(entries, e => Assert.Null(e.Package.Manifest));
        var withManifest = 0;
        foreach (var entry in entries)
        {
            var full = await library.HomebrewEntryAsync("switch", entry.Id);
            Assert.Equal(entry.Id, full?.Id);
            withManifest += full!.Package.Manifest?.Count > 0 ? 1 : 0;
        }

        Assert.True(withManifest > 0);
        Assert.Null(await library.HomebrewEntryAsync("switch", "org.example.none"));
        var sets = await library.CheatsAsync("switch", "0100AB1200010000");
        Assert.NotEmpty(sets);
        foreach (var set in sets)
        {
            Assert.Equal(set.Sha256, Digests.Sha256Hex(await library.CheatTextAsync(set)));
        }

        Assert.Empty(await library.CheatsAsync("switch", "0100FFFF00000000"));
    }

    [Fact]
    public async Task AFileIsKeptOnlyOnceItIsRight()
    {
        var library = await StaticLibrary.OpenAsync(new FolderSource(_written.Folder));
        foreach (var app in await library.AppsAsync("switch"))
        {
            var sink = new MemorySink();
            await library.DownloadAppAsync(app, sink);
            Assert.True(sink.Committed);
            Assert.Equal(app.Sha256, Digests.Sha256Hex(sink.Bytes));
        }

        var one = (await library.AppsAsync("switch")).First(a => a.Size > 0);
        var wrong = new MemorySink();
        await Assert.ThrowsAsync<IntegrityException>(() => library.DownloadAsync(one.File, new Expected(Digests.Sha256Hex([1]), one.Size), wrong));
        Assert.Empty(wrong.Bytes);
        Assert.False(wrong.Committed);
        await Assert.ThrowsAsync<IntegrityException>(() => library.DownloadAsync(one.File, new Expected(one.Sha256, one.Size - 1), wrong));
        await Assert.ThrowsAsync<IntegrityException>(() => library.DownloadAsync(one.File, new Expected(one.Sha256, one.Size + 1), wrong));
        var gone = await Assert.ThrowsAsync<UnexpectedResponseException>(
            () => library.DownloadAsync("v1/blobs/sha256/" + Digests.Sha256Hex([9]), new Expected(Sha, 1), wrong));
        Assert.Equal(404, gone.Status);
        await Assert.ThrowsAsync<DocumentException>(() => library.DownloadAsync("../x", new Expected(Sha, 1), wrong));
    }

    [Fact]
    public async Task WhatIsMissingIsWhatAServerWouldSay()
    {
        var library = await StaticLibrary.OpenAsync(new FolderSource(_written.Folder));
        var all = (await _written.Library.AppsAsync()).ToList();
        (string, long)[] installed = [("0100AB1200010000", 0)];
        var missing = await library.MissingAsync("switch", installed, ["update"]);
        Assert.NotEmpty(missing);
        var expected = Missing.Apps(all, "switch", [new InstalledApp { AppId = "0100AB1200010000", VersionCode = 0 }], ["update"]);
        Assert.Equal(expected.Select(a => a.Id), missing.Select(a => a.Id));
        Assert.Equal([131072], missing.Select(a => a.VersionCode));
        Assert.All(await library.MissingAsync("switch", [], ["base"]), a => Assert.Equal("base", a.Type));
        Assert.Empty(await library.MissingAsync("switch", [], ["base"], formats: []));
    }

    [Fact]
    public async Task TheHomebrewThatHasAnUpdateIsFound()
    {
        var library = await StaticLibrary.OpenAsync(new FolderSource(_written.Folder));
        var entry = (await library.HomebrewAsync("switch"))[0];
        Assert.Single(await library.HomebrewUpdatesAsync("switch", [(entry.Id, entry.Build - 1)]), e => e.Id == entry.Id);
        Assert.DoesNotContain(await library.HomebrewUpdatesAsync("switch", [(entry.Id, entry.Build)]), e => e.Id == entry.Id);
        Assert.Empty(await library.HomebrewUpdatesAsync("switch", []));
    }

    [Fact]
    public async Task AnUpdateIsPutTogetherFromTheOlderFile()
    {
        var library = await StaticLibrary.OpenAsync(new FolderSource(_written.Folder));
        var apps = await library.AppsAsync("switch");
        var newer = apps.First(a => a.Sha256 == _written.NewerApp.Sha256);
        var sink = new MemorySink();
        var report = await library.DownloadAppWithSeedsAsync(newer, sink, [_written.Older]);
        Assert.NotNull(report);
        Assert.True(report.Reused > 200000);
        Assert.True(report.Read < report.Size / 2);
        Assert.Equal(report.Size, report.Reused + report.Read);
        Assert.True(sink.Committed);
        Assert.Equal(newer.Sha256, Digests.Sha256Hex(sink.Bytes));

        // Without a seed that shares anything, the whole file is read.
        var other = new MemorySink();
        Assert.Null(await library.DownloadAppWithSeedsAsync(newer, other, [new byte[70000]]));
        Assert.Equal(newer.Sha256, Digests.Sha256Hex(other.Bytes));
    }

    [Fact]
    public async Task ALibraryIsReadOverAWebHostWhateverTheContentType()
    {
        var host = new Host(_written.Folder);
        var web = await StaticLibrary.OpenAsync(host.Source);
        Assert.Equal("http://127.0.0.1:8080/lib/", ((HttpStaticSource)web.Source).Root.ToString());
        var folder = await StaticLibrary.OpenAsync(new FolderSource(_written.Folder));
        Assert.Equal((await folder.AppsAsync("switch")).Select(a => a.Id), (await web.AppsAsync("switch")).Select(a => a.Id));
        foreach (var request in host.Transport.Requests)
        {
            Assert.Equal("GET", request.Method);
            Assert.Equal("identity", request.Headers["Accept-Encoding"]);
            Assert.Null(request.Headers["Authorization"]);
        }

        var newer = (await web.AppsAsync("switch")).First(a => a.Sha256 == _written.NewerApp.Sha256);
        var seed = new MemorySink();
        await web.DownloadAppAsync((await web.AppsAsync("switch")).First(a => a.Sha256 == _written.OlderApp.Sha256), seed);
        host.Transport.Requests.Clear();
        var sink = new MemorySink();
        var report = await web.DownloadAppWithSeedsAsync(newer, sink, [seed.Bytes]);
        Assert.NotNull(report);
        Assert.Equal(newer.Sha256, Digests.Sha256Hex(sink.Bytes));
        Assert.Equal(report.Ranges, host.Transport.Requests.Count(r => r.Headers["Range"] is not null));

        // A range that is not the one asked for gives the whole file.
        host.WrongRange = "bytes 0-0/1";
        var again = new MemorySink();
        Assert.Null(await web.DownloadAppWithSeedsAsync(newer, again, [seed.Bytes]));
        Assert.Equal(newer.Sha256, Digests.Sha256Hex(again.Bytes));

        // A host that does not give ranges gives the whole file.
        host.WrongRange = null;
        host.Ranges = false;
        var whole = new MemorySink();
        Assert.Null(await web.DownloadAppWithSeedsAsync(newer, whole, [seed.Bytes]));
        Assert.Equal(newer.Sha256, Digests.Sha256Hex(whole.Bytes));
    }

    [Fact]
    public async Task AWebHostThatRedirectsOrCodesItsFilesIsRefused()
    {
        var host = new Host(_written.Folder);
        var source = host.Source;
        host.Status = 302;
        var redirected = await Assert.ThrowsAsync<UnexpectedResponseException>(() => source.ReadAsync("lantern.json", 1000));
        Assert.Equal(302, redirected.Status);
        host.Status = 200;
        host.Extra["Content-Encoding"] = "gzip";
        await Assert.ThrowsAsync<UnexpectedResponseException>(() => source.ReadAsync("lantern.json", 1 << 20));
        host.Extra.Clear();
        Assert.Null(await source.ReadAsync("nothing.json", 100));
        await Assert.ThrowsAsync<DocumentException>(() => source.ReadAsync("../x", 100));
        Assert.Throws<InsecureTransportException>(() => new HttpStaticSource(host.Transport, "http://shelf.example.org/lib"));
        Assert.Throws<DocumentException>(() => new HttpStaticSource(host.Transport, "http://127.0.0.1/lib?x=1"));
    }

    // ---- what a reader refuses

    [Fact]
    public async Task ANewerSchemaIsAbsentAndAnOlderOneIsRead()
    {
        var newer = Folder();
        try
        {
            Put(newer, "lantern.json", Hello(schema: 2));
            await Assert.ThrowsAsync<NewerSchemaException>(() => StaticLibrary.OpenAsync(new FolderSource(newer)));
            var host = new Host(newer);
            Assert.Null(await StaticLibrary.FindLibraryAsync("http://127.0.0.1:8080/lib/", host.Transport));
        }
        finally
        {
            Directory.Delete(newer, recursive: true);
        }
    }

    [Fact]
    public async Task OnlyAHandshakeWithStaticOpensALibrary()
    {
        var dir = Folder();
        try
        {
            await Assert.ThrowsAsync<UnexpectedResponseException>(() => StaticLibrary.OpenAsync(new FolderSource(dir)));
            Put(dir, "lantern.json", Hello(isStatic: false));
            await Assert.ThrowsAsync<DocumentException>(() => StaticLibrary.OpenAsync(new FolderSource(dir)));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public async Task AnAddressIsAServerOrAStaticLibrary()
    {
        var dir = Folder();
        try
        {
            // A static library at the address; the origin has no server.
            Put(dir, "lib/lantern.json", Hello());
            var transport = new Host(dir, "").Transport;
            var found = await StaticLibrary.FindLibraryAsync("http://127.0.0.1:8080/lib/", transport);
            Assert.Equal("http://127.0.0.1:8080/lib/", Assert.IsType<LocatedStatic>(found).Root);

            // A server at the origin wins; its well-known handshake has no static.
            Put(dir, ".well-known/lantern", Hello(isStatic: false));
            var server = Assert.IsType<LocatedServer>(await StaticLibrary.FindLibraryAsync("http://127.0.0.1:8080/lib/", transport));
            Assert.Equal("http://127.0.0.1:8080", server.Root);

            // A static library's handshake at /.well-known/lantern never makes the origin a library.
            Put(dir, ".well-known/lantern", Hello());
            Assert.IsType<LocatedStatic>(await StaticLibrary.FindLibraryAsync("http://127.0.0.1:8080/lib/", transport));
            Assert.Null(await StaticLibrary.FindLibraryAsync("http://127.0.0.1:8080/nowhere/", transport));
            await Assert.ThrowsAsync<DocumentException>(() => StaticLibrary.FindLibraryAsync("ftp://shelf.example.org/", transport));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public async Task APageThatBreaksTheChainOrNamesAFileOutsideTheRootIsRefused()
    {
        var dir = Folder();
        try
        {
            Put(dir, "lantern.json", Hello());
            var library = await StaticLibrary.OpenAsync(new FolderSource(dir));
            Assert.Empty(await library.AppsAsync("switch")); // a family it does not have

            Put(dir, "v1/apps/switch/pages/1.json", new Dictionary<string, object?> { ["schema"] = 1, ["items"] = Array.Empty<object>(), ["next"] = "2" });
            var hole = await Assert.ThrowsAsync<DocumentException>(() => library.AppsAsync("switch"));
            Assert.Contains("page 1 points at page 2", hole.Message, StringComparison.Ordinal);

            Put(dir, "v1/apps/switch/pages/1.json", new Dictionary<string, object?> { ["schema"] = 1, ["items"] = Array.Empty<object>(), ["next"] = "7" });
            await Assert.ThrowsAsync<DocumentException>(() => library.AppsAsync("switch"));

            foreach (var file in new[] { "../x", "/etc/passwd", "https://example.org/f", "v1\\f", "a?b" })
            {
                Put(dir, "v1/apps/switch/pages/1.json", Page(AppDoc("a_1", file)));
                await Assert.ThrowsAsync<DocumentException>(() => library.AppsAsync("switch"));
            }

            Put(dir, "v1/apps/switch/pages/1.json", Page(AppDoc("a_1", "v1/blobs/sha256/" + Sha)));
            Assert.Single(await library.AppsAsync("switch"));
            await Assert.ThrowsAsync<DocumentException>(() => library.AppsAsync("not a platform"));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    // ---- a folder

    [Fact]
    public async Task AFolderIsReadAtARangeAndWhatLeavesTheRootIsRefused()
    {
        var dir = Folder();
        var outside = Folder();
        try
        {
            Put(dir, "v1/blobs/f", Enumerable.Range(0, 100).Select(i => (byte)i).ToArray());
            var source = new FolderSource(dir);
            Assert.Equal([10, 11, 12, 13, 14], await source.RangeAsync("v1/blobs/f", 10, 14));
            Assert.Null(await source.RangeAsync("v1/blobs/none", 0, 1));
            await Assert.ThrowsAsync<DocumentException>(() => source.RangeAsync("v1/blobs/f", 98, 101));
            await Assert.ThrowsAsync<DocumentException>(() => source.RangeAsync("v1/blobs/f", 5, 4));
            Assert.Null(await source.ReadAsync("nothing.json", 100));
            foreach (var bad in new[] { "../x", "/etc/passwd", "a/../../x", "a\\b", "a?b" })
            {
                await Assert.ThrowsAsync<DocumentException>(() => source.ReadAsync(bad, 100));
            }

            await Assert.ThrowsAsync<DocumentException>(() => source.ReadAsync("v1/blobs/f", 10));
            Assert.Throws<TransportException>(() => new FolderSource(Path.Combine(dir, "absent")));

            if (!OperatingSystem.IsWindows())
            {
                Put(outside, "secret.json", new Dictionary<string, object?> { ["schema"] = 1 });
                Put(dir, "ok.json", new Dictionary<string, object?> { ["schema"] = 1 });
                File.CreateSymbolicLink(Path.Combine(dir, "out.json"), Path.Combine(outside, "secret.json"));
                File.CreateSymbolicLink(Path.Combine(dir, "in.json"), Path.Combine(dir, "ok.json"));
                Directory.CreateSymbolicLink(Path.Combine(dir, "outdir"), outside);
                await Assert.ThrowsAsync<DocumentException>(() => source.ReadAsync("out.json", 100));
                await Assert.ThrowsAsync<DocumentException>(() => source.ReadAsync("outdir/secret.json", 100));
                Assert.NotNull(await source.ReadAsync("in.json", 100));
            }
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
            Directory.Delete(outside, recursive: true);
        }
    }

    // ---- the generator

    [Fact]
    public async Task AnExportReplacesTheEarlierOneAndNothingElse()
    {
        var dir = Folder();
        try
        {
            Put(dir, "notes.txt", Encoding.UTF8.GetBytes("mine"));
            Put(dir, "v1/stale.json", new Dictionary<string, object?> { ["schema"] = 1 });
            var library = DemoLibrary.Create();
            var first = await StaticExport.ExportStaticAsync(library, dir, DemoLibrary.Uid, "Demo shelf", pageSize: 3);
            Assert.True(first.Documents > 5);
            Assert.True(first.Files > 5);
            Assert.True(first.Indexes > 0);
            Assert.Equal(["android", "switch"], first.Platforms.Intersect(["android", "switch"]).Order(StringComparer.Ordinal));
            Assert.True(File.Exists(Path.Combine(dir, "notes.txt")));
            Assert.False(File.Exists(Path.Combine(dir, "v1", "stale.json")));
            Assert.False(File.Exists(Path.Combine(dir, ".lantern.json.part")));

            // The same library gives the same pages.
            var before = Snapshot(dir);
            var second = await StaticExport.ExportStaticAsync(library, dir, DemoLibrary.Uid, "Demo shelf", pageSize: 3);
            Assert.Equal(first.Documents, second.Documents);
            Assert.Equal(before, Snapshot(dir));
            Assert.Throws<ArgumentOutOfRangeException>(() => new StaticWriter(dir, 0));
            Assert.Throws<ArgumentOutOfRangeException>(() => new StaticWriter(dir, 1001));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    private static Dictionary<string, string> Snapshot(string dir) => Directory
        .EnumerateFiles(dir, "*", SearchOption.AllDirectories)
        .Where(f => !f.EndsWith("lantern.json", StringComparison.Ordinal))
        .ToDictionary(f => Rel(dir, f), f => Digests.Sha256Hex(File.ReadAllBytes(f)), StringComparer.Ordinal);

    [Fact]
    public async Task ATitleKeepsOnlyTheImagesASaticLibraryMayHold()
    {
        var library = new MemoryLibrary("/api/lantern");
        library.AddTitle(new Title
        {
            Platform = "switch",
            TitleId = TitleId,
            Name = "Frost Garden",
            Icon = new Image { Url = "media/icon.png" },
            Banner = new Image { Url = "/media/banner.png" },
            Screenshots = [new Image { Url = "https://img.example.org/a.png", External = true }, new Image { Url = "../a.png" }, new Image { Url = "media/b.png" }],
        });
        var dir = Folder();
        try
        {
            await StaticExport.ExportStaticAsync(library, dir, DemoLibrary.Uid, "One title");
            var title = await (await StaticLibrary.OpenAsync(new FolderSource(dir))).TitleAsync("switch", TitleId);
            Assert.Equal("media/icon.png", title!.Icon!.Url);
            Assert.Null(title.Banner);
            Assert.Equal(["https://img.example.org/a.png", "media/b.png"], title.Screenshots!.Select(s => s.Url));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public async Task AFileTheLibraryDoesNotHaveIsRefusedByTheExport()
    {
        var library = DemoLibrary.Create();
        var input = await StaticExport.LibraryInputAsync(library, DemoLibrary.Uid, "Demo shelf");
        var dir = Folder();
        try
        {
            var path = Path.Combine(dir, "f");
            await Assert.ThrowsAsync<DocumentException>(() => input.Copy("v1/files/f_unknown", Sha, 3, path, CancellationToken.None));
            await Assert.ThrowsAsync<DocumentException>(() => input.Copy("elsewhere", Sha, 3, path, CancellationToken.None));
            var app = input.Apps.First(a => a.Size > 0);
            await Assert.ThrowsAsync<DocumentException>(() => input.Copy(app.File, app.Sha256, app.Size + 1, path, CancellationToken.None));
            await input.Copy(app.File, app.Sha256, app.Size, path, CancellationToken.None);
            Assert.Equal(app.Sha256, Digests.Sha256Hex(File.ReadAllBytes(path)));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    // ---- what other languages write and read

    [Fact]
    public async Task WhatThisGeneratorWritesIsReadByThePythonReader()
    {
        HostileServer.RequirePython();
        var root = HostileServer.Root;
        const string Script = """
            import json, sys, tempfile
            from pathlib import Path
            from lantern.static import StaticLibrary
            with StaticLibrary(sys.argv[1]) as shelf:
                apps = list(shelf.iter_apps("switch"))
                done = 0
                for app in apps:
                    with tempfile.TemporaryDirectory() as out:
                        shelf.download(app, Path(out) / "f")
                        done += 1
                titles = list(shelf.iter_titles("switch"))
                brew = list(shelf.iter_homebrew("switch"))
                cheats = shelf.cheats("switch", "0100AB1200010000")
                print(json.dumps({"name": shelf.handshake().name, "apps": len(apps), "downloaded": done,
                                  "titles": len(titles), "homebrew": len(brew), "cheats": len(cheats)}))
            """;
        var start = new ProcessStartInfo(HostileServer.Python!) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        start.ArgumentList.Add("-c");
        start.ArgumentList.Add(Script);
        start.ArgumentList.Add(_written.Folder);
        start.Environment["PYTHONPATH"] = Path.Combine(root, "python", "src");
        using var run = Process.Start(start)!;
        var output = await run.StandardOutput.ReadToEndAsync();
        var error = await run.StandardError.ReadToEndAsync();
        await run.WaitForExitAsync();
        Assert.True(run.ExitCode == 0, error);
        var result = JsonDocument.Parse(output).RootElement;
        var apps = (await _written.Library.AppsAsync()).Count(a => a.Platform == "switch");
        Assert.Equal("Demo shelf", result.GetProperty("name").GetString());
        Assert.Equal(apps, result.GetProperty("apps").GetInt32());
        Assert.Equal(apps, result.GetProperty("downloaded").GetInt32());
        Assert.True(result.GetProperty("titles").GetInt32() > 0);
        Assert.True(result.GetProperty("homebrew").GetInt32() > 0);
        Assert.True(result.GetProperty("cheats").GetInt32() > 0);
    }

    [Fact]
    public async Task WhatThePythonGeneratorWritesIsRead()
    {
        HostileServer.RequirePython();
        var root = HostileServer.Root;
        var dir = Folder();
        try
        {
            var start = new ProcessStartInfo(HostileServer.Python!) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
            start.ArgumentList.Add(Path.Combine(root, "dart", "test", "support", "export_static.py"));
            start.ArgumentList.Add(dir);
            start.Environment["PYTHONPATH"] = Path.Combine(root, "python", "src") + Path.PathSeparator + Path.Combine(root, "python", "tests");
            using var run = Process.Start(start)!;
            var error = await run.StandardError.ReadToEndAsync();
            await run.WaitForExitAsync();
            Assert.True(run.ExitCode == 0, error);

            var library = await StaticLibrary.OpenAsync(new FolderSource(dir));
            Assert.Equal("Demo shelf", library.Handshake.Name);
            var apps = await library.AppsAsync("switch");
            Assert.True(apps.Count > 2);
            foreach (var app in apps)
            {
                var sink = new MemorySink();
                await library.DownloadAppAsync(app, sink);
                Assert.Equal(app.Sha256, Digests.Sha256Hex(sink.Bytes));
            }

            Assert.NotEmpty(await library.TitlesAsync("switch"));
            var entry = (await library.HomebrewAsync("switch"))[0];
            Assert.NotNull(await library.HomebrewEntryAsync("switch", entry.Id));
            foreach (var set in await library.CheatsAsync("switch", "0100AB1200010000"))
            {
                Assert.Equal(set.Sha256, Digests.Sha256Hex(await library.CheatTextAsync(set)));
            }

            // An update put together from the older file, as the generator indexed it
            var newer = apps.First(a => a.Chunks is not null && a.Size > 400000);
            var older = apps.First(a => a.Chunks is not null && a.Size == 400000);
            var seed = new MemorySink();
            await library.DownloadAppAsync(older, seed);
            var sink2 = new MemorySink();
            var report = await library.DownloadAppWithSeedsAsync(newer, sink2, [seed.Bytes]);
            Assert.NotNull(report);
            Assert.Equal(newer.Sha256, Digests.Sha256Hex(sink2.Bytes));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }
}
