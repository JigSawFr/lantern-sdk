// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json.Nodes;
using Xunit;
using static Lantern.Tests.Shelf;

namespace Lantern.Tests;

/// <summary>Homebrew (SPEC.md § 8), cheats (§ 10) and requests (§ 11) through a fake server.</summary>
public sealed class ShelfTests
{
    private static FakeTransport Homebrews() => Serve(r => Path(r) switch
    {
        "/api/lantern/v1/homebrew" => Doc("homebrew-page"),
        "/api/lantern/v1/homebrew/updates" => Doc("homebrew-page", o => o["next"] = null),
        "/api/lantern/v1/homebrew/org.example.frostline" => Doc("homebrew"),
        _ => Say.Json(404, Say.Problem(404, "not_found")),
    });

    [Fact]
    public async Task AListOfHomebrewAsksForWhatItIsGiven()
    {
        var transport = Homebrews();
        var page = await Client(transport).HomebrewPageAsync(new HomebrewOptions { Q = "frost bite", Kind = "app", Genre = "tool", PageSize = 20, Cursor = "c_1" });
        Assert.NotEmpty(page.Items);
        Assert.Equal("q=frost%20bite&kind=app&genre=tool&page_size=20&cursor=c_1", Query(transport.Requests[^1]));
        foreach (var bad in new[] { new HomebrewOptions { Kind = "Tools" }, new HomebrewOptions { Genre = "a b" } })
        {
            await Assert.ThrowsAsync<DocumentException>(() => Client(transport).HomebrewPageAsync(bad));
        }
    }

    [Fact]
    public async Task EveryHomebrewComesPageByPageAndACursorThatLoopsIsRefused()
    {
        var pages = 0;
        var client = Client(Serve(_ => Doc("homebrew-page", o => o["next"] = ++pages < 3 ? "c_" + pages : null)));
        var all = new List<Homebrew>();
        await foreach (var entry in client.HomebrewAsync())
        {
            all.Add(entry);
        }

        Assert.Equal(3, pages);
        Assert.True(all.Count >= 3);

        var loop = Client(Serve(_ => Doc("homebrew-page", o => o["next"] = "same")));
        await Assert.ThrowsAsync<UnexpectedResponseException>(async () =>
        {
            await foreach (var unused in loop.HomebrewAsync())
            {
                _ = unused;
            }
        });
    }

    [Fact]
    public async Task OneEntryIsReadByItsId()
    {
        var transport = Homebrews();
        var entry = await Client(transport).HomebrewEntryAsync("org.example.frostline", "linux");
        Assert.Equal("org.example.frostline", entry.Id);
        Assert.Equal("platform=linux", Query(transport.Requests[^1]));
        await Assert.ThrowsAsync<DocumentException>(() => Client(transport).HomebrewEntryAsync("a,b"));
    }

    [Fact]
    public async Task UpdatesAreAskedForWhatIsInstalled()
    {
        var transport = Homebrews();
        var client = Client(transport);
        var page = await client.HomebrewUpdatesPageAsync([("org.example.frostline", 10300)]);
        Assert.NotEmpty(page.Items);
        var request = transport.Requests[^1];
        Assert.Equal("POST", request.Method);
        Assert.Equal("application/json", request.Headers["Content-Type"]);
        Assert.Equal(10300, Body(request)["installed"]![0]!["build"]!.GetValue<long>());
        var count = 0;
        await foreach (var unused in client.HomebrewUpdatesAsync([("org.example.frostline", 1)]))
        {
            count++;
        }

        Assert.NotEqual(0, count);
        await Assert.ThrowsAsync<DocumentException>(() => client.HomebrewUpdatesPageAsync([]));
        await Assert.ThrowsAsync<DocumentException>(() => client.HomebrewUpdatesPageAsync([("x.y", -1)]));
        var bare = new LanternClient(Say.Host, transport);
        await Assert.ThrowsAsync<DocumentException>(() => bare.HomebrewUpdatesPageAsync([("x.y", 1)]));
    }

    private static readonly byte[] Package = [.. Enumerable.Range(0, 500).Select(i => (byte)(i % 13))];

    private static Homebrew Frostline(Action<JsonObject>? change = null)
    {
        var o = JsonNode.Parse(Spec.ExampleText("homebrew"))!.AsObject();
        o.Remove("signature");
        o["package"]!["size"] = Package.Length;
        o["package"]!["sha256"] = Digests.Sha256Hex(Package);
        change?.Invoke(o);
        using var doc = System.Text.Json.JsonDocument.Parse(o.ToJsonString());
        return Homebrew.FromJson(doc.RootElement);
    }

    [Fact]
    public async Task APackageIsDownloadedOnlyOnceItsManifestChecks()
    {
        var transport = Serve(r => Bytes(Package));
        var entry = Frostline();
        var sink = new MemorySink();
        await Client(transport).DownloadPackageAsync(entry, entry.Package, sink);
        Assert.Equal(Package, sink.Bytes);
        Assert.Equal(Api + "/files/f_Hb2Kd9", transport.Requests[^1].Url);

        var wrong = Frostline(o => o["package"]!["manifest_sha256"] = new string('0', 64));
        var before = transport.Requests.Count;
        await Assert.ThrowsAsync<IntegrityException>(() => Client(transport).DownloadPackageAsync(wrong, wrong.Package, new MemorySink()));
        Assert.Equal(before, transport.Requests.Count);

        var elsewhere = Frostline(o => o["package"]!["file"] = "https://evil.example.net/f");
        await Assert.ThrowsAsync<UnexpectedResponseException>(() => Client(transport).DownloadPackageAsync(elsewhere, elsewhere.Package, new MemorySink()));

        var corrupt = Serve(_ => Bytes([.. Package.Reverse()]));
        await Assert.ThrowsAsync<IntegrityException>(() => Client(corrupt).DownloadPackageAsync(entry, entry.Package, new MemorySink()));
    }

    // Cheats.

    private static readonly byte[] CheatBytes = Encoding.UTF8.GetBytes("[Infinite Health]\n04000000 00000000 00000001\n");

    private static FakeTransport Cheats(List<string> log) => Serve(r =>
    {
        log.Add(r.Method + " " + Path(r) + (Query(r).Length > 0 ? "?" + Query(r) : string.Empty));
        return (r.Method, Path(r)) switch
        {
            ("GET", "/api/lantern/v1/cheats") => Doc("cheats"),
            ("POST", "/api/lantern/v1/cheats") => Doc("cheat", status: 201),
            ("PUT", _) or ("DELETE", _) => None(204),
            _ => Bytes(CheatBytes),
        };
    });

    [Fact]
    public async Task CheatsAreListedFetchedWrittenAndDeleted()
    {
        var log = new List<string>();
        var client = Client(Cheats(log));
        var sets = await client.CheatSetsAsync("0100ABCD00010000", "0123456789ABCDEF", "android");
        Assert.NotEmpty(sets.Cheats);
        Assert.Equal("GET /api/lantern/v1/cheats?platform=android&title_id=0100ABCD00010000&build_id=0123456789ABCDEF", log[^1]);

        var set = new CheatSet
        {
            Id = "c_01",
            Platform = "switch",
            TitleId = "0100ABCD00010000",
            Size = CheatBytes.Length,
            Sha256 = Digests.Sha256Hex(CheatBytes),
        };
        Assert.Equal(CheatBytes, await client.CheatTextAsync(set));
        await Assert.ThrowsAsync<IntegrityException>(() => client.CheatTextAsync(new CheatSet { Id = "c_01", Platform = "switch", TitleId = "0100ABCD00010000", Size = CheatBytes.Length, Sha256 = new string('0', 64) }));
        await Assert.ThrowsAsync<DocumentException>(() => client.CheatTextAsync(new CheatSet { Id = "c_01", Platform = "switch", TitleId = "t", Size = (1 << 20) + 1, Sha256 = set.Sha256 }));
        await Assert.ThrowsAsync<DocumentException>(() => client.CheatTextAsync(new CheatSet { Id = "c_01", Platform = "switch", TitleId = "t", Size = -1, Sha256 = set.Sha256 }));

        var write = new CheatWrite { Schema = 1, Platform = "switch", TitleId = "0100ABCD00010000", BuildId = "0123456789ABCDEF", Note = "Frost", Text = "[x]\n" };
        var added = await client.CheatAddAsync(write);
        Assert.NotEmpty(added.Id);
        Assert.Equal("[x]\n", Body(((FakeTransport)client.Transport).Requests.Last(r => r.Method == "POST"))["text"]!.GetValue<string>());
        await client.CheatReplaceAsync("c_01", write);
        await client.CheatDeleteAsync("c_01");
        Assert.Contains("PUT /api/lantern/v1/cheats/c_01", log);
        Assert.Contains("DELETE /api/lantern/v1/cheats/c_01", log);

        await Assert.ThrowsAsync<DocumentException>(() => client.CheatAddAsync(new CheatWrite { Schema = 1, Platform = "switch", TitleId = "t", Note = new string('n', 121), Text = "x" }));
        await Assert.ThrowsAsync<DocumentException>(() => client.CheatAddAsync(new CheatWrite { Schema = 1, Platform = "switch", TitleId = "t", Text = new string('x', (1 << 20) + 1) }));
        await Assert.ThrowsAsync<DocumentException>(() => client.CheatDeleteAsync("a,b"));
    }

    // Requests.

    [Fact]
    public async Task RequestsAreListedMadeAndWithdrawn()
    {
        var log = new List<string>();
        var transport = Serve(r =>
        {
            log.Add(r.Method + " " + Path(r));
            return (r.Method, Path(r)) switch
            {
                ("GET", _) => Doc("requests"),
                ("POST", _) => Doc("request", status: 201),
                _ => None(204),
            };
        });
        var client = Client(transport);
        Assert.NotEmpty((await client.RequestsAsync()).Requests);
        var made = await client.RequestTitleAsync("0100ABCD00010000", "switch");
        Assert.NotEmpty(made.Id);
        var body = Body(transport.Requests.Last(r => r.Method == "POST"));
        Assert.Equal("0100ABCD00010000", body["title_id"]!.GetValue<string>());
        Assert.Equal("switch", body["platform"]!.GetValue<string>());
        await client.RequestWithdrawAsync("r_01");
        Assert.Equal("DELETE /api/lantern/v1/requests/r_01", log[^1]);
        await Assert.ThrowsAsync<DocumentException>(() => client.RequestTitleAsync(string.Empty));

        // asking again for an open request answers 200 with the same one
        var again = Client(Serve(_ => Doc("request")));
        Assert.NotEmpty((await again.RequestTitleAsync("0100ABCD00010000")).Id);
    }

    [Fact]
    public async Task AnErrorAnswerIsAProblem()
    {
        var client = Client(Serve(_ => Say.Json(403, Say.Problem(403, "forbidden"))));
        var error = await Assert.ThrowsAsync<ProblemException>(() => client.CheatDeleteAsync("c_01"));
        Assert.Equal(ProblemKind.Forbidden, error.Kind);
    }
}
