// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xunit;

namespace Lantern.Tests;

/// <summary>Sync (SPEC.md § 20): the times of items, the merge vectors, the state a client keeps (absent, newer, with a field it does not know), and the syncer over a scripted server.</summary>
public sealed class SyncTests
{
    private const string Updated = "2026-10-30T09:00:00.000Z";

    private static SyncItem ItemOf(JsonElement raw)
    {
        var deleted = raw.TryGetProperty("deleted", out var d) && d.ValueKind == JsonValueKind.True;
        var value = !deleted && raw.TryGetProperty("value", out var v) ? JsonNode.Parse(v.GetRawText()) : null;
        return new SyncItem
        {
            Key = "switch/0100ABCD00010000",
            Value = value,
            Deleted = deleted ? true : null,
            Updated = raw.GetProperty("updated").GetString()!,
            Nulls = !deleted && value is null ? new HashSet<string> { "value" } : new HashSet<string>(),
        };
    }

    private static string CanonicalOf(SyncItem item) => Encoding.UTF8.GetString(Canonical.Serialize(item.Value));

    [Fact]
    public void TimesAreReadToTheMillisecondAndWrittenBack()
    {
        Assert.Equal(0, SyncRules.ParseTime("1970-01-01T00:00:00Z"));
        Assert.Equal(1, SyncRules.ParseTime("1970-01-01T00:00:00.001Z"));
        Assert.Equal(250, SyncRules.ParseTime("1970-01-01T00:00:00.25Z"));
        Assert.Equal(1793351523250, SyncRules.ParseTime("2026-10-30T09:12:03.250Z"));
        Assert.Equal("2026-10-30T09:12:03.250Z", SyncRules.FormatTime(1793351523250));
        Assert.Equal("1970-01-01T00:00:00.000Z", SyncRules.FormatTime(0));
        Assert.Equal("1969-12-31T23:59:59.999Z", SyncRules.FormatTime(-1));
        foreach (var ms in new long[] { 0, 1, 999, 86399999, 951782400000, 4102444800000 })
        {
            Assert.Equal(ms, SyncRules.ParseTime(SyncRules.FormatTime(ms)));
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("Z")]
    [InlineData("2026-10-30T09:12:03")]
    [InlineData("2026-10-30T09:12:03+00:00")]
    [InlineData("2026-10-30 09:12:03Z")]
    [InlineData("2026-13-01T00:00:00Z")]
    [InlineData("2026-02-29T00:00:00Z")]
    [InlineData("2026-04-31T00:00:00Z")]
    [InlineData("2026-10-30T24:00:00Z")]
    [InlineData("2026-10-30T09:60:00Z")]
    [InlineData("2026-10-30T09:12:60Z")]
    [InlineData("2026-10-30T09:12:03.Z")]
    [InlineData("2026-10-30T09:12:03.1234Z")]
    [InlineData("2026-10-30T09:12:03,5Z")]
    [InlineData("٢٠٢٦-10-30T09:12:03Z")]
    [InlineData("2026-10-30T09:12:+3Z")]
    [InlineData("1900-02-29T00:00:00Z")]
    public void ATimeIsRefusedWhenItIsNotAUtcTimeThatExists(string text) => Assert.Null(SyncRules.ParseTime(text));

    [Fact]
    public void LeapDaysExistInLeapYears()
    {
        Assert.NotNull(SyncRules.ParseTime("2024-02-29T00:00:00Z"));
        Assert.NotNull(SyncRules.ParseTime("2000-02-29T00:00:00Z"));
    }

    [Fact]
    public void TheMergeRuleFollowsTheVectorsOfTheSpecification()
    {
        var file = Spec.Vectors("sync-merge");
        var now = SyncRules.ParseTime(file.GetProperty("server_time").GetString()!)!.Value;
        var skew = file.GetProperty("skew").GetInt64();
        foreach (var c in file.GetProperty("cases").EnumerateArray())
        {
            var name = c.GetProperty("name").GetString();
            var have = c.GetProperty("have").ValueKind == JsonValueKind.Null ? null : ItemOf(c.GetProperty("have"));
            var sent = ItemOf(c.GetProperty("sent"));
            var (kept, replaced) = SyncRules.Merge(have, sent, now, skew);
            var want = ItemOf(c.GetProperty("kept"));
            Assert.True(replaced == c.GetProperty("replaced").GetBoolean(), name);
            Assert.True(kept.Updated == want.Updated, name);
            Assert.True(kept.IsDeleted() == want.IsDeleted(), name);
            Assert.True(CanonicalOf(kept) == CanonicalOf(want), name);
            if (c.TryGetProperty("canonical", out var canonicals) && canonicals.ValueKind == JsonValueKind.Object && !sent.IsDeleted())
            {
                Assert.True(CanonicalOf(sent) == canonicals.GetProperty("sent").GetString(), name);
            }
        }
    }

    [Fact]
    public void TheMergeConvergesWhateverTheOrderTheChangesArriveIn()
    {
        var a = SyncRules.Value("k", new JsonObject { ["note"] = "a" }, 1000);
        var b = SyncRules.Value("k", new JsonObject { ["note"] = "b" }, 1000);
        var gone = SyncRules.Deletion("k", 1000);
        var later = SyncRules.Value("k", new JsonObject { ["note"] = "c" }, 2000);

        static SyncItem Run(params SyncItem[] order)
        {
            SyncItem? have = null;
            foreach (var sent in order)
            {
                have = SyncRules.Merge(have, sent, 10000, 300).Item;
            }

            return have!;
        }

        var results = new[] { Run(a, b, gone, later), Run(later, gone, b, a), Run(gone, a, later, b), Run(b, later, a, gone) }
            .Select(i => $"{i.Updated}|{i.IsDeleted()}|{CanonicalOf(i)}")
            .ToHashSet();
        var only = Assert.Single(results);
        Assert.Contains("{\"note\":\"c\"}", only, StringComparison.Ordinal);
    }

    [Fact]
    public void AnItemWhoseTimeIsNoneIsRefused() =>
        Assert.Throws<DocumentException>(() => SyncRules.Replaces(null, new SyncItem { Key = "k", Updated = "soon" }));

    [Fact]
    public void ItemsAreWrittenAsAClientSendsThem()
    {
        Assert.Equal(
            "{\"key\":\"switch/0100\",\"value\":{\"a\":1},\"updated\":\"1970-01-01T00:00:00.000Z\"}",
            SyncRules.Value("switch/0100", new JsonObject { ["a"] = 1 }, 0).ToJson().ToJsonString());
        Assert.Equal(
            "{\"key\":\"k\",\"deleted\":true,\"updated\":\"1970-01-01T00:00:00.001Z\"}",
            SyncRules.Deletion("k", 1).ToJson().ToJsonString());
        Assert.True(SyncRules.Value("k", null, 0).ToJson().ContainsKey("value"));
        Assert.Equal("\"g_1-4\"", SyncRules.IfMatch("g_1", 4));
        Assert.Equal("switch/0100", SyncRules.WishKey("switch", "0100"));
    }

    [Fact]
    public void AStateStartsWithSyncOffAndKeepsTheConsentOfEachCollection()
    {
        var state = SyncState.Off("u", "lea");
        Assert.Empty(state.Consent);
        Assert.False(state.Allows("wishes"));
        state.Agree("wishes");
        state.Agree("wishes");
        Assert.Equal(["wishes"], state.Consent);
        Assert.False(state.Allows("installed")); // one does not cover another
        state.Generation = "g_1";
        state.Revs["wishes"] = 4;
        state.TurnOff();
        Assert.Empty(state.Consent);
        Assert.Null(state.Generation);
        Assert.Empty(state.Revs);
    }

    [Fact]
    public void AStateIsReadBackAsItWasWrittenWithTheFieldsItDidNotKnow()
    {
        var raw = Encoding.UTF8.GetBytes(
            "{\"schema\":1,\"server\":\"u_1\",\"profile\":\"lea\",\"consent\":[\"wishes\"],\"generation\":\"g_2\",\"revs\":{\"wishes\":7},\"x-future\":{\"a\":[1,2]}}");
        var state = SyncState.Read(raw)!;
        Assert.Equal("g_2", state.Generation);
        Assert.Equal(7, state.Revs["wishes"]);
        var again = JsonNode.Parse(state.ToBytes())!;
        Assert.Equal("{\"a\":[1,2]}", again["x-future"]!.ToJsonString());
        Assert.Equal(7, (int)again["revs"]!["wishes"]!);
    }

    [Theory]
    [InlineData("")]
    [InlineData("{")]
    [InlineData("[1]")]
    [InlineData("{\"schema\":1}")]
    [InlineData("{\"schema\":2,\"server\":\"u_1\",\"profile\":\"lea\",\"consent\":[\"wishes\"],\"revs\":{}}")]
    public void AStateIsAbsentWhenThereAreNoBytesANewerSchemaOrNoState(string text) =>
        Assert.Null(SyncState.Read(Encoding.UTF8.GetBytes(text)));

    [Fact]
    public void AStateTakesAGenerationOfNull()
    {
        var state = SyncState.Read(Encoding.UTF8.GetBytes("{\"schema\":1,\"server\":\"u_1\",\"profile\":\"lea\",\"consent\":[],\"generation\":null,\"revs\":{}}"));
        Assert.NotNull(state);
        Assert.Null(state.Generation);
    }

    // ---- the syncer, over a scripted server

    private sealed class Account
    {
        public string Generation { get; set; } = "g_1";

        public int PageSize { get; set; } = 100;

        public int GoneBefore { get; set; }

        public bool Loop { get; set; }

        public bool BadRevision { get; set; }

        public bool Conflict { get; set; }

        public bool Precondition { get; set; }

        public string? CollectionOverride { get; set; }

        public Dictionary<string, List<JsonObject>> Items { get; } = [];

        public TransportResponse Answer(TransportRequest request)
        {
            var url = new Uri(request.Url);
            var path = url.AbsolutePath;
            if (path == "/.well-known/lantern")
            {
                return Say.Json(200, Say.Handshake(o => o["features"] = new JsonObject { ["library"] = 1, ["sync"] = 1 }));
            }

            if (path == "/api/lantern/v1/sync")
            {
                return request.Method == "DELETE"
                    ? Shelf.None(204)
                    : Say.Json(200, new JsonObject
                    {
                        ["schema"] = 1,
                        ["generation"] = Generation,
                        ["collections"] = new JsonObject(Items.Select(e => KeyValuePair.Create(e.Key, (JsonNode?)new JsonObject { ["rev"] = e.Value.Count, ["items"] = e.Value.Count }))),
                    }.ToJsonString());
            }

            const string prefix = "/api/lantern/v1/sync/";
            if (!path.StartsWith(prefix, StringComparison.Ordinal))
            {
                return Say.Json(404, Say.Problem(404, "not_found"));
            }

            var name = path[prefix.Length..];
            if (!Items.TryGetValue(name, out var list))
            {
                list = [];
                Items[name] = list;
            }

            return request.Method switch
            {
                "DELETE" => Shelf.None(204),
                "PATCH" => Patch(request, name, list),
                _ => Read(url, name, list),
            };
        }

        private TransportResponse Patch(TransportRequest request, string name, List<JsonObject> list)
        {
            if (Conflict)
            {
                return Say.Json(409, Say.Problem(409, "conflict"));
            }

            if (Precondition && request.Headers["If-Match"] is not null)
            {
                return Say.Json(412, Say.Problem(412, "precondition_failed"));
            }

            var kept = new JsonArray();
            foreach (var item in Shelf.Body(request)["items"]!.AsArray())
            {
                var copy = (JsonObject)item!.DeepClone();
                copy["rev"] = list.Count + 1;
                list.Add(copy);
                kept.Add(copy.DeepClone());
            }

            return Say.Json(200, new JsonObject { ["schema"] = 1, ["collection"] = name, ["generation"] = Generation, ["rev"] = list.Count, ["items"] = kept }.ToJsonString());
        }

        private TransportResponse Read(Uri url, string name, List<JsonObject> list)
        {
            var query = System.Web.HttpUtility.ParseQueryString(url.Query);
            int? asked = int.TryParse(query["since"], out var s) ? s : null;
            if (asked is { } a && a < GoneBefore)
            {
                return BadRevision ? Say.Json(400, Say.Problem(400, "bad_request")) : Say.Json(410, Say.Problem(410, "gone"));
            }

            var wanted = list.Where(item => asked is null || (int)item["rev"]! > asked).ToList();
            var start = int.TryParse(query["cursor"], out var c) ? c : 0;
            var end = Math.Min(start + PageSize, wanted.Count);
            var next = Loop ? "0" : end < wanted.Count ? end.ToString(System.Globalization.CultureInfo.InvariantCulture) : null;
            var page = new JsonObject
            {
                ["schema"] = 1,
                ["collection"] = CollectionOverride ?? name,
                ["generation"] = Generation,
                ["rev"] = list.Count == 0 ? 0 : (int)list[^1]["rev"]!,
                ["items"] = new JsonArray([.. wanted.Skip(start).Take(end - start).Select(i => (JsonNode?)i.DeepClone())]),
                ["next"] = next,
            };
            return Say.Json(200, page.ToJsonString());
        }
    }

    private static JsonObject Entry(string key, JsonNode? value, string updated, int rev, bool deleted = false)
    {
        var o = new JsonObject { ["key"] = key };
        if (deleted)
        {
            o["deleted"] = true;
        }
        else
        {
            o["value"] = value;
        }

        o["updated"] = updated;
        o["rev"] = rev;
        return o;
    }

    private static (Account Account, FakeTransport Transport, LanternClient Client) Setup()
    {
        var account = new Account();
        var transport = new FakeTransport(account.Answer);
        return (account, transport, Shelf.Client(transport));
    }

    private static SyncState State(params string[] agreed)
    {
        var state = SyncState.Off("6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14", "lea");
        foreach (var name in agreed.Length == 0 ? ["wishes"] : agreed)
        {
            state.Agree(name);
        }

        return state;
    }

    private static List<string> SyncRequests(FakeTransport transport) =>
        [.. transport.Requests.Where(r => r.Url.Contains("/sync", StringComparison.Ordinal)).Select(r => $"{r.Method} {Shelf.Path(r)}")];

    [Fact]
    public async Task NothingIsSentBeforeTheUserAgreedToTheCollection()
    {
        var (_, transport, client) = Setup();
        var syncer = client.Syncer(SyncState.Off("u", "lea"));
        await Assert.ThrowsAsync<ConsentRequiredException>(() => syncer.InfoAsync());
        await Assert.ThrowsAsync<ConsentRequiredException>(() => syncer.PullAsync("wishes"));
        await Assert.ThrowsAsync<ConsentRequiredException>(() => client.Syncer(State("wishes")).PullAsync("installed"));
        await Assert.ThrowsAsync<ConsentRequiredException>(() => client.Syncer(State()).PushAsync("installed", []));
        Assert.Empty(SyncRequests(transport));
    }

    [Fact]
    public async Task AWholeCollectionIsReadPageByPageWithoutItsDeletions()
    {
        var (account, transport, client) = Setup();
        account.Items["wishes"] =
        [
            .. Enumerable.Range(0, 5).Select(i => Entry($"k{i}", new JsonObject { ["n"] = i }, $"2026-10-30T09:00:0{i}.000Z", i + 1)),
            Entry("gone", null, "2026-10-30T09:00:09.000Z", 6, deleted: true),
        ];
        account.PageSize = 2;
        var state = State();
        var pull = await client.Syncer(state).PullAsync("wishes");
        Assert.True(pull.Whole);
        Assert.Equal(["k0", "k1", "k2", "k3", "k4"], pull.Items.Select(i => i.Key));
        Assert.Equal(6, pull.Rev);
        Assert.Equal(account.Generation, state.Generation);
        Assert.Equal(6, state.Revs["wishes"]);
        Assert.Equal(3, SyncRequests(transport).Count);
    }

    [Fact]
    public async Task TheChangesSinceTheRevisionKeptAreReadDeletionsIncluded()
    {
        var (account, transport, client) = Setup();
        account.Items["wishes"] = [Entry("a", 1, Updated, 1), Entry("b", null, "2026-10-30T09:00:01.000Z", 2, deleted: true)];
        var syncer = client.Syncer(State());
        await syncer.PullAsync("wishes");
        var again = await syncer.PullAsync("wishes");
        Assert.False(again.Whole);
        Assert.Contains("since=2", Shelf.Query(transport.Requests[^1]), StringComparison.Ordinal);
        account.Items["wishes"].Add(Entry("c", null, "2026-10-30T09:00:02.000Z", 3, deleted: true));
        var changes = await syncer.PullAsync("wishes");
        var only = Assert.Single(changes.Items);
        Assert.Equal("c", only.Key);
        Assert.True(only.IsDeleted());
    }

    [Fact]
    public async Task ItIsReadWholeAgainWhenTheServerNoLongerHasTheDeletions()
    {
        var (account, _, client) = Setup();
        account.Items["wishes"] = [Entry("a", 1, Updated, 3), Entry("b", null, "2026-10-30T09:00:01.000Z", 4, deleted: true)];
        account.GoneBefore = 5;
        var state = State();
        state.Generation = account.Generation;
        state.Revs["wishes"] = 1;
        var pull = await client.Syncer(state).PullAsync("wishes");
        Assert.True(pull.Whole);
        Assert.Equal(["a"], pull.Items.Select(i => i.Key));
        Assert.Equal(4, state.Revs["wishes"]);
    }

    [Fact]
    public async Task ItIsReadWholeAgainForARevisionTheServerNeverGave()
    {
        var (account, _, client) = Setup();
        account.Items["wishes"] = [Entry("a", 1, Updated, 3)];
        account.GoneBefore = 99;
        account.BadRevision = true;
        var state = State();
        state.Generation = account.Generation;
        state.Revs["wishes"] = 50;
        var pull = await client.Syncer(state).PullAsync("wishes");
        Assert.True(pull.Whole);
        Assert.Equal(3, state.Revs["wishes"]);
    }

    [Fact]
    public async Task SyncIsTurnedOffWhenTheGenerationIsNoLongerTheOneKept()
    {
        var (account, _, client) = Setup();
        var state = State();
        state.Generation = "g_old";
        state.Revs["wishes"] = 3;
        var error = await Assert.ThrowsAsync<GenerationChangedException>(() => client.Syncer(state).PullAsync("wishes"));
        Assert.Equal("g_old", error.Kept);
        Assert.Equal(account.Generation, error.Now);
        Assert.Empty(state.Consent);
        Assert.Null(state.Generation);
        Assert.Empty(state.Revs);
    }

    [Fact]
    public async Task AServerThatLoopsItsCursorsOrAnswersAnotherCollectionIsRefused()
    {
        var (account, _, client) = Setup();
        account.Items["wishes"] = [.. Enumerable.Range(0, 4).Select(i => Entry($"k{i}", 1, Updated, i + 1))];
        account.PageSize = 1;
        account.Loop = true;
        await Assert.ThrowsAsync<DocumentException>(() => client.Syncer(State()).PullAsync("wishes"));
        account.Loop = false;
        account.CollectionOverride = "installed";
        await Assert.ThrowsAsync<DocumentException>(() => client.Syncer(State()).PullAsync("wishes"));
    }

    [Fact]
    public async Task ItemsAreWrittenAndGivenAsTheServerKeepsThem()
    {
        var (account, transport, client) = Setup();
        var syncer = client.Syncer(State());
        await Assert.ThrowsAsync<DocumentException>(() => syncer.PushAsync("wishes", [SyncRules.Value("a", 1, 0)])); // not read yet
        await syncer.PullAsync("wishes");
        var kept = await syncer.PushAsync(
            "wishes",
            [SyncRules.Value("switch/0100", new JsonObject { ["platform"] = "switch" }, 1793351523250), SyncRules.Deletion("switch/0200", 1793351523251)]);
        Assert.Equal(2, kept.Count);
        Assert.NotNull(kept[0].Rev);
        var patch = transport.Requests[^1];
        Assert.Equal("PATCH", patch.Method);
        Assert.Equal("application/json", patch.Headers["Content-Type"]);
        Assert.Null(patch.Headers["If-Match"]);
        var body = Shelf.Body(patch);
        Assert.Equal(account.Generation, (string)body["generation"]!);
        Assert.False(body["items"]![0]!.AsObject().ContainsKey("rev"));
    }

    [Fact]
    public async Task AWholeCollectionIsWrittenAllOrNothingWithIfMatch()
    {
        var (account, transport, client) = Setup();
        var syncer = client.Syncer(State());
        await syncer.PullAsync("wishes");
        await syncer.PushAsync("wishes", [SyncRules.Value("a", 1, 1000)], whole: true);
        Assert.Equal($"\"{account.Generation}-0\"", transport.Requests[^1].Headers["If-Match"]);
        account.Precondition = true;
        var error = await Assert.ThrowsAsync<ProblemException>(() => syncer.PushAsync("wishes", [SyncRules.Value("a", 2, 2000)], whole: true));
        Assert.Equal(ProblemKind.PreconditionFailed, error.Kind);
        await Assert.ThrowsAsync<DocumentException>(() =>
            syncer.PushAsync("wishes", [.. Enumerable.Range(0, SyncRules.WriteLimit + 1).Select(i => SyncRules.Value($"k{i}", i, 1000))], whole: true));
    }

    [Fact]
    public async Task ALongListIsSentAWriteAtATime()
    {
        var (_, transport, client) = Setup();
        var syncer = client.Syncer(State());
        await syncer.PullAsync("wishes");
        var kept = await syncer.PushAsync("wishes", [.. Enumerable.Range(0, SyncRules.WriteLimit + 5).Select(i => SyncRules.Value($"k{i}", i, 1000))]);
        Assert.Equal(SyncRules.WriteLimit + 5, kept.Count);
        Assert.Equal(2, transport.Requests.Count(r => r.Method == "PATCH"));
    }

    [Fact]
    public async Task AnItemThatIsNotOneIsRefused()
    {
        var (_, transport, client) = Setup();
        var syncer = client.Syncer(State());
        await syncer.PullAsync("wishes");
        SyncItem[] bad =
        [
            new() { Key = string.Empty, Value = JsonValue.Create(1), Updated = Updated },
            new() { Key = "k", Updated = Updated },
            new() { Key = "k", Value = JsonValue.Create(1), Deleted = true, Updated = Updated },
            new() { Key = "k", Value = JsonValue.Create(1), Updated = "yesterday" },
        ];
        foreach (var item in bad)
        {
            await Assert.ThrowsAsync<DocumentException>(() => syncer.PushAsync("wishes", [item]));
        }

        Assert.DoesNotContain(transport.Requests, r => r.Method == "PATCH");
    }

    [Fact]
    public async Task ARefusedWriteIsTheDataDeletedSinceWhenTheGenerationSaysSo()
    {
        var (account, _, client) = Setup();
        var state = State();
        var syncer = client.Syncer(state);
        await syncer.PullAsync("wishes");
        account.Conflict = true;
        account.Generation = "g_new";
        await Assert.ThrowsAsync<GenerationChangedException>(() => syncer.PushAsync("wishes", [SyncRules.Value("a", 1, 1000)]));
        Assert.Empty(state.Consent);
    }

    [Fact]
    public async Task TheRefusalIsKeptWhenTheGenerationIsTheSame()
    {
        var (account, _, client) = Setup();
        var state = State();
        var syncer = client.Syncer(state);
        await syncer.PullAsync("wishes");
        account.Conflict = true;
        var error = await Assert.ThrowsAsync<ProblemException>(() => syncer.PushAsync("wishes", [SyncRules.Value("a", 1, 1000)]));
        Assert.Equal(ProblemKind.Conflict, error.Kind);
        Assert.Equal(["wishes"], state.Consent);
    }

    [Fact]
    public async Task ACollectionOrTheAccountIsErasedWithoutConsentAndWhatWasReadIsForgotten()
    {
        var (_, transport, client) = Setup();
        var state = SyncState.Off("u", "lea");
        state.Generation = "g_1";
        state.Revs["wishes"] = 3;
        var syncer = client.Syncer(state);
        await syncer.DeleteAsync("wishes");
        Assert.Equal("DELETE", transport.Requests[^1].Method);
        Assert.Equal("/api/lantern/v1/sync/wishes", Shelf.Path(transport.Requests[^1]));
        Assert.Null(state.Generation);
        Assert.Empty(state.Revs);
        await syncer.DeleteAsync();
        Assert.Equal("/api/lantern/v1/sync", Shelf.Path(transport.Requests[^1]));
        await Assert.ThrowsAsync<DocumentException>(() => syncer.DeleteAsync("Not A Name"));
    }

    [Fact]
    public async Task TheInfoSaysWhatTheAccountKeeps()
    {
        var (account, _, client) = Setup();
        var state = State();
        var info = await client.Syncer(state).InfoAsync();
        Assert.Equal(account.Generation, info.Generation);
        Assert.Equal(account.Generation, state.Generation);
    }
}
