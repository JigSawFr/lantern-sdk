// SPDX-License-Identifier: MIT

using System.Text.Json.Nodes;
using Lantern.Demo;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>Sync (SPEC.md § 20), grants (§ 19.3) and chunk indexes (§ 22) on the server's side, in process.</summary>
public sealed class ServerSyncTests
{
    private const string Api = DemoLibrary.Base + "/v1";
    private const string Title = "0100AB1200010000";

    private static JsonObject Wish(string updated, string key = "switch/" + Title) => new()
    {
        ["key"] = key,
        ["updated"] = updated,
        ["value"] = new JsonObject { ["platform"] = "switch", ["title_id"] = Title, ["name"] = "A game" },
    };

    private static JsonObject Write(string generation, params JsonObject[] items) => new()
    {
        ["schema"] = 1,
        ["generation"] = generation,
        ["items"] = new JsonArray([.. items.Select(i => (JsonNode)i.DeepClone())]),
    };

    private static async Task<string> GenerationAsync(ServerEventsTests.Rig rig, string token)
    {
        var (_, json) = await rig.AskAsync(token, "GET", Api + "/sync");
        return json!["generation"]!.GetValue<string>();
    }

    [Fact]
    public async Task AWishIsWrittenReadAndMergedByItsUpdatedTime()
    {
        var rig = new ServerEventsTests.Rig();
        var (token, _) = await rig.TokenAsync("mila", ["library", "sync.read", "sync.write"]);
        var generation = await GenerationAsync(rig, token);

        var (first, page) = await rig.AskAsync(token, "PATCH", Api + "/sync/wishes", body: Write(generation, Wish("2026-12-01T10:00:00.000Z")));
        Assert.Equal(200, first.Status);
        Assert.Single(page!["items"]!.AsArray());

        // an older write loses, a newer one wins
        await rig.AskAsync(token, "PATCH", Api + "/sync/wishes", body: Write(generation, Wish("2026-11-01T10:00:00.000Z")));
        var (_, read) = await rig.AskAsync(token, "GET", Api + "/sync/wishes");
        Assert.Equal("2026-12-01T10:00:00.000Z", read!["items"]![0]!["updated"]!.GetValue<string>());

        var (_, overview) = await rig.AskAsync(token, "GET", Api + "/sync");
        Assert.Equal(1, overview!["collections"]!["wishes"]!["items"]!.GetValue<int>());
        Assert.Equal(0, overview["collections"]!["installed"]!["items"]!.GetValue<int>());
    }

    [Fact]
    public async Task AReadSince()
    {
        var rig = new ServerEventsTests.Rig();
        var (token, _) = await rig.TokenAsync("mila", ["library", "sync.read", "sync.write"]);
        var generation = await GenerationAsync(rig, token);
        var (_, written) = await rig.AskAsync(token, "PATCH", Api + "/sync/wishes", body: Write(generation, Wish("2026-12-01T10:00:00.000Z")));
        var rev = written!["rev"]!.GetValue<long>();
        var (_, none) = await rig.AskAsync(token, "GET", Api + "/sync/wishes", "since=" + rev);
        Assert.Empty(none!["items"]!.AsArray());
        var (_, all) = await rig.AskAsync(token, "GET", Api + "/sync/wishes", "since=0");
        Assert.Single(all!["items"]!.AsArray());
        Assert.Equal(400, (await rig.AskAsync(token, "GET", Api + "/sync/wishes", "since=x")).Reply.Status);
    }

    [Fact]
    public async Task AWriteIsCheckedAndGuarded()
    {
        var rig = new ServerEventsTests.Rig();
        var (token, device) = await rig.TokenAsync("mila", ["library", "sync.read", "sync.write"]);
        var (readOnly, _) = await rig.TokenAsync("noa", ["library", "sync.read"]);
        var generation = await GenerationAsync(rig, token);

        Assert.Equal(403, (await rig.AskAsync(readOnly, "PATCH", Api + "/sync/wishes", body: Write(generation, Wish("2026-12-01T10:00:00.000Z")))).Reply.Status);
        Assert.Equal(400, (await rig.AskAsync(token, "PATCH", Api + "/sync/wishes", body: Write(generation))).Reply.Status);
        Assert.Equal(400, (await rig.AskAsync(token, "PATCH", Api + "/sync/wishes", body: Write(generation, Wish("yesterday")))).Reply.Status);
        Assert.Equal(400, (await rig.AskAsync(token, "PATCH", Api + "/sync/wishes", body: Write(generation, Wish("2026-12-01T10:00:00.000Z", "switch/nope")))).Reply.Status);
        Assert.Equal(400, (await rig.AskAsync(token, "PATCH", Api + "/sync/wishes", body: Write(generation, Wish("2026-12-01T10:00:00.000Z"), Wish("2026-12-01T10:00:01.000Z")))).Reply.Status);
        Assert.Equal(404, (await rig.AskAsync(token, "GET", Api + "/sync/other")).Reply.Status);
        Assert.Equal(409, (await rig.AskAsync(token, "PATCH", Api + "/sync/wishes", body: Write("g_other", Wish("2026-12-01T10:00:00.000Z")))).Reply.Status);

        var installed = new JsonObject
        {
            ["key"] = device,
            ["updated"] = "2026-12-01T10:00:00.000Z",
            ["value"] = new JsonObject { ["device"] = "Console", ["platform"] = "switch", ["apps"] = new JsonArray(), ["homebrew"] = new JsonArray() },
        };
        Assert.Equal(200, (await rig.AskAsync(token, "PATCH", Api + "/sync/installed", body: Write(generation, installed))).Reply.Status);
        installed["key"] = "d_another";
        Assert.Equal(403, (await rig.AskAsync(token, "PATCH", Api + "/sync/installed", body: Write(generation, installed))).Reply.Status);
    }

    [Fact]
    public async Task ADeletionIsKeptAsATombstoneAndErasingWipesTheCollection()
    {
        var rig = new ServerEventsTests.Rig();
        var (token, _) = await rig.TokenAsync("mila", ["library", "sync.read", "sync.write"]);
        var generation = await GenerationAsync(rig, token);
        await rig.AskAsync(token, "PATCH", Api + "/sync/wishes", body: Write(generation, Wish("2026-12-01T10:00:00.000Z")));
        var gone = new JsonObject { ["key"] = "switch/" + Title, ["updated"] = "2026-12-02T10:00:00.000Z", ["deleted"] = true };
        var (_, after) = await rig.AskAsync(token, "PATCH", Api + "/sync/wishes", body: Write(generation, gone));
        Assert.True(after!["items"]![0]!["deleted"]!.GetValue<bool>());

        Assert.Equal(204, (await rig.AskAsync(token, "DELETE", Api + "/sync/wishes")).Reply.Status);
        var (_, read) = await rig.AskAsync(token, "GET", Api + "/sync/wishes");
        Assert.Empty(read!["items"]!.AsArray());
        Assert.Equal(204, (await rig.AskAsync(token, "DELETE", Api + "/sync")).Reply.Status);
    }

    // X8 (L-20.5-2): deletions are kept 30 days; a `since` older than what is kept is a 410, read the collection whole.
    [Fact]
    public async Task ASinceOlderThanTheKeptDeletionsIsGone()
    {
        var millis = 1_790_000_000_000L;
        var rig = new ServerEventsTests.Rig(clock: () => millis / 1000, sync: new MemorySyncStore(clock: () => millis));
        var (token, _) = await rig.TokenAsync("mila", ["library", "sync.read", "sync.write"]);
        var generation = await GenerationAsync(rig, token);
        await rig.AskAsync(token, "PATCH", Api + "/sync/wishes", body: Write(generation, Wish("2026-12-01T10:00:00.000Z")));
        var (_, first) = await rig.AskAsync(token, "GET", Api + "/sync/wishes");
        var early = first!["rev"]!.ToString();
        var gone = new JsonObject { ["key"] = "switch/" + Title, ["updated"] = "2026-12-02T10:00:00.000Z", ["deleted"] = true };
        await rig.AskAsync(token, "PATCH", Api + "/sync/wishes", body: Write(generation, gone));

        // within the 30 days the deletion is still told
        var (young, told) = await rig.AskAsync(token, "GET", Api + "/sync/wishes", "since=" + early);
        Assert.Equal(200, young.Status);
        Assert.True(told!["items"]![0]!["deleted"]!.GetValue<bool>());

        // 31 days later it is gone: the old revision can no longer be caught up from
        millis += 31 * 86_400_000L;
        var (old, _) = await rig.AskAsync(token, "GET", Api + "/sync/wishes", "since=" + early);
        Assert.Equal(410, old.Status);
        var (whole, _) = await rig.AskAsync(token, "GET", Api + "/sync/wishes");
        Assert.Equal(200, whole.Status);
    }

    [Fact]
    public async Task ASyncIsKeptPerAccount()
    {
        var rig = new ServerEventsTests.Rig();
        var (mila, _) = await rig.TokenAsync("mila", ["library", "sync.read", "sync.write"]);
        var (noa, _) = await rig.TokenAsync("noa", ["library", "sync.read", "sync.write"]);
        await rig.AskAsync(mila, "PATCH", Api + "/sync/wishes", body: Write(await GenerationAsync(rig, mila), Wish("2026-12-01T10:00:00.000Z")));
        var (_, read) = await rig.AskAsync(noa, "GET", Api + "/sync/wishes");
        Assert.Empty(read!["items"]!.AsArray());
        Assert.Equal(401, (await rig.AskAsync(string.Empty, "GET", Api + "/sync")).Reply.Status);
    }

    [Fact]
    public async Task AGrantIsSignedByTheServerKeyForAFileTheCallerMayRead()
    {
        var rig = new ServerEventsTests.Rig();
        var (token, _) = await rig.TokenAsync("mila", ["library"]);
        var app = (await rig.Library.AppsAsync())[0];
        var (reply, grant) = await rig.AskAsync(token, "GET", Api + "/grants/sha256/" + app.Sha256);
        Assert.Equal(200, reply.Status);
        Assert.Equal("no-store", reply.Headers["Cache-Control"]);
        Assert.Equal(app.Size, grant!["size"]!.GetValue<long>());

        var (_, hello) = await rig.AskAsync(token, "GET", LanternServer.WellKnown);
        var key = hello!["peers"]!["key"]!.GetValue<string>();
        var payload = PeerRules.VerifyGrant(grant["grant"]!.GetValue<string>(), new Dictionary<string, string> { [DemoLibrary.Uid] = key }, DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        Assert.NotNull(payload);
        Assert.Equal(app.Sha256, payload.Sha256);

        Assert.Equal(404, (await rig.AskAsync(token, "GET", Api + "/grants/sha256/" + new string('0', 64))).Reply.Status);
        Assert.Equal(404, (await rig.AskAsync(token, "GET", Api + "/grants/sha256/NOPE")).Reply.Status);
    }

    [Fact]
    public async Task AChunkIndexIsServedImmutableForAFileWithOne()
    {
        var rig = new ServerEventsTests.Rig();
        var (token, _) = await rig.TokenAsync("mila", ["library"]);
        var app = (await rig.Library.AppsAsync()).First(a => a.Chunks is not null);
        var (reply, index) = await rig.AskAsync(token, "GET", Api + "/chunks/sha256/" + app.Sha256);
        Assert.Equal(200, reply.Status);
        Assert.Contains("immutable", reply.Headers["Cache-Control"], StringComparison.Ordinal);
        Assert.StartsWith("private", reply.Headers["Cache-Control"], StringComparison.Ordinal);
        Assert.NotNull(index);
        Assert.Equal(404, (await rig.AskAsync(token, "GET", Api + "/chunks/sha256/" + new string('0', 64))).Reply.Status);
    }
}
