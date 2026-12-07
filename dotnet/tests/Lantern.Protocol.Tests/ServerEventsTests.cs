// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lantern.Demo;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>Events (SPEC.md § 18) on the server's side: the journal, the long poll and the stream, in process.</summary>
public sealed class ServerEventsTests
{
    private const string Api = DemoLibrary.Base + "/v1";

    private static readonly string[] AllScopes = ["library", "saves", "requests", "admin", "sync.read", "sync.write"];

    /// <summary>A private server of the demo library with events, and a bearer token (no device key) for each caller it is asked for.</summary>
    internal sealed class Rig
    {
        private readonly MemoryTokens _tokens = new();
        private readonly MemoryAccounts _accounts = new();
        private int _devices;

        public Rig(EventOptions? events = null, Func<long>? clock = null, MemoryLibrary? library = null, ISyncStore? sync = null)
        {
            Library = library ?? DemoLibrary.Create();
            Server = new LanternServer(
                Library,
                new ServerOptions
                {
                    Uid = DemoLibrary.Uid,
                    Name = "Demo shelf",
                    Base = DemoLibrary.Base,
                    Auth = new ServerAuth(_accounts, _tokens) { BearerOnly = true, Admin = _accounts },
                    Saves = new SaveOptions(new MemorySaves()),
                    Requests = new MemoryRequests(),
                    Sync = sync ?? new MemorySyncStore(),
                    Events = events ?? new EventOptions(),
                    Peers = new PeersOptions(),
                    Clock = clock,
                });
        }

        public LanternServer Server { get; }

        public MemoryLibrary Library { get; }

        public MemoryTokens Tokens => _tokens;

        public async Task<(string Token, string DeviceId)> TokenAsync(string account, string[] scopes)
        {
            _accounts.Insert(new AccountInfo(account, AllScopes));
            var token = "t" + Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();
            var id = "d_dev" + (++_devices).ToString(System.Globalization.CultureInfo.InvariantCulture);
            await _tokens.InsertAsync(TokenStore.Hash(token), new TokenRecord
            {
                Id = id,
                Account = account,
                Device = "Test console",
                Scopes = scopes,
                Created = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            });
            return (token, id);
        }

        public async Task<(ServerReply Reply, JsonObject? Json)> AskAsync(
            string token, string method, string path, string query = "", JsonObject? body = null, Action<Headers>? tune = null)
        {
            var headers = new Headers().Set("Host", "127.0.0.1");
            if (token.Length > 0)
            {
                headers.Set("Authorization", "Bearer " + token);
            }

            byte[] bytes = [];
            if (body is not null)
            {
                headers.Set("Content-Type", "application/json");
                bytes = Encoding.UTF8.GetBytes(body.ToJsonString());
            }

            tune?.Invoke(headers);
            var reply = await Server.HandleAsync(new ServerRequest(method, path) { Query = query, Headers = headers, Body = bytes, Remote = "127.0.0.1" });
            if (reply.Body is LiveBody)
            {
                return (reply, null);
            }

            var text = Encoding.UTF8.GetString(await reply.BytesAsync());
            return (reply, text.Length == 0 || reply.Headers["Content-Encoding"] is not null ? null : JsonNode.Parse(text)!.AsObject());
        }
    }

    /// <summary>Reads a stream's text until <paramref name="stop"/> says the lines so far are enough; gives the lines, and lets the stream go.</summary>
    private static async Task<List<string>> ReadAsync(ServerReply reply, Func<List<string>, bool> stop, int seconds = 10)
    {
        var live = Assert.IsType<LiveBody>(reply.Body);
        var lines = new List<string>();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(seconds));
        var pending = new StringBuilder();
        try
        {
            await foreach (var chunk in live.ReadAsync(timeout.Token))
            {
                pending.Append(Encoding.UTF8.GetString(chunk.Span));
                lines = [.. pending.ToString().Split('\n')];
                if (stop(lines))
                {
                    break;
                }
            }
        }
        finally
        {
            await live.DisposeAsync();
        }

        return lines;
    }

    [Fact]
    public async Task TheLongPollHandsOverAnEventAfterItsToken()
    {
        var rig = new Rig();
        var (token, _) = await rig.TokenAsync("mila", ["library", "saves"]);
        var bad = await rig.AskAsync(token, "GET", Api + "/changes", "since=nonsense&wait=0");
        Assert.Equal(400, bad.Reply.Status);
        var start = await rig.AskAsync(token, "GET", Api + "/changes");
        Assert.Equal(200, start.Reply.Status);
        var since = start.Json!["since"]!.GetValue<string>();
        rig.Server.Emit("save", new JsonObject { ["title_id"] = "0100AB1200010000" });
        var poll = await rig.AskAsync(token, "GET", Api + "/changes", "since=" + Uri.EscapeDataString(since) + "&wait=5");
        Assert.Equal(200, poll.Reply.Status);
        var events = poll.Json!["events"]!.AsArray();
        Assert.Equal(["save"], events.Select(e => e!["event"]!.GetValue<string>()));
        Assert.Equal(1, events[0]!["data"]!["schema"]!.GetValue<int>());
        Assert.Equal("no-store", poll.Reply.Headers["Cache-Control"]);
        Assert.Null(poll.Reply.Headers["ETag"]);

        // The token it gives resumes after that event
        var again = await rig.AskAsync(token, "GET", Api + "/changes", "since=" + Uri.EscapeDataString(poll.Json["since"]!.GetValue<string>()) + "&wait=0");
        Assert.Empty(again.Json!["events"]!.AsArray());
    }

    [Fact]
    public async Task TheLongPollWaitsForAnEventThatComes()
    {
        var rig = new Rig();
        var (token, _) = await rig.TokenAsync("mila", ["library", "saves"]);
        var since = (await rig.AskAsync(token, "GET", Api + "/changes")).Json!["since"]!.GetValue<string>();
        var poll = rig.AskAsync(token, "GET", Api + "/changes", "since=" + Uri.EscapeDataString(since) + "&wait=30");
        await Task.Delay(200);
        Assert.False(poll.IsCompleted);
        var started = DateTime.UtcNow;
        rig.Server.Emit("save", new JsonObject { ["title_id"] = "0100AB1200010000" });
        var answered = await poll;
        Assert.True(DateTime.UtcNow - started < TimeSpan.FromSeconds(5));
        Assert.Single(answered.Json!["events"]!.AsArray());
    }

    [Fact]
    public async Task AWaitingLongPollHoldsASlotLikeAStreamAndFreesItWithItsAnswer()
    {
        var rig = new Rig(new EventOptions { Streams = 1 });
        var (token, _) = await rig.TokenAsync("mila", ["library", "saves"]);
        var since = Uri.EscapeDataString((await rig.AskAsync(token, "GET", Api + "/changes")).Json!["since"]!.GetValue<string>());
        var waiting = rig.AskAsync(token, "GET", Api + "/changes", "since=" + since + "&wait=30");
        await Task.Delay(200);
        Assert.False(waiting.IsCompleted);

        // The poll holds the token's slot: a second poll is 429 with a Retry-After
        var (second, json) = await rig.AskAsync(token, "GET", Api + "/changes", "since=" + since + "&wait=0");
        Assert.Equal(429, second.Status);
        Assert.NotNull(second.Headers["Retry-After"]);
        Assert.Equal("slow_down", json!["code"]!.GetValue<string>());
        // The streams are counted apart, and so is another token
        var (stream, _) = await rig.AskAsync(token, "GET", Api + "/events");
        Assert.Equal(200, stream.Status);
        await ((LiveBody)stream.Body).DisposeAsync();

        // The event ends the wait, and the slot is free again
        rig.Server.Emit("save", new JsonObject { ["title_id"] = "0100AB1200010000" });
        Assert.Single((await waiting).Json!["events"]!.AsArray());
        Assert.Equal(200, (await rig.AskAsync(token, "GET", Api + "/changes", "since=" + since + "&wait=0")).Reply.Status);
    }

    [Fact]
    public async Task TheLongPollNeedsASinceAndAWaitThatIsANumber()
    {
        var rig = new Rig();
        var (token, _) = await rig.TokenAsync("mila", ["library"]);
        foreach (var query in new[] { "wait=5", "since=x&wait=soon", "wait=-1&since=x" })
        {
            Assert.Equal(400, (await rig.AskAsync(token, "GET", Api + "/changes", query)).Reply.Status);
        }
    }

    [Fact]
    public async Task AnEventIsSeenByAScopeThatMayReadItAndByItsAccountOnly()
    {
        var rig = new Rig();
        var (reader, _) = await rig.TokenAsync("reader", ["library"]);
        var (saver, _) = await rig.TokenAsync("saver", ["library", "saves"]);
        var (other, _) = await rig.TokenAsync("other", ["library", "saves"]);
        var since = (await rig.AskAsync(reader, "GET", Api + "/changes")).Json!["since"]!.GetValue<string>();
        rig.Server.Emit("save", new JsonObject { ["title_id"] = "0100AB1200010000" }, new EventAudience { User = "saver" });
        rig.Server.Emit("tick", new JsonObject(), new EventAudience { Scope = "library" });
        string Query() => "since=" + Uri.EscapeDataString(since) + "&wait=0";
        Assert.Equal(["tick"], (await rig.AskAsync(reader, "GET", Api + "/changes", Query())).Json!["events"]!.AsArray().Select(e => e!["event"]!.GetValue<string>()));
        Assert.Equal(["save", "tick"], (await rig.AskAsync(saver, "GET", Api + "/changes", Query())).Json!["events"]!.AsArray().Select(e => e!["event"]!.GetValue<string>()));
        Assert.Equal(["tick"], (await rig.AskAsync(other, "GET", Api + "/changes", Query())).Json!["events"]!.AsArray().Select(e => e!["event"]!.GetValue<string>()));
    }

    [Fact]
    public async Task TheStreamSaysReadyThenWhatComesAndFreesItsSlot()
    {
        var rig = new Rig(new EventOptions { Streams = 1 });
        var (token, _) = await rig.TokenAsync("mila", ["library", "saves"]);
        var (first, _) = await rig.AskAsync(token, "GET", Api + "/events");
        Assert.Equal(200, first.Status);
        Assert.StartsWith("text/event-stream", first.Headers["Content-Type"], StringComparison.Ordinal);
        Assert.Equal("no-store", first.Headers["Cache-Control"]);
        Assert.Null(first.Headers["Content-Length"]);
        var pending = ReadAsync(first, lines => lines.Contains("event: save"));
        await Task.Delay(300);
        rig.Server.Emit("save", new JsonObject { ["title_id"] = "0100AB1200010000" });
        var lines = await pending;
        Assert.StartsWith("retry: 5000", lines[0], StringComparison.Ordinal);
        Assert.Contains("event: ready", lines);
        Assert.Equal(2, lines.Count(l => l.StartsWith("id: ", StringComparison.Ordinal)));

        // Let go by the reader, it gives its slot back: another opens
        var (again, _) = await rig.AskAsync(token, "GET", Api + "/events");
        Assert.Equal(200, again.Status);
        Assert.Contains("event: ready", await ReadAsync(again, l => l.Contains("event: ready")));
    }

    [Fact]
    public async Task TooManyStreamsAtOnceIs429WithARetryAfter()
    {
        var rig = new Rig(new EventOptions { Streams = 1 });
        var (token, _) = await rig.TokenAsync("mila", ["library"]);
        var (first, _) = await rig.AskAsync(token, "GET", Api + "/events");
        Assert.Equal(200, first.Status);
        var (second, json) = await rig.AskAsync(token, "GET", Api + "/events");
        Assert.Equal(429, second.Status);
        Assert.NotNull(second.Headers["Retry-After"]);
        Assert.Equal("slow_down", json!["code"]!.GetValue<string>());
        await ((LiveBody)first.Body).DisposeAsync();
        Assert.Equal(200, (await rig.AskAsync(token, "GET", Api + "/events")).Reply.Status);
    }

    /// <summary>A response that cannot be written: the status, set first, throws.</summary>
    private sealed class BrokenResponse : Microsoft.AspNetCore.Http.Features.IHttpResponseFeature
    {
        private readonly Microsoft.AspNetCore.Http.Features.HttpResponseFeature _inner = new();

        public int StatusCode
        {
            get => _inner.StatusCode;
            set => throw new InvalidOperationException("The connection is gone.");
        }

        public string? ReasonPhrase
        {
            get => _inner.ReasonPhrase;
            set => _inner.ReasonPhrase = value;
        }

        public Microsoft.AspNetCore.Http.IHeaderDictionary Headers
        {
            get => _inner.Headers;
            set => _inner.Headers = value;
        }

        public Stream Body
        {
            get => _inner.Body;
            set => _inner.Body = value;
        }

        public bool HasStarted => _inner.HasStarted;

        public void OnStarting(Func<object, Task> callback, object state) => _inner.OnStarting(callback, state);

        public void OnCompleted(Func<object, Task> callback, object state) => _inner.OnCompleted(callback, state);
    }

    [Fact]
    public async Task AStreamWhoseResponseCannotBeWrittenGivesItsSlotBack()
    {
        var rig = new Rig(new EventOptions { Streams = 1 });
        var (token, _) = await rig.TokenAsync("mila", ["library"]);
        var context = new Microsoft.AspNetCore.Http.DefaultHttpContext();
        context.Features.Set<Microsoft.AspNetCore.Http.Features.IHttpResponseFeature>(new BrokenResponse());
        context.Request.Method = "GET";
        context.Request.Path = Api + "/events";
        context.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpRequestFeature>()!.RawTarget = Api + "/events";
        context.Request.Headers.Host = "127.0.0.1";
        context.Request.Headers.Authorization = "Bearer " + token;
        await Assert.ThrowsAsync<InvalidOperationException>(() => LanternEndpoints.HandleAsync(rig.Server, context));

        // The slot is free: the same token opens a stream
        var (again, _) = await rig.AskAsync(token, "GET", Api + "/events");
        Assert.Equal(200, again.Status);
        await ((LiveBody)again.Body).DisposeAsync();
    }

    [Fact]
    public async Task AnIdThatWasNeverGivenIs400AndOneThatIsTooOldIs410()
    {
        var rig = new Rig(new EventOptions { Keep = 2 });
        var (token, _) = await rig.TokenAsync("mila", ["library", "saves"]);
        Assert.Equal(400, (await rig.AskAsync(token, "GET", Api + "/events", "since=nonsense")).Reply.Status);
        var since = (await rig.AskAsync(token, "GET", Api + "/changes")).Json!["since"]!.GetValue<string>();
        for (var i = 0; i < 5; i++)
        {
            rig.Server.Emit("save", new JsonObject { ["n"] = i });
        }

        var old = await rig.AskAsync(token, "GET", Api + "/events", "since=" + Uri.EscapeDataString(since));
        Assert.Equal(410, old.Reply.Status);
        Assert.Equal("gone", old.Json!["code"]!.GetValue<string>());
        var lastId = await rig.AskAsync(token, "GET", Api + "/events", string.Empty, tune: h => h.Set("Last-Event-ID", since));
        Assert.Equal(410, lastId.Reply.Status);

        // Another server's id is no id of this one
        var elsewhere = new Rig();
        var (token2, _) = await elsewhere.TokenAsync("mila", ["library"]);
        var foreign = (await elsewhere.AskAsync(token2, "GET", Api + "/changes")).Json!["since"]!.GetValue<string>();
        Assert.Equal(400, (await rig.AskAsync(token, "GET", Api + "/events", "since=" + Uri.EscapeDataString(foreign))).Reply.Status);
    }

    [Fact]
    public async Task TheStreamResumesAfterTheLastIdItGave()
    {
        var rig = new Rig();
        var (token, _) = await rig.TokenAsync("mila", ["library", "saves"]);
        var (open, _) = await rig.AskAsync(token, "GET", Api + "/events");
        var ready = await ReadAsync(open, lines => lines.Contains("event: ready"));
        var id = ready.First(l => l.StartsWith("id: ", StringComparison.Ordinal))[4..];
        rig.Server.Emit("save", new JsonObject { ["n"] = 1 });
        rig.Server.Emit("save", new JsonObject { ["n"] = 2 });
        var (resumed, _) = await rig.AskAsync(token, "GET", Api + "/events", string.Empty, tune: h => h.Set("Last-Event-ID", id));
        var lines = await ReadAsync(resumed, l => l.Count(x => x == "event: save") >= 2);
        Assert.Equal(2, lines.Count(l => l == "event: save"));
        Assert.Contains(lines, l => l.Contains("\"n\":1", StringComparison.Ordinal));
        Assert.Contains(lines, l => l.Contains("\"n\":2", StringComparison.Ordinal));
    }

    [Fact]
    public async Task TheStreamEndsWithShutdownWhenTheServerStops()
    {
        var rig = new Rig();
        var (token, _) = await rig.TokenAsync("mila", ["library"]);
        var (open, _) = await rig.AskAsync(token, "GET", Api + "/events");
        var pending = ReadAsync(open, _ => false);
        await Task.Delay(300);
        rig.Server.Shutdown(7);
        var lines = await pending;
        Assert.Contains("event: shutdown", lines);
        Assert.Contains(lines, l => l.StartsWith("data: ", StringComparison.Ordinal) && l.Contains("\"retry\":7", StringComparison.Ordinal));
    }

    [Fact]
    public async Task TheStreamOfARevokedDeviceEndsByItsNextHeartbeat()
    {
        var rig = new Rig(new EventOptions { Heartbeat = 5 });
        var (token, _) = await rig.TokenAsync("mila", ["library"]);
        var (open, _) = await rig.AskAsync(token, "GET", Api + "/events");
        var pending = ReadAsync(open, _ => false, seconds: 20);
        await Task.Delay(300);
        foreach (var (hash, _) in await rig.Tokens.ListAsync())
        {
            await rig.Tokens.RevokeAsync(hash);
        }

        var started = DateTime.UtcNow;
        var lines = await pending;
        Assert.True(DateTime.UtcNow - started < TimeSpan.FromSeconds(10));
        Assert.Contains("event: ready", lines);
    }

    [Fact]
    public async Task TheStreamSaysHeartbeatsWhenNothingHappens()
    {
        var rig = new Rig(new EventOptions { Heartbeat = 5 });
        var (token, _) = await rig.TokenAsync("mila", ["library"]);
        var (open, _) = await rig.AskAsync(token, "GET", Api + "/events");
        var lines = await ReadAsync(open, l => l.Contains(": heartbeat"));
        Assert.Contains(": heartbeat", lines);
    }

    [Fact]
    public async Task AChangeOfTheLibraryIsAnEventForTheCallersThatMayReadIt()
    {
        var rig = new Rig();
        var (token, _) = await rig.TokenAsync("mila", ["library"]);
        var since = (await rig.AskAsync(token, "GET", Api + "/changes")).Json!["since"]!.GetValue<string>();
        rig.Library.RemoveTitle("switch", "0100AA7800040000");
        var poll = await rig.AskAsync(token, "GET", Api + "/changes", "since=" + Uri.EscapeDataString(since) + "&wait=5");
        var events = poll.Json!["events"]!.AsArray();
        Assert.Equal("library", events[0]!["event"]!.GetValue<string>());
        Assert.Equal(["titles"], events[0]!["data"]!["families"]!.AsArray().Select(f => f!.GetValue<string>()));
        Assert.Equal(["switch"], events[0]!["data"]!["platforms"]!.AsArray().Select(f => f!.GetValue<string>()));

        // The platform asked for narrows what is said
        var android = await rig.AskAsync(token, "GET", Api + "/changes", "since=" + Uri.EscapeDataString(since) + "&wait=0&platform=android");
        Assert.Empty(android.Json!["events"]!.AsArray());
    }

    [Fact]
    public async Task ARequestIsAnEventForItsAccountAndForTheAdministration()
    {
        var rig = new Rig();
        var (mila, _) = await rig.TokenAsync("mila", ["library", "requests"]);
        var (noe, _) = await rig.TokenAsync("noe", ["library", "requests"]);
        var (admin, _) = await rig.TokenAsync("boss", ["library", "admin"]);
        var since = (await rig.AskAsync(mila, "GET", Api + "/changes")).Json!["since"]!.GetValue<string>();
        var made = await rig.AskAsync(mila, "POST", Api + "/requests", body: new JsonObject { ["schema"] = 1, ["platform"] = "switch", ["title_id"] = "0100EE5600030000" });
        Assert.Equal(201, made.Reply.Status);
        string Query() => "since=" + Uri.EscapeDataString(since) + "&wait=0";
        var seen = (await rig.AskAsync(mila, "GET", Api + "/changes", Query())).Json!["events"]!.AsArray();
        Assert.Equal("request", seen[0]!["event"]!.GetValue<string>());
        Assert.Equal("open", seen[0]!["data"]!["status"]!.GetValue<string>());
        Assert.Equal(made.Json!["id"]!.GetValue<string>(), seen[0]!["data"]!["id"]!.GetValue<string>());
        Assert.Single((await rig.AskAsync(admin, "GET", Api + "/changes", Query())).Json!["events"]!.AsArray());
        Assert.Empty((await rig.AskAsync(noe, "GET", Api + "/changes", Query())).Json!["events"]!.AsArray());

        var gone = await rig.AskAsync(mila, "DELETE", Api + "/requests/" + made.Json["id"]!.GetValue<string>());
        Assert.Equal(204, gone.Reply.Status);
        var after = (await rig.AskAsync(mila, "GET", Api + "/changes", Query())).Json!["events"]!.AsArray();
        Assert.True(after[^1]!["data"]!["deleted"]!.GetValue<bool>());
    }

    [Fact]
    public async Task TheHandshakeSaysTheLimitsOfEventsAndTheGrantKey()
    {
        var rig = new Rig(new EventOptions { Heartbeat = 20, Streams = 3, Wait = 90 });
        var (token, _) = await rig.TokenAsync("mila", ["library", "sync.read"]);
        var hello = (await rig.AskAsync(token, "GET", Api + "/")).Json!;
        var features = hello["features"]!;
        Assert.Equal(1, features["events"]!.GetValue<int>());
        Assert.Equal(1, features["sync"]!.GetValue<int>());
        Assert.Equal(1, features["peers"]!.GetValue<int>());
        Assert.Equal(1, features["deltas"]!.GetValue<int>());
        var limits = hello["limits"]!;
        Assert.Equal(20, limits["heartbeat"]!.GetValue<int>());
        Assert.Equal(3, limits["event_streams"]!.GetValue<int>());
        Assert.Equal(90, limits["wait"]!.GetValue<int>());
        Assert.Equal(10000, limits["sync_items"]!.GetValue<int>());
        Assert.Equal(32, Convert.FromBase64String(hello["peers"]!["key"]!.GetValue<string>()).Length);
        Assert.Equal(600, hello["peers"]!["grant_lifetime"]!.GetValue<int>());

        // No scope to read events: they are not offered
        var (nothing, _) = await rig.TokenAsync("nobody", []);
        Assert.Equal(0, (await rig.AskAsync(nothing, "GET", Api + "/")).Json!["features"]!["events"]!.GetValue<int>());
        Assert.Equal(403, (await rig.AskAsync(nothing, "GET", Api + "/events")).Reply.Status);
    }

    [Fact]
    public void TheLimitsOfEventsAreChecked()
    {
        foreach (var bad in new EventOptions[] { new() { Heartbeat = 4 }, new() { Heartbeat = 61 }, new() { Streams = 0 }, new() { Wait = 29 }, new() { Wait = 301 }, new() { Keep = 0 }, new() { Retry = 0 } })
        {
            Assert.Throws<DocumentException>(() => new LanternServer(DemoLibrary.Create(), new ServerOptions { Uid = DemoLibrary.Uid, Name = "x", Events = bad }));
        }

        Assert.Throws<DocumentException>(() => new LanternServer(DemoLibrary.Create(), new ServerOptions { Uid = DemoLibrary.Uid, Name = "x", Peers = new PeersOptions { Lifetime = 901 } }));
        Assert.Throws<DocumentException>(() => new LanternServer(DemoLibrary.Create(), new ServerOptions { Uid = DemoLibrary.Uid, Name = "x", Peers = new PeersOptions { Seed = [1, 2, 3] } }));
        Assert.Throws<DocumentException>(() => new LanternServer(DemoLibrary.Create(), new ServerOptions { Uid = DemoLibrary.Uid, Name = "x", Sync = new MemorySyncStore() }));
        Assert.Throws<DocumentException>(() => new LanternServer(DemoLibrary.Create(), new ServerOptions { Uid = DemoLibrary.Uid, Name = "x", SyncItems = 0 }));
    }

    [Fact]
    public async Task WithoutEventsTheirRoutesAreNotOnTheServer()
    {
        var server = new LanternServer(DemoLibrary.Create(), new ServerOptions { Uid = DemoLibrary.Uid, Name = "x", Base = DemoLibrary.Base });
        var events = await server.HandleAsync(new ServerRequest("GET", Api + "/events"));
        Assert.Equal(404, events.Status);
        var wait = await server.HandleAsync(new ServerRequest("GET", Api + "/changes") { Query = "since=x&wait=1" });
        Assert.Equal(404, wait.Status);
        var sync = await server.HandleAsync(new ServerRequest("GET", Api + "/sync"));
        Assert.Equal(404, sync.Status);
        var grant = await server.HandleAsync(new ServerRequest("GET", Api + "/grants/sha256/" + new string('a', 64)));
        Assert.Equal(404, grant.Status);
    }

    [Fact]
    public async Task ARepliedEventDataFitsTheSchema()
    {
        var rig = new Rig();
        var (token, _) = await rig.TokenAsync("mila", ["library", "saves"]);
        var since = (await rig.AskAsync(token, "GET", Api + "/changes")).Json!["since"]!.GetValue<string>();
        rig.Server.Emit("save", new JsonObject { ["platform"] = "switch", ["title_id"] = "0100AB1200010000", ["save_id"] = "s_1", ["created"] = "2026-12-06T10:00:00.000Z" });
        var poll = await rig.AskAsync(token, "GET", Api + "/changes", "since=" + Uri.EscapeDataString(since) + "&wait=0");
        var element = JsonSerializer.SerializeToElement(poll.Json);
        Assert.Empty(Schemas.Validate("changes", element));
    }
}
