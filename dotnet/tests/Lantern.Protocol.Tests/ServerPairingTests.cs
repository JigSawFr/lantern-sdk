// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Lantern.Demo;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>A private library that pairs devices (SPEC.md § 5): tokens, pairing, signatures, invitations, the page.</summary>
public sealed partial class ServerPairingTests
{
    private const string Api = DemoLibrary.Base + "/v1";
    private const long Start = 1_793_345_400;

    private static readonly SigningKey Key = SigningKey.FromSeed([.. Enumerable.Range(1, 32).Select(i => (byte)i)]);

    /// <summary>A server with a clock the test moves, its accounts and its tokens.</summary>
    private sealed class Rig : IAsyncDisposable
    {
        private long _now = Start;
        private Served? _served;

        public MemoryAccounts Accounts { get; } = new();

        public MemoryTokens Tokens { get; } = new();

        public ServerAuth Auth { get; private set; } = null!;

        public LanternServer Server => _served!.Server;

        public string Url => _served!.Url;

        public long Now
        {
            get => Interlocked.Read(ref _now);
            set => Interlocked.Exchange(ref _now, value);
        }

        public static async Task<Rig> StartAsync(Func<ServerAuth, ServerAuth>? tune = null, Func<MemoryAccounts, ServerAuth, ServerAuth>? admin = null)
        {
            var rig = new Rig();
            rig.Accounts.Insert(new AccountInfo("mila", ["library", "cheats.write"]));
            var auth = new ServerAuth(rig.Accounts, rig.Tokens) { PairInterval = 1 };
            if (admin is not null)
            {
                auth = admin(rig.Accounts, auth);
            }

            rig.Auth = tune is null ? auth : tune(auth);
            rig._served = await Served.StartAsync(Served.Options() with { Auth = rig.Auth, Clock = () => rig.Now });
            return rig;
        }

        public LanternClient Client(HttpTransport transport) =>
            new(Url, transport, new ClientOptions { Platform = "switch", Clock = () => Now });

        public async Task<PairingToken> PairAsync(LanternClient client, SigningKey? key, string device = "Test console", string account = "mila")
        {
            var pairing = await client.PairAsync(device, ["library"], new PairOptions { Key = key, Bearer = key is null });
            var waiting = Server.PendingPairings().Single();
            Assert.Equal(device, waiting.Device);
            Assert.Equal(pairing.Code, waiting.Code);
            Assert.Equal(key is null ? null : Signatures.ShortKeyFingerprint(key.PublicKey.Span), waiting.KeyFingerprint);
            Assert.Null(await client.PollPairingAsync(pairing));
            await Server.ApprovePairingAsync(waiting.Id, account);

            // the interval counts from the last poll answered
            Now += 2;
            return (await client.PollPairingAsync(pairing))!;
        }

        public async ValueTask DisposeAsync()
        {
            if (_served is not null)
            {
                await _served.DisposeAsync();
            }
        }
    }

    private sealed record Answer(int Status, Headers Headers, string Text)
    {
        public JsonObject Json => JsonNode.Parse(Text)!.AsObject();
    }

    private static async Task<Answer> Raw(
        LanternServer server,
        string method,
        string path,
        Headers? headers = null,
        JsonObject? json = null,
        byte[]? body = null,
        string? remote = "127.0.0.1")
    {
        var all = new Headers();
        all.Set("Host", "127.0.0.1:8080");
        if (json is not null)
        {
            all.Set("Content-Type", "application/json");
            body = Encoding.UTF8.GetBytes(json.ToJsonString());
        }

        foreach (var (name, value) in headers?.Entries ?? [])
        {
            all.Set(name, value);
        }

        var query = string.Empty;
        var cut = path.IndexOf('?', StringComparison.Ordinal);
        if (cut >= 0)
        {
            query = path[(cut + 1)..];
            path = path[..cut];
        }

        var reply = await server.HandleAsync(new ServerRequest(method, path) { Query = query, Headers = all, Body = body ?? [], Remote = remote });
        return new Answer(reply.Status, reply.Headers, Encoding.UTF8.GetString(await reply.BytesAsync()));
    }

    private static JsonObject Start1(JsonObject? more = null)
    {
        var doc = new JsonObject { ["schema"] = 1, ["device"] = "x", ["scopes"] = new JsonArray("library") };
        foreach (var (name, value) in more ?? [])
        {
            doc[name] = value?.DeepClone();
        }

        return doc;
    }

    private static Headers Signed(SigningKey key, string method, string path, string? token, long created, byte nonce)
    {
        var signed = key.SignRequest(
            method,
            "http://127.0.0.1:8080" + path,
            token is null ? null : "Bearer " + token,
            [],
            created,
            Signatures.NewNonce(Enumerable.Repeat(nonce, 16).ToArray()));
        var headers = Headers.Of(signed.ToDictionary());
        if (token is not null)
        {
            headers.Set("Authorization", "Bearer " + token);
        }

        return headers;
    }

    [Fact]
    public async Task NothingIsReadWithoutAToken()
    {
        await using var rig = await Rig.StartAsync();
        var answer = await Raw(rig.Server, "GET", Api + "/apps");
        Assert.Equal(401, answer.Status);
        Assert.Equal("Bearer realm=\"lantern\"", answer.Headers["WWW-Authenticate"]);
        var hello = await Raw(rig.Server, "GET", Api + "/");
        Assert.Equal(200, hello.Status);
        Assert.Equal("anonymous", hello.Json["account"]!["state"]!.GetValue<string>());
        Assert.Empty(hello.Json["account"]!["scopes"]!.AsArray());
        var features = hello.Json["features"]!;
        Assert.Equal(0, features["library"]!.GetValue<int>());
        Assert.Equal(1, features["pairing"]!.GetValue<int>());
        Assert.Equal(1, features["signatures"]!.GetValue<int>());
        Assert.True(JsonNode.DeepEquals(hello.Json["auth"], JsonNode.Parse("""{"bearer_only":true,"skew":300}""")));
    }

    [Fact]
    public async Task APublicLibraryIsReadWithoutAToken()
    {
        await using var rig = await Rig.StartAsync(auth => new ServerAuth(auth.Accounts, auth.Tokens) { Public = true, PairInterval = 1 });
        var answer = await Raw(rig.Server, "GET", Api + "/apps?page_size=1");
        Assert.Equal(200, answer.Status);
        var hello = await Raw(rig.Server, "GET", Api + "/");
        Assert.Equal(1, hello.Json["features"]!["library"]!.GetValue<int>());
        Assert.Equal("library", hello.Json["account"]!["scopes"]![0]!.GetValue<string>());
    }

    [Fact]
    public async Task ADevicePairsWithAKeyAndItsRequestsAreSigned()
    {
        await using var rig = await Rig.StartAsync();
        using var transport = new HttpTransport();
        var client = rig.Client(transport);
        var token = await rig.PairAsync(client, Key);
        Assert.True(token.Bound);
        Assert.Equal(["library"], token.Scopes);
        Assert.Equal(10, (await client.AppsAsync().ToListAsync()).Count);
        var hello = await client.HandshakeAsync();
        Assert.Equal("mila", hello.Account.Name);
        Assert.True(hello.Account.Bound);
        Assert.Equal(1, hello.Features["library"]);

        // the token alone is not enough: the request is not signed
        var bare = new Headers();
        bare.Set("Authorization", "Bearer " + token.Token);
        var refused = await Raw(rig.Server, "GET", Api + "/apps", bare);
        Assert.Equal(401, refused.Status);
        Assert.Equal("signature_required", refused.Json["code"]!.GetValue<string>());
        Assert.StartsWith("lantern=(", refused.Headers["Accept-Signature"], StringComparison.Ordinal);

        // a token is given once
        Assert.Equal(410, (await Raw(rig.Server, "GET", Api + "/pairing/unknown")).Status);
    }

    [Fact]
    public async Task AFullNonceCacheAnswers429AndForgetsNone()
    {
        await using var rig = await Rig.StartAsync(auth => new ServerAuth(auth.Accounts, auth.Tokens) { PairInterval = 1, NonceLimit = 6 });
        using var transport = new HttpTransport();
        var token = await rig.PairAsync(rig.Client(transport), Key);
        var path = Api + "/apps?page_size=1";
        var first = Signed(Key, "GET", path, token.Token, rig.Now, 20);
        Assert.Equal(200, (await Raw(rig.Server, "GET", path, first)).Status);

        // the cache fills with live nonces; the next one is refused, with a wait
        Answer? refused = null;
        for (byte seed = 21; seed < 30 && refused is null; seed++)
        {
            var reply = await Raw(rig.Server, "GET", path, Signed(Key, "GET", path, token.Token, rig.Now, seed));
            if (reply.Status == 429)
            {
                refused = reply;
            }
            else
            {
                Assert.Equal(200, reply.Status);
            }
        }

        Assert.NotNull(refused);
        Assert.Equal("slow_down", refused.Json["code"]!.GetValue<string>());
        Assert.NotNull(refused.Headers["Retry-After"]);

        // none went before its time: the first nonce is still a replay
        var replay = await Raw(rig.Server, "GET", path, first);
        Assert.Equal("signature_replayed", replay.Json["code"]!.GetValue<string>());

        // its window passes, and the cache takes new nonces again
        rig.Now += 2 * 300 + 1;
        Assert.Equal(200, (await Raw(rig.Server, "GET", path, Signed(Key, "GET", path, token.Token, rig.Now, 40))).Status);
    }

    [Fact]
    public async Task ASignatureTakenTwiceOrOldIsRefused()
    {
        await using var rig = await Rig.StartAsync();
        using var transport = new HttpTransport();
        var token = await rig.PairAsync(rig.Client(transport), Key);
        var path = Api + "/apps?page_size=1";
        var headers = Signed(Key, "GET", path, token.Token, rig.Now, 3);
        Assert.Equal(200, (await Raw(rig.Server, "GET", path, headers)).Status);
        var second = await Raw(rig.Server, "GET", path, headers);
        Assert.Equal(401, second.Status);
        Assert.Equal("signature_replayed", second.Json["code"]!.GetValue<string>());
        var old = await Raw(rig.Server, "GET", Api + "/apps", Signed(Key, "GET", Api + "/apps", token.Token, rig.Now - 4000, 4));
        Assert.Equal("signature_expired", old.Json["code"]!.GetValue<string>());
        var other = SigningKey.FromSeed([.. Enumerable.Repeat((byte)9, 32)]);
        var wrong = await Raw(rig.Server, "GET", Api + "/apps", Signed(other, "GET", Api + "/apps", token.Token, rig.Now, 5));
        Assert.Equal("signature_invalid", wrong.Json["code"]!.GetValue<string>());
    }

    [Fact]
    public async Task ABodyThatIsNotItsDigestIsRefused()
    {
        await using var rig = await Rig.StartAsync();
        using var transport = new HttpTransport();
        var token = await rig.PairAsync(rig.Client(transport), Key);
        var path = Api + "/apps/missing?platform=switch";
        var body = Encoding.UTF8.GetBytes("""{"schema":1,"installed":[],"want":["base"]}""");
        var signed = Key.SignRequest(
            "POST",
            "http://127.0.0.1:8080" + path,
            "Bearer " + token.Token,
            Encoding.UTF8.GetBytes("""{"schema":1,"installed":[],"want":["update"]}"""),
            rig.Now,
            Signatures.NewNonce(Enumerable.Repeat((byte)6, 16).ToArray()));
        var headers = Headers.Of(signed.ToDictionary());
        headers.Set("Authorization", "Bearer " + token.Token);
        headers.Set("Content-Type", "application/json");
        var answer = await Raw(rig.Server, "POST", path, headers, body: body);

        // the signature covers the digest of another body: the digest is checked once the signature is
        Assert.Equal(422, answer.Status);
        Assert.Equal("digest_mismatch", answer.Json["code"]!.GetValue<string>());
    }

    [Fact]
    public async Task ATokenWithoutAKeyIsTakenWhereKeysAreNotAsked()
    {
        await using var rig = await Rig.StartAsync();
        using var transport = new HttpTransport();
        var client = rig.Client(transport);
        var plain = await rig.PairAsync(client, null);
        Assert.NotEqual(true, plain.Bound);
        Assert.Equal(10, (await client.AppsAsync().ToListAsync()).Count);
    }

    [Fact]
    public async Task AFrozenAccountMayDoNothingAndARemovedOneIsUnknown()
    {
        await using var rig = await Rig.StartAsync();
        using var transport = new HttpTransport();
        var client = rig.Client(transport);
        await rig.PairAsync(client, null);
        rig.Accounts.SetFrozen("mila", true);
        var frozen = await Assert.ThrowsAsync<ProblemException>(() => client.AppsAsync().ToListAsync().AsTask());
        Assert.Equal("account_frozen", frozen.Code);
        rig.Accounts.SetFrozen("mila", false);
        Assert.Equal(10, (await client.AppsAsync().ToListAsync()).Count);
        Assert.True(rig.Accounts.Remove("mila"));
        var gone = await Assert.ThrowsAsync<ProblemException>(() => client.AppsAsync().ToListAsync().AsTask());
        Assert.Equal(401, gone.Status);
    }

    [Fact]
    public async Task ARevokedTokenIsNoMore()
    {
        await using var rig = await Rig.StartAsync();
        using var transport = new HttpTransport();
        var client = rig.Client(transport);
        var token = await rig.PairAsync(client, null);
        Assert.True(await rig.Tokens.RevokeAsync(TokenStore.Hash(token.Token)));
        var error = await Assert.ThrowsAsync<ProblemException>(() => client.AppsAsync().ToListAsync().AsTask());
        Assert.Equal(401, error.Status);
    }

    [Fact]
    public async Task ATokenIsKeptAsAHashAndSaysWhoHoldsIt()
    {
        await using var rig = await Rig.StartAsync();
        using var transport = new HttpTransport();
        var token = await rig.PairAsync(rig.Client(transport), Key, device: "Living room");
        var kept = await rig.Tokens.ListAsync();
        var (hash, record) = Assert.Single(kept);
        Assert.Equal(TokenStore.Hash(token.Token), hash);
        Assert.DoesNotContain(token.Token, hash, StringComparison.Ordinal);
        Assert.Equal("mila", record.Account);
        Assert.Equal("Living room", record.Device);
        Assert.Matches("^d_[0-9a-f]{16}$", record.Id);
        Assert.Equal(Key.PublicKey.ToArray(), record.Key);
        Assert.Null(record.Invitation);
    }

    [Fact]
    public async Task ARefusedDeviceIsToldSo()
    {
        await using var rig = await Rig.StartAsync();
        using var transport = new HttpTransport();
        var client = rig.Client(transport);
        var pairing = await client.PairAsync("Test console", ["library"]);
        Assert.True(rig.Server.RefusePairing(rig.Server.PendingPairings().Single().Id));
        var error = await Assert.ThrowsAsync<ProblemException>(() => client.PollPairingAsync(pairing));
        Assert.Equal(410, error.Status);
        Assert.Empty(rig.Server.PendingPairings());
        Assert.False(rig.Server.RefusePairing("pr_nothing"));
    }

    [Fact]
    public async Task AnApprovalHoldsWhatTheAccountHolds()
    {
        await using var rig = await Rig.StartAsync();
        using var transport = new HttpTransport();
        var client = rig.Client(transport);
        var pairing = await client.PairAsync("Test console", ["library", "saves"], new PairOptions { Bearer = true });
        var id = rig.Server.PendingPairings().Single().Id;
        var missing = await Assert.ThrowsAsync<ServerProblemException>(() => rig.Server.ApprovePairingAsync(id, "nobody"));
        Assert.Equal(404, missing.Status);
        var narrowed = await Assert.ThrowsAsync<ServerProblemException>(() => rig.Server.ApprovePairingAsync(id, "mila", ["saves"]));
        Assert.Equal(400, narrowed.Status);
        rig.Accounts.SetFrozen("mila", true);
        var frozen = await Assert.ThrowsAsync<ServerProblemException>(() => rig.Server.ApprovePairingAsync(id, "mila"));
        Assert.Equal(403, frozen.Status);
        rig.Accounts.SetFrozen("mila", false);

        // the account holds `library`, not `saves`
        Assert.Equal(["library"], await rig.Server.ApprovePairingAsync(id, "mila"));
        var again = await Assert.ThrowsAsync<ServerProblemException>(() => rig.Server.ApprovePairingAsync(id, "mila"));
        Assert.Equal(404, again.Status);
        rig.Now += 2;
        Assert.Equal(["library"], (await client.PollPairingAsync(pairing))!.Scopes);
    }

    [Fact]
    public async Task APairingRequestIsChecked()
    {
        await using var rig = await Rig.StartAsync();
        async Task<Answer> Begin(JsonObject doc) => await Raw(rig.Server, "POST", Api + "/pairing", json: doc);
        Assert.Equal(400, (await Begin(Start1(new JsonObject { ["scopes"] = new JsonArray() }))).Status);
        Assert.Equal(400, (await Begin(Start1(new JsonObject { ["scopes"] = new JsonArray("nothing") }))).Status);
        Assert.Equal(400, (await Begin(Start1(new JsonObject { ["scopes"] = "library" }))).Status);
        Assert.Equal(400, (await Begin(Start1(new JsonObject { ["device"] = string.Empty }))).Status);
        Assert.Equal(400, (await Begin(Start1(new JsonObject { ["device"] = "a\u0007b" }))).Status);
        Assert.Equal(400, (await Begin(Start1(new JsonObject { ["device"] = new string('x', 513) }))).Status);
        var small = new JsonObject { ["alg"] = "ed25519", ["public_key"] = Convert.ToBase64String(new byte[32]) };
        Assert.Equal(400, (await Begin(Start1(new JsonObject { ["key"] = small }))).Status);
        var rsa = new JsonObject { ["alg"] = "rsa", ["public_key"] = Key.PublicKeyBase64 };
        Assert.Equal(400, (await Begin(Start1(new JsonObject { ["key"] = rsa }))).Status);
        Assert.Equal(400, (await Begin(Start1(new JsonObject { ["key"] = null }))).Status);
        Assert.Equal(400, (await Begin(Start1(new JsonObject { ["invitation"] = 7 }))).Status);
        Assert.Equal(405, (await Raw(rig.Server, "GET", Api + "/pairing")).Status);
        Assert.Equal(405, (await Raw(rig.Server, "POST", Api + "/pairing/abc")).Status);

        var ok = await Begin(Start1(new JsonObject { ["scopes"] = new JsonArray("library", "library"), ["key"] = Key.Document.ToJson() }));
        Assert.Equal(200, ok.Status);
        Assert.Equal("no-store", ok.Headers["Cache-Control"]);
        var code = ok.Json["code"]!.GetValue<string>();
        Assert.Matches("^[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}$", code);
        Assert.Equal("http://127.0.0.1:8080/pair", ok.Json["verify"]!.GetValue<string>());
        Assert.Equal("http://127.0.0.1:8080/pair?code=" + code, ok.Json["verify_complete"]!.GetValue<string>());
        Assert.StartsWith(DemoLibrary.Base + "/v1/pairing/p_", ok.Json["poll"]!.GetValue<string>(), StringComparison.Ordinal);
        Assert.Equal(1, ok.Json["interval"]!.GetValue<int>());
        Assert.Equal(600, ok.Json["expires"]!.GetValue<int>());
        Assert.Equal(["library"], rig.Server.PendingPairings().Single().Scopes);
    }

    [Fact]
    public async Task APairingEndsWhenItsCodeDoes()
    {
        await using var rig = await Rig.StartAsync();
        using var transport = new HttpTransport();
        var client = rig.Client(transport);
        var pairing = await client.PairAsync("Test console", ["library"]);
        rig.Now += 601;
        Assert.Empty(rig.Server.PendingPairings());
        var error = await Assert.ThrowsAsync<ProblemException>(() => client.PollPairingAsync(pairing));
        Assert.Equal(410, error.Status);
    }

    [Fact]
    public async Task APollIsNotAnsweredFasterThanTheInterval()
    {
        await using var rig = await Rig.StartAsync(auth => new ServerAuth(auth.Accounts, auth.Tokens) { PairInterval = 5 });
        using var transport = new HttpTransport();
        var client = rig.Client(transport);
        var pairing = await client.PairAsync("Test console", ["library"]);
        Assert.Null(await client.PollPairingAsync(pairing));
        var error = await Assert.ThrowsAsync<ProblemException>(() => client.PollPairingAsync(pairing));
        Assert.Equal(429, error.Status);
        Assert.True(error.RetryAfter > 0);
        rig.Now += 4;
        Assert.Null(await client.PollPairingAsync(pairing));
    }

    [Fact]
    public async Task AnAddressMayStartOnlySoManyPairings()
    {
        await using var rig = await Rig.StartAsync(auth => new ServerAuth(auth.Accounts, auth.Tokens) { PairRate = (3, 60) });
        var statuses = new List<int>();
        for (var i = 0; i < 5; i++)
        {
            statuses.Add((await Raw(rig.Server, "POST", Api + "/pairing", json: Start1())).Status);
        }

        Assert.Equal([200, 200, 200, 429, 429], statuses);
        var other = await Raw(rig.Server, "POST", Api + "/pairing", json: Start1(), remote: "192.0.2.7");
        Assert.Equal(200, other.Status);
        rig.Now += 61;
        Assert.Equal(200, (await Raw(rig.Server, "POST", Api + "/pairing", json: Start1())).Status);
        var mapped = await Raw(rig.Server, "POST", Api + "/pairing", json: Start1(), remote: "::ffff:192.0.2.7");
        Assert.Equal(200, mapped.Status);
    }

    [Fact]
    public async Task WrongCodesOnThePageAreCountedAgainstTheAddress()
    {
        await using var rig = await Rig.StartAsync(auth => new ServerAuth(auth.Accounts, auth.Tokens) { PairAttempts = (3, 600) });
        var statuses = new List<int>();
        for (var i = 0; i < 5; i++)
        {
            statuses.Add((await Raw(rig.Server, "GET", "/pair?code=AAAA-BBBB")).Status);
        }

        Assert.Equal([200, 200, 200, 429, 429], statuses);
    }

    [Fact]
    public async Task ThePageShowsTheDeviceAndApprovesNothingByItself()
    {
        await using var rig = await Rig.StartAsync(auth => new ServerAuth(auth.Accounts, auth.Tokens) { Fingerprint = "AB12 CD34" });
        using var transport = new HttpTransport();
        var pairing = await rig.Client(transport).PairAsync("Test <console>", ["library"], new PairOptions { Key = Key });
        var page = await Raw(rig.Server, "GET", "/pair?code=" + pairing.Code.ToLowerInvariant().Replace("-", " ", StringComparison.Ordinal));
        Assert.Equal(200, page.Status);
        Assert.Equal("text/html; charset=utf-8", page.Headers["Content-Type"]);
        Assert.Contains("default-src 'none'", page.Headers["Content-Security-Policy"], StringComparison.Ordinal);
        Assert.Equal("no-store", page.Headers["Cache-Control"]);
        Assert.Contains("Test &lt;console&gt;", page.Text, StringComparison.Ordinal);
        Assert.Contains(Signatures.ShortKeyFingerprint(Key.PublicKey.Span), page.Text, StringComparison.Ordinal);
        Assert.Contains("AB12 CD34", page.Text, StringComparison.Ordinal);
        Assert.Contains("approves nothing", page.Text, StringComparison.Ordinal);
        Assert.Single(rig.Server.PendingPairings());
        Assert.Equal(405, (await Raw(rig.Server, "POST", "/pair", body: [])).Status);
        var head = await Raw(rig.Server, "HEAD", "/pair");
        Assert.Equal(200, head.Status);
        Assert.Empty(head.Text);
        Assert.True(rig.Server.Owns("/pair"));
        Assert.Equal("/pair", rig.Server.PairPath);
        var lookup = rig.Server.PairingByCode(pairing.Code);
        Assert.Equal("Test <console>", lookup!.Device);
        Assert.Null(rig.Server.PairingByCode("ZZZZ-ZZZZ"));
    }

    private sealed class Signed_(string account) : IApprover
    {
        public ValueTask<string?> AccountAsync(ServerRequest request, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult<string?>(account);
    }

    [Fact]
    public async Task ThePageApprovesWhereTheApplicationHasSomeoneSignedIn()
    {
        await using var rig = await Rig.StartAsync(auth => new ServerAuth(auth.Accounts, auth.Tokens) { Approver = new Signed_("mila"), PairInterval = 1 });
        using var transport = new HttpTransport();
        var client = rig.Client(transport);
        var pairing = await client.PairAsync("Test console", ["library", "cheats.write"], new PairOptions { Bearer = true });
        var page = await Raw(rig.Server, "GET", "/pair?code=" + pairing.Code);
        Assert.Contains("Signed in as <b>mila</b>", page.Text, StringComparison.Ordinal);
        var form = FormValue().Match(page.Text).Groups[1].Value;
        var headers = new Headers();
        headers.Set("Content-Type", "application/x-www-form-urlencoded");
        async Task<Answer> Post(string body) => await Raw(rig.Server, "POST", "/pair", headers, body: Encoding.UTF8.GetBytes(body));

        Assert.Equal(403, (await Post("form=nope&action=approve&scope=library")).Status);
        Assert.Equal(400, (await Raw(rig.Server, "POST", "/pair", body: [])).Status);
        var big = await Post("form=" + new string('a', 9000));
        Assert.Equal(413, big.Status);
        var approved = await Post("form=" + Uri.EscapeDataString(form) + "&action=approve&scope=library");
        Assert.Equal(200, approved.Status);
        Assert.Contains("Approved", approved.Text, StringComparison.Ordinal);
        rig.Now += 2;
        var token = await client.PollPairingAsync(pairing);
        Assert.Equal(["library"], token!.Scopes);

        // the form of a pairing that is gone is not one this server can follow
        var late = await Post("form=" + Uri.EscapeDataString(form) + "&action=refuse");
        Assert.Equal(404, late.Status);
        rig.Now += 700;
        var old = await Post("form=" + Uri.EscapeDataString(form) + "&action=refuse");
        Assert.Equal(403, old.Status);
    }

    [Fact]
    public async Task APageToApproveAsksForSomeoneSignedIn()
    {
        await using var rig = await Rig.StartAsync(auth => new ServerAuth(auth.Accounts, auth.Tokens) { Approver = new Signed_("nobody") });
        var headers = new Headers();
        headers.Set("Content-Type", "application/x-www-form-urlencoded");
        var answer = await Raw(rig.Server, "POST", "/pair", headers, body: Encoding.UTF8.GetBytes("form=x&action=approve"));
        Assert.Equal(401, answer.Status);
        var page = await Raw(rig.Server, "GET", "/pair");
        Assert.Contains("sign in to this server", page.Text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AServerThatBindsEveryTokenToAKeySaysSo()
    {
        await using var rig = await Rig.StartAsync(auth => new ServerAuth(auth.Accounts, auth.Tokens) { BearerOnly = false });
        var hello = await Raw(rig.Server, "GET", Api + "/");
        Assert.True(JsonNode.DeepEquals(hello.Json["auth"], JsonNode.Parse("""{"bearer_only":false,"skew":300}""")));
        var answer = await Raw(rig.Server, "POST", Api + "/pairing", json: Start1());
        Assert.Equal(400, answer.Status);
        Assert.Equal("key_required", answer.Json["code"]!.GetValue<string>());

        // and a token of an older server, without a key, is not taken
        var plain = new TokenRecord { Id = "d_0", Account = "mila", Device = "old", Scopes = ["library"], Created = rig.Now };
        await rig.Tokens.InsertAsync(TokenStore.Hash("et_old"), plain);
        var headers = new Headers();
        headers.Set("Authorization", "Bearer et_old");
        var refused = await Raw(rig.Server, "GET", Api + "/apps", headers);
        Assert.Equal(401, refused.Status);
        Assert.Equal("signature_required", refused.Json["code"]!.GetValue<string>());
    }

    [Fact]
    public async Task ATokenLivesAsLongAsItIsGivenAndThenItIsNoMore()
    {
        await using var rig = await Rig.StartAsync(auth => new ServerAuth(auth.Accounts, auth.Tokens) { TokenLifetime = 100, PairInterval = 1 });
        using var transport = new HttpTransport();
        var client = rig.Client(transport);
        var token = await rig.PairAsync(client, null);
        Assert.Equal(100, token.Expires);
        Assert.Equal(10, (await client.AppsAsync().ToListAsync()).Count);
        rig.Now += 101;
        var error = await Assert.ThrowsAsync<ProblemException>(() => client.AppsAsync().ToListAsync().AsTask());
        Assert.Equal(401, error.Status);
    }

    [Fact]
    public async Task AnInvitationPairsADeviceWithoutAnyoneApproving()
    {
        await using var rig = await Rig.StartAsync(admin: (accounts, auth) => new ServerAuth(accounts, auth.Tokens) { Admin = accounts, PairInterval = 1 });
        var admin = rig.Accounts;
        await admin.CreateInvitationAsync(new AccountInvitation
        {
            Id = "i_one",
            Code = "ABCD-EFGH-JKLM-NPQR",
            User = "mila",
            Scopes = ["library"],
            Expires = rig.Now + 3600,
            Devices = 2,
            Created = rig.Now,
            Note = "for the living room",
        });
        using var transport = new HttpTransport();
        var client = rig.Client(transport);
        var pairing = await client.PairAsync("Living room", ["library", "cheats.write"], new PairOptions { Bearer = true, Invitation = "abcd efgh-jklm npqr" });

        // approved at once: the first poll gives the token
        var token = await client.PollPairingAsync(pairing);
        Assert.Equal(["library"], token!.Scopes);
        Assert.Equal(10, (await client.AppsAsync().ToListAsync()).Count);
        var (_, record) = Assert.Single(await rig.Tokens.ListAsync());
        Assert.Equal("i_one", record.Invitation);
        Assert.Equal("mila", record.Account);
        Assert.Equal(1, (await admin.InvitationsAsync()).Single().Used);

        // a second device, then it is used up
        using var other = new HttpTransport();
        var second = await rig.Client(other).PairAsync("Bedroom", ["library"], new PairOptions { Bearer = true, Invitation = "ABCDEFGHJKLMNPQR" });
        Assert.NotNull(await rig.Client(other).PollPairingAsync(second));
        var gone = await Assert.ThrowsAsync<ProblemException>(() => rig.Client(other).PairAsync("Kitchen", ["library"], new PairOptions { Bearer = true, Invitation = "ABCDEFGHJKLMNPQR" }));
        Assert.Equal(410, gone.Status);
        Assert.Equal(2, (await admin.InvitationsAsync()).Single().Used);
    }

    [Fact]
    public async Task AnInvitationThatIsNotOneIsGoneAndTheTriesAreCounted()
    {
        await using var rig = await Rig.StartAsync(
            tune: auth => new ServerAuth(auth.Accounts, auth.Tokens) { Admin = auth.Admin, PairAttempts = (2, 600) },
            admin: (accounts, auth) => new ServerAuth(accounts, auth.Tokens) { Admin = accounts });
        var admin = rig.Accounts;
        await admin.CreateInvitationAsync(new AccountInvitation { Id = "i_old", Code = "ABCDEFGHJKLMNPQR", User = "mila", Scopes = ["library"], Expires = rig.Now - 1, Devices = 1, Created = rig.Now - 100 });
        await admin.CreateInvitationAsync(new AccountInvitation { Id = "i_none", Code = "2222333344445555", User = "mila", Scopes = ["cheats.write"], Expires = rig.Now + 100, Devices = 1, Created = rig.Now });
        Task<Answer> Begin(string code) => Raw(rig.Server, "POST", Api + "/pairing", json: Start1(new JsonObject { ["invitation"] = code }));

        // expired, unknown, then the tries are counted
        Assert.Equal(410, (await Begin("ABCDEFGHJKLMNPQR")).Status);
        Assert.Equal(410, (await Begin("ZZZZZZZZZZZZZZZZ")).Status);
        Assert.Equal(429, (await Begin("ZZZZZZZZZZZZZZZZ")).Status);
        Assert.Empty(rig.Server.PendingPairings());
        Assert.Empty(await rig.Tokens.ListAsync());
    }

    [Fact]
    public async Task AnInvitationHoldsNoneOfWhatTheDeviceAsksForIsABadRequest()
    {
        await using var rig = await Rig.StartAsync(admin: (accounts, auth) => new ServerAuth(accounts, auth.Tokens) { Admin = accounts });
        var admin = rig.Accounts;
        await admin.CreateInvitationAsync(new AccountInvitation { Id = "i_cheats", Code = "2222333344445555", User = "mila", Scopes = ["cheats.write"], Expires = rig.Now + 100, Devices = 1, Created = rig.Now });
        var answer = await Raw(rig.Server, "POST", Api + "/pairing", json: Start1(new JsonObject { ["invitation"] = "2222-3333-4444-5555" }));
        Assert.Equal(400, answer.Status);

        // nothing was spent
        Assert.Equal(0, (await admin.InvitationsAsync()).Single().Used);
    }

    [Fact]
    public async Task AServerWithoutAdminKnowsNoInvitation()
    {
        await using var rig = await Rig.StartAsync();
        var answer = await Raw(rig.Server, "POST", Api + "/pairing", json: Start1(new JsonObject { ["invitation"] = "ABCD-EFGH" }));
        Assert.Equal(410, answer.Status);
    }

    [Fact]
    public async Task AServerWithoutAuthDoesNotPair()
    {
        var server = new LanternServer(DemoLibrary.Create(), Served.Options());
        Assert.Equal(404, (await Raw(server, "POST", Api + "/pairing", json: Start1())).Status);
        Assert.Equal(404, (await Raw(server, "GET", "/pair")).Status);
        Assert.False(server.Owns("/pair"));
        Assert.Null(server.PairPath);
        Assert.Empty(server.PendingPairings());
        Assert.False(server.RefusePairing("pr_x"));
        Assert.Equal(404, (await Assert.ThrowsAsync<ServerProblemException>(() => server.ApprovePairingAsync("pr_x", "mila"))).Status);
        var hello = await Raw(server, "GET", Api + "/");
        Assert.Equal(0, hello.Json["features"]!["pairing"]!.GetValue<int>());
        Assert.False(hello.Json.ContainsKey("auth"));
    }

    [Fact]
    public void WhatTheAuthMustBeIsChecked()
    {
        ServerAuth Make(Func<ServerAuth, ServerAuth> tune) => tune(new ServerAuth(new MemoryAccounts(), new MemoryTokens()));
        LanternServer Build(ServerAuth auth) => new(DemoLibrary.Create(), Served.Options() with { Auth = auth });
        Build(Make(a => a));
        ServerAuth[] bad =
        [
            new(new MemoryAccounts(), new MemoryTokens()) { Skew = 59 },
            new(new MemoryAccounts(), new MemoryTokens()) { Skew = 901 },
            new(new MemoryAccounts(), new MemoryTokens()) { PairInterval = 0 },
            new(new MemoryAccounts(), new MemoryTokens()) { PairInterval = 61 },
            new(new MemoryAccounts(), new MemoryTokens()) { PairExpires = 601 },
            new(new MemoryAccounts(), new MemoryTokens()) { PairPath = "pair" },
            new(new MemoryAccounts(), new MemoryTokens()) { PairPath = "/" },
            new(new MemoryAccounts(), new MemoryTokens()) { PairRate = (0, 60) },
            new(new MemoryAccounts(), new MemoryTokens()) { PairAttempts = (3, 0) },
            new(new MemoryAccounts(), new MemoryTokens()) { Spki = "abc" },
            new(new MemoryAccounts(), new MemoryTokens()) { TokenLifetime = 0 },
        ];
        foreach (var auth in bad)
        {
            Assert.Throws<DocumentException>(() => Build(auth));
        }
    }

    [Fact]
    public void AKeyOfSmallOrderOrOffTheCurveIsNotADeviceKey()
    {
        Assert.True(Signatures.AcceptableDeviceKey(Key.PublicKey.Span));
        Assert.False(Signatures.AcceptableDeviceKey(new byte[32]));
        Assert.False(Signatures.AcceptableDeviceKey([1, .. new byte[31]]));
        Assert.False(Signatures.AcceptableDeviceKey(Key.PublicKey.Span[..31]));
        var off = new byte[32];
        off[0] = 2; // y = 2 is not the y of a point of the curve
        Assert.False(Signatures.AcceptableDeviceKey(off));
        var all = new byte[32];
        Array.Fill(all, (byte)0xff);
        Assert.False(Signatures.AcceptableDeviceKey(all));
    }

    // N7: the invitation was used up and a token stored before the table of waiting pairings said it was full.
    [Fact]
    public async Task AFullTableOfPairingsDoesNotUseUpAnInvitation()
    {
        await using var rig = await Rig.StartAsync(
            tune: auth => new ServerAuth(auth.Accounts, auth.Tokens) { Admin = auth.Admin, PairRate = (100000, 60) },
            admin: (accounts, auth) => new ServerAuth(accounts, auth.Tokens) { Admin = accounts });
        await rig.Accounts.CreateInvitationAsync(new AccountInvitation { Id = "i_one", Code = "ABCDEFGHJKLMNPQR", User = "mila", Scopes = ["library"], Expires = rig.Now + 100, Devices = 1, Created = rig.Now });
        for (var i = 0; i < 1000; i++)
        {
            Assert.Equal(200, (await Raw(rig.Server, "POST", Api + "/pairing", json: Start1())).Status);
        }

        var full = await Raw(rig.Server, "POST", Api + "/pairing", json: Start1(new JsonObject { ["invitation"] = "ABCDEFGHJKLMNPQR" }));
        Assert.Equal(429, full.Status);
        Assert.Equal(0, (await rig.Accounts.InvitationsAsync()).Single().Used);
        Assert.Empty(await rig.Tokens.ListAsync());
    }

    [Fact]
    public async Task ThePendingPairingsAreKeptWithinALimit()
    {
        await using var rig = await Rig.StartAsync(auth => new ServerAuth(auth.Accounts, auth.Tokens) { PairRate = (100000, 60) });
        for (var i = 0; i < 1000; i++)
        {
            var made = await Raw(rig.Server, "POST", Api + "/pairing", json: Start1());
            Assert.Equal(200, made.Status);
        }

        var full = await Raw(rig.Server, "POST", Api + "/pairing", json: Start1());
        Assert.Equal(429, full.Status);
        Assert.Equal(1000, rig.Server.PendingPairings().Count);
        Assert.Equal(1000, rig.Server.PendingPairings().Select(p => p.Code).Distinct().Count());
    }

    [Fact]
    public async Task AFailureOfTheTokenStoreLeavesThePairingWaiting()
    {
        var accounts = new MemoryAccounts();
        accounts.Insert(new AccountInfo("mila", ["library"]));
        var failing = new FailingTokens();
        var server = new LanternServer(DemoLibrary.Create(), Served.Options() with { Auth = new ServerAuth(accounts, failing) });
        var made = await Raw(server, "POST", Api + "/pairing", json: Start1());
        Assert.Equal(200, made.Status);
        var id = server.PendingPairings().Single().Id;
        var error = await Assert.ThrowsAsync<ServerProblemException>(() => server.ApprovePairingAsync(id, "mila"));
        Assert.Equal(500, error.Status);
        Assert.Single(server.PendingPairings());
    }

    // N8: a cancelled approval left the pairing approved, with no token ever stored.
    [Fact]
    public async Task ACancelledApprovalLeavesThePairingWaiting()
    {
        var accounts = new MemoryAccounts();
        accounts.Insert(new AccountInfo("mila", ["library"]));
        var server = new LanternServer(DemoLibrary.Create(), Served.Options() with { Auth = new ServerAuth(accounts, new FailingTokens(new OperationCanceledException())) });
        await Raw(server, "POST", Api + "/pairing", json: Start1());
        var id = server.PendingPairings().Single().Id;
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => server.ApprovePairingAsync(id, "mila"));
        Assert.Single(server.PendingPairings());
    }

    private sealed class FailingTokens(Exception? error = null) : ITokens
    {
        public ValueTask InsertAsync(string hash, TokenRecord record, CancellationToken cancellationToken = default) =>
            throw error ?? new InvalidOperationException("the store is down");

        public ValueTask<TokenRecord?> FindAsync(string hash, CancellationToken cancellationToken = default) => ValueTask.FromResult<TokenRecord?>(null);

        public ValueTask<IReadOnlyList<(string Hash, TokenRecord Record)>> ListAsync(CancellationToken cancellationToken = default) =>
            ValueTask.FromResult<IReadOnlyList<(string, TokenRecord)>>([]);

        public ValueTask<bool> RevokeAsync(string hash, CancellationToken cancellationToken = default) => ValueTask.FromResult(false);
    }

    [Fact]
    public async Task AnAuthorizationThatIsNotABearerTokenIsRefused()
    {
        await using var rig = await Rig.StartAsync();
        var headers = new Headers();
        headers.Set("Authorization", "Basic abc");
        var answer = await Raw(rig.Server, "GET", Api + "/apps", headers);
        Assert.Equal(401, answer.Status);
        headers = new Headers();
        headers.Set("Authorization", "Bearer unknown");
        var unknown = await Raw(rig.Server, "GET", Api + "/apps", headers);
        Assert.Equal(401, unknown.Status);
        Assert.Contains("invalid_token", unknown.Headers["WWW-Authenticate"], StringComparison.Ordinal);
    }

    [Fact]
    public void ACodeIsShownInGroupsAndTypedAnyWay()
    {
        Assert.Equal("ABCD-EFGH", PairingText.Shown("ABCDEFGH"));
        Assert.Equal("ABCD-EFGH-JKLM", PairingText.Shown("ABCDEFGHJKLM"));
        Assert.Equal("ABCDEFGH", PairingText.Typed("abcd efgh"));
        Assert.Equal("ABCDEFGH", PairingText.Typed(" ab-cd\tef gh "));
    }

    [GeneratedRegex("name=\"form\" value=\"([^\"]+)\"")]
    private static partial Regex FormValue();
}
