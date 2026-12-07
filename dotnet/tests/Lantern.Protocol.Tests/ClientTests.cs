// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json.Nodes;
using Xunit;

namespace Lantern.Tests;

/// <summary>The client's contact with a server (SPEC.md § 4 to § 5): handshake, token, signed requests, pairing.</summary>
public sealed class ClientTests
{
    private const double ServerTime = 1_793_345_400;

    private static readonly SigningKey DeviceKey = SigningKey.FromSeed(Enumerable.Repeat((byte)5, 32).ToArray());

    private static ClientOptions Options(Func<double>? clock = null)
    {
        var counter = 0;
        return new ClientOptions
        {
            Platform = "switch",
            AcceptLanguage = "fr",
            Clock = clock ?? (() => ServerTime),

            // a different nonce each time, and the same key from the same client
            Entropy = buffer =>
            {
                buffer.Fill(0x42);
                buffer[0] = (byte)Interlocked.Increment(ref counter);
            },
        };
    }

    private static LanternClient Client(FakeTransport transport, Func<double>? clock = null) =>
        new(Say.Host + "/", transport, Options(clock));

    private static TransportResponse Handshake(TransportRequest request) =>
        request.Url == Say.Host + "/.well-known/lantern" ? Say.Json(200, Say.Handshake()) : throw new InvalidOperationException(request.Url);

    [Fact]
    public void PlainHttpIsRefusedExceptToTheLoopback()
    {
        var transport = new FakeTransport(Handshake);
        Assert.Throws<InsecureTransportException>(() => new LanternClient("http://192.168.1.20/", transport));
        Assert.Throws<DocumentException>(() => new LanternClient("shelf", transport));
        Assert.Throws<DocumentException>(() => new LanternClient("https://shelf.example.org/", transport, new ClientOptions { Base = "api" }));
        Assert.Equal("http://127.0.0.1:8080", new LanternClient("http://127.0.0.1:8080/", transport).Root);
        Assert.Equal("https://shelf.example.org", new LanternClient("https://shelf.example.org:443/x", transport).Root);
    }

    [Fact]
    public async Task TheHandshakeIsReadAndSaysWhatTheClientSent()
    {
        var transport = new FakeTransport(Handshake);
        var client = Client(transport);
        Assert.Null(client.Hello);
        var hello = await client.HandshakeAsync();
        Assert.Same(hello, client.Hello);
        Assert.Equal("Living room shelf", hello.Name);
        Assert.True(await client.OffersAsync("pairing"));
        Assert.False(await client.OffersAsync("admin"));
        Assert.False(await client.OffersAsync("unknown"));
        var request = Assert.Single(transport.Requests);
        Assert.Equal("GET", request.Method);
        Assert.Equal("identity", request.Headers["Accept-Encoding"]);
        Assert.Equal("application/json", request.Headers["Accept"]);
        Assert.Equal("fr", request.Headers["Accept-Language"]);
        Assert.Equal("switch", request.Headers["Lantern-Platform"]);
        Assert.Contains("library=1", request.Headers["Accept-Schema"], StringComparison.Ordinal);
        Assert.StartsWith("lantern-protocol/", request.Headers["User-Agent"], StringComparison.Ordinal);
        Assert.False(request.Headers.Contains("Authorization"));
        Assert.False(request.Headers.Contains("Signature"));
    }

    [Fact]
    public async Task AHandshakeIsRefusedWhenItIsNotOneWeRead()
    {
        async Task<LanternException> Run(string body)
        {
            var client = Client(new FakeTransport(_ => Say.Json(200, body)));
            return await Assert.ThrowsAnyAsync<LanternException>(() => client.HandshakeAsync());
        }

        Assert.IsType<NewerSchemaException>(await Run(Say.Handshake(o => o["schema"] = 2)));
        Assert.IsType<DocumentException>(await Run(Say.Handshake(o => o["versions"] = new JsonArray(2))));
        Assert.IsType<DocumentException>(await Run(Say.Handshake(o => o["base"] = "//elsewhere")));
        Assert.IsType<DocumentException>(await Run("[]"));
        Assert.IsType<UnexpectedResponseException>(await Assert.ThrowsAnyAsync<LanternException>(() =>
            Client(new FakeTransport(_ => TransportResponse.Bytes(200, new Headers().Set("Content-Type", "text/html"), "<html>"u8.ToArray()))).HandshakeAsync()));
        var redirect = await Assert.ThrowsAsync<UnexpectedResponseException>(() =>
            Client(new FakeTransport(_ => TransportResponse.Bytes(302, new Headers().Set("Location", "https://evil.example/"), Array.Empty<byte>()))).HandshakeAsync());
        Assert.Equal(302, redirect.Status);
        var problem = await Assert.ThrowsAsync<ProblemException>(() =>
            Client(new FakeTransport(_ => Say.Json(503, Say.Problem(503, "unavailable"), more: ("Retry-After", "7")))).HandshakeAsync());
        Assert.Equal(7, problem.RetryAfter);
    }

    [Fact]
    public async Task ADeprecationIsNotedOnce()
    {
        var transport = new FakeTransport(_ => Say.Json(
            200,
            Say.Handshake(),
            more: [("Deprecation", "@1767225600"), ("Sunset", "Wed, 01 Jul 2027 00:00:00 GMT"), ("Link", "<https://shelf.example.org/migrate>; rel=\"deprecation\"")]));
        var client = Client(transport);
        await client.HandshakeAsync();
        await client.HandshakeAsync();
        var deprecation = Assert.Single(client.Deprecations);
        Assert.Equal("handshake", deprecation.What);
        Assert.Equal("@1767225600", deprecation.Since);
        Assert.Equal("https://shelf.example.org/migrate", deprecation.Link);
    }

    [Fact]
    public async Task ATokenIsSentSignedToTheServerAlone()
    {
        var transport = new FakeTransport(Handshake);
        var client = Client(transport);
        Assert.Throws<DocumentException>(() => client.SetToken("has space"));
        client.SetToken("et_c8V1nQ0xYb", DeviceKey);
        await client.HandshakeAsync();
        var request = transport.Requests[0];
        Assert.Equal("Bearer et_c8V1nQ0xYb", request.Headers["Authorization"]);
        Signatures.VerifyRequest(
            "GET",
            Signatures.TargetUri(request.Url),
            Say.Signed(request),
            DeviceKey.PublicKey.Span,
            withToken: true,
            withBody: false,
            new NonceCache(),
            ServerTime);

        // forgetting the token forgets the key
        client.SetToken(null);
        await client.HandshakeAsync();
        Assert.False(transport.Requests[1].Headers.Contains("Authorization"));
        Assert.False(transport.Requests[1].Headers.Contains("Signature"));

        // a bearer-only token is not signed
        client.SetToken("et_other");
        await client.HandshakeAsync();
        Assert.Equal("Bearer et_other", transport.Requests[2].Headers["Authorization"]);
        Assert.False(transport.Requests[2].Headers.Contains("Signature"));
    }

    [Fact]
    public async Task AnExpiredSignatureIsSignedAgainOnceWithTheServersClock()
    {
        var wrong = ServerTime - 3600;
        var calls = 0;
        var cache = new NonceCache();
        var transport = new FakeTransport(request =>
        {
            calls++;
            try
            {
                Signatures.VerifyRequest("GET", Signatures.TargetUri(request.Url), Say.Signed(request), DeviceKey.PublicKey.Span, true, false, cache, ServerTime);
                return Say.Json(200, Say.Handshake(), date: ServerTime);
            }
            catch (SignatureRefusedException refused)
            {
                var entropyTwice = request.Headers["Signature-Input"];
                Assert.NotNull(entropyTwice);
                return Say.Json(401, Say.Problem(401, refused.Code), date: ServerTime);
            }
        });
        var client = Client(transport, () => wrong);
        client.SetToken("et_c8V1nQ0xYb", DeviceKey);
        await client.HandshakeAsync();
        Assert.Equal(2, calls);
        Assert.InRange(client.Now, ServerTime - 1, ServerTime + 1);
    }

    [Fact]
    public async Task AReplayedNonceIsRetriedOnceAndNoMore()
    {
        var calls = 0;
        var transport = new FakeTransport(_ =>
        {
            calls++;
            return Say.Json(401, Say.Problem(401, "signature_replayed"));
        });
        var client = Client(transport);
        client.SetToken("et_c8V1nQ0xYb", DeviceKey);
        var error = await Assert.ThrowsAsync<ProblemException>(() => client.HandshakeAsync());
        Assert.Equal(ProblemKind.SignatureReplayed, error.Kind);
        Assert.True(error.IsSignature);
        Assert.Equal(2, calls);

        // a refusal of the token itself is not retried
        calls = 0;
        var other = new FakeTransport(_ =>
        {
            calls++;
            return Say.Json(401, Say.Problem(401, "signature_invalid"));
        });
        var again = Client(other);
        again.SetToken("et_c8V1nQ0xYb", DeviceKey);
        await Assert.ThrowsAsync<ProblemException>(() => again.HandshakeAsync());
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task AClockFarOffIsCorrectedAfterTheHandshake()
    {
        var transport = new FakeTransport(_ => Say.Json(200, Say.Handshake(), date: ServerTime));
        var client = Client(transport, () => ServerTime - 1000);
        await client.HandshakeAsync();
        Assert.InRange(client.Now, ServerTime - 1, ServerTime + 1);
        var near = Client(new FakeTransport(_ => Say.Json(200, Say.Handshake(), date: ServerTime)), () => ServerTime - 10);
        await near.HandshakeAsync();
        Assert.InRange(near.Now, ServerTime - 11, ServerTime - 9);
    }

    private sealed class PairingServer
    {
        public required SigningKey Key { get; init; }

        public int Waits { get; set; }

        public Func<TransportRequest, TransportResponse>? Poll { get; set; }

        public List<TransportRequest> Requests { get; } = [];

        public NonceCache Nonces { get; } = new();

        public JsonObject? PairingRequest { get; private set; }

        public TransportResponse Answer(TransportRequest request)
        {
            Requests.Add(request);
            var path = new Uri(request.Url).AbsolutePath;
            switch (request.Method, path)
            {
                case ("GET", "/.well-known/lantern"):
                    return Say.Json(200, Say.Handshake(), "ab".PadRight(64, 'c'), ServerTime);
                case ("POST", "/api/lantern/v1/pairing"):
                    PairingRequest = JsonNode.Parse(request.Body.Span)!.AsObject();
                    Assert.Equal("application/json", request.Headers["Content-Type"]);
                    Assert.False(request.Headers.Contains("Authorization"));
                    return Say.Json(200, Say.PairingCode(), "ab".PadRight(64, 'c'), ServerTime);
                case ("GET", "/api/lantern/v1/pairing/p_4Fh2"):
                    // polling with a key: signed by it, without Authorization (SPEC.md § 5.4)
                    Assert.False(request.Headers.Contains("Authorization"));
                    Signatures.VerifyRequest("GET", Signatures.TargetUri(request.Url), Say.Signed(request), Key.PublicKey.Span, false, false, Nonces, ServerTime);
                    return Poll?.Invoke(request)
                        ?? (Waits-- > 0 ? TransportResponse.Bytes(202, new Headers(), Array.Empty<byte>()) : Say.Json(200, Say.Token(), date: ServerTime));
                default:
                    throw new InvalidOperationException(request.Method + " " + request.Url);
            }
        }
    }

    [Fact]
    public async Task PairingGivesTheCodeThenTheTokenAndARecord()
    {
        var server = new PairingServer { Key = DeviceKey, Waits = 2 };
        var transport = new FakeTransport(server.Answer);
        var client = Client(transport);
        var pairing = await client.PairAsync("Lea's Switch", ["library", "saves", "library"], new PairOptions { Key = DeviceKey, Invitation = "INVITE-CODE" });

        // what was asked
        var asked = server.PairingRequest!;
        Assert.Equal("Lea's Switch", (string)asked["device"]!);
        Assert.Equal(["library", "saves"], asked["scopes"]!.AsArray().Select(s => (string)s!));
        Assert.Equal(DeviceKey.PublicKeyBase64, (string)asked["key"]!["public_key"]!);
        Assert.Equal("ed25519", (string)asked["key"]!["alg"]!);
        Assert.Equal("INVITE-CODE", (string)asked["invitation"]!);

        // what is shown
        Assert.Equal("KQ4M-7TXD", pairing.Code);
        Assert.Equal("https://shelf.example.org/pair", pairing.Verify);
        Assert.Equal("https://shelf.example.org/pair?code=KQ4M-7TXD", pairing.VerifyComplete);
        Assert.Equal("ABCC CCCC CCCC CCCC", pairing.Fingerprint);
        Assert.Equal(TimeSpan.FromSeconds(5), pairing.Interval);
        Assert.Equal(Say.Host + "/api/lantern/v1/pairing/p_4Fh2", pairing.PollUrl);
        Assert.Equal(["ab".PadRight(64, 'c')], transport.Pinned);

        // the poll
        var store = new MemoryServerStore();
        var waits = new List<TimeSpan>();
        var record = await client.WaitForPairingAsync(pairing, store, (span, _) =>
        {
            waits.Add(span);
            return Task.CompletedTask;
        });
        Assert.Equal([TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5)], waits);
        Assert.Equal("et_c8V1nQ0xYb", record.Token);
        Assert.Equal("6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14", record.Uid);
        Assert.Equal(Say.Host + "/", record.Url);
        Assert.Equal("Living room shelf", record.Name);
        Assert.Equal(["library", "saves"], record.Scopes);
        Assert.True(record.Bound);
        Assert.Equal(DeviceKey.SeedBase64, record.Key);
        Assert.Equal(pairing.Spki, record.Spki);
        Assert.Equal("PEGI", (string)record.RatingCap!["system"]!);
        Assert.Matches(@"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$", record.Paired);
        Assert.Equal(record.Uid, (await store.GetAsync(record.Uid))!.Uid);

        // the token is in use from here on, signed
        var last = transport.Requests[^1];
        Assert.Equal("/.well-known/lantern", new Uri(last.Url).AbsolutePath);
        Assert.Equal("Bearer et_c8V1nQ0xYb", last.Headers["Authorization"]);
        Signatures.VerifyRequest("GET", Signatures.TargetUri(last.Url), Say.Signed(last), DeviceKey.PublicKey.Span, true, false, new NonceCache(), ServerTime);
    }

    [Fact]
    public async Task ABearerOnlyPairingSendsNoKeyAndPollsUnsigned()
    {
        JsonObject? request = null;
        var transport = new FakeTransport(r =>
        {
            var path = new Uri(r.Url).AbsolutePath;
            if (path == "/.well-known/lantern")
            {
                return Say.Json(200, Say.Handshake());
            }

            if (r.Method == "POST")
            {
                request = JsonNode.Parse(r.Body.Span)!.AsObject();
                return Say.Json(200, Say.PairingCode());
            }

            Assert.False(r.Headers.Contains("Signature"));
            return Say.Json(200, Say.Token(o => o["bound"] = false));
        });
        var client = Client(transport);
        var pairing = await client.PairAsync("Den", ["library"], new PairOptions { Bearer = true });
        Assert.Null(pairing.Key);
        Assert.False(request!.ContainsKey("key"));
        var token = await client.PollPairingAsync(pairing);
        Assert.Equal("et_c8V1nQ0xYb", token!.Token);
        await client.HandshakeAsync();
        Assert.False(transport.Requests[^1].Headers.Contains("Signature"));
        Assert.Equal("Bearer et_c8V1nQ0xYb", transport.Requests[^1].Headers["Authorization"]);
    }

    [Fact]
    public async Task AKeyIsMadeWhenNoneIsGivenFromTheEntropyOfTheClient()
    {
        var server = new PairingServer { Key = SigningKey.Generate(b => { b.Fill(0x42); b[0] = 1; }) };
        var client = Client(new FakeTransport(server.Answer));
        var pairing = await client.PairAsync("Den", ["library"]);
        Assert.Equal(server.Key.KeyId, pairing.Key!.KeyId);
        Assert.Equal(server.Key.PublicKeyBase64, (string)server.PairingRequest!["key"]!["public_key"]!);
        Assert.NotNull(await client.PollPairingAsync(pairing));
    }

    [Fact]
    public async Task SlowDownLengthensTheWaitAndTheCodeThatRanOutEnds()
    {
        var server = new PairingServer { Key = DeviceKey };
        var polls = 0;
        server.Poll = _ => ++polls switch
        {
            1 => Say.Json(429, Say.Problem(429, "slow_down"), more: ("Retry-After", "12")),
            _ => Say.Json(200, Say.Token()),
        };
        var client = Client(new FakeTransport(server.Answer));
        var pairing = await client.PairAsync("Den", ["library"], new PairOptions { Key = DeviceKey });
        var waits = new List<TimeSpan>();
        await client.WaitForPairingAsync(pairing, wait: (span, _) =>
        {
            waits.Add(span);
            return Task.CompletedTask;
        });
        Assert.Equal([TimeSpan.FromSeconds(12)], waits);

        var gone = new PairingServer { Key = DeviceKey, Poll = _ => Say.Json(410, Say.Problem(410, "gone")) };
        var other = Client(new FakeTransport(gone.Answer));
        var second = await other.PairAsync("Den", ["library"], new PairOptions { Key = DeviceKey });
        var error = await Assert.ThrowsAsync<ProblemException>(() => other.PollPairingAsync(second));
        Assert.Equal(ProblemKind.Gone, error.Kind);
    }

    [Theory]
    [InlineData("verify", "http://shelf.example.org/pair")]
    [InlineData("verify", "nonsense")]
    [InlineData("verify_complete", "https://elsewhere.example.org/pair?code=KQ4M-7TXD")]
    [InlineData("verify_complete", "https://shelf.example.org/pair?code=OTHER-CODE")]
    [InlineData("poll", "https://elsewhere.example.org/api/lantern/v1/pairing/p_4Fh2")]
    [InlineData("expires", "601")]
    [InlineData("expires", "0")]
    [InlineData("interval", "0")]
    [InlineData("interval", "61")]
    [InlineData("interval", "2147483648")]
    public async Task APairingCodeThatIsNotToBeShownIsRefused(string field, string value)
    {
        var transport = new FakeTransport(r => new Uri(r.Url).AbsolutePath == "/.well-known/lantern"
            ? Say.Json(200, Say.Handshake())
            : Say.Json(200, Say.PairingCode(change: o => o[field] = long.TryParse(value, out var n) ? n : value)));
        var client = Client(transport);
        await Assert.ThrowsAsync<DocumentException>(() => client.PairAsync("Den", ["library"], new PairOptions { Bearer = true }));
    }

    [Fact]
    public async Task APairingAsksForSomethingSensible()
    {
        var client = Client(new FakeTransport(Handshake));
        await Assert.ThrowsAsync<DocumentException>(() => client.PairAsync(" ", ["library"]));
        await Assert.ThrowsAsync<DocumentException>(() => client.PairAsync(new string('x', 513), ["library"]));
        await Assert.ThrowsAsync<DocumentException>(() => client.PairAsync("Den", []));
    }

    [Fact]
    public void AnInvitationLinkIsRead()
    {
        var spki = new string('a', 64);
        var link = Pairings.ParseInvitationLink("https://shelf.example.org:8443/invite?invitation=abcd-efgh-jkmn-pqrs&spki=" + spki.ToUpperInvariant());
        Assert.Equal("https://shelf.example.org:8443/", link.Url);
        Assert.Equal("ABCD-EFGH-JKMN-PQRS", link.Code);
        Assert.Equal(spki, link.Spki);
        Assert.Null(Pairings.ParseInvitationLink("https://shelf.example.org/?invitation=ABCD-EFGH-JKMN-PQRS").Spki);
        Assert.Throws<DocumentException>(() => Pairings.ParseInvitationLink("http://shelf.example.org/?invitation=ABCD-EFGH-JKMN-PQRS"));
        Assert.Throws<DocumentException>(() => Pairings.ParseInvitationLink("https://shelf.example.org/"));
        Assert.Throws<DocumentException>(() => Pairings.ParseInvitationLink("https://shelf.example.org/?invitation=ABCD&spki=" + spki));
        Assert.Throws<DocumentException>(() => Pairings.ParseInvitationLink("https://shelf.example.org/?invitation=ABCD-EFGH-JKMN-PQRS&spki=abc"));
        Assert.Throws<DocumentException>(() => Pairings.ParseInvitationLink("https://shelf.example.org/?invitation=ABCD-EFGH-JKMN-PQRS&invitation=ABCD-EFGH-JKMN-PQRT"));
    }
}
