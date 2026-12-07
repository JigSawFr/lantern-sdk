// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json.Nodes;
using Xunit;

namespace Lantern.Tests;

/// <summary>Mirrors, grants and peers (SPEC.md § 19): the grant vectors, the addresses a client may read, and a file read from a peer or a mirror over scripted transports.</summary>
public sealed class PeerTests
{
    private const string Sha = "3a7bd3e2b4c1f0a9e8d7c6b5a4938271605f4e3d2c1b0a9f8e7d6c5b4a392817";
    private const string Uid = "6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14";
    private const long Now = 1_793_345_400;

    private static readonly byte[] File = [.. Enumerable.Range(0, 5000).Select(i => (byte)(i * 31 % 251))];
    private static readonly string FileSha = Digests.Sha256Hex(File);

    private static SigningKey GrantKey() =>
        SigningKey.FromSeed(Convert.FromHexString(Spec.Vectors("grants").GetProperty("key").GetProperty("seed").GetString()!));

    private static SigningKey Forger() => SigningKey.FromSeed([.. Enumerable.Range(0, 32).Select(i => (byte)(200 - i))]);

    [Fact]
    public void TheGrantPayloadAndSignatureAreTheOnesSigned()
    {
        var v = Spec.Vectors("grants");
        var key = GrantKey();
        Assert.Equal(v.GetProperty("key").GetProperty("public_key").GetString(), key.PublicKeyBase64);
        var payload = v.GetProperty("payload").GetString()!;
        var parsed = JsonNode.Parse(payload)!;
        Assert.Equal(
            payload,
            Encoding.UTF8.GetString(PeerRules.MakeGrantPayload((string)parsed["uid"]!, (string)parsed["sha256"]!, (long)parsed["size"]!, (long)parsed["exp"]!)));
        Assert.Equal(
            v.GetProperty("grant").GetString(),
            PeerRules.SignGrant(key, (string)parsed["uid"]!, (string)parsed["sha256"]!, (long)parsed["size"]!, (long)parsed["exp"]!));
    }

    [Fact]
    public void EachGrantCaseIsServedOrRefusedAsTheSpecificationSays()
    {
        foreach (var c in Spec.Vectors("grants").GetProperty("cases").EnumerateArray())
        {
            var servers = c.GetProperty("servers").EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString()!);
            var payload = PeerRules.VerifyGrant(c.GetProperty("grant").GetString()!, servers, c.GetProperty("peer_time").GetInt64());
            var serves = payload is not null && payload.Sha256 == c.GetProperty("path_sha256").GetString();
            Assert.True(serves == c.GetProperty("serves").GetBoolean(), c.GetProperty("name").GetString());
        }
    }

    [Fact]
    public void OnlyTheCanonicalBytesAreAGrant()
    {
        var good = Spec.Vectors("grants").GetProperty("grant").GetString()!;
        var dot = good.IndexOf('.', StringComparison.Ordinal);
        Assert.Equal(Uid, PeerRules.GrantContents(good)?.Uid);

        // the same object, spelled with a space
        var spaced = Encoding.UTF8.GetString(PeerRules.FromBase64Url(good[..dot])!).Replace("\"exp\":", "\"exp\": ", StringComparison.Ordinal);
        Assert.Null(PeerRules.GrantContents(Signatures.ToBase64Url(Encoding.UTF8.GetBytes(spaced)) + good[dot..]));
        foreach (var bad in new[] { string.Empty, ".", "a.b", good + "x", good.Replace(".", "..", StringComparison.Ordinal), new string('x', 2000) })
        {
            Assert.Null(PeerRules.GrantContents(bad));
        }
    }

    [Fact]
    public void GrantsAreWrittenWithTheChecksOfSection193()
    {
        Assert.Throws<DocumentException>(() => PeerRules.MakeGrantPayload(Uid, "ABC", 1, 1));
        Assert.Throws<DocumentException>(() => PeerRules.MakeGrantPayload(Uid, Sha, -1, 1));
        Assert.Throws<DocumentException>(() => PeerRules.MakeGrantPayload(Uid, Sha, 1, 1L << 60));
        Assert.Contains("\"uid\":\"a\\\"b\"", Encoding.UTF8.GetString(PeerRules.MakeGrantPayload("a\"b", Sha, 1, 2)), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("10.0.0.1", true)]
    [InlineData("172.16.0.1", true)]
    [InlineData("172.31.255.255", true)]
    [InlineData("192.168.1.20", true)]
    [InlineData("fd12:3456::1", true)]
    [InlineData("[fc00::1]", true)]
    [InlineData("fe80::1", true)]
    [InlineData("fe80::1%eth0", true)]
    [InlineData("[fe80::1%25eth0]", true)]
    [InlineData("::ffff:192.168.1.2", true)]
    [InlineData("8.8.8.8", false)]
    [InlineData("172.32.0.1", false)]
    [InlineData("172.15.0.1", false)]
    [InlineData("192.169.0.1", false)]
    [InlineData("11.0.0.1", false)]
    [InlineData("2001:db8::1", false)]
    [InlineData("fec0::1", false)]
    [InlineData("example.org", false)]
    [InlineData("localhost", false)]
    [InlineData("", false)]
    [InlineData("10.0.0", false)]
    [InlineData("::ffff:8.8.8.8", false)]
    public void APrivateNetworkIsTheRangesOfSection192(string host, bool expected) =>
        Assert.Equal(expected, PeerRules.IsPrivateAddress(host));

    [Fact]
    public void PlainHttpGoesToAPrivateNetworkOrToLoopbackOnly()
    {
        Assert.True(PeerRules.PlainHttpToPeer("192.168.1.2"));
        Assert.True(PeerRules.PlainHttpToPeer("127.0.0.1"));
        Assert.True(PeerRules.PlainHttpToPeer("::1"));
        Assert.False(PeerRules.PlainHttpToPeer("8.8.8.8"));
        Assert.False(PeerRules.PlainHttpToPeer("example.org"));
    }

    [Theory]
    [InlineData("https://mirror.example.org/f", true)]
    [InlineData("https://mirror.example.org:8443/f?x=1", true)]
    [InlineData("http://192.168.1.4/f", true)]
    [InlineData("http://127.0.0.1:9000/f", true)]
    [InlineData("http://[fd00::1]/f", true)]
    [InlineData("HTTPS://mirror.example.org/f", true)]
    [InlineData("http://mirror.example.org/f", false)]
    [InlineData("http://8.8.8.8/f", false)]
    [InlineData("ftp://mirror.example.org/f", false)]
    [InlineData("https://user:pw@mirror.example.org/f", false)]
    [InlineData("https://user@mirror.example.org/f", false)]
    [InlineData("https://mirror.example.org/f#frag", false)]
    [InlineData("https://mirror.example.org/a b", false)]
    [InlineData("https://mirror.example.org\\f", false)]
    [InlineData("/relative", false)]
    [InlineData("https:///f", false)]
    [InlineData("", false)]
    public void AMirrorIsHttpsOrHttpAtAPrivateAddressWithNoCredentials(string address, bool expected) =>
        Assert.Equal(expected, PeerRules.MirrorAllowed(address));

    [Fact]
    public void AMirrorAddressAbove4096BytesIsNotRead() =>
        Assert.False(PeerRules.MirrorAllowed("https://" + new string('a', 5000) + ".example.org/"));

    [Fact]
    public void AtMostEightMirrorsThoseThatMayBeRead()
    {
        var mirrors = Enumerable.Range(0, 12)
            .Select(i => new Mirror { Url = i == 1 ? "http://8.8.8.8/f" : $"https://m{i}.example.org/f" })
            .ToList();
        var usable = PeerRules.UsableMirrors(mirrors);
        Assert.Equal(7, usable.Count); // eight looked at, one refused
        Assert.Equal("https://m0.example.org/f", usable[0]);
    }

    [Fact]
    public void APeersUrlWithTheZoneOfALinkLocalAddress()
    {
        Assert.Equal("http://192.168.1.5:8080/lantern", PeerRules.PeerUrl("192.168.1.5", 8080, "/lantern/", false));
        Assert.Equal("https://8.8.8.8:443/lantern", PeerRules.PeerUrl("8.8.8.8", 443, "/lantern", true));
        Assert.Equal("http://[fd00::5]:80/x", PeerRules.PeerUrl("fd00::5", 80, "/x", false));
        Assert.Equal("http://[fe80::1%25eth0]:80/x", PeerRules.PeerUrlZone("fe80::1", "eth0", 80, "/x", false));
        Assert.Equal("http://[fe80::1%25we%20ird]:80/x", PeerRules.PeerUrlZone("fe80::1", "we ird", 80, "/x", false));
        Assert.Equal("http://[fd00::1]:80/x", PeerRules.PeerUrlZone("fd00::1", "eth0", 80, "/x", false)); // a zone on another address is dropped
        Assert.Throws<InsecureTransportException>(() => PeerRules.PeerUrl("8.8.8.8", 80, "/x", false));
    }

    [Fact]
    public void AFilesAddressOnAPeerIsCheckedAgain()
    {
        Assert.Equal(
            "http://192.168.1.5:8080/lantern/v1/blobs/sha256/" + Sha,
            PeerRules.BlobUrl("http://192.168.1.5:8080/lantern/", Sha));
        Assert.Throws<InsecureTransportException>(() => PeerRules.BlobUrl("http://8.8.8.8/x", Sha));
        Assert.Throws<InsecureTransportException>(() => PeerRules.BlobUrl("https://203.0.113.9:47116/lantern", Sha));
        Assert.Throws<InsecureTransportException>(() => PeerRules.BlobUrl("https://peer.example.org/lantern", Sha));
        Assert.StartsWith("https://192.168.1.5", PeerRules.BlobUrl("https://192.168.1.5:8080/lantern", Sha), StringComparison.Ordinal);
        foreach (var bad in new[] { "ftp://192.168.1.5/x", "https://u:p@h/x", "https://h/x?q=1", "https://h/x#f", "nothing" })
        {
            Assert.Throws<DocumentException>(() => PeerRules.BlobUrl(bad, Sha));
        }

        Assert.Throws<DocumentException>(() => PeerRules.BlobUrl("https://h/x", "ABC"));
    }

    // ---- a grant of the server, and a file from a peer or a mirror

    private static string ShelfHello(long lifetime = 600, bool peers = true) => Say.Handshake(o =>
    {
        if (peers)
        {
            o["peers"] = new JsonObject { ["key"] = GrantKey().PublicKeyBase64, ["grant_lifetime"] = lifetime };
        }
        else
        {
            o.Remove("peers");
        }
    });

    private static string GrantDocument(SigningKey? by = null, long? exp = null, string? forSha = null, long? size = null) =>
        new JsonObject
        {
            ["schema"] = 1,
            ["sha256"] = forSha ?? FileSha,
            ["size"] = size ?? File.Length,
            ["grant"] = PeerRules.SignGrant(by ?? GrantKey(), Uid, forSha ?? FileSha, size ?? File.Length, exp ?? Now + 600),
            ["expires"] = "2026-10-30T09:40:00Z",
        }.ToJsonString();

    private static (LanternClient Client, FakeTransport Transport) ClientWith(string handshake, string grant, Func<TransportRequest, TransportResponse>? files = null)
    {
        var transport = new FakeTransport(request =>
        {
            var path = Shelf.Path(request);
            return path == "/.well-known/lantern" ? Say.Json(200, handshake)
                : path.StartsWith("/api/lantern/v1/grants/sha256/", StringComparison.Ordinal) ? Say.Json(200, grant)
                : files is not null && path.StartsWith("/api/lantern/v1/files/", StringComparison.Ordinal) ? files(request)
                : Say.Json(404, Say.Problem(404, "not_found"));
        });
        return (Shelf.Client(transport), transport);
    }

    [Fact]
    public async Task AGrantThatHoldsIsGiven()
    {
        var (client, _) = ClientWith(ShelfHello(), GrantDocument());
        Assert.Equal(File.Length, (await client.GrantAsync(FileSha)).Size);
    }

    [Fact]
    public async Task AGrantThatDoesNotHoldIsRefusedBeforeItGoesAnywhere()
    {
        var cases = new Dictionary<string, string>
        {
            ["forged"] = GrantDocument(by: Forger()),
            ["expired"] = GrantDocument(exp: Now - 600),
            ["another file"] = GrantDocument(forSha: Sha),
            ["another size"] = JsonNode.Parse(GrantDocument(size: 1))!.AsObject() is { } d ? SetSize(d) : string.Empty,
            ["too long-lived"] = GrantDocument(exp: Now + 700),
        };
        foreach (var (name, document) in cases)
        {
            var (client, _) = ClientWith(ShelfHello(), document);
            await Assert.ThrowsAsync<UnexpectedResponseException>(() => client.GrantAsync(FileSha));
            Assert.NotEmpty(name);
        }

        var (longer, _) = ClientWith(ShelfHello(lifetime: 1200), GrantDocument());
        await Assert.ThrowsAsync<UnexpectedResponseException>(() => longer.GrantAsync(FileSha));
        var (none, _) = ClientWith(ShelfHello(peers: false), GrantDocument());
        await Assert.ThrowsAsync<UnexpectedResponseException>(() => none.GrantAsync(FileSha));
        await Assert.ThrowsAsync<DocumentException>(() => none.GrantAsync("XYZ"));
    }

    private static string SetSize(JsonObject document)
    {
        document["size"] = File.Length;
        return document.ToJsonString();
    }

    private static TransportResponse BytesAnswer(byte[] body, TransportRequest request, Headers? headers = null)
    {
        var start = 0;
        if (request.Headers["Range"] is { } range)
        {
            start = int.Parse(range[6..^1], System.Globalization.CultureInfo.InvariantCulture);
        }

        headers ??= new Headers().Set("Content-Type", "application/octet-stream");
        if (start > 0 && headers["Content-Range"] is null)
        {
            headers.Set("Content-Range", $"bytes {start}-{body.Length - 1}/{body.Length}");
        }

        return TransportResponse.Bytes(start > 0 ? 206 : 200, headers, body.AsMemory(start));
    }

    private static Headers WithDigest() => new Headers().Set("Content-Type", "application/octet-stream").Set("Repr-Digest", Digests.FormatDigest(FileSha));

    [Fact]
    public async Task TheFileComesFromThePeerWithTheGrantAndNoCredential()
    {
        var (client, transport) = ClientWith(ShelfHello(), GrantDocument());
        client.SetToken("tok_secret");
        var peerTransport = new FakeTransport(request => BytesAnswer(File, request));
        var sink = new MemorySink();
        var from = await client.DownloadViaAsync(
            "/api/lantern/v1/files/f_1",
            [],
            new Expected(FileSha, File.Length),
            sink,
            new Sources
            {
                Peers = [new Peer("192.168.1.5", 8080, "/lantern", false, "p", "Lea's Switch", 2, [Uid], "http://192.168.1.5:8080/lantern")],
                PeerTransport = peerTransport,
            });
        Assert.Equal(Source.Peer, from);
        Assert.Equal(File, sink.Bytes);
        var request = Assert.Single(peerTransport.Requests);
        Assert.Equal("http://192.168.1.5:8080/lantern/v1/blobs/sha256/" + FileSha, request.Url);
        Assert.NotNull(request.Headers["Lantern-Grant"]);
        Assert.Null(request.Headers["Authorization"]);
        Assert.Null(request.Headers["Signature"]);
        Assert.DoesNotContain(transport.Requests, r => r.Url.Contains("/files/", StringComparison.Ordinal));
    }

    private static Peer PeerAt(string address, params string[] servers) =>
        new(address, 8080, "/lantern", false, "p", "Lea's Switch", 2, servers, "http://" + address + ":8080/lantern");

    [Fact]
    public async Task OnlyThePeersOfThisServerAreAskedAndTheGrantGoesToNoPublicAddress()
    {
        var (client, transport) = ClientWith(ShelfHello(), GrantDocument(), request => BytesAnswer(File, request, WithDigest()));
        var peerTransport = new FakeTransport(_ => TransportResponse.Bytes(404, new Headers(), Array.Empty<byte>()));
        var from = await client.DownloadViaAsync(
            Say.Host + "/api/lantern/v1/files/f_1",
            [],
            new Expected(FileSha, File.Length),
            new MemorySink(),
            new Sources
            {
                Peers = [PeerAt("192.168.1.5", "another"), PeerAt("8.8.8.8", Uid), PeerAt("192.168.1.6", Uid)],
                PeerTransport = peerTransport,
            });
        Assert.Equal(Source.Server, from);
        var asked = Assert.Single(peerTransport.Requests);
        Assert.StartsWith("http://192.168.1.6:8080/", asked.Url, StringComparison.Ordinal);
        Assert.NotEmpty(transport.Requests);
    }

    [Fact]
    public async Task NoGrantIsAskedWhenNoPeerTakesThisServersGrants()
    {
        var (client, transport) = ClientWith(ShelfHello(), GrantDocument(), request => BytesAnswer(File, request, WithDigest()));
        var peerTransport = new FakeTransport(request => BytesAnswer(File, request));
        var from = await client.DownloadViaAsync(
            Say.Host + "/api/lantern/v1/files/f_1",
            [],
            new Expected(FileSha, File.Length),
            new MemorySink(),
            new Sources { Peers = [PeerAt("192.168.1.5", "another")], PeerTransport = peerTransport });
        Assert.Equal(Source.Server, from);
        Assert.Empty(peerTransport.Requests);
        Assert.DoesNotContain(transport.Requests, r => r.Url.Contains("/grants/", StringComparison.Ordinal));
    }

    [Fact]
    public async Task AtMostTwoPeersAreAsked()
    {
        var (client, _) = ClientWith(ShelfHello(), GrantDocument(), request => BytesAnswer(File, request, WithDigest()));
        var peerTransport = new FakeTransport(_ => TransportResponse.Bytes(404, new Headers(), Array.Empty<byte>()));
        var from = await client.DownloadViaAsync(
            Say.Host + "/api/lantern/v1/files/f_1",
            [],
            new Expected(FileSha, File.Length),
            new MemorySink(),
            new Sources
            {
                Peers = [PeerAt("192.168.1.1", Uid), PeerAt("192.168.1.2", Uid), PeerAt("192.168.1.3", Uid), PeerAt("192.168.1.4", Uid)],
                PeerTransport = peerTransport,
            });
        Assert.Equal(Source.Server, from);
        Assert.Equal(2, peerTransport.Requests.Count);
    }

    [Fact]
    public async Task AMirrorWithOtherBytesIsPassedByAndTheServerGivesTheFile()
    {
        var (client, _) = ClientWith(ShelfHello(), GrantDocument(), request => BytesAnswer(File, request, WithDigest()));
        client.SetToken("tok_secret");
        var mirror = new FakeTransport(request => BytesAnswer(new byte[File.Length], request));
        var sink = new MemorySink();
        var from = await client.DownloadViaAsync(
            Say.Host + "/api/lantern/v1/files/f_1",
            [new Mirror { Url = "https://mirror.example.org/f_1" }, new Mirror { Url = "http://8.8.8.8/f_1" }],
            new Expected(FileSha, File.Length),
            sink,
            new Sources { MirrorTransport = mirror });
        Assert.Equal(Source.Server, from);
        Assert.Equal(File, sink.Bytes);
        var tried = Assert.Single(mirror.Requests); // the plain-HTTP public mirror is not read
        Assert.Null(tried.Headers["Authorization"]);
        Assert.Null(tried.Headers["Signature"]);
    }

    [Fact]
    public async Task AMirrorWithTheRightBytesGivesTheFile()
    {
        var (client, _) = ClientWith(ShelfHello(), GrantDocument());
        client.SetToken("tok_secret");
        var mirror = new FakeTransport(request => BytesAnswer(File, request));
        var sink = new MemorySink();
        var from = await client.DownloadViaAsync(
            Say.Host + "/api/lantern/v1/files/f_1",
            [new Mirror { Url = "https://mirror.example.org/f_1" }],
            new Expected(FileSha, File.Length),
            sink,
            new Sources { MirrorTransport = mirror });
        Assert.Equal(Source.Mirror, from);
        Assert.Equal(File, sink.Bytes);
    }

    [Fact]
    public async Task ARedirectFromAMirrorIsNotFollowed()
    {
        var (client, _) = ClientWith(ShelfHello(), GrantDocument(), request => BytesAnswer(File, request, WithDigest()));
        var mirror = new FakeTransport(_ => TransportResponse.Bytes(302, new Headers().Set("Location", "https://elsewhere.example.org/x"), Array.Empty<byte>()));
        var from = await client.DownloadViaAsync(
            Say.Host + "/api/lantern/v1/files/f_1",
            [new Mirror { Url = "https://mirror.example.org/f_1" }],
            new Expected(FileSha, File.Length),
            new MemorySink(),
            new Sources { MirrorTransport = mirror });
        Assert.Equal(Source.Server, from);
        Assert.Single(mirror.Requests);
    }
}
