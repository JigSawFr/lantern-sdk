// SPDX-License-Identifier: MIT

using System.IO.Compression;
using System.Text;
using System.Text.Json.Nodes;
using Lantern.Demo;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>The server's core, with no HTTP in the way: a request in, an answer out (SPEC.md § 2, § 4, § 6, § 12 to § 14).</summary>
public sealed class ServerTests
{
    private const string Api = DemoLibrary.Base + "/v1";

    private static LanternServer Make(Action<ServerOptions>? _ = null, MemoryLibrary? library = null, long now = 1_793_345_400) =>
        new(library ?? DemoLibrary.Create(clock: () => now), Options(now));

    private static ServerOptions Options(long now = 1_793_345_400, int pageLimit = 500, int pageSize = 100) => new()
    {
        Uid = DemoLibrary.Uid,
        Name = "Demo shelf",
        Base = DemoLibrary.Base,
        PageLimit = pageLimit,
        DefaultPageSize = pageSize,
        Secret = new byte[32],
        Clock = () => now,
        CorsOrigins = [DemoLibrary.Origin],
    };

    private static async Task<(ServerReply Reply, byte[] Body)> Ask(LanternServer server, string method, string path, string query = "", Action<ServerRequest>? _ = null, Headers? headers = null, byte[]? body = null)
    {
        var request = new ServerRequest(method, path) { Query = query, Headers = headers ?? new Headers(), Body = body ?? [] };
        var reply = await server.HandleAsync(request);
        return (reply, await reply.BytesAsync());
    }

    private static async Task<JsonObject> Json(LanternServer server, string path, string query = "", Headers? headers = null)
    {
        var (reply, body) = await Ask(server, "GET", path, query, headers: headers);
        Assert.Equal(200, reply.Status);
        return JsonNode.Parse(body)!.AsObject();
    }

    private static string Code(byte[] body) => JsonNode.Parse(body)!["code"]!.GetValue<string>();

    [Fact]
    public async Task TheHandshakeIsTheSameAtBothAddresses()
    {
        var server = Make();
        var a = await Json(server, "/.well-known/lantern");
        var b = await Json(server, Api + "/");
        var c = await Json(server, Api);
        Assert.Equal(a.ToJsonString(), b.ToJsonString());
        Assert.Equal(a.ToJsonString(), c.ToJsonString());
        Assert.Equal(DemoLibrary.Uid, a["uid"]!.GetValue<string>());
        Assert.Equal(["android", "switch"], a["platforms"]!.AsArray().Select(p => p!.GetValue<string>()));
        Assert.Equal(1, a["features"]!["library"]!.GetValue<int>());
        Assert.Equal(0, a["features"]!["pairing"]!.GetValue<int>());
        Assert.Equal("anonymous", a["account"]!["state"]!.GetValue<string>());
        Assert.Equal(["library"], a["account"]!["scopes"]!.AsArray().Select(p => p!.GetValue<string>()));
        Assert.Equal(500, a["limits"]!["page_size"]!.GetValue<int>());
        var hello = Handshake.FromJson(System.Text.Json.JsonDocument.Parse(a.ToJsonString()).RootElement);
        Assert.Equal([1], hello.Versions);
    }

    [Fact]
    public async Task EveryAnswerHasADateAndAMethodThatIsNotTakenIsA405()
    {
        var server = Make();
        var (reply, body) = await Ask(server, "POST", Api + "/");
        Assert.Equal(405, reply.Status);
        Assert.Equal("GET, HEAD", reply.Headers["Allow"]);
        Assert.Equal("application/problem+json", reply.Headers["Content-Type"]);
        Assert.Equal("bad_request", Code(body));
        Assert.Equal(ServerTime.FormatHttpDate(1_793_345_400), reply.Headers["Date"]);
        var (other, _) = await Ask(server, "DELETE", Api + "/apps");
        Assert.Equal(405, other.Status);
        Assert.Equal("GET, HEAD", other.Headers["Allow"]);
        var (files, _) = await Ask(server, "POST", Api + "/files/f_x");
        Assert.Equal("GET, HEAD", files.Headers["Allow"]);
    }

    [Theory]
    [InlineData("/nowhere")]
    [InlineData(Api + "/unknown")]
    [InlineData(Api + "/apps/other")]
    [InlineData(Api + "/files/")]
    [InlineData(Api + "/files/%ZZ")]
    [InlineData(Api + "/files/%FF")]
    public async Task WhatIsNotARouteIsA404(string path)
    {
        var (reply, body) = await Ask(Make(), "GET", path);
        Assert.Equal(404, reply.Status);
        Assert.Equal("not_found", Code(body));
    }

    [Fact]
    public async Task ATokenIsRefusedAsOneTheServerDoesNotKnow()
    {
        var server = Make();
        var (bearer, _) = await Ask(server, "GET", Api + "/apps", headers: new Headers().Set("Authorization", "Bearer abc"));
        Assert.Equal(401, bearer.Status);
        Assert.Equal("Bearer realm=\"lantern\", error=\"invalid_token\"", bearer.Headers["WWW-Authenticate"]);
        var (basic, _) = await Ask(server, "GET", Api + "/apps", headers: new Headers().Set("Authorization", "Basic abc"));
        Assert.Equal(401, basic.Status);
        Assert.Equal("Bearer realm=\"lantern\"", basic.Headers["WWW-Authenticate"]);
        var (handshake, _) = await Ask(server, "GET", "/.well-known/lantern", headers: new Headers().Set("Authorization", "Bearer abc"));
        Assert.Equal(401, handshake.Status);
    }

    [Fact]
    public async Task AppsArePagedByCursorsThatBelongToTheirListing()
    {
        var server = Make();
        var first = await Json(server, Api + "/apps", "page_size=4");
        Assert.Equal(4, first["items"]!.AsArray().Count);
        Assert.Equal(11, first["total"]!.GetValue<int>());
        var cursor = first["next"]!.GetValue<string>();
        var names = new List<string>();
        var ids = new HashSet<string>();
        var page = first;
        while (true)
        {
            foreach (var item in page["items"]!.AsArray())
            {
                names.Add(item!["name"]!.GetValue<string>());
                Assert.True(ids.Add(item["id"]!.GetValue<string>()));
            }

            if (page["next"] is null)
            {
                break;
            }

            page = await Json(server, Api + "/apps", "page_size=4&cursor=" + Uri.EscapeDataString(page["next"]!.GetValue<string>()));
        }

        Assert.Equal(11, ids.Count);
        Assert.Equal(names.OrderBy(HomebrewRules.CaselessKey, StringComparer.Ordinal).ToList(), names);

        // Another listing's cursor, one never given, one that has expired
        var (other, body) = await Ask(server, "GET", Api + "/apps", "type=base&cursor=" + cursor);
        Assert.Equal(400, other.Status);
        Assert.Contains("another listing", JsonNode.Parse(body)!["detail"]!.GetValue<string>(), StringComparison.Ordinal);
        var (forged, _) = await Ask(server, "GET", Api + "/apps", "cursor=c_e30.AAAA");
        Assert.Equal(400, forged.Status);
    }

    [Fact]
    public async Task ACursorOutlivedIsGone()
    {
        var now = 1_793_345_400L;
        var server = new LanternServer(DemoLibrary.Create(), Options() with { Clock = () => Interlocked.Read(ref now) });
        var first = await Json(server, Api + "/apps", "page_size=4");
        Interlocked.Add(ref now, 3601);
        var (reply, body) = await Ask(server, "GET", Api + "/apps", "page_size=4&cursor=" + first["next"]!.GetValue<string>());
        Assert.Equal(410, reply.Status);
        Assert.Equal("gone", Code(body));
    }

    [Theory]
    [InlineData("page_size=0")]
    [InlineData("page_size=-1")]
    [InlineData("page_size=x")]
    [InlineData("platform=Switch")]
    [InlineData("type=Base")]
    [InlineData("title_id=a%20b")]
    [InlineData("sort=size")]
    [InlineData("page_size=1&page_size=2")]
    [InlineData("q=%ZZ")]
    public async Task ABadQueryIsA400(string query)
    {
        var (reply, body) = await Ask(Make(), "GET", Api + "/apps", query);
        Assert.Equal(400, reply.Status);
        Assert.Equal("bad_request", Code(body));
    }

    [Fact]
    public async Task AListIsFilteredAndSorted()
    {
        var server = Make();
        string[] Names(JsonObject page) => [.. page["items"]!.AsArray().Select(i => i!["name"]!.GetValue<string>())];
        Assert.Equal(["Lumen Android"], Names(await Json(server, Api + "/apps", "platform=android")));
        Assert.Equal(["Lumen Android"], Names(await Json(server, Api + "/apps", headers: new Headers().Set("Lantern-Platform", "android"), query: "page_size=500&type=base&q=android")));
        Assert.Equal(3, (await Json(server, Api + "/apps", "title_id=0100CD3400020000&sort=added"))["items"]!.AsArray().Count);
        Assert.Equal(["Éclat du Verger"], Names(await Json(server, Api + "/apps", "q=%C3%89CLAT")));
        Assert.Empty(Names(await Json(server, Api + "/apps", "q=zzz")));
        var byAdded = (await Json(server, Api + "/apps", "platform=switch&sort=added"))["items"]!.AsArray()
            .Select(i => i!["added"]!.GetValue<string>()).ToList();
        Assert.Equal(byAdded.OrderBy(a => a, StringComparer.Ordinal).Reverse().ToList(), byAdded);
        Assert.Equal(["nsp"], (await Json(server, Api + "/apps", "format=nsp&title_id=0100EF5600030000"))["items"]!.AsArray().Select(i => i!["format"]!.GetValue<string>()));
        var release = await Json(server, Api + "/apps", "sort=release");
        Assert.Equal(11, release["items"]!.AsArray().Count);
    }

    [Fact]
    public async Task TheFileOfAnAppIsServedWithItsDigestAndRanges()
    {
        var server = Make();
        var app = (await Json(server, Api + "/apps", "title_id=0100AB1200010000&type=base"))["items"]![0]!.AsObject();
        var path = app["file"]!.GetValue<string>();
        Assert.StartsWith(Api + "/files/f_", path, StringComparison.Ordinal);
        var expected = DemoLibrary.Blob("0100AB1200010000v0", 5000);
        var (whole, bytes) = await Ask(server, "GET", path);
        Assert.Equal(200, whole.Status);
        Assert.Equal(expected, bytes);
        Assert.Equal("5000", whole.Headers["Content-Length"]);
        Assert.Equal("bytes", whole.Headers["Accept-Ranges"]);
        Assert.Equal(Digests.FormatDigest(app["sha256"]!.GetValue<string>()), whole.Headers["Repr-Digest"]);
        Assert.Equal("\"" + app["sha256"]!.GetValue<string>()[..32] + "\"", whole.Headers["ETag"]);
        Assert.Equal("application/octet-stream", whole.Headers["Content-Type"]);

        var (part, partBytes) = await Ask(server, "GET", path, headers: new Headers().Set("Range", "bytes=10-19"));
        Assert.Equal(206, part.Status);
        Assert.Equal("bytes 10-19/5000", part.Headers["Content-Range"]);
        Assert.Equal(expected[10..20], partBytes);
        Assert.Equal(expected[^7..], (await Ask(server, "GET", path, headers: new Headers().Set("Range", "bytes=-7"))).Body);
        Assert.Equal(expected[4990..], (await Ask(server, "GET", path, headers: new Headers().Set("Range", "bytes=4990-"))).Body);
        Assert.Equal(expected[4990..], (await Ask(server, "GET", path, headers: new Headers().Set("Range", "bytes=4990-999999999999999999999999"))).Body);

        // A range that cannot be, a range read as no range, a range an If-Range does not hold
        var (late, lateBody) = await Ask(server, "GET", path, headers: new Headers().Set("Range", "bytes=5000-"));
        Assert.Equal(416, late.Status);
        Assert.Equal("bytes */5000", late.Headers["Content-Range"]);
        Assert.Equal("bad_request", Code(lateBody));
        Assert.Equal(416, (await Ask(server, "GET", path, headers: new Headers().Set("Range", "bytes=-0"))).Reply.Status);
        Assert.Equal(200, (await Ask(server, "GET", path, headers: new Headers().Set("Range", "bytes=9-3"))).Reply.Status);
        Assert.Equal(200, (await Ask(server, "GET", path, headers: new Headers().Set("Range", "items=1-2"))).Reply.Status);
        Assert.Equal(200, (await Ask(server, "GET", path, headers: new Headers().Set("Range", "bytes=1-2").Set("If-Range", "\"other\""))).Reply.Status);
        Assert.Equal(206, (await Ask(server, "GET", path, headers: new Headers().Set("Range", "bytes=1-2").Set("If-Range", whole.Headers["ETag"]!))).Reply.Status);

        var (head, headBody) = await Ask(server, "HEAD", path);
        Assert.Equal(200, head.Status);
        Assert.Empty(headBody);
        Assert.Equal("5000", head.Headers["Content-Length"]);

        var (missing, missingBody) = await Ask(server, "GET", Api + "/files/f_nothing");
        Assert.Equal(404, missing.Status);
        Assert.Equal("not_found", Code(missingBody));
    }

    [Fact]
    public async Task AnEmptyFileHasNoBody()
    {
        var server = Make();
        var app = (await Json(server, Api + "/apps", "title_id=0100EF5600030000&format=nsp"))["items"]![0]!.AsObject();
        var (reply, body) = await Ask(server, "GET", app["file"]!.GetValue<string>());
        Assert.Equal(200, reply.Status);
        Assert.Empty(body);
        Assert.Equal("0", reply.Headers["Content-Length"]);
        Assert.Equal(416, (await Ask(server, "GET", app["file"]!.GetValue<string>(), headers: new Headers().Set("Range", "bytes=0-"))).Reply.Status);
    }

    [Fact]
    public async Task ADocumentHasATagAndIsCompressedWhenItIsBigAndAsked()
    {
        var server = Make();
        var (plain, plainBody) = await Ask(server, "GET", Api + "/apps");
        var etag = plain.Headers["ETag"]!;
        Assert.Null(plain.Headers["Content-Encoding"]);
        Assert.Equal("no-cache", plain.Headers["Cache-Control"]);
        Assert.Contains("Accept-Encoding", plain.Headers["Vary"], StringComparison.Ordinal);

        var (again, againBody) = await Ask(server, "GET", Api + "/apps", headers: new Headers().Set("If-None-Match", "W/" + etag));
        Assert.Equal(304, again.Status);
        Assert.Empty(againBody);
        Assert.Null(again.Headers["Content-Type"]);
        Assert.Equal(304, (await Ask(server, "GET", Api + "/apps", headers: new Headers().Set("If-None-Match", "\"x\", *"))).Reply.Status);
        Assert.Equal(200, (await Ask(server, "GET", Api + "/apps", headers: new Headers().Set("If-None-Match", "\"x\""))).Reply.Status);

        var (zipped, zippedBody) = await Ask(server, "GET", Api + "/apps", headers: new Headers().Set("Accept-Encoding", "gzip;q=1, br;q=0.5"));
        Assert.Equal("gzip", zipped.Headers["Content-Encoding"]);
        Assert.NotEqual(etag, zipped.Headers["ETag"]);
        Assert.EndsWith("-gzip\"", zipped.Headers["ETag"], StringComparison.Ordinal);
        using (var unzipped = new GZipStream(new MemoryStream(zippedBody), CompressionMode.Decompress))
        using (var whole = new MemoryStream())
        {
            await unzipped.CopyToAsync(whole);
            Assert.Equal(plainBody, whole.ToArray());
        }

        Assert.Null((await Ask(server, "GET", Api + "/apps", headers: new Headers().Set("Accept-Encoding", "gzip;q=0"))).Reply.Headers["Content-Encoding"]);
        Assert.Equal("br", (await Ask(server, "GET", Api + "/apps", headers: new Headers().Set("Accept-Encoding", "*"))).Reply.Headers["Content-Encoding"]);
        Assert.Null((await Ask(server, "GET", Api + "/apps", headers: new Headers().Set("Accept-Encoding", "identity"))).Reply.Headers["Content-Encoding"]);
    }

    [Theory]
    [InlineData("br", "br")]
    [InlineData("zstd", "zstd")]
    [InlineData("gzip, br, zstd", "br")]
    [InlineData("gzip, zstd", "zstd")]
    [InlineData("br;q=0.2, zstd;q=0.4, gzip;q=0.9", "gzip")]
    public async Task ADocumentIsCodedByTheBestCodingAskedFor(string asked, string coding)
    {
        var server = Make();
        var (plain, plainBody) = await Ask(server, "GET", Api + "/apps");
        var (reply, body) = await Ask(server, "GET", Api + "/apps", headers: new Headers().Set("Accept-Encoding", asked));
        Assert.Equal(coding, reply.Headers["Content-Encoding"]);
        Assert.EndsWith("-" + coding + "\"", reply.Headers["ETag"], StringComparison.Ordinal);
        Assert.True(body.Length < plainBody.Length);
        using var source = new MemoryStream(body);
        using var whole = new MemoryStream();
        switch (coding)
        {
            case "br":
                using (var s = new BrotliStream(source, CompressionMode.Decompress))
                {
                    await s.CopyToAsync(whole);
                }

                break;
            case "gzip":
                using (var s = new GZipStream(source, CompressionMode.Decompress))
                {
                    await s.CopyToAsync(whole);
                }

                break;
            default:
                using (var s = new ZstdSharp.DecompressionStream(source))
                {
                    await s.CopyToAsync(whole);
                }

                break;
        }

        Assert.Equal(plainBody, whole.ToArray());
        Assert.NotEqual(plain.Headers["ETag"], reply.Headers["ETag"]);
    }

    private static byte[] Wanted(object document) => Encoding.UTF8.GetBytes(System.Text.Json.JsonSerializer.Serialize(document));

    private static Headers JsonHeaders(string platform = "switch") =>
        new Headers().Set("Content-Type", "application/json").Set("Lantern-Platform", platform);

    [Fact]
    public async Task WhatADeviceIsMissingIsWhatItLacksAndCanInstall()
    {
        var server = Make();
        async Task<string[]> Missing(object document, string query = "", Headers? headers = null)
        {
            var (reply, body) = await Ask(server, "POST", Api + "/apps/missing", query, headers: headers ?? JsonHeaders(), body: Wanted(document));
            Assert.Equal(200, reply.Status);
            return [.. JsonNode.Parse(body)!["items"]!.AsArray().Select(i => i!["name"]!.GetValue<string>() + " " + i["version_code"]!.GetValue<long>() + " " + i["format"]!.GetValue<string>())];
        }

        var updates = await Missing(new { schema = 1, installed = new[] { new { app_id = "0100AB1200010000", version_code = 0 } }, want = new[] { "update", "dlc" } });
        Assert.Equal(["Lumen Drift 131072 nsz", "Lumen Drift: Comet Pack 0 nsp"], updates.Order(StringComparer.Ordinal));

        var bases = await Missing(new { schema = 1, installed = Array.Empty<object>(), want = new[] { "base" } });
        Assert.Equal(6, bases.Length);

        // Formats and what a device provides leave out what it cannot install
        var plain = await Missing(new { schema = 1, installed = Array.Empty<object>(), want = new[] { "base" }, formats = new[] { "nsp" }, satisfies = Array.Empty<string>() });
        Assert.All(plain, p => Assert.EndsWith(" nsp", p, StringComparison.Ordinal));
        Assert.Empty(await Missing(new { schema = 1, installed = Array.Empty<object>(), want = new[] { "base" }, formats = Array.Empty<string>() }));

        // The package that includes an update counts it as installed
        var included = await Missing(new { schema = 1, installed = new[] { new { app_id = "0100CD3400020000", version_code = 0 } }, want = new[] { "update" } });
        Assert.Empty(included);
        var excluded = await Missing(new { schema = 1, installed = new[] { new { app_id = "0100CD3400020000", version_code = 0 } }, want = new[] { "update" }, formats = new[] { "xci" } });
        Assert.Empty(excluded);
        var android = await Missing(new { schema = 1, installed = Array.Empty<object>(), want = new[] { "base" } }, headers: JsonHeaders("android"));
        Assert.Equal(["Lumen Android 12 apk"], android);
        Assert.Equal(["Lumen Android 12 apk"], await Missing(new { schema = 1, installed = Array.Empty<object>(), want = new[] { "base" } }, "platform=android", new Headers().Set("Content-Type", "application/json; charset=\"UTF-8\"")));
    }

    [Theory]
    [InlineData("""{"schema":1,"installed":[],"want":[]}""")]
    [InlineData("""{"schema":1,"installed":[],"want":["all"]}""")]
    [InlineData("""{"schema":1,"installed":[{"app_id":"a b","version_code":1}],"want":["base"]}""")]
    [InlineData("""{"schema":1,"installed":[{"app_id":"a","version_code":-1}],"want":["base"]}""")]
    [InlineData("""{"schema":1,"want":["base"]}""")]
    [InlineData("""{"schema":1,"installed":[],"want":["base"],"formats":"nsp"}""")]
    [InlineData("""{"schema":1,"installed":[],"want":["base"],"formats":["NSP"]}""")]
    [InlineData("""{"schema":1,"installed":[],"want":["base"],"satisfies":["a","b","c","d","e","f","g","h","i","j","k","l","m","n","o","p","q"]}""")]
    [InlineData("""{"installed":[],"want":["base"]}""")]
    [InlineData("""[1]""")]
    [InlineData("""not json""")]
    [InlineData("""{"schema":1,"installed":[],"want":["base"],"schema":1}""")]
    public async Task AMissingRequestThatIsNotOneIsA400(string document)
    {
        var (reply, body) = await Ask(Make(), "POST", Api + "/apps/missing", headers: JsonHeaders(), body: Encoding.UTF8.GetBytes(document));
        Assert.Equal(400, reply.Status);
        Assert.Equal("bad_request", Code(body));
    }

    [Fact]
    public async Task AMissingRequestIsAJsonDocumentOfAKnownSchemaWithAPlatform()
    {
        var server = Make();
        var good = Encoding.UTF8.GetBytes("""{"schema":1,"installed":[],"want":["base"]}""");
        Assert.Equal(400, (await Ask(server, "POST", Api + "/apps/missing", headers: new Headers().Set("Lantern-Platform", "switch"), body: good)).Reply.Status);
        Assert.Equal(400, (await Ask(server, "POST", Api + "/apps/missing", headers: new Headers().Set("Content-Type", "text/plain").Set("Lantern-Platform", "switch"), body: good)).Reply.Status);
        Assert.Equal(400, (await Ask(server, "POST", Api + "/apps/missing", headers: new Headers().Set("Content-Type", "application/json; charset=latin1").Set("Lantern-Platform", "switch"), body: good)).Reply.Status);
        Assert.Equal(400, (await Ask(server, "POST", Api + "/apps/missing", headers: new Headers().Set("Content-Type", "application/json"), body: good)).Reply.Status);
        Assert.Equal(400, (await Ask(server, "POST", Api + "/apps/missing", headers: new Headers().Set("Content-Type", "application/json").Set("Lantern-Platform", "Switch"), body: good)).Reply.Status);
        var (newer, newerBody) = await Ask(server, "POST", Api + "/apps/missing", headers: JsonHeaders(), body: Encoding.UTF8.GetBytes("""{"schema":2,"installed":[],"want":["base"]}"""));
        Assert.Equal(422, newer.Status);
        Assert.Equal("unsupported_schema", Code(newerBody));
        var (large, largeBody) = await Ask(server, "POST", Api + "/apps/missing", headers: JsonHeaders(), body: new byte[(1 << 20) + 1]);
        Assert.Equal(413, large.Status);
        Assert.Equal("too_large", Code(largeBody));
    }

    [Fact]
    public async Task APageOfWhatIsMissingHasItsOwnCursors()
    {
        var server = Make();
        var body = Wanted(new { schema = 1, installed = Array.Empty<object>(), want = new[] { "base" } });
        var (first, firstBody) = await Ask(server, "POST", Api + "/apps/missing", "page_size=2", headers: JsonHeaders(), body: body);
        var cursor = JsonNode.Parse(firstBody)!["next"]!.GetValue<string>();
        var (second, _) = await Ask(server, "POST", Api + "/apps/missing", "page_size=2&cursor=" + cursor, headers: JsonHeaders(), body: body);
        Assert.Equal(200, second.Status);
        Assert.Equal(200, first.Status);
        var (wrong, _) = await Ask(server, "POST", Api + "/apps/missing", "page_size=2&cursor=" + cursor, headers: JsonHeaders(), body: Wanted(new { schema = 1, installed = Array.Empty<object>(), want = new[] { "update" } }));
        Assert.Equal(400, wrong.Status);
    }

    [Fact]
    public async Task APreflightIsAnsweredForAllowedOriginsOnly()
    {
        var server = Make();
        var asked = new Headers().Set("Origin", DemoLibrary.Origin).Set("Access-Control-Request-Method", "GET")
            .Set("Access-Control-Request-Headers", "authorization, x-evil, Lantern-Platform");
        var (reply, body) = await Ask(server, "OPTIONS", Api + "/apps", headers: asked);
        Assert.Equal(204, reply.Status);
        Assert.Empty(body);
        Assert.Equal(DemoLibrary.Origin, reply.Headers["Access-Control-Allow-Origin"]);
        Assert.Equal("Authorization, Lantern-Platform", reply.Headers["Access-Control-Allow-Headers"]);
        Assert.Equal("600", reply.Headers["Access-Control-Max-Age"]);
        Assert.Null(reply.Headers["Access-Control-Expose-Headers"]);
        Assert.Contains("Origin", reply.Headers["Vary"], StringComparison.Ordinal);

        var (private1, _) = await Ask(server, "OPTIONS", Api + "/apps", headers: asked.Copy().Set("Access-Control-Request-Private-Network", "true"));
        Assert.Equal("true", private1.Headers["Access-Control-Allow-Private-Network"]);
        var (stranger, _) = await Ask(server, "OPTIONS", Api + "/apps", headers: new Headers().Set("Origin", "https://evil.example.org").Set("Access-Control-Request-Method", "GET"));
        Assert.Equal(405, stranger.Status);
        var (noMethod, _) = await Ask(server, "OPTIONS", Api + "/apps", headers: new Headers().Set("Origin", DemoLibrary.Origin));
        Assert.Equal(405, noMethod.Status);

        // An answer to a page of an allowed origin carries what the page may read
        var (got, _) = await Ask(server, "GET", Api + "/apps", headers: new Headers().Set("Origin", DemoLibrary.Origin));
        Assert.Equal(DemoLibrary.Origin, got.Headers["Access-Control-Allow-Origin"]);
        Assert.Contains("Repr-Digest", got.Headers["Access-Control-Expose-Headers"], StringComparison.Ordinal);
        Assert.Null((await Ask(server, "GET", Api + "/apps", headers: new Headers().Set("Origin", "https://evil.example.org"))).Reply.Headers["Access-Control-Allow-Origin"]);
        Assert.Null((await Ask(server, "GET", "/elsewhere", headers: new Headers().Set("Origin", DemoLibrary.Origin))).Reply.Headers["Access-Control-Allow-Origin"]);

        // Any origin
        var open = new LanternServer(DemoLibrary.Create(), Options() with { CorsOrigins = ["*"] });
        var (any, _) = await Ask(open, "GET", Api + "/apps", headers: new Headers().Set("Origin", "https://anything.example.org"));
        Assert.Equal("*", any.Headers["Access-Control-Allow-Origin"]);
        Assert.DoesNotContain("Origin", any.Headers["Vary"]!.Split(", "));
    }

    [Fact]
    public async Task OverTlsEveryAnswerSaysSoAndAProxyCanSayItToo()
    {
        var server = Make();
        var tls = await server.HandleAsync(new ServerRequest("GET", Api + "/") { Secure = true });
        Assert.Equal("max-age=31536000", tls.Headers["Strict-Transport-Security"]);
        var plain = await server.HandleAsync(new ServerRequest("GET", Api + "/"));
        Assert.Null(plain.Headers["Strict-Transport-Security"]);
        var behind = new LanternServer(DemoLibrary.Create(), Options() with { Hsts = true, HstsMaxAge = 20_000_000 });
        Assert.Equal("max-age=20000000", (await behind.HandleAsync(new ServerRequest("GET", Api + "/"))).Headers["Strict-Transport-Security"]);
    }

    [Fact]
    public async Task AFailureOfTheLibraryIsA500AndIsToldToTheHook()
    {
        var told = new List<string>();
        var server = new LanternServer(new Broken(), Options() with { OnError = (r, e) => told.Add(r.Path + " " + e.Message) });
        var (reply, body) = await Ask(server, "GET", Api + "/apps");
        Assert.Equal(500, reply.Status);
        Assert.Equal("internal", Code(body));
        Assert.Equal([Api + "/apps broken"], told);
        var hook = new LanternServer(new Broken(), Options() with { OnError = (_, _) => throw new InvalidOperationException("hook") });
        Assert.Equal(500, (await Ask(hook, "GET", Api + "/")).Reply.Status);
        var unavailable = new LanternServer(new Unavailable(), Options());
        var (down, _) = await Ask(unavailable, "GET", Api + "/apps");
        Assert.Equal(503, down.Status);
        Assert.Equal("30", down.Headers["Retry-After"]);
    }

    [Fact]
    public async Task AnAppListedWithAnIdAloneGetsThePathOfItsFile()
    {
        var app = (await DemoLibrary.Create().AppsAsync())[0];
        var library = new Fixed([AppCopy(app, "f_one")]);
        var server = new LanternServer(library, Options());
        var listed = (await Json(server, Api + "/apps"))["items"]![0]!;
        Assert.Equal(Api + "/files/f_one", listed["file"]!.GetValue<string>());
        var web = new Fixed([AppCopy(app, "f_one", "web")]);
        var hello = await Json(new LanternServer(web, Options()), Api + "/");
        Assert.Empty(hello["platforms"]!.AsArray());
        Assert.Empty((await Json(new LanternServer(web, Options()), Api + "/apps"))["items"]!.AsArray());
    }

    [Fact]
    public async Task TheOptionsAreChecked()
    {
        var library = DemoLibrary.Create();
        void Refuses(ServerOptions options, string where) =>
            Assert.Equal(where, Assert.Throws<DocumentException>(() => new LanternServer(library, options)).Where);

        Refuses(Options() with { Uid = "3d5c7e1a-0b2f-1c6d-9e8a-1f2b3c4d5e6f" }, "uid");
        Refuses(Options() with { Uid = "3D5C7E1A-0B2F-4C6D-9E8A-1F2B3C4D5E6F" }, "uid");
        Refuses(Options() with { Name = string.Empty }, "name");
        Refuses(Options() with { Base = "api" }, "base");
        Refuses(Options() with { Base = "/api/" }, "base");
        Refuses(Options() with { PageLimit = 0 }, "page_limit");
        Refuses(Options() with { PageLimit = 1001 }, "page_limit");
        Refuses(Options() with { DefaultPageSize = 0 }, "default_page_size");
        Refuses(Options() with { HstsMaxAge = 100 }, "hsts_max_age");
        Refuses(Options() with { Secret = [] }, "secret");
        Refuses(Options() with { CursorLifetime = 0 }, "cursor_lifetime");
        Refuses(Options() with { Platforms = ["Switch"] }, "platforms");
        Refuses(Options() with { CorsOrigins = ["app.example.org"] }, "cors_origins");
        Refuses(Options() with { CorsOrigins = ["https://app.example.org/"] }, "cors_origins");
        var fixedPlatforms = new LanternServer(library, Options() with { Platforms = ["switch", "ps3", "switch"], CorsOrigins = ["http://[::1]:8080", "https://a.example.org:8443"] });
        Assert.Equal(["ps3", "switch"], (await Json(fixedPlatforms, Api + "/"))["platforms"]!.AsArray().Select(p => p!.GetValue<string>()));
        var long1 = new LanternServer(library, Options() with { Name = new string('é', 400) });
        Assert.True(Encoding.UTF8.GetByteCount(long1.Name) <= 512);
        await Task.CompletedTask;
    }

    [Fact]
    public async Task APageSizeIsWhatIsAskedWithinTheLimit()
    {
        var server = new LanternServer(DemoLibrary.Create(), Options(pageLimit: 3, pageSize: 2));
        Assert.Equal(2, (await Json(server, Api + "/apps"))["items"]!.AsArray().Count);
        Assert.Equal(3, (await Json(server, Api + "/apps", "page_size=999999999999999999999999"))["items"]!.AsArray().Count);
        Assert.Single((await Json(server, Api + "/apps", "page_size=1"))["items"]!.AsArray());
        Assert.Equal(3, (await Json(server, Api + "/"))["limits"]!["page_size"]!.GetValue<int>());
    }

    [Fact]
    public async Task TheMemoryLibraryTakesWhatTheSpecificationAllows()
    {
        var library = new MemoryLibrary(DemoLibrary.Base, clock: () => 1_793_345_400);
        App Make(Func<App, App>? change = null)
        {
            var app = new App
            {
                Id = string.Empty,
                Platform = "switch",
                TitleId = "0100AB1200010000",
                AppId = "0100AB1200010000",
                Type = "base",
                VersionCode = 0,
                Size = 0,
                Format = "nsp",
                Sha256 = string.Empty,
                File = string.Empty,
            };
            return change?.Invoke(app) ?? app;
        }

        var added = library.AddAppBytes(Make(), new byte[] { 1, 2, 3 });
        Assert.Equal("2026-10-30T07:30:00Z", added.Added);
        Assert.Equal(3, added.Size);
        Assert.Equal(Digests.Sha256Hex(new byte[] { 1, 2, 3 }), added.Sha256);
        Assert.StartsWith("a_", added.Id, StringComparison.Ordinal);
        Assert.StartsWith(DemoLibrary.Base + "/v1/files/f_", added.File, StringComparison.Ordinal);
        Assert.Throws<ArgumentException>(() => library.AddAppBytes(Make(a => AppCopy(a, a.File, "web")), Array.Empty<byte>()));
        Assert.Throws<ArgumentException>(() => library.AddAppBytes(Make(a => AppCopy(a, a.File, "Switch")), Array.Empty<byte>()));
        Assert.Throws<ArgumentException>(() => library.AddAppBytes(Make(a => AppCopy(a, a.File, titleId: "01")), Array.Empty<byte>()));
        Assert.Throws<ArgumentException>(() => library.AddAppBytes(Make(a => AppCopy(a, a.File, appId: "a b")), Array.Empty<byte>()));
        Assert.Throws<ArgumentException>(() => library.AddApp(Make(), new LibraryFile(0, "nope", (_, _) => Stream.Null)));
        library.RemoveApp(added.Id);
        library.RemoveApp(added.Id);
        Assert.Empty(await library.AppsAsync());
        await Assert.ThrowsAsync<ServerProblemException>(() => library.FileAsync("f_gone"));
    }

    private static App AppCopy(App app, string file, string? platform = null, string? titleId = null, string? appId = null) => new()
    {
        Id = app.Id,
        Platform = platform ?? app.Platform,
        TitleId = titleId ?? app.TitleId,
        AppId = appId ?? app.AppId,
        Type = app.Type,
        VersionCode = app.VersionCode,
        VersionName = app.VersionName,
        Name = app.Name,
        Size = app.Size,
        Format = app.Format,
        Sha256 = app.Sha256,
        Added = app.Added,
        File = file,
    };

    private sealed class Broken : LanternLibrary
    {
        public override Task<IReadOnlyList<App>> AppsAsync(CancellationToken cancellationToken = default) => throw new InvalidOperationException("broken");

        public override Task<LibraryFile> FileAsync(string id, CancellationToken cancellationToken = default) => throw new InvalidOperationException("broken");
    }

    private sealed class Unavailable : LanternLibrary
    {
        public override Task<IReadOnlyList<App>> AppsAsync(CancellationToken cancellationToken = default) => throw ServerProblemException.Unavailable("Starting.", 30);

        public override Task<LibraryFile> FileAsync(string id, CancellationToken cancellationToken = default) => throw ServerProblemException.Unavailable("Starting.", 30);
    }

    private sealed class Fixed(IReadOnlyList<App> apps) : LanternLibrary
    {
        public override Task<IReadOnlyList<App>> AppsAsync(CancellationToken cancellationToken = default) => Task.FromResult(apps);

        public override Task<LibraryFile> FileAsync(string id, CancellationToken cancellationToken = default) => throw ServerProblemException.NotFound("none");
    }
}
