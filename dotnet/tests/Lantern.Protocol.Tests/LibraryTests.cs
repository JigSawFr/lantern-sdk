// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json.Nodes;
using Xunit;

namespace Lantern.Tests;

/// <summary>The library (SPEC.md § 6 and § 7): lists, titles, changes, sections, and the downloads of its files.</summary>
public sealed class LibraryTests
{
    private const string Api = Say.Host + "/api/lantern/v1";

    private static LanternClient Client(FakeTransport transport) =>
        new(Say.Host, transport, new ClientOptions { Platform = "switch", Clock = () => 1_793_345_400 });

    private static string Path(TransportRequest request) => new Uri(request.Url).AbsolutePath;

    private static string Query(TransportRequest request) => new Uri(request.Url).Query.TrimStart('?');

    private static FakeTransport Serve(Func<TransportRequest, TransportResponse> routes) =>
        new(r => r.Url == Say.Host + "/.well-known/lantern" ? Say.Json(200, Say.Handshake()) : routes(r));

    private static TransportResponse Doc(string example, Action<JsonObject>? change = null)
    {
        var o = JsonNode.Parse(Spec.ExampleText(example))!.AsObject();
        change?.Invoke(o);
        return Say.Json(200, o.ToJsonString());
    }

    private static FakeTransport Library() => Serve(r => Path(r) switch
    {
        "/api/lantern/v1/apps" => Doc("apps"),
        "/api/lantern/v1/apps/missing" => Doc("apps", o => o["next"] = null),
        "/api/lantern/v1/changes" => Doc("changes"),
        "/api/lantern/v1/sections" => Doc("sections"),
        "/api/lantern/v1/titles/changes" => Doc("title-changes"),
        "/api/lantern/v1/titles" => Doc("titles"),
        _ => Say.Json(404, Say.Problem(404, "not_found")),
    });

    [Fact]
    public async Task AListAsksForWhatItIsGivenEncoded()
    {
        var transport = Library();
        var client = Client(transport);
        var page = await client.AppsPageAsync(new AppsOptions
        {
            Platform = "android",
            PageSize = 5,
            Cursor = "c_1",
            Type = "update",
            Q = "frost & co",
            Sort = "added",
        });
        Assert.NotEmpty(page.Items);
        Assert.Equal("platform=android&page_size=5&cursor=c_1&type=update&q=frost%20%26%20co&sort=added", Query(transport.Requests[^1]));
        await Assert.ThrowsAsync<DocumentException>(() => client.AppsPageAsync(new AppsOptions { Sort = "size" }));
    }

    [Fact]
    public async Task EveryAppComesPageByPage()
    {
        var pages = 0;
        var cursors = new List<string?>();
        var client = Client(Serve(r =>
        {
            cursors.Add(System.Web.HttpUtility.ParseQueryString(new Uri(r.Url).Query)["cursor"]);
            pages++;
            return Doc("apps", o => o["next"] = pages < 3 ? "c_" + pages : null);
        }));
        var all = new List<App>();
        await foreach (var app in client.AppsAsync())
        {
            all.Add(app);
        }

        var perPage = JsonNode.Parse(Spec.ExampleText("apps"))!["items"]!.AsArray().Count;
        Assert.Equal(3 * perPage, all.Count);
        Assert.Equal([null, "c_1", "c_2"], cursors);
    }

    [Fact]
    public async Task AServerThatLoopsIsStopped()
    {
        var client = Client(Serve(_ => Doc("apps", o => o["next"] = "c_same")));
        await Assert.ThrowsAsync<UnexpectedResponseException>(async () =>
        {
            await foreach (var unused in client.AppsAsync())
            {
            }
        });
    }

    [Fact]
    public async Task TheMissingAreAskedForWithWhatIsInstalled()
    {
        var transport = Library();
        var client = Client(transport);
        var page = await client.MissingPageAsync(
            [("com.example.frostline", 7)],
            ["update", "base", "update"],
            new MissingOptions { Formats = ["nsp"], Satisfies = ["firmware>=17"], PageSize = 20 });
        Assert.NotEmpty(page.Items);
        var request = transport.Requests[^1];
        Assert.Equal("POST", request.Method);
        Assert.Equal("page_size=20", Query(request));
        var body = JsonNode.Parse(request.Body.Span)!.AsObject();
        Assert.Equal(1, (int)body["schema"]!);
        Assert.Equal("com.example.frostline", (string)body["installed"]![0]!["app_id"]!);
        Assert.Equal(7, (long)body["installed"]![0]!["version_code"]!);
        Assert.Equal(["update", "base"], body["want"]!.AsArray().Select(w => (string)w!));
        Assert.Equal("nsp", (string)body["formats"]![0]!);
        Assert.Equal("firmware>=17", (string)body["satisfies"]![0]!);
        Assert.Equal("application/json", request.Headers["Content-Type"]);

        var seen = 0;
        await foreach (var unused in client.MissingAsync([], ["base"]))
        {
            seen++;
        }

        Assert.Equal(page.Items.Count, seen);
    }

    [Fact]
    public async Task AMissingRequestTheSpecificationRefusesIsNotSent()
    {
        var transport = Library();
        var client = Client(transport);
        await Assert.ThrowsAsync<DocumentException>(() => client.MissingPageAsync([], []));
        await Assert.ThrowsAsync<DocumentException>(() => client.MissingPageAsync([], ["theme"]));
        var without = new LanternClient(Say.Host, transport);
        await Assert.ThrowsAsync<DocumentException>(() => without.MissingPageAsync([], ["base"]));
        Assert.Empty(transport.Requests);
    }

    [Fact]
    public async Task TitlesAreAskedForOneToAHundredIdsNoneWithAComma()
    {
        var transport = Library();
        var client = Client(transport);
        foreach (var ids in new[] { Array.Empty<string>(), [.. Enumerable.Range(0, 101).Select(i => "id" + i)], ["a,b"], [""], ["a\nb"] })
        {
            await Assert.ThrowsAsync<DocumentException>(() => client.TitlesAsync(ids));
        }

        await Assert.ThrowsAsync<DocumentException>(() => client.TitleAsync("a\u0085b"));
        Assert.Empty(transport.Requests);

        var titles = await client.TitlesAsync(["0100ABCD00010000", "0100ABCD00020000"], "android");
        Assert.NotEmpty(titles.TitlesValue);
        Assert.Equal("platform=android&ids=0100ABCD00010000,0100ABCD00020000", Query(transport.Requests[^1]));

        var error = await Assert.ThrowsAsync<ProblemException>(() => client.TitleAsync("has/slash"));
        Assert.Equal(ProblemKind.NotFound, error.Kind);
        Assert.Equal("/api/lantern/v1/titles/has%2Fslash", Path(transport.Requests[^1]));
    }

    [Fact]
    public async Task TheShelvesAndWhatChangedAreRead()
    {
        var transport = Library();
        var client = Client(transport);
        Assert.NotEmpty((await client.SectionsAsync()).SectionsValue);
        await client.ChangesAsync("t_1", "switch");
        Assert.Equal("platform=switch&since=t_1", Query(transport.Requests[^1]));
        await client.ChangesAsync();
        Assert.Equal(string.Empty, Query(transport.Requests[^1]));
        await client.TitleChangesAsync("t_2");
        Assert.Equal("since=t_2", Query(transport.Requests[^1]));
        Assert.Equal(Api + "/titles/changes?since=t_2", transport.Requests[^1].Url);
    }

    [Fact]
    public async Task ADocumentOfANewerSchemaIsAbsent()
    {
        var client = Client(Serve(_ => Doc("sections", o => o["schema"] = 2)));
        await Assert.ThrowsAsync<NewerSchemaException>(() => client.SectionsAsync());
    }

    private static readonly byte[] Data = [.. Enumerable.Range(0, 1000).Select(i => (byte)(i * 7 % 251))];

    private static Expected Wanted => new(Digests.Sha256Hex(Data), Data.Length);

    private static TransportResponse File(byte[] bytes, int status = 200, params (string, string)[] more)
    {
        var headers = new Headers().Set("Repr-Digest", Digests.FormatDigest(Wanted.Sha256));
        foreach (var (name, value) in more)
        {
            headers.Set(name, value);
        }

        return TransportResponse.Bytes(status, headers, bytes);
    }

    private sealed class CutStream(byte[] head) : Stream
    {
        private int _at;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            if (_at >= head.Length)
            {
                throw new IOException("cut");
            }

            var n = Math.Min(buffer.Length, head.Length - _at);
            head.AsSpan(_at, n).CopyTo(buffer);
            _at += n;
            return n;
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    [Fact]
    public async Task AFileIsKeptOnceItsSizeAndDigestAreRight()
    {
        var sink = new MemorySink();
        await Client(Serve(_ => File(Data))).DownloadAsync("/files/a", sink, Wanted);
        Assert.Equal(Data, sink.Bytes);
        Assert.True(sink.Committed);
    }

    [Fact]
    public async Task AFileOfOtherBytesIsRefusedAndNothingIsKept()
    {
        var wrong = (byte[])Data.Clone();
        wrong[10] ^= 1;
        var sink = new MemorySink();
        await Assert.ThrowsAsync<IntegrityException>(() => Client(Serve(_ => File(wrong))).DownloadAsync("/files/a", sink, Wanted));
        Assert.Empty(sink.Bytes);
        Assert.False(sink.Committed);

        var long_ = new MemorySink();
        await Assert.ThrowsAsync<IntegrityException>(() => Client(Serve(_ => File([.. Data, 1]))).DownloadAsync("/files/a", long_, Wanted));
        Assert.Empty(long_.Bytes);
    }

    [Theory]
    [InlineData("Content-Encoding", "gzip")]
    [InlineData("Content-Length", "999")]
    [InlineData("Repr-Digest", "sha-256=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:")]
    public async Task AFileWhoseHeadersContradictItsDocumentIsRefused(string name, string value)
    {
        var sink = new MemorySink();
        await Assert.ThrowsAsync<IntegrityException>(() => Client(Serve(_ => File(Data, 200, (name, value)))).DownloadAsync("/files/a", sink, Wanted));
        Assert.Empty(sink.Bytes);
    }

    [Fact]
    public async Task AFileOfTheServerWithoutADigestIsRefusedButAMirrorsIsNot()
    {
        var bare = Serve(_ => TransportResponse.Bytes(200, new Headers(), Data));
        await Assert.ThrowsAsync<IntegrityException>(() => Client(bare).DownloadAsync("/files/a", new MemorySink(), Wanted));
        var sink = new MemorySink();
        await Client(bare).DownloadAsync("https://mirror.example.net/f", sink, Wanted);
        Assert.Equal(Data, sink.Bytes);
    }

    [Fact]
    public async Task ACutFileIsKeptThenResumedWithARange()
    {
        var calls = 0;
        var transport = Serve(r =>
        {
            if (calls++ == 0)
            {
                return new TransportResponse(200, new Headers().Set("Repr-Digest", Digests.FormatDigest(Wanted.Sha256)), new CutStream(Data[..400]));
            }

            Assert.Equal("bytes=400-", r.Headers["Range"]);
            return File(Data[400..], 206, ("Content-Range", "bytes 400-999/1000"));
        });
        var client = Client(transport);
        var sink = new MemorySink();
        await Assert.ThrowsAsync<TransportException>(() => client.DownloadAsync("/files/a", sink, Wanted));
        Assert.Equal(400, sink.Bytes.Length);
        Assert.False(sink.Committed);
        await client.DownloadAsync("/files/a", sink, Wanted);
        Assert.Equal(Data, sink.Bytes);
        Assert.True(sink.Committed);
    }

    [Fact]
    public async Task A206ThatStartsElsewhereIsRefused()
    {
        var sink = new MemorySink();
        sink.Preload(Data.AsSpan(0, 100));
        var client = Client(Serve(_ => File(Data[50..], 206, ("Content-Range", "bytes 50-999/1000"))));
        await Assert.ThrowsAsync<UnexpectedResponseException>(() => client.DownloadAsync("/files/a", sink, Wanted));
        Assert.Empty(sink.Bytes);
    }

    [Fact]
    public async Task A200ToARangeStartsAgainAnd416DropsWhatWasKept()
    {
        var sink = new MemorySink();
        sink.Preload(Data.AsSpan(0, 100));
        await Client(Serve(_ => File(Data))).DownloadAsync("/files/a", sink, Wanted);
        Assert.Equal(Data, sink.Bytes);

        var again = new MemorySink();
        again.Preload(Data.AsSpan(0, 100));
        var n = 0;
        await Client(Serve(_ => n++ == 0 ? TransportResponse.Bytes(416, new Headers(), Array.Empty<byte>()) : File(Data))).DownloadAsync("/files/a", again, Wanted);
        Assert.Equal(Data, again.Bytes);
    }

    [Fact]
    public async Task WhatIsHeldIsVerifiedAndCommittedWithoutAnotherCall()
    {
        var sink = new MemorySink();
        sink.Preload(Data);
        var transport = Serve(_ => throw new InvalidOperationException("nothing to fetch"));
        await Client(transport).DownloadAsync("/files/a", sink, Wanted);
        Assert.True(sink.Committed);
        Assert.Empty(transport.Requests);
    }

    [Fact]
    public async Task ATokenGoesToTheServerAlone()
    {
        var transport = Serve(_ => File(Data));
        var client = Client(transport);
        client.SetToken("et_abc");
        await client.DownloadAsync("/files/a", new MemorySink(), Wanted);
        await client.DownloadAsync("https://mirror.example.net/f", new MemorySink(), Wanted);
        var sent = transport.Requests.Where(r => !r.Url.EndsWith("/.well-known/lantern", StringComparison.Ordinal)).ToList();
        Assert.Equal("Bearer et_abc", sent[0].Headers["Authorization"]);
        Assert.False(sent[1].Headers.Contains("Authorization"));
        Assert.False(sent[1].Headers.Contains("Signature"));
        Assert.Equal("*/*", sent[0].Headers["Accept"]);
    }

    [Fact]
    public async Task PlainHttpOffTheLoopbackIsRefused()
    {
        var client = Client(Serve(_ => File(Data)));
        await Assert.ThrowsAsync<InsecureTransportException>(() => client.DownloadAsync("http://mirror.example.net/f", new MemorySink(), Wanted));
    }

    [Fact]
    public async Task AnAppsFileIsTheOneItsDocumentNamesOnTheServer()
    {
        var first = App.FromJson(System.Text.Json.JsonDocument.Parse(JsonNode.Parse(Spec.ExampleText("apps"))!["items"]![0]!.ToJsonString()).RootElement);
        var transport = Serve(_ => File([]));
        var client = Client(transport);
        await Assert.ThrowsAsync<IntegrityException>(() => client.DownloadAppAsync(first, new MemorySink()));
        Assert.Equal("shelf.example.org", new Uri(transport.Requests[^1].Url).Host);

        var elsewhere = JsonNode.Parse(Spec.ExampleText("apps"))!["items"]![0]!.DeepClone();
        elsewhere["file"] = "https://other.example.net/f";
        var app = App.FromJson(System.Text.Json.JsonDocument.Parse(elsewhere.ToJsonString()).RootElement);
        await Assert.ThrowsAsync<UnexpectedResponseException>(() => client.DownloadAppAsync(app, new MemorySink()));
    }

    [Fact]
    public async Task AFileSinkKeepsAPartAndRenamesItOnCommit()
    {
        var dir = Directory.CreateTempSubdirectory("lantern-");
        try
        {
            var path = System.IO.Path.Combine(dir.FullName, "game.nsp");
            var sink = new FileSink(path);
            await sink.AppendAsync(Data.AsMemory(0, 400));
            await sink.AppendAsync(Data.AsMemory(400, 100));
            Assert.Equal(500, await sink.HeldSizeAsync());
            Assert.True(System.IO.File.Exists(path + ".part"));
            await using (var held = await sink.OpenHeldAsync())
            {
                using var copy = new MemoryStream();
                await held.CopyToAsync(copy);
                Assert.Equal(Data[..500], copy.ToArray());
            }

            await sink.ResetAsync();
            Assert.Equal(0, await sink.HeldSizeAsync());

            await Client(Serve(_ => File(Data))).DownloadAsync("/files/a", sink, Wanted);
            Assert.Equal(Data, await System.IO.File.ReadAllBytesAsync(path));
            Assert.False(System.IO.File.Exists(path + ".part"));
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task AFileSinkNeverAppendsThroughALinkAndKeepsItsPartToItsOwner()
    {
        var dir = Directory.CreateTempSubdirectory("lantern-");
        try
        {
            var victim = System.IO.Path.Combine(dir.FullName, "victim");
            await System.IO.File.WriteAllTextAsync(victim, "keep");
            var linked = System.IO.Path.Combine(dir.FullName, "linked.nsp");
            if (!OperatingSystem.IsWindows())
            {
                System.IO.File.CreateSymbolicLink(linked + ".part", victim);
                await Assert.ThrowsAsync<TransportException>(async () => await new FileSink(linked).AppendAsync(Data.AsMemory(0, 10)));
                Assert.Equal("keep", await System.IO.File.ReadAllTextAsync(victim));
            }

            var own = System.IO.Path.Combine(dir.FullName, "own.nsp");
            await new FileSink(own).AppendAsync(Data.AsMemory(0, 10));
            if (!OperatingSystem.IsWindows())
            {
                Assert.Equal(UnixFileMode.None, System.IO.File.GetUnixFileMode(own + ".part") & ~(UnixFileMode.UserRead | UnixFileMode.UserWrite));
            }
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    [Theory]
    [InlineData("items 400-999/1000")]
    [InlineData("bytes 400-999")]
    [InlineData("bytes a-999/1000")]
    [InlineData("bytes 400-999/2000")]
    [InlineData("bytes 400-998/1000")]
    public async Task AContentRangeThatIsNotTheRestOfTheFileIsRefused(string range)
    {
        var sink = new MemorySink();
        sink.Preload(Data.AsSpan(0, 400));
        var client = Client(Serve(_ => File(Data[400..], 206, ("Content-Range", range))));
        await Assert.ThrowsAsync<UnexpectedResponseException>(() => client.DownloadAsync("/files/a", sink, Wanted));
        Assert.Empty(sink.Bytes);
    }
}
