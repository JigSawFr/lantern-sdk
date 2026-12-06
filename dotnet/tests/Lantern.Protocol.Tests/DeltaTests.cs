// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Xunit;

namespace Lantern.Tests;

/// <summary>Differential downloads (SPEC.md § 22) over a scripted server that serves ranges: what the client reuses, what it reads, and what it refuses before it keeps a byte.</summary>
public sealed partial class DeltaTests
{
    [GeneratedRegex(@"^bytes=(\d+)-(\d+)$")]
    private static partial Regex RangeHeader();

    /// <summary>A scripted server of one file and its chunk index.</summary>
    private sealed class Server
    {
        public byte[] Newer { get; } = ChunkTests.Stream("newer", 600000);

        public byte[] Older { get; }

        public byte[] Index { get; }

        public ChunksRef Chunks { get; }

        public Expected Expected { get; }

        public int Deltas { get; set; } = 1;

        public byte[]? IndexOverride { get; set; }

        public Func<byte[], byte[]>? Tamper { get; set; }

        public string? ContentRange { get; set; }

        public string? ContentEncoding { get; set; }

        public FakeTransport Transport { get; }

        public Server()
        {
            Older = [.. Newer[..200000], .. ChunkTests.Stream("an edit", 5000), .. Newer[205000..]];
            Index = ChunkRules.BuildChunkIndex(Newer, 65536).Raw;
            Chunks = ChunkRules.ChunksRefFor("/index.json", Index);
            Expected = new Expected(Digests.Sha256Hex(Newer), Newer.Length);
            Transport = new FakeTransport(Answer);
        }

        public LanternClient Client => Shelf.Client(Transport);

        public List<string> Ranges => [.. Transport.Requests.Where(r => r.Headers["Range"] is not null && Shelf.Path(r) == "/file.bin").Select(r => r.Headers["Range"]!)];

        public IEnumerable<TransportRequest> FileRequests => Transport.Requests.Where(r => Shelf.Path(r) == "/file.bin");

        private TransportResponse Answer(TransportRequest request)
        {
            switch (Shelf.Path(request))
            {
                case "/.well-known/lantern":
                    return Say.Json(200, Say.Handshake(o => o["features"]!["deltas"] = Deltas));
                case "/index.json":
                    return Say.Json(200, Encoding.UTF8.GetString(IndexOverride ?? Index));
                case "/file.bin":
                    var headers = new Headers()
                        .Set("Content-Type", "application/octet-stream")
                        .Set("Repr-Digest", Digests.FormatDigest(Expected.Sha256));
                    var range = request.Headers["Range"];
                    if (range is null)
                    {
                        return TransportResponse.Bytes(200, headers, Newer);
                    }

                    var m = RangeHeader().Match(range);
                    var start = int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture);
                    var end = int.Parse(m.Groups[2].Value, CultureInfo.InvariantCulture);
                    var slice = Newer[start..(end + 1)];
                    slice = Tamper?.Invoke(slice) ?? slice;
                    headers.Set("Content-Range", ContentRange ?? FormattableString.Invariant($"bytes {start}-{end}/{Newer.Length}"));
                    if (ContentEncoding is { } encoding)
                    {
                        headers.Set("Content-Encoding", encoding);
                    }

                    return TransportResponse.Bytes(206, headers, slice);
                default:
                    return Shelf.None(404);
            }
        }
    }

    [Fact]
    public async Task ItTakesWhatItHoldsReadsTheRangesItLacksAndChecksAll()
    {
        var s = new Server();
        var sink = new MemorySink();
        var report = await s.Client.DownloadWithSeedsAsync("/file.bin", s.Chunks, s.Expected, sink, [s.Older]);
        Assert.Equal(s.Newer, sink.Bytes);
        Assert.NotNull(report);
        Assert.Equal(s.Newer.Length, report.Reused + report.Read);
        Assert.True(report.Read < s.Newer.Length / 2);
        Assert.Equal(s.Ranges.Count, report.Ranges);
        Assert.Equal(s.Newer.Length, report.Size);
        Assert.NotEmpty(s.Ranges);
        Assert.Equal(s.Ranges.Count, s.FileRequests.Count());
    }

    [Fact]
    public async Task ItReadsTheWholeFileWhenItHoldsNothingOfIt()
    {
        var s = new Server();
        var sink = new MemorySink();
        var report = await s.Client.DownloadWithSeedsAsync("/file.bin", s.Chunks, s.Expected, sink, [[.. Enumerable.Repeat((byte)9, 300000)]]);
        Assert.Null(report);
        Assert.Equal(s.Newer, sink.Bytes);
        Assert.Empty(s.Ranges);
    }

    [Fact]
    public async Task ItReadsTheWholeFileWithNoSeedNoIndexOrNoFamily()
    {
        var s = new Server();
        var first = new MemorySink();
        Assert.Null(await s.Client.DownloadWithSeedsAsync("/file.bin", s.Chunks, s.Expected, first, []));
        Assert.Equal(s.Newer, first.Bytes);
        var second = new MemorySink();
        Assert.Null(await s.Client.DownloadWithSeedsAsync("/file.bin", null, s.Expected, second, [s.Older]));
        Assert.Equal(s.Newer, second.Bytes);
        var withdrawn = new Server { Deltas = 0 };
        var third = new MemorySink();
        Assert.Null(await withdrawn.Client.DownloadWithSeedsAsync("/file.bin", withdrawn.Chunks, withdrawn.Expected, third, [withdrawn.Older]));
        Assert.Equal(withdrawn.Newer, third.Bytes);
        Assert.DoesNotContain(withdrawn.Transport.Requests, r => Shelf.Path(r) == "/index.json");
        Assert.Empty(s.Ranges);
    }

    private static byte[] Doc(Server s, Action<JsonObject> change)
    {
        var (list, _) = ChunkRules.BuildChunkIndex(s.Newer, 65536);
        var o = new JsonObject
        {
            ["schema"] = 1,
            ["sha256"] = list.Sha256,
            ["size"] = list.Size,
            ["chunker"] = new JsonObject { ["alg"] = ChunkRules.Algorithm, ["size"] = 65536 },
            ["chunks"] = new JsonArray([.. list.Chunks.Select(c => (JsonNode)new JsonArray(c.Size, c.Sha256))]),
        };
        change(o);
        return Canonical.Serialize(o);
    }

    [Fact]
    public async Task ItFallsBackToTheWholeFileWhenTheIndexIsNotUsable()
    {
        var plain = new Server();
        var bad = new[]
        {
            Doc(plain, o => o["schema"] = 2),
            Doc(plain, o => o["sha256"] = Digests.Sha256Hex(plain.Older)),
            Doc(plain, o => o["chunker"] = new JsonObject { ["alg"] = "other", ["size"] = 65536 }),
            Encoding.UTF8.GetBytes("not json"),
        };
        foreach (var index in bad)
        {
            var s = new Server { IndexOverride = index };
            var sink = new MemorySink();
            var report = await s.Client.DownloadWithSeedsAsync("/file.bin", ChunkRules.ChunksRefFor("/index.json", index), s.Expected, sink, [s.Older]);
            Assert.Null(report);
            Assert.Equal(s.Newer, sink.Bytes);
            Assert.Empty(s.Ranges);
        }

        // An index whose bytes are not those the document names.
        var liar = new Server();
        liar.IndexOverride = Doc(liar, _ => { });
        var lying = new ChunksRef { Url = "/index.json", Size = liar.Index.Length, Sha256 = Digests.Sha256Hex(new byte[3]) };
        var output = new MemorySink();
        Assert.Null(await liar.Client.DownloadWithSeedsAsync("/file.bin", lying, liar.Expected, output, [liar.Older]));
        Assert.Equal(liar.Newer, output.Bytes);
    }

    public static TheoryData<string> Tampering => new() { "flipped", "other-range", "encoding", "short" };

    [Theory]
    [MemberData(nameof(Tampering))]
    public async Task ItFallsBackToTheWholeFileAfterABadRange(string how)
    {
        var s = new Server();
        switch (how)
        {
            case "flipped":
                s.Tamper = slice => { var copy = (byte[])slice.Clone(); copy[3] ^= 1; return copy; };
                break;
            case "other-range":
                s.ContentRange = FormattableString.Invariant($"bytes 0-9/{s.Newer.Length}");
                break;
            case "encoding":
                s.ContentEncoding = "gzip";
                break;
            default:
                s.Tamper = slice => slice[..^1];
                break;
        }

        var sink = new MemorySink();
        var report = await s.Client.DownloadWithSeedsAsync("/file.bin", s.Chunks, s.Expected, sink, [s.Older]);
        Assert.Null(report);
        Assert.Equal(s.Newer, sink.Bytes);
        Assert.NotEmpty(s.Ranges);
        Assert.Single(s.FileRequests, r => r.Headers["Range"] is null);
    }

    [Fact]
    public async Task ItRefusesAChunkIndexThatIsNotOnTheServersOrigin()
    {
        var s = new Server();
        var away = new ChunksRef { Url = "https://elsewhere.example.org/index.json", Size = s.Index.Length, Sha256 = Digests.Sha256Hex(s.Index) };
        var sink = new MemorySink();
        Assert.Null(await s.Client.DownloadWithSeedsAsync("/file.bin", away, s.Expected, sink, [s.Older]));
        Assert.Equal(s.Newer, sink.Bytes);
        Assert.DoesNotContain(s.Transport.Requests, r => r.Url.Contains("elsewhere", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ItRefusesAFileThatIsNotTheOneItsDocumentNames()
    {
        var s = new Server();
        var wrong = new Expected(Digests.Sha256Hex(s.Older), 1);
        await Assert.ThrowsAsync<IntegrityException>(() => s.Client.DownloadWithSeedsAsync("/file.bin", null, wrong, new MemorySink(), []));
    }
}
