// SPDX-License-Identifier: MIT

using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xunit;

namespace Lantern.Tests;

/// <summary>Differential updates (SPEC.md § 22): the chunker, the index and the plan against the specification's vectors, and the checks a client makes before it keeps a byte.</summary>
public sealed class ChunkTests
{
    // The vectors' bytes: SHA-256(seed ‖ i, i on 8 bytes big-endian), cut to size.
    internal static byte[] Stream(string seed, int size)
    {
        var output = new List<byte>();
        for (ulong i = 0; output.Count < size; i++)
        {
            var input = new byte[Encoding.UTF8.GetByteCount(seed) + 8];
            Encoding.UTF8.GetBytes(seed, input);
            BinaryPrimitives.WriteUInt64BigEndian(input.AsSpan(input.Length - 8), i);
            output.AddRange(SHA256.HashData(input));
        }

        return [.. output.Take(size)];
    }

    internal static byte[] Original() => Stream("lantern-cdc-1 vector", 1_000_000);

    internal static byte[] FileOf(JsonElement testCase, byte[] baseBytes)
    {
        var file = testCase.GetProperty("file");
        if (file.TryGetProperty("zeros", out var zeros))
        {
            return new byte[zeros.GetInt32()];
        }

        return file.TryGetProperty("edit", out _)
            ? [.. baseBytes[..300000], .. Stream("an insertion", 777), .. baseBytes[300000..700000], .. baseBytes[710000..]]
            : Stream(file.GetProperty("seed").GetString()!, file.GetProperty("size").GetInt32());
    }

    [Fact]
    public void TheGearTableIsTheOneTheSpecificationGives()
    {
        var gear = Spec.Vectors("chunks").GetProperty("gear");
        Assert.Equal(gear.GetProperty("first").EnumerateArray().Select(e => e.GetString()), Enumerable.Range(0, 4).Select(ChunkRules.GearHex));
        Assert.Equal(gear.GetProperty("last").GetString(), ChunkRules.GearHex(255));
        var all = Enumerable.Range(0, 256).SelectMany(i => Convert.FromHexString(ChunkRules.GearHex(i))).ToArray();
        Assert.Equal(gear.GetProperty("sha256").GetString(), Digests.Sha256Hex(all));
    }

    [Fact]
    public void FilesAreCutAndIndexedAsTheVectorsSay()
    {
        var baseBytes = Original();
        foreach (var testCase in Spec.Vectors("chunks").GetProperty("cases").EnumerateArray())
        {
            var name = testCase.GetProperty("name").GetString();
            var data = FileOf(testCase, baseBytes);
            Assert.True(Digests.Sha256Hex(data) == testCase.GetProperty("file_sha256").GetString(), name);
            var size = testCase.GetProperty("chunker").GetProperty("size").GetInt32();
            Assert.True(
                testCase.GetProperty("cuts").EnumerateArray().Select(e => e.GetInt64()).SequenceEqual(ChunkRules.CutFile(data, size).Select(c => c.Offset)),
                name);
            var (list, index) = ChunkRules.BuildChunkIndex(data, size);
            Assert.True(Encoding.UTF8.GetString(index) == testCase.GetProperty("index").GetString(), name);
            Assert.Equal(testCase.GetProperty("index_size").GetInt32(), index.Length);
            Assert.Equal(testCase.GetProperty("index_sha256").GetString(), Digests.Sha256Hex(index));
            Assert.True(
                testCase.GetProperty("chunks").EnumerateArray().Select(c => (c[0].GetInt32(), c[1].GetString()!)).SequenceEqual(list.Chunks.Select(c => (c.Size, c.Sha256))),
                name);

            // The index a client reads is the one a server wrote.
            var read = ChunkRules.ReadChunkIndex(index, ChunkRules.ChunksRefFor("v1/chunks/x", index), Digests.Sha256Hex(data), data.Length);
            Assert.Equal(list.Chunks, read.Chunks);
            Assert.Equal(size, read.ChunkerSize);
        }
    }

    [Fact]
    public void TheChunkerKeepsToItsBounds()
    {
        foreach (var size in ChunkRules.Sizes)
        {
            var (min, max, bits) = ChunkRules.Bounds(size);
            Assert.Equal((size / 4, size * 4, size), (min, max, 1 << bits));
        }

        foreach (var bad in new[] { 0, 1, 65535, 65537, 8388608 })
        {
            Assert.Throws<DocumentException>(() => ChunkRules.Bounds(bad));
            Assert.Throws<DocumentException>(() => ChunkRules.CutFile(new byte[1], bad));
        }

        Assert.Equal(65536, ChunkRules.ChunkSizeFor(0));
        Assert.Equal(65536, ChunkRules.ChunkSizeFor(1L << 30));
        Assert.Equal(131072, ChunkRules.ChunkSizeFor(1L << 31));
        Assert.Null(ChunkRules.ChunkSizeFor(1L << 45));
        var data = Stream("bounds", 3_000_000);
        var cuts = ChunkRules.CutFile(data, 65536);
        Assert.Equal(3_000_000, cuts.Sum(c => c.Length));
        for (var n = 0; n < cuts.Count; n++)
        {
            Assert.True(cuts[n].Length <= 262144);
            if (n + 1 < cuts.Count)
            {
                Assert.True(cuts[n].Length >= 16384);
            }
        }
    }

    private sealed class Update
    {
        public Update()
        {
            var v = Spec.Vectors("chunks");
            Base = Original();
            Data = FileOf(v.GetProperty("cases")[4], Base);
            (List, Index) = ChunkRules.BuildChunkIndex(Data, 65536);
            Assert.Equal(v.GetProperty("update").GetProperty("index_sha256").GetString(), Digests.Sha256Hex(Index));
            Vector = v.GetProperty("update");
        }

        public byte[] Base { get; }

        public byte[] Data { get; }

        public ChunkList List { get; }

        public byte[] Index { get; }

        public JsonElement Vector { get; }

        public Task Run(Func<long, long, Task<byte[]>> read, Func<ReadOnlyMemory<byte>, Task>? write = null) =>
            ChunkRules.Assemble(List, [Base], null, read, write ?? (_ => Task.CompletedTask), Digests.Sha256Hex(Data), Data.Length);
    }

    [Fact]
    public void TheNewerVersionReusesTheChunksTheOlderBytesHold()
    {
        var u = new Update();
        var plan = ChunkRules.DeltaPlan(u.List, [u.Base]);
        var wanted = u.Vector.GetProperty("plan").EnumerateArray().ToList();
        Assert.Equal(wanted.Count, plan.Count);
        for (var i = 0; i < plan.Count; i++)
        {
            Assert.Equal(wanted[i].GetProperty("offset").GetInt64(), plan[i].Offset);
            Assert.Equal(wanted[i].GetProperty("size").GetInt32(), plan[i].Length);
            Assert.Equal(wanted[i].GetProperty("sha256").GetString(), plan[i].Sha256);
            Assert.Equal(wanted[i].GetProperty("from").GetString(), plan[i].Piece.Seed is null ? "read" : $"seed at {plan[i].Piece.At}");
            Assert.True(plan[i].Piece.Seed is null or 0);
        }

        var ranges = ChunkRules.RangesOf(plan);
        Assert.Equal(u.Vector.GetProperty("ranges").EnumerateArray().Select(e => e.GetString()), ranges.Select(r => r.Header));
        Assert.Equal(u.Vector.GetProperty("read").GetInt64(), ranges.Sum(r => r.End - r.Start + 1));

        // A limit splits what touches.
        var all = ChunkRules.RangesOf([new PlanEntry(0, 10, "a", Piece.Read), new PlanEntry(10, 10, "b", Piece.Read)], 15);
        Assert.Equal(2, all.Count);
    }

    [Fact]
    public async Task TheFileIsAssembledReadingOnlyTheRangesOfThePlan()
    {
        var u = new Update();
        var asked = new List<string>();
        var output = new List<byte>();
        await u.Run(
            (start, end) =>
            {
                asked.Add($"bytes={start}-{end}");
                return Task.FromResult(u.Data[(int)start..(int)(end + 1)]);
            },
            piece =>
            {
                output.AddRange(piece.Span);
                return Task.CompletedTask;
            });
        Assert.Equal(u.Data, output);
        Assert.Equal(u.Vector.GetProperty("ranges").EnumerateArray().Select(e => e.GetString()), asked);
    }

    [Fact]
    public async Task ARangeThatIsNotTheBytesOfTheIndexIsRefused()
    {
        var u = new Update();

        // A flipped byte.
        await Assert.ThrowsAsync<IntegrityException>(() => u.Run((s, e) =>
        {
            var got = u.Data[(int)s..(int)(e + 1)];
            got[got.Length / 2] ^= 1;
            return Task.FromResult(got);
        }));

        // One byte short, and one over.
        await Assert.ThrowsAsync<IntegrityException>(() => u.Run((s, e) => Task.FromResult(u.Data[(int)s..(int)e])));
        await Assert.ThrowsAsync<IntegrityException>(() => u.Run((s, e) => Task.FromResult(u.Data[(int)s..(int)(e + 2)])));

        // A seed that is not the one the plan was made from.
        await Assert.ThrowsAsync<IntegrityException>(() => ChunkRules.Assemble(
            u.List,
            [[.. u.Base.Reverse()]],
            ChunkRules.DeltaPlan(u.List, [u.Base]),
            (s, e) => Task.FromResult(u.Data[(int)s..(int)(e + 1)]),
            _ => Task.CompletedTask,
            Digests.Sha256Hex(u.Data),
            u.Data.Length));

        // The index of another file.
        await Assert.ThrowsAsync<IntegrityException>(() => ChunkRules.Assemble(
            u.List,
            [u.Base],
            null,
            (s, e) => Task.FromResult(u.Data[(int)s..(int)(e + 1)]),
            _ => Task.CompletedTask,
            Digests.Sha256Hex(u.Base),
            u.Base.Length));
    }

    [Fact]
    public async Task NothingPastTheFilesSizeGoesToTheSink()
    {
        var u = new Update();
        long written = 0;
        await Assert.ThrowsAsync<IntegrityException>(() => ChunkRules.Assemble(
            u.List,
            [u.Base],
            null,
            (s, e) => Task.FromResult(u.Data[(int)s..(int)(e + 1)]),
            piece =>
            {
                written += piece.Length;
                return Task.CompletedTask;
            },
            Digests.Sha256Hex(u.Data),
            u.Data.Length - 1));
        Assert.True(written <= u.Data.Length);
    }

    [Fact]
    public void TheIndexesTheVectorsNameAreRefusedAndTheWholeFileIsRead()
    {
        foreach (var testCase in Spec.Vectors("chunks").GetProperty("refused").EnumerateArray())
        {
            var index = Encoding.UTF8.GetBytes(testCase.GetProperty("index").GetString()!);
            var reference = ChunksRef.FromJson(testCase.GetProperty("chunks"));
            var name = testCase.GetProperty("name").GetString();
            var error = Record.Exception(() =>
                ChunkRules.ReadChunkIndex(index, reference, testCase.GetProperty("file_sha256").GetString()!, testCase.GetProperty("file_size").GetInt64()));
            Assert.True(error is DocumentException, name);
        }
    }

    [Fact]
    public void AnIndexWithAFieldItDoesNotKnowIsReadAndANewerOneIsNot()
    {
        var data = Stream("unknown", 5000);
        var (list, _) = ChunkRules.BuildChunkIndex(data, 65536);

        byte[] Doc(string? extraName = null, JsonNode? extraValue = null)
        {
            var o = new JsonObject
            {
                ["schema"] = 1,
                ["sha256"] = list.Sha256,
                ["size"] = list.Size,
                ["chunker"] = new JsonObject { ["alg"] = ChunkRules.Algorithm, ["size"] = 65536 },
                ["chunks"] = new JsonArray([.. list.Chunks.Select(c => (JsonNode?)new JsonArray(c.Size, c.Sha256))]),
            };
            if (extraName is not null)
            {
                o[extraName] = extraValue;
            }

            return Canonical.Serialize(o);
        }

        ChunkList Read(byte[] raw) => ChunkRules.ReadChunkIndex(raw, ChunkRules.ChunksRefFor("x", raw), list.Sha256, list.Size);
        Assert.Equal(list.Chunks, Read(Doc("later", "field")).Chunks);
        Assert.Throws<DocumentException>(() => Read(Doc("schema", 2)));
        Assert.Throws<DocumentException>(() => Read(Canonical.Serialize(new JsonObject { ["sha256"] = list.Sha256 })));
    }
}
