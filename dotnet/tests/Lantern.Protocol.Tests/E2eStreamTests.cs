// SPDX-License-Identifier: MIT

using System.Text.Json.Nodes;
using Xunit;
using static Lantern.Tests.Shelf;

namespace Lantern.Tests;

/// <summary>Encrypted clients on streams (SPEC.md § 9.4): the archive and the backup are never both held whole.</summary>
public sealed class E2eStreamTests
{
    private static readonly SaveKey Key = SaveKey.FromBytes(new byte[32].Select((_, i) => (byte)(i + 1)).ToArray());

    private static byte[] Archive(int size) => [.. Enumerable.Range(0, size).Select(i => (byte)(i * 7 % 241))];

    /// <summary>A seekable source that records the largest read it served.</summary>
    private sealed class Probe(byte[] data) : MemoryStream(data, writable: false)
    {
        public int Largest { get; private set; }

        public override int Read(byte[] buffer, int offset, int count)
        {
            var n = base.Read(buffer, offset, count);
            Largest = Math.Max(Largest, n);
            return n;
        }

        public override int Read(Span<byte> buffer)
        {
            var n = base.Read(buffer);
            Largest = Math.Max(Largest, n);
            return n;
        }
    }

    /// <summary>A sink that keeps the size of each write.</summary>
    private sealed class Sizes : MemoryStream
    {
        public List<int> Writes { get; } = [];

        public override void Write(byte[] buffer, int offset, int count)
        {
            Writes.Add(count);
            base.Write(buffer, offset, count);
        }

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            Writes.Add(buffer.Length);
            base.Write(buffer);
        }
    }

    [Fact]
    public void ASealedSourceGivesTheBackupByRanges()
    {
        foreach (var size in new[] { 0, 1, E2e.ChunkSize - 1, E2e.ChunkSize, E2e.ChunkSize + 1, (3 * E2e.ChunkSize) + 5 })
        {
            var archive = Archive(size);
            var header = E2e.NewHeader(Key, b => b.Fill(5));
            var whole = E2e.Encrypt(Key, archive, header);
            var source = new E2e.SealedSource(Key, header, new MemoryStream(archive));
            Assert.Equal(whole.Length, source.Size);
            Assert.Equal(Digests.Sha256Hex(whole), source.Sha256Hex());
            foreach (var piece in new[] { 100, E2e.ChunkSize, E2e.ChunkSize + 16 + 7 })
            {
                var got = new List<byte>();
                while (got.Count < source.Size)
                {
                    var part = source.ReadAt(got.Count, piece);
                    Assert.True(part.Length > 0 && part.Length <= piece);
                    got.AddRange(part);
                }

                Assert.Equal(whole, got.ToArray());
            }

            Assert.Empty(source.ReadAt(source.Size, 10));
        }
    }

    [Fact]
    public void AnArchiveThatChangesBetweenTwoPassesIsRefused()
    {
        var archive = Archive(E2e.ChunkSize + 600);
        var header = E2e.NewHeader(Key, b => b.Fill(5));
        var source = new E2e.SealedSource(Key, header, new MemoryStream(archive));
        var digest = source.Sha256Hex(); // the digest's pass
        Assert.Equal(source.Size, source.ReadAt(0, (int)source.Size).Length); // the sending's pass, the same bytes
        Assert.Equal(digest, Digests.Sha256Hex(source.ReadAt(0, (int)source.Size)));
        archive[E2e.ChunkSize + 5] ^= 0xFF; // the last chunk changes
        Assert.Equal(E2e.HeaderSize + E2e.ChunkSize + 16, source.ReadAt(0, E2e.HeaderSize + E2e.ChunkSize + 16).Length);
        var refused = Assert.Throws<RefusedBackupException>(() => source.ReadAt(0, (int)source.Size));
        Assert.Contains("chunk 1", refused.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ABigEncryptedBackupGoesUpAChunkAtATime()
    {
        var held = new List<byte>();
        var sizes = new List<int>();
        JsonObject? start = null;
        var transport = Serve(r =>
        {
            if (r.Method == "POST" && Path(r).EndsWith("/uploads", StringComparison.Ordinal))
            {
                start = Body(r).AsObject();
                return Doc("upload", o =>
                {
                    o["chunk_size"] = 100_000;
                    o["upload"] = "/api/lantern/v1/uploads/u_1";
                    o["offset"] = 0;
                }, 201);
            }

            held.AddRange(r.Body.ToArray());
            sizes.Add(r.Body.Length);
            return held.Count >= start!["size"]!.GetValue<long>() ? Doc("save", status: 201) : None(204);
        });
        var archive = Archive((5 * E2e.ChunkSize) + 9);
        var source = new Probe(archive);
        await Client(transport).SaveUploadEncryptedResumableAsync("0100ABCD00010000", source, Key);
        Assert.True(sizes.Count > 3, string.Join(",", sizes));
        Assert.All(sizes, n => Assert.True(n <= 100_000));
        Assert.True(source.Largest <= E2e.ChunkSize, "the archive was read a chunk at a time, never whole");
        Assert.Equal(E2e.EncryptedSize(archive.Length), start!["size"]!.GetValue<long>());
        Assert.Equal(Digests.Sha256Hex(held.ToArray()), start["sha256"]!.GetValue<string>());
        Assert.Equal(Key.KeyId, start["encryption"]!["key_id"]!.GetValue<string>());
        Assert.Equal(archive, E2e.Decrypt(Key, held.ToArray()));
    }

    [Fact]
    public async Task ABigEncryptedBackupComesDownAChunkAtATime()
    {
        var archive = Archive((4 * E2e.ChunkSize) + 3);
        var sealedBytes = E2e.Encrypt(Key, archive, E2e.NewHeader(Key, b => b.Fill(5)));
        var save = SaveJson(sealedBytes, new JsonObject { ["scheme"] = "lantern-save-e2e-1", ["key_id"] = Key.KeyId });
        var transport = Serve(r => Path(r).Contains("/saves/0100", StringComparison.Ordinal) ? Bytes(sealedBytes) : Doc("saves"));
        var client = Client(transport);
        var dir = Directory.CreateTempSubdirectory("lantern-e2e-");
        try
        {
            var sink = new FileSink(System.IO.Path.Combine(dir.FullName, "backup.enc"));
            using var output = new Sizes();
            var written = await client.SaveDownloadEncryptedAsync(save, Key, sink, output);
            Assert.Equal(archive.Length, written);
            Assert.True(output.Writes.Count > 3 && output.Writes.All(n => n <= E2e.ChunkSize), string.Join(",", output.Writes));
            Assert.Equal(archive, output.ToArray());

            // Another key: refused before anything is fetched or written.
            using var none = new Sizes();
            await Assert.ThrowsAsync<RefusedBackupException>(() =>
                client.SaveDownloadEncryptedAsync(save, SaveKey.FromBytes(new byte[32]), new FileSink(System.IO.Path.Combine(dir.FullName, "x")), none));
            Assert.Equal(0, none.Length);
        }
        finally
        {
            dir.Delete(true);
        }
    }

    private static Save SaveJson(byte[] data, JsonObject encryption)
    {
        var o = JsonNode.Parse(Spec.ExampleText("save"))!.AsObject();
        o["size"] = data.Length;
        o["sha256"] = Digests.Sha256Hex(data);
        o["encryption"] = encryption;
        using var doc = System.Text.Json.JsonDocument.Parse(o.ToJsonString());
        return Save.FromJson(doc.RootElement);
    }
}
