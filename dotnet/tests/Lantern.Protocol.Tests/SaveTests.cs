// SPDX-License-Identifier: MIT

using System.Text.Json.Nodes;
using Xunit;
using static Lantern.Tests.Shelf;

namespace Lantern.Tests;

/// <summary>Saves (SPEC.md § 9): lists, downloads, uploads in one request or in chunks, and encrypted backups.</summary>
public sealed class SaveTests
{
    private static readonly byte[] Archive = [.. Enumerable.Range(0, 3000).Select(i => (byte)(i * 11 % 251))];

    private static Save SaveOf(byte[] data, Action<JsonObject>? change = null)
    {
        var o = JsonNode.Parse(Spec.ExampleText("save"))!.AsObject();
        o["size"] = data.Length;
        o["sha256"] = Digests.Sha256Hex(data);
        change?.Invoke(o);
        using var doc = System.Text.Json.JsonDocument.Parse(o.ToJsonString());
        return Save.FromJson(doc.RootElement);
    }

    [Fact]
    public async Task SavesAreListedAndDownloadedAndChecked()
    {
        var transport = Serve(r => Path(r).StartsWith("/api/lantern/v1/saves/", StringComparison.Ordinal) ? Bytes(Archive) : Doc("saves"));
        var client = Client(transport);
        var saves = await client.SavesAsync("0100ABCD00010000", "android");
        Assert.NotEmpty(saves.SavesValue);
        Assert.Equal("platform=android&title_id=0100ABCD00010000", Query(transport.Requests[^1]));

        var save = SaveOf(Archive);
        var sink = new MemorySink();
        await client.SaveDownloadAsync(save, sink);
        Assert.Equal(Archive, sink.Bytes);
        Assert.Equal(Api + "/saves/0100ABCD00010000/s_03?platform=switch", transport.Requests[^1].Url);

        await Assert.ThrowsAsync<IntegrityException>(() => client.SaveDownloadAsync(SaveOf(Archive, o => o["sha256"] = new string('0', 64)), new MemorySink()));
        await Assert.ThrowsAsync<DocumentException>(() => client.SaveDownloadAsync(SaveOf(Archive, o => o["save_id"] = "a,b"), new MemorySink()));
        await Assert.ThrowsAsync<DocumentException>(() => client.SaveDownloadAsync(SaveOf(Archive, o => o["size"] = -1), new MemorySink()));
    }

    [Fact]
    public async Task ASaveIsDeleted()
    {
        var transport = Serve(_ => None(204));
        await Client(transport).SaveDeleteAsync("0100ABCD00010000", "s_03", "android");
        var request = transport.Requests[^1];
        Assert.Equal("DELETE", request.Method);
        Assert.Equal(Api + "/saves/0100ABCD00010000/s_03?platform=android", request.Url);
        var bare = new LanternClient(Say.Host, transport);
        await Assert.ThrowsAsync<DocumentException>(() => bare.SaveDeleteAsync("0100ABCD00010000", "s_03"));
    }

    [Fact]
    public async Task AnUploadInOneRequestCarriesItsDigestAndWhatItSays()
    {
        var transport = Serve(_ => Doc("save", status: 201));
        var meta = new SaveMeta { Kind = "account", Slot = "auto-1", GameVersionCode = 196608, Profile = "Léa", Note = "Chapter 4 & more" };
        var saved = await Client(transport).SaveUploadAsync("0100ABCD00010000", Archive, meta);
        Assert.NotEmpty(saved.SaveId);
        var request = transport.Requests[^1];
        Assert.Equal("POST", request.Method);
        Assert.Equal(Api + "/saves/0100ABCD00010000", request.Url);
        Assert.Equal("switch", request.Headers["Lantern-Platform"]);
        Assert.Equal("application/zip", request.Headers["Content-Type"]);
        Assert.Equal(Digests.FormatDigest(Digests.Sha256Hex(Archive)), request.Headers["Content-Digest"]);
        Assert.Equal("account", request.Headers["Lantern-Save-Kind"]);
        Assert.Equal("auto-1", request.Headers["Lantern-Save-Slot"]);
        Assert.Equal("196608", request.Headers["Lantern-Game-Version"]);
        Assert.Equal("L%C3%A9a", request.Headers["Lantern-Profile"]);
        Assert.Equal("Chapter%204%20%26%20more", request.Headers["Lantern-Note"]);
        Assert.Null(request.Headers["Lantern-Save-Encryption"]);
        Assert.Equal(Archive, request.Body.ToArray());
    }

    [Theory]
    [InlineData("kind", "cloud")]
    [InlineData("slot", "a b")]
    [InlineData("slot", "")]
    [InlineData("profile", "ppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppp")]
    [InlineData("note", "nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn")]
    public async Task AnUploadWithAMetaThatBreaksTheRulesIsRefusedBeforeItIsSent(string field, string value)
    {
        var meta = field switch
        {
            "kind" => new SaveMeta { Kind = value },
            "slot" => new SaveMeta { Slot = value },
            "profile" => new SaveMeta { Profile = value },
            _ => new SaveMeta { Note = value },
        };
        var transport = Serve(_ => Doc("save", status: 201));
        await Assert.ThrowsAsync<DocumentException>(() => Client(transport).SaveUploadAsync("0100ABCD00010000", Archive, meta));
        await Assert.ThrowsAsync<DocumentException>(() => Client(transport).SaveUploadAsync("0100ABCD00010000", Archive, new SaveMeta { GameVersionCode = -1 }));
        Assert.DoesNotContain(transport.Requests, r => r.Method == "POST");
    }

    // A resumable upload: the server holds bytes and says how far it is.
    private sealed class Server
    {
        public int Chunk { get; init; } = 1000;

        public List<byte> Held { get; } = [];

        public int Fail { get; set; }

        public int Patches { get; private set; }

        public JsonObject? Start { get; private set; }

        public FakeTransport Transport => Serve(r =>
        {
            var path = Path(r);
            if (r.Method == "POST" && path.EndsWith("/uploads", StringComparison.Ordinal))
            {
                Start = Body(r).AsObject();
                return Doc("upload", o =>
                {
                    o["chunk_size"] = Chunk;
                    o["upload"] = "/api/lantern/v1/uploads/u_1";
                }, 201);
            }

            if (r.Method == "HEAD")
            {
                return None(204, ("Upload-Offset", Held.Count.ToString(System.Globalization.CultureInfo.InvariantCulture)), ("Upload-Length", "3000"), ("Lantern-Chunk-Size", Chunk.ToString(System.Globalization.CultureInfo.InvariantCulture)));
            }

            if (r.Method == "PATCH")
            {
                Patches++;
                if (Fail > 0)
                {
                    Fail--;
                    throw new TransportException("cut");
                }

                if (long.Parse(r.Headers["Upload-Offset"]!, System.Globalization.CultureInfo.InvariantCulture) != Held.Count)
                {
                    return Say.Json(409, Say.Problem(409, "conflict"));
                }

                Held.AddRange(r.Body.ToArray());
                return Held.Count >= 3000 ? Doc("save", status: 201) : None(204);
            }

            return r.Method == "DELETE" ? None(204) : Say.Json(404, Say.Problem(404, "not_found"));
        });
    }

    [Fact]
    public async Task AnUploadInChunksIsSentPieceByPieceAndTheServerHoldsAllOfIt()
    {
        var server = new Server();
        var saved = await Client(server.Transport).SaveUploadResumableAsync("0100ABCD00010000", Archive, new SaveMeta { Kind = "device" });
        Assert.NotEmpty(saved.SaveId);
        Assert.Equal(Archive, server.Held.ToArray());
        Assert.Equal(3, server.Patches);
        Assert.Equal(3000, server.Start!["size"]!.GetValue<long>());
        Assert.Equal(Digests.Sha256Hex(Archive), server.Start["sha256"]!.GetValue<string>());
        Assert.Equal("device", server.Start["kind"]!.GetValue<string>());
        Assert.Null(server.Start["encryption"]);
    }

    [Fact]
    public async Task ACutChunkIsSentAgainFromWhereTheServerStandsUpToTheRetries()
    {
        var server = new Server { Fail = 2 };
        await Client(server.Transport).SaveUploadResumableAsync("0100ABCD00010000", Archive);
        Assert.Equal(Archive, server.Held.ToArray());

        var hopeless = new Server { Fail = 100 };
        await Assert.ThrowsAsync<TransportException>(() => Client(hopeless.Transport).SaveUploadResumableAsync("0100ABCD00010000", Archive, retries: 2));
        Assert.Equal(3, hopeless.Patches);
    }

    [Fact]
    public async Task TheStateOfAnUploadAndItsAbandonAreOnTheServersOrigin()
    {
        var server = new Server();
        var client = Client(server.Transport);
        var state = await client.UploadStateAsync("/api/lantern/v1/uploads/u_1");
        Assert.Equal(new UploadState(0, 3000, 1000), state);
        Assert.Null(await client.UploadChunkAsync("/api/lantern/v1/uploads/u_1", 0, Archive.AsMemory(0, 1000)));
        await client.UploadAbandonAsync("/api/lantern/v1/uploads/u_1");
        await Assert.ThrowsAsync<UnexpectedResponseException>(() => client.UploadStateAsync("https://evil.example.net/u"));
        await Assert.ThrowsAsync<UnexpectedResponseException>(() => client.UploadAbandonAsync("https://evil.example.net/u"));

        var lying = Client(Serve(_ => None(204, ("Upload-Offset", "x"))));
        await Assert.ThrowsAsync<UnexpectedResponseException>(() => lying.UploadStateAsync("/api/lantern/v1/uploads/u_1"));

        var elsewhere = Client(Serve(_ => Doc("upload", o => o["upload"] = "https://evil.example.net/u", 201)));
        await Assert.ThrowsAsync<UnexpectedResponseException>(() => elsewhere.UploadStartAsync("0100ABCD00010000", Archive));
    }

    [Fact]
    public async Task AnEncryptedBackupIsUploadedAndOpensAgain()
    {
        var key = SaveKey.FromBytes(new byte[32].Select((_, i) => (byte)(i + 1)).ToArray());
        byte[]? sent = null;
        var transport = Serve(r =>
        {
            if (r.Method == "POST")
            {
                sent = r.Body.ToArray();
                return Doc("save", status: 201);
            }

            return Bytes(sent!);
        });
        var client = Client(transport);
        var saved = await client.SaveUploadEncryptedAsync("0100ABCD00010000", Archive, key);
        var request = transport.Requests[^1];
        Assert.Equal(E2e.EncryptionHeader(key.KeyId), request.Headers["Lantern-Save-Encryption"]);
        Assert.Equal(E2e.EncryptedSize(Archive.Length), sent!.Length);
        Assert.True(sent.AsSpan().IndexOf(Archive.AsSpan(0, 32)) < 0, "the archive's bytes are not in the clear");

        var save = SaveOf(sent, o => o["encryption"] = new JsonObject { ["scheme"] = "lantern-save-e2e-1", ["key_id"] = key.KeyId });
        Assert.Equal(Archive, await client.SaveDownloadEncryptedAsync(save, key));
        Assert.NotEmpty(saved.SaveId);

        var other = SaveKey.FromBytes(new byte[32]);
        await Assert.ThrowsAsync<RefusedBackupException>(() => client.SaveDownloadEncryptedAsync(save, other));
        await Assert.ThrowsAsync<RefusedBackupException>(() => client.SaveDownloadEncryptedAsync(SaveOf(sent), key));
        await Assert.ThrowsAsync<RefusedBackupException>(() => client.SaveDownloadEncryptedAsync(
            SaveOf(sent, o => o["encryption"] = new JsonObject { ["scheme"] = "other-1", ["key_id"] = key.KeyId }), key));
    }

    [Fact]
    public async Task AnEncryptedBackupInChunksNamesTheKeyToTheServer()
    {
        var key = SaveKey.FromBytes(new byte[32].Select((_, i) => (byte)(i + 1)).ToArray());
        var server = new Server { Chunk = 70000 };
        var transport = server.Transport;
        // the fake holds 3000 bytes in all; an archive of this size is sealed in 88 + n + 16 bytes
        var archive = Archive[..2896];
        var saved = await Client(transport).SaveUploadEncryptedResumableAsync("0100ABCD00010000", archive, key);
        Assert.NotEmpty(saved.SaveId);
        var start = server.Start!;
        Assert.Equal("lantern-save-e2e-1", start["encryption"]!["scheme"]!.GetValue<string>());
        Assert.Equal(key.KeyId, start["encryption"]!["key_id"]!.GetValue<string>());
        Assert.Equal(3000, start["size"]!.GetValue<long>());
        Assert.Equal(archive, E2e.Decrypt(key, server.Held.ToArray()));
    }
}
