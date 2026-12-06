// SPDX-License-Identifier: MIT

using System.Text.Json;
using System.Text.Json.Nodes;
using Xunit;

namespace Lantern.Tests;

/// <summary>What a client keeps of the servers it paired with.</summary>
public sealed class ServerStoreTests
{
    private static ServerRecord Record(string uid = "u1") => new()
    {
        Uid = uid,
        Url = "https://shelf.example.org/",
        Token = "et_secret",
        Name = "Living room shelf",
        Spki = new string('a', 64),
        Key = "c2VlZA==",
        Scopes = ["library", "saves"],
        Bound = true,
        RatingCap = JsonNode.Parse("""{"system":"PEGI","rating":"12"}""")!.AsObject(),
        Paired = "2026-12-06T10:00:00Z",
    };

    [Fact]
    public void ARecordShowsNeitherItsTokenNorItsKey()
    {
        var text = Record().ToString();
        Assert.DoesNotContain("et_secret", text, StringComparison.Ordinal);
        Assert.DoesNotContain("c2VlZA", text, StringComparison.Ordinal);
    }

    [Fact]
    public void ARecordKeepsTheFieldsItDoesNotKnow()
    {
        var json = Record().ToJson();
        json["future"] = JsonNode.Parse("""{"a":[1,2]}""");
        var back = ServerRecord.FromJson(JsonSerializer.SerializeToElement(json));
        Assert.Equal("""{"a":[1,2]}""", back.Extra["future"]!.ToJsonString());
        Assert.Equal("future", Assert.Single(back.Extra).Key);
        Assert.True(JsonNode.DeepEquals(json, back.ToJson()));
        Assert.Throws<DocumentException>(() => ServerRecord.FromJson(JsonSerializer.SerializeToElement(new { uid = "x", url = "y" })));
    }

    [Fact]
    public async Task TheMemoryStoreKeepsAndForgets()
    {
        var store = new MemoryServerStore();
        await store.SaveAsync(Record("b"));
        await store.SaveAsync(Record("a"));
        Assert.Equal(["a", "b"], (await store.ListAsync()).Select(r => r.Uid));
        Assert.NotNull(await store.GetAsync("a"));
        await store.ForgetAsync("a");
        Assert.Null(await store.GetAsync("a"));
        Assert.Null(await store.GetAsync("nope"));
    }

    [Fact]
    public async Task TheFileStoreKeepsWhatItDoesNotKnowAndRefusesANewerFile()
    {
        var dir = Directory.CreateTempSubdirectory("lantern-store-");
        try
        {
            var path = Path.Combine(dir.FullName, "sub", "servers.json");
            using var store = new FileServerStore(path);
            Assert.Empty(await store.ListAsync());
            await store.SaveAsync(Record("a"));
            await store.SaveAsync(Record("b"));
            if (!OperatingSystem.IsWindows())
            {
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
            }

            var file = JsonNode.Parse(await File.ReadAllTextAsync(path))!.AsObject();
            Assert.Equal(1, (int)file["schema"]!);
            file["future"] = true;
            file["servers"]!["a"]!["note"] = "mine";
            await File.WriteAllTextAsync(path, file.ToJsonString());
            await store.SaveAsync(Record("c"));
            var kept = JsonNode.Parse(await File.ReadAllTextAsync(path))!.AsObject();
            Assert.True((bool)kept["future"]!);
            Assert.Equal("mine", (string)kept["servers"]!["a"]!["note"]!);
            Assert.Equal(["a", "b", "c"], (await store.ListAsync()).Select(r => r.Uid));
            Assert.Equal("mine", (string)(await store.GetAsync("a"))!.Extra["note"]!);
            await store.ForgetAsync("b");
            Assert.Null(await store.GetAsync("b"));
            Assert.Empty(dir.GetFiles(".lantern-*", SearchOption.AllDirectories));

            await File.WriteAllTextAsync(path, """{"schema":2,"servers":{"z":{}}}""");
            Assert.Empty(await store.ListAsync());
            await Assert.ThrowsAsync<NewerOnDiskException>(() => store.SaveAsync(Record("d")));
            Assert.Contains("\"z\"", await File.ReadAllTextAsync(path), StringComparison.Ordinal);

            await File.WriteAllTextAsync(path, "[]");
            await Assert.ThrowsAsync<DocumentException>(() => store.ListAsync());
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }
}
