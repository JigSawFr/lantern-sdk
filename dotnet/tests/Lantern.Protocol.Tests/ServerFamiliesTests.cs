// SPDX-License-Identifier: MIT

using System.IO.Compression;
using Lantern.Demo;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>The server's content families, its saves, requests and admin routes, read and written by this library's client.</summary>
public sealed class ServerFamiliesTests
{
    private const string Title = "0100AB1200010000";

    private static readonly string[] Scopes = ["library", "cheats.write", "saves", "requests", "admin"];

    private static byte[] Zip(int size)
    {
        using var memory = new MemoryStream();
        using (var zip = new ZipArchive(memory, ZipArchiveMode.Create, leaveOpen: true))
        {
            var entry = zip.CreateEntry("save.dat", CompressionLevel.NoCompression);
            using var stream = entry.Open();
            stream.Write([.. Enumerable.Range(0, size).Select(i => (byte)(i * 7 % 251))]);
        }

        return memory.ToArray();
    }

    /// <summary>A private server with every store, and a client that paid for every scope.</summary>
    private static async Task<(Served Served, LanternClient Client, HttpTransport Transport)> StartAsync(SaveLimits? limits = null)
    {
        var accounts = new MemoryAccounts();
        accounts.Insert(new AccountInfo("mila", Scopes));
        var served = await Served.StartAsync(Served.Options() with
        {
            Auth = new ServerAuth(accounts, new MemoryTokens()) { PairInterval = 1, Admin = accounts },
            Saves = new SaveOptions(new MemorySaves()) { Limits = limits ?? new SaveLimits() },
            Requests = new MemoryRequests(),
        });
        var transport = new HttpTransport();
        var device = new LanternClient(served.Url, transport, new ClientOptions { Platform = "switch" });
        var key = SigningKey.FromSeed([.. Enumerable.Range(0, 32).Select(i => (byte)(3 * i + 5))]);
        var pairing = await device.PairAsync("Console", Scopes, new PairOptions { Key = key });
        await served.Server.ApprovePairingAsync(served.Server.PendingPairings().Single().Id, "mila");
        await Task.Delay(1100);
        var token = (await device.PollPairingAsync(pairing))!;
        var client = new LanternClient(served.Url, transport, new ClientOptions { Platform = "switch" });
        client.SetToken(token.Token, key);
        return (served, client, transport);
    }

    [Fact]
    public async Task AnAnonymousCallerSeesTheContentFamiliesButNotTheSavesRequestsOrAdmin()
    {
        await using var served = await Served.StartAsync();
        using var transport = new HttpTransport();
        var client = new LanternClient(served.Url, transport, new ClientOptions { Platform = "switch" });
        foreach (var family in new[] { "titles", "changes", "homebrew", "cheats", "sections" })
        {
            Assert.True(await client.OffersAsync(family), family);
        }

        foreach (var family in new[] { "saves", "requests", "admin", "encrypted_saves" })
        {
            Assert.False(await client.OffersAsync(family), family);
        }

        var title = await client.TitleAsync(Title);
        Assert.Equal("Lumen Drift", title.Name);
        Assert.Equal(2, (await client.TitlesAsync([Title, "0100CD3400020000"])).TitlesValue.Count);
        Assert.NotEmpty(await client.HomebrewAsync().ToListAsync());
        Assert.NotEmpty((await client.CheatSetsAsync(Title)).Cheats);
        var android = new LanternClient(served.Url, transport, new ClientOptions { Platform = "android" });
        Assert.NotEmpty((await android.SectionsAsync()).SectionsValue);
        var changes = await client.ChangesAsync();
        Assert.NotEmpty(changes.Since);
    }

    [Fact]
    public async Task ASaveIsUploadedInOneRequestOrInChunksAndReadBackThenDeleted()
    {
        var (served, client, transport) = await StartAsync();
        await using var _ = served;
        using var __ = transport;
        var archive = Zip(3000);
        var one = await client.SaveUploadAsync(Title, archive, new SaveMeta { Slot = "one" });
        Assert.Equal(archive.Length, one.Size);
        var chunked = await client.SaveUploadResumableAsync(Title, archive, new SaveMeta { Slot = "chunked" });
        Assert.Equal(one.Sha256, chunked.Sha256);
        var listed = await client.SavesAsync(Title);
        Assert.Equal(2, listed.SavesValue.Count);
        var sink = new MemorySink();
        await client.SaveDownloadAsync(one, sink);
        Assert.Equal(archive, sink.Bytes);
        await client.SaveDeleteAsync(Title, one.SaveId);
        Assert.Single((await client.SavesAsync(Title)).SavesValue);
    }

    [Fact]
    public async Task ARequestIsMadeListedAndWithdrawnAndTheAdminDecidesOnItsOwn()
    {
        var (served, client, transport) = await StartAsync();
        await using var _ = served;
        using var __ = transport;
        var made = await client.RequestTitleAsync("0100EE5600030000");
        Assert.Equal("open", made.Status);
        Assert.Contains(made.Id, (await client.RequestsAsync()).Requests.Select(r => r.Id));
        var decided = await client.AdminRequestDeclineAsync(made.Id, "not now");
        Assert.Equal("declined", decided.Status);
        await client.RequestWithdrawAsync(made.Id);
        Assert.DoesNotContain(made.Id, (await client.RequestsAsync()).Requests.Select(r => r.Id));
    }

    [Fact]
    public async Task TheAdminMakesAndRemovesAUserAndItsDevicesAreListed()
    {
        var (served, client, transport) = await StartAsync();
        await using var _ = served;
        using var __ = transport;
        var made = await client.AdminUserCreateAsync("noe", ["library"]);
        Assert.Equal("noe", made.Name);
        Assert.Contains("noe", (await client.AdminUsersAsync()).Items.Select(u => u.Name));
        await client.AdminUserDeleteAsync("noe", "noe");
        Assert.DoesNotContain("noe", (await client.AdminUsersAsync()).Items.Select(u => u.Name));
        Assert.NotEmpty((await client.AdminDevicesAsync()).Items);
    }

    [Fact]
    public async Task ACheatSetIsAddedAndItsTextReadBack()
    {
        var (served, client, transport) = await StartAsync();
        await using var _ = served;
        using var __ = transport;
        var set = await client.CheatAddAsync(new CheatWrite { Schema = 1, Platform = "switch", TitleId = Title, BuildId = "5B1B2C3D4E5F6071", Source = "Test", Text = "[Coins]\n04000000 00001000 0000FFFF\n" });
        Assert.Equal("[Coins]\n04000000 00001000 0000FFFF\n", System.Text.Encoding.UTF8.GetString(await client.CheatTextAsync(set)));
        await client.CheatDeleteAsync(set.Id);
    }

    [Fact]
    public async Task ACheatLineOfBlanksThenAStrayCharacterIsRefusedAtOnce()
    {
        var (served, client, transport) = await StartAsync();
        await using var _ = served;
        using var __ = transport;
        var text = "[Coins]\n" + new string(' ', (1 << 20) - 100) + "x\n";
        var clock = System.Diagnostics.Stopwatch.StartNew();
        await Assert.ThrowsAnyAsync<Exception>(() => client.CheatAddAsync(new CheatWrite { Schema = 1, Platform = "switch", TitleId = Title, BuildId = "5B1B2C3D4E5F6071", Source = "Slow", Text = text }));
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(20), $"refusal took {clock.Elapsed}");
    }
}
