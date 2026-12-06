// SPDX-License-Identifier: MIT

using System.Net;
using System.Text;
using Lantern.Demo;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>The server over real HTTP (Kestrel, loopback), read by this library's client and by plain HTTP.</summary>
public sealed class ServerRoundTripTests
{
    private static LanternClient Client(Served served, HttpTransport transport) =>
        new(served.Url, transport, new ClientOptions { Platform = "switch" });

    [Fact]
    public async Task TheClientReadsTheLibraryItIsGiven()
    {
        await using var served = await Served.StartAsync();
        using var transport = new HttpTransport();
        var client = Client(served, transport);
        var hello = await client.HandshakeAsync();
        Assert.Equal(DemoLibrary.Uid, hello.Uid);
        Assert.True(await client.OffersAsync("library"));
        Assert.False(await client.OffersAsync("saves"));

        var apps = new List<App>();
        await foreach (var app in client.AppsAsync(new AppsOptions { PageSize = 3 }))
        {
            apps.Add(app);
        }

        Assert.Equal(10, apps.Count);
        Assert.All(apps, a => Assert.Equal("switch", a.Platform));

        var missing = new List<App>();
        await foreach (var app in client.MissingAsync([("0100AB1200010000", 0)], ["update", "dlc"], new MissingOptions { PageSize = 1 }))
        {
            missing.Add(app);
        }

        Assert.Equal(["Lumen Drift", "Lumen Drift: Comet Pack"], missing.Select(a => a.Name!).Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task ADownloadIsCheckedAndResumedFromWhatIsHeld()
    {
        await using var served = await Served.StartAsync();
        using var transport = new HttpTransport();
        var client = Client(served, transport);
        var update = await client.AppsAsync(new AppsOptions { TitleId = "0100AB1200010000", Type = "update" }).ToListAsync();
        var app = update.Single(a => a.VersionCode == 131072);
        var sink = new MemorySink();
        await client.DownloadAppAsync(app, sink);
        Assert.True(sink.Committed);
        Assert.Equal(DemoLibrary.Blob("0100AB1200010800v131072", 1500), sink.Bytes);

        var held = new MemorySink();
        held.Preload(DemoLibrary.Blob("0100AB1200010800v131072", 1500)[..400]);
        await client.DownloadAppAsync(app, held);
        Assert.Equal(sink.Bytes, held.Bytes);
    }

    [Fact]
    public async Task APageOfAnAllowedOriginReadsWhatItMay()
    {
        await using var served = await Served.StartAsync();
        using var http = new HttpClient();
        using var preflight = new HttpRequestMessage(HttpMethod.Options, served.Url + "api/lantern/v1/apps");
        preflight.Headers.Add("Origin", DemoLibrary.Origin);
        preflight.Headers.Add("Access-Control-Request-Method", "GET");
        using var answer = await http.SendAsync(preflight);
        Assert.Equal(HttpStatusCode.NoContent, answer.StatusCode);
        Assert.Equal(DemoLibrary.Origin, answer.Headers.GetValues("Access-Control-Allow-Origin").Single());
        Assert.False(answer.Headers.Contains("Server"));
    }

    [Fact]
    public async Task ThePathIsReadAsItCameAndTheBodyIsRead()
    {
        await using var served = await Served.StartAsync();
        using var http = new HttpClient();

        // %2F in a segment is a segment, not a slash: this file does not exist
        using var slash = await http.GetAsync(served.Url + "api/lantern/v1/files/f_a%2Fb");
        Assert.Equal(HttpStatusCode.NotFound, slash.StatusCode);
        Assert.Equal("application/problem+json", slash.Content.Headers.ContentType!.MediaType);

        using var big = new ByteArrayContent(new byte[(3 << 20) + 5]);
        big.Headers.ContentType = new("application/json");
        using var refused = await http.PostAsync(served.Url + "api/lantern/v1/apps/missing?platform=switch", big);
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, refused.StatusCode);

        using var missing = new StringContent("""{"schema":1,"installed":[],"want":["base"]}""", Encoding.UTF8, "application/json");
        using var found = await http.PostAsync(served.Url + "api/lantern/v1/apps/missing?platform=android", missing);
        Assert.Equal(HttpStatusCode.OK, found.StatusCode);
        Assert.Contains("Lumen Android", await found.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        using var head = new HttpRequestMessage(HttpMethod.Head, served.Url + "api/lantern/v1/apps");
        using var headed = await http.SendAsync(head);
        Assert.Equal(HttpStatusCode.OK, headed.StatusCode);
        Assert.True(headed.Content.Headers.ContentLength > 0);

        using var other = await http.GetAsync(served.Url + "elsewhere");
        Assert.Equal(HttpStatusCode.NotFound, other.StatusCode);
    }
}
