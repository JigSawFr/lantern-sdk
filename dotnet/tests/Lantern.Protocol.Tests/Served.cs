// SPDX-License-Identifier: MIT

using System.Net;
using Lantern.Demo;
using Lantern.Server;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Lantern.Tests;

/// <summary>A server of the demo library over loopback, plain HTTP, as a test starts it.</summary>
internal sealed class Served : IAsyncDisposable
{
    private readonly WebApplication _app;

    private Served(WebApplication app, LanternServer server, MemoryLibrary library, string url)
    {
        _app = app;
        Server = server;
        Library = library;
        Url = url;
    }

    /// <summary>The server.</summary>
    public LanternServer Server { get; }

    /// <summary>What it serves.</summary>
    public MemoryLibrary Library { get; }

    /// <summary>The URL of its origin, with a trailing slash.</summary>
    public string Url { get; }

    /// <summary>The port it listens on.</summary>
    public int Port => new Uri(Url).Port;

    public static ServerOptions Options() => new()
    {
        Uid = DemoLibrary.Uid,
        Name = "Demo shelf",
        Base = DemoLibrary.Base,
        SoftwareName = "lantern-demo-dotnet",
        SoftwareVersion = Release.Version,
        Motd = "A fictional library, for tests.",
        CorsOrigins = [DemoLibrary.Origin],
    };

    public static async Task<Served> StartAsync(ServerOptions? options = null, MemoryLibrary? library = null)
    {
        library ??= DemoLibrary.Create();
        var server = new LanternServer(library, options ?? Options());
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.AddServerHeader = false;
            kestrel.Listen(IPAddress.Loopback, 0);
        });
        var app = builder.Build();
        app.MapLantern(server);
        await app.StartAsync();
        var address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();
        return new Served(app, server, library, address.Replace("[::]", "127.0.0.1", StringComparison.Ordinal) + "/");
    }

    public async ValueTask DisposeAsync() => await _app.DisposeAsync();
}
