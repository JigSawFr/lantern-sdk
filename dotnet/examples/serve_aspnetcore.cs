#:sdk Microsoft.NET.Sdk.Web
#:project ../src/Lantern.Server.AspNetCore/Lantern.Server.AspNetCore.csproj

// Serves a library over Lantern with ASP.NET Core: the apps in a folder's files, to every client of the network.
//
//     dotnet run examples/serve_aspnetcore.cs -- ./games 8090
//
// Plain HTTP is for a loopback address (SPEC.md § 2): put TLS in front of it, or give Kestrel a certificate.

using System.Globalization;
using System.Net;
using Lantern;
using Lantern.Server;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Logging;

if (args.Length < 2 || !int.TryParse(args[1], CultureInfo.InvariantCulture, out var port))
{
    await Console.Error.WriteLineAsync("usage: serve_aspnetcore.cs <folder of .nsp files> <port>");
    return 2;
}

var library = new MemoryLibrary("/api/lantern");
foreach (var path in Directory.EnumerateFiles(args[0], "*.nsp").Order(StringComparer.Ordinal))
{
    // A Switch game is named by its title id: 0100AB1200010000.nsp
    var id = Path.GetFileNameWithoutExtension(path);
    await library.AddAppFileAsync(
        new App
        {
            Id = string.Empty,
            Platform = "switch",
            TitleId = id,
            AppId = id,
            Type = "base",
            VersionCode = 0,
            Name = id,
            Size = 0,
            Format = "nsp",
            Sha256 = string.Empty,
            File = string.Empty,
        },
        path);
}

var uid = new byte[16];
System.Security.Cryptography.RandomNumberGenerator.Fill(uid);
var server = new LanternServer(library, new ServerOptions { Uid = Uid.V4(uid), Name = "My shelf" });

var builder = WebApplication.CreateSlimBuilder();
builder.Logging.ClearProviders();
builder.WebHost.ConfigureKestrel(kestrel => kestrel.Listen(IPAddress.Loopback, port));
var app = builder.Build();
app.MapLantern(server);   // /.well-known/lantern and /api/lantern/v1/…
await app.StartAsync();
Console.WriteLine($"serving on {app.Urls.First()}/");
await app.WaitForShutdownAsync();
return 0;
