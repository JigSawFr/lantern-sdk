// SPDX-License-Identifier: MIT

// Serves a small fictional library with the C# server, for the conformance suite and for trying a client.
//
//     dotnet run --project src/Lantern.Demo -- --addr 127.0.0.1:8090
//     python3 spec/conformance/run.py http://127.0.0.1:8090/
//
// It speaks plain HTTP on a loopback address only (SPEC.md § 2): TLS is the application's, and this demo has none.
// `--pairing public` (or `private`, which asks for a token) also pairs devices (SPEC.md § 5.2) and takes tokens
// bound to a key (§ 5.4). A demo has no sign-in, so it approves nothing: an application's own page calls
// `LanternServer.ApprovePairingAsync`, as the tests do.

using System.Net;
using Lantern;
using Lantern.Demo;
using Lantern.Server;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Logging;

if (args.Contains("--families"))
{
    // What tools/check_matrix.py reads: the specification's families and those this demo's server offers to a
    // device it paired, which holds every scope the server has
    Console.WriteLine(await Families.RunAsync());
    return 0;
}

var addr = Argument(args, "--addr") ?? "127.0.0.1:8090";
var colon = addr.LastIndexOf(':');
if (colon < 0 || !int.TryParse(addr[(colon + 1)..], out var port) || port is < 0 or > 65535 ||
    !IPAddress.TryParse(addr[..colon].Trim('[', ']'), out var host) || !IPAddress.IsLoopback(host))
{
    await Console.Error.WriteLineAsync($"demo: plain HTTP is for a loopback address only (SPEC.md § 2); {addr} is not one");
    return 1;
}

ServerAuth? auth = null;
var mode = Argument(args, "--pairing");
if (mode is not null)
{
    if (mode is not ("public" or "private"))
    {
        await Console.Error.WriteLineAsync($"demo: --pairing: public or private, not {mode}");
        return 1;
    }

    var accounts = new MemoryAccounts();
    accounts.Insert(new AccountInfo("demo", Families.Held));
    auth = new ServerAuth(accounts, new MemoryTokens()) { Public = mode == "public", Admin = accounts };
}

var server = new LanternServer(
    DemoLibrary.Create(),
    new ServerOptions
    {
        Auth = auth,
        Uid = DemoLibrary.Uid,
        Name = "Demo shelf",
        Base = DemoLibrary.Base,
        SoftwareName = "lantern-demo-dotnet",
        SoftwareVersion = Release.Version,
        Motd = "A fictional library, for tests.",
        CorsOrigins = [DemoLibrary.Origin],
        Saves = auth is null ? null : new SaveOptions(new MemorySaves()),
        Requests = auth is null ? null : new MemoryRequests(),
        Sync = auth is null ? null : new MemorySyncStore(),
        Events = new EventOptions(),
        Peers = new PeersOptions(),
    });
var builder = WebApplication.CreateSlimBuilder();
builder.Logging.ClearProviders();
builder.WebHost.ConfigureKestrel(kestrel =>
{
    kestrel.AddServerHeader = false;
    kestrel.Listen(host, port);
});
var app = builder.Build();
app.MapLantern(server);
await app.StartAsync();
var bound = new Uri(app.Urls.First());
await Console.Error.WriteLineAsync($"demo: serving on http://{host}:{bound.Port}{DemoLibrary.Base}/v1");
await app.WaitForShutdownAsync();
return 0;

static string? Argument(string[] arguments, string name)
{
    var at = Array.IndexOf(arguments, name);
    return at >= 0 && at + 1 < arguments.Length ? arguments[at + 1] : null;
}
