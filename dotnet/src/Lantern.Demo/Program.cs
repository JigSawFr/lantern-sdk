// SPDX-License-Identifier: MIT

// Serves a small fictional library with the C# server, for the conformance suite and for trying a client.
//
//     dotnet run --project src/Lantern.Demo -- --addr 127.0.0.1:8090
//     python3 spec/conformance/run.py http://127.0.0.1:8090/
//
// It speaks plain HTTP on a loopback address only (SPEC.md § 2): TLS is the application's, and this demo has none.

using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lantern;
using Lantern.Demo;
using Lantern.Server;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Logging;

if (args.Contains("--families"))
{
    // What tools/check_matrix.py reads: the specification's families and those this demo's server offers to its anonymous caller
    var offered = new LanternServer(DemoLibrary.Create(), new ServerOptions { Uid = DemoLibrary.Uid, Name = "Demo shelf" });
    var reply = await offered.HandleAsync(new ServerRequest("GET", LanternServer.WellKnown));
    var hello = Handshake.FromJson(JsonDocument.Parse(await reply.BytesAsync()).RootElement);
    Console.WriteLine(new JsonObject
    {
        ["families"] = new JsonArray([.. Vocabulary.Families.Select(f => (JsonNode?)f)]),
        ["server"] = new JsonArray([.. Vocabulary.Families.Where(f => hello.Features.GetValueOrDefault(f) > 0).Select(f => (JsonNode?)f)]),
    }.ToJsonString());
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

var server = new LanternServer(
    DemoLibrary.Create(),
    new ServerOptions
    {
        Uid = DemoLibrary.Uid,
        Name = "Demo shelf",
        Base = DemoLibrary.Base,
        SoftwareName = "lantern-demo-dotnet",
        SoftwareVersion = "0.5.0",
        Motd = "A fictional library, for tests.",
        CorsOrigins = [DemoLibrary.Origin],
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
