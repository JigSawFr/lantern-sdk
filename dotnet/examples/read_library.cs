#:project ../src/Lantern.Protocol/Lantern.Protocol.csproj

// Reads a Lantern library: who serves it, its apps, what a console is missing, and one verified download.
//
//     dotnet run examples/read_library.cs -- https://shelf.example.org/ [platform]
//
// The download is checked against the SHA-256 the server lists and renamed only when it matches; a `.part`
// file is resumed with a Range request after a cut (SPEC.md § 6.6).

using Lantern;

if (args.Length == 0)
{
    await Console.Error.WriteLineAsync("usage: read_library.cs <url> [platform]");
    return 2;
}

using var transport = new HttpTransport();
var client = new LanternClient(
    args[0],
    transport,
    new ClientOptions { Platform = args.Length > 1 ? args[1] : "switch", UserAgent = "ReadLibrary/1.0" });

var hello = await client.HandshakeAsync();
Console.WriteLine($"{hello.Name}: {string.Join(", ", hello.Features.Keys.Order(StringComparer.Ordinal))}");

var apps = new List<App>();
await foreach (var app in client.AppsAsync(new AppsOptions { PageSize = 5 }))   // every page, cursor by cursor
{
    apps.Add(app);
    Console.WriteLine($"  {app.Name} {app.VersionName ?? $"{app.VersionCode}"} ({app.Size} bytes)");
}

// What a console that holds the first app, at version 0, is missing.
if (apps.Count > 0)
{
    var missing = 0;
    await foreach (var _ in client.MissingAsync([(apps[0].AppId, 0)], ["update", "dlc"]))
    {
        missing++;
    }

    Console.WriteLine($"missing: {missing}");
}

// The smallest non-empty file, downloaded to a temporary folder and checked on the way.
var smallest = apps.Where(a => a.Size > 0).OrderBy(a => a.Size).FirstOrDefault();
if (smallest is not null)
{
    var folder = Directory.CreateTempSubdirectory("lantern-");
    try
    {
        var target = Path.Combine(folder.FullName, smallest.AppId + ".pkg");
        await client.DownloadAppAsync(smallest, new FileSink(target));
        Console.WriteLine(
            $"downloaded {smallest.Name}: {new FileInfo(target).Length} bytes, sha256 {smallest.Sha256[..12]}… matched");
    }
    finally
    {
        folder.Delete(recursive: true);
    }
}

return 0;
