#:project ../src/Lantern.Protocol/Lantern.Protocol.csproj

// Watches a Lantern library: the events its server sends.
//
//     dotnet run examples/watch_library.cs -- https://shelf.example.org/ [platform] [seconds]
//
// The stream connects again by itself after a cut, with `Last-Event-ID`, and ends on the server's `shutdown`
// (SPEC.md § 18). This example stops after the first event (the `ready` one) or after the seconds it is given.

using System.Globalization;
using Lantern;

if (args.Length == 0)
{
    await Console.Error.WriteLineAsync("usage: watch_library.cs <url> [platform] [seconds]");
    return 2;
}

var seconds = args.Length > 2 && int.TryParse(args[2], CultureInfo.InvariantCulture, out var given) ? given : 10;
using var transport = new HttpTransport();
var client = new LanternClient(
    args[0],
    transport,
    new ClientOptions { Platform = args.Length > 1 ? args[1] : "switch", UserAgent = "WatchLibrary/1.0" });

using var stream = client.Events();
using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(seconds));
try
{
    await foreach (var evt in stream.ReadAsync(timeout.Token))
    {
        var id = evt.Id ?? "-";
        Console.WriteLine($"event: {evt.Event} (id {id})");
        break; // a watcher would go on; the example has seen what it came for
    }
}
catch (OperationCanceledException)
{
    // the seconds are up
}

return 0;
