#:project ../src/Lantern.Protocol/Lantern.Protocol.csproj

// Pairs this device with a Lantern server and keeps what it needs to come back: the server's key, pinned, and the
// token.
//
//     dotnet run examples/pair.cs -- https://shelf.example.org:8443/ [device name]
//
// A server on a LAN signs its own certificate, so nothing vouches for it yet: the short fingerprint shown here is
// what the user compares with the one the server shows, and the key seen at pairing is the one pinned from then on
// (SPEC.md § 5.3). The user approves on the server's side; this waits for it.

using Lantern;

if (args.Length == 0)
{
    await Console.Error.WriteLineAsync("usage: pair.cs <url> [device name]");
    return 2;
}

using var transport = new HttpTransport(verify: false);
var client = new LanternClient(args[0], transport, new ClientOptions { UserAgent = "Pair/1.0" });

var pairing = await client.PairAsync(args.Length > 1 ? args[1] : "My console", ["library", "saves"]);
var key = pairing.Fingerprint ?? "(plain HTTP)";
Console.WriteLine($"Code {pairing.Code}, key {key}");
Console.WriteLine($"Approve it at {pairing.Verify}");

// Polls until the server answers, then keeps the token and the pinned key in a file only its owner reads
ServerRecord record = await client.WaitForPairingAsync(pairing, new FileServerStore("servers.json"));
Console.WriteLine($"{record.Name}: paired, key pinned {record.Spki}");
return 0;
