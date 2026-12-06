// SPDX-License-Identifier: MIT

using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Lantern.Demo;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>
/// The specification's conformance suite (spec/conformance/run.py) against the demo server over loopback, as a library
/// served to everyone. It needs a Python with <c>jsonschema</c> and <c>referencing</c> (spec/tools/requirements.txt):
/// <c>LANTERN_PYTHON</c> names it, and the test does nothing without it.
/// </summary>
public sealed partial class ServerConformanceTests
{
    /// <summary>The conformance levels the demo server reaches (SPEC.md § 17): tools/site_data.py reads them from here for the site.</summary>
    public const string Levels = "Lantern Core +titles +homebrew +saves +cheats +requests +admin +events +peers +sync +encrypted_saves +deltas";

    /// <summary>The levels reached without a token.</summary>
    public const string AnonymousLevels = "Lantern Core +titles +homebrew +cheats +peers +deltas";

    private static readonly string[] Required =
    [
        "handshake.well-known", "handshake.v1", "handshake.platforms", "auth.unknown-token", "apps.list", "files.range", "cors.preflight",
        "changes.token", "changes.bad-token", "titles.known", "titles.unknown", "titles.bulk", "titles.bulk-limit", "titles.images", "titles.changes",
        "titles.bad-token", "homebrew.entries", "homebrew.pages", "homebrew.filters", "homebrew.packages", "homebrew.manifests", "homebrew.updates",
        "homebrew.updates-platform", "homebrew.unknown", "cheats.sets", "cheats.text", "cheats.unknown", "schema.refused.homebrew",
        "compression.json", "compression.etag", "peers.handshake", "peers.grant", "deltas.index", "deltas.cut", "deltas.route", "deltas.update",
        "cache.immutable", "events.stream", "events.bad-token", "events.limit",
    ];

    /// <summary>The checks that pass only with a token that may write cheat sets, save, ask and administer.</summary>
    private static readonly string[] RequiredWithWrite =
    [
        "cheats.write-cycle", "saves.limits", "saves.list", "saves.no-platform", "saves.upload", "saves.read", "saves.upload-digest",
        "saves.upload-too-large", "saves.single", "saves.cleanup", "e2e.upload", "requests.list", "requests.create", "requests.delete",
        "admin.refused", "admin.users", "admin.pairings", "admin.rating-cap", "admin.refuse", "admin.devices", "admin.invitations",
        "admin.requests", "admin.users-write", "admin.users-delete", "invitations.rate-limit", "schema.refused.saves", "schema.refused.requests",
        "events.resume", "events.heartbeat", "events.revoked", "events.long-poll", "sync.overview", "sync.write", "sync.future", "sync.if-match",
        "sync.generation", "sync.installed", "sync.malformed", "sync.limits",
    ];

    private static readonly string[] Discovery = ["discovery.reply", "discovery.rate", "discovery.dns-sd"];

    private static string? Python => Environment.GetEnvironmentVariable("LANTERN_PYTHON");

    private static string Suite()
    {
        var folder = AppContext.BaseDirectory;
        while (folder is not null && !File.Exists(Path.Combine(folder, "spec", "conformance", "run.py")))
        {
            folder = Path.GetDirectoryName(folder);
        }

        return Path.Combine(folder ?? throw new InvalidOperationException("no spec/conformance/run.py above the tests"), "spec", "conformance", "run.py");
    }

    private static async Task<string> RunAsync(IEnumerable<string> arguments)
    {
        var info = new ProcessStartInfo(Python!)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = System.Text.Encoding.UTF8,   // the suite writes "§", and Windows reads the console's code page
            StandardErrorEncoding = System.Text.Encoding.UTF8,
        };
        info.Environment["PYTHONUTF8"] = "1";
        info.ArgumentList.Add(Suite());
        foreach (var argument in arguments)
        {
            info.ArgumentList.Add(argument);
        }

        using var process = Process.Start(info)!;
        var output = process.StandardOutput.ReadToEndAsync();
        var errors = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        var text = (await output).Replace("\r\n", "\n", StringComparison.Ordinal);   // Python writes CRLF on Windows
        Assert.True(process.ExitCode == 0, text + await errors);
        return text;
    }

    private static int FreeUdpPort()
    {
        using var probe = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        return ((IPEndPoint)probe.Client.LocalEndPoint!).Port;
    }

    [Fact]
    public async Task TheSuitePassesOverTheDemoLibraryServedToEveryone()
    {
        if (Python is null)
        {
            return; // LANTERN_PYTHON is not set
        }

        await using var served = await Served.StartAsync(Served.Options() with { Events = new EventOptions(), Peers = new PeersOptions() });

        // LAN discovery: the UDP responder and the DNS-SD advertiser, answering on loopback ports the test chooses
        // (no group is joined)
        await using var responder = DiscoveryResponder.Start(
            served.Server.Uid, served.Server.Name, served.Server.Base, served.Port, port: 0, host: IPAddress.Loopback);
        var mdns = FreeUdpPort();
        await using var advertiser = await DnssdAdvertiser.StartAsync(
            served.Server.Name,
            served.Port,
            new Dictionary<string, string> { ["uid"] = served.Server.Uid, ["path"] = served.Server.Base, ["v"] = "1" },
            addresses: ["127.0.0.1"],
            multicast: false,
            mdnsPort: mdns,
            host: IPAddress.Loopback,
            ipVersion: IpVersion.V4);
        var output = await RunAsync(
        [
            served.Url, "--origin", DemoLibrary.Origin, "--discover", "127.0.0.1", "--discover-port", responder.Port.ToString(System.Globalization.CultureInfo.InvariantCulture),
            "--dns-sd", "127.0.0.1:" + mdns.ToString(System.Globalization.CultureInfo.InvariantCulture),
        ]);
        Assert.Matches(Passed(), output);
        Assert.Contains("Levels reached (SPEC.md § 17, draft 0.11): " + AnonymousLevels + "\n", output, StringComparison.Ordinal);
        foreach (var id in Required.Concat(Discovery).Append("cheats.write"))
        {
            var lines = output.Split('\n').Where(l => Regex.IsMatch(l, @"^\w+\s+§ \S+\s+" + Regex.Escape(id) + @"\s")).ToList();

            // A check the suite runs more than once passes each time; one it does not run for this server is not here
            if (Discovery.Contains(id))
            {
                Assert.NotEmpty(lines);
            }

            Assert.All(lines, l => Assert.StartsWith("PASS", l, StringComparison.Ordinal));
        }
    }

    [Fact]
    public async Task TheSuitePassesOverAPrivateLibraryWithAPairedDevicesTokenAndKey()
    {
        if (Python is null)
        {
            return; // LANTERN_PYTHON is not set
        }

        var accounts = new MemoryAccounts();
        accounts.Insert(new AccountInfo("mila", ["library", "cheats.write", "saves", "requests", "admin", "sync.read", "sync.write"]));
        await using var served = await Served.StartAsync(Served.Options() with
        {
            Auth = new ServerAuth(accounts, new MemoryTokens()) { PairInterval = 1, Admin = accounts },
            Saves = new SaveOptions(new MemorySaves()),
            Requests = new MemoryRequests(),
            Sync = new MemorySyncStore(),
            Events = new EventOptions(),
            Peers = new PeersOptions(),
        });
        var key = SigningKey.FromSeed([.. Enumerable.Range(0, 32).Select(i => (byte)(7 * i + 1))]);
        using var transport = new HttpTransport();
        var device = new LanternClient(served.Url, transport, new ClientOptions { Platform = "switch" });
        var pairing = await device.PairAsync("Conformance console", ["library", "cheats.write", "saves", "requests", "admin", "sync.read", "sync.write"], new PairOptions { Key = key });
        await served.Server.ApprovePairingAsync(served.Server.PendingPairings().Single().Id, "mila");
        await Task.Delay(1100);
        var token = (await device.PollPairingAsync(pairing))!;
        var folder = Directory.CreateTempSubdirectory("lantern-key");
        try
        {
            var keyFile = Path.Combine(folder.FullName, "device.key");
            await File.WriteAllTextAsync(keyFile, key.SeedBase64);
            var output = await RunAsync([served.Url, "--origin", DemoLibrary.Origin, "--admin-writes", "--token", token.Token, "--key", keyFile]);
            Assert.Matches(Passed(), output);
            Assert.DoesNotContain("FAIL", output, StringComparison.Ordinal);
            Assert.Contains("Levels reached (SPEC.md § 17, draft 0.11): " + Levels + "\n", output, StringComparison.Ordinal);
            foreach (var id in Required.Concat(RequiredWithWrite))
            {
                var lines = output.Split('\n').Where(l => Regex.IsMatch(l, @"^\w+\s+§ \S+\s+" + Regex.Escape(id) + @"\s")).ToList();
                Assert.True(lines.Count > 0 || !RequiredWithWrite.Contains(id), id + " did not run:\n" + output);
                Assert.All(lines, l => Assert.StartsWith("PASS", l, StringComparison.Ordinal));
            }
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    [GeneratedRegex(@"\d+ passed, 0 failed")]
    private static partial Regex Passed();
}
