// SPDX-License-Identifier: MIT

using System.Diagnostics;
using System.Net;
using System.Text;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>
/// The files of <c>examples/</c>, run as a user would run them (<c>dotnet run examples/name.cs</c>) against the
/// demo server. The README and the site show these files, so they cannot drift from the library.
/// </summary>
public class ExampleRunTests
{
    private static string Root()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            if (Directory.Exists(Path.Combine(dir.FullName, "examples")) && File.Exists(Path.Combine(dir.FullName, "Lantern.slnx")))
            {
                return dir.FullName;
            }
        }

        throw new DirectoryNotFoundException("the dotnet/ folder is not above the tests");
    }

    private static Process Start(string example, params string[] arguments)
    {
        var info = new ProcessStartInfo(Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet")
        {
            WorkingDirectory = Root(),
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        info.ArgumentList.Add("run");
        info.ArgumentList.Add($"examples/{example}.cs");
        info.ArgumentList.Add("--");
        foreach (var argument in arguments)
        {
            info.ArgumentList.Add(argument);
        }

        return Process.Start(info)!;
    }

    private static async Task<(int Code, string Out, string Err)> RunAsync(string example, params string[] arguments)
    {
        using var process = Start(example, arguments);
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(3));
        var output = process.StandardOutput.ReadToEndAsync(timeout.Token);
        var error = process.StandardError.ReadToEndAsync(timeout.Token);
        await process.WaitForExitAsync(timeout.Token);
        return (process.ExitCode, await output, await error);
    }

    [Fact]
    public async Task ReadLibraryReadsALibraryAndChecksADownload()
    {
        await using var served = await Served.StartAsync();
        var (code, output, error) = await RunAsync("read_library", served.Url);
        Assert.True(code == 0, error);
        Assert.Contains("Lumen Drift", output, StringComparison.Ordinal);
        Assert.Contains("missing: ", output, StringComparison.Ordinal);
        Assert.Matches(@"downloaded .*: \d+ bytes, sha256 [0-9a-f]{12}… matched", output);
    }

    [Theory]
    [InlineData("read_library")]
    [InlineData("watch_library")]
    [InlineData("pair")]
    [InlineData("serve_aspnetcore")]
    public async Task AnExampleSaysHowItIsUsed(string example)
    {
        var (code, _, error) = await RunAsync(example);
        Assert.Equal(2, code);
        Assert.Contains("usage", error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task StaticLibraryWritesAFolderAndReadsItBack()
    {
        var folder = Directory.CreateTempSubdirectory("lantern-shelf-");
        try
        {
            var (code, output, error) = await RunAsync("static_library", Path.Combine(folder.FullName, "shelf"));
            Assert.True(code == 0, error);
            Assert.Contains("Shelf on a stick: Frost Garden", output, StringComparison.Ordinal);
            Assert.Contains("downloaded Frost Garden: 14 bytes", output, StringComparison.Ordinal);
            Assert.True(File.Exists(Path.Combine(folder.FullName, "shelf", "lantern.json")));
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task WatchLibrarySeesTheServerSayItIsReady()
    {
        await using var served = await Served.StartAsync(Served.Options() with { Events = new EventOptions() });
        var (code, output, error) = await RunAsync("watch_library", served.Url);
        Assert.True(code == 0, error);
        Assert.Contains("event: ready", output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task PairWaitsForTheServersApprovalAndKeepsTheKey()
    {
        var accounts = new MemoryAccounts();
        accounts.Insert(new AccountInfo("mila", ["library", "saves"]));
        await using var served = await Served.StartAsync(Served.Options() with
        {
            Auth = new ServerAuth(accounts, new MemoryTokens()) { PairInterval = 1 },
        });
        try
        {
            using var process = Start("pair", served.Url, "Test console");
            using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(3));
            var output = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var error = process.StandardError.ReadToEndAsync(timeout.Token);
            while (served.Server.PendingPairings().Count == 0)
            {
                await Task.Delay(100, timeout.Token);
            }

            await served.Server.ApprovePairingAsync(served.Server.PendingPairings()[0].Id, "mila");
            await process.WaitForExitAsync(timeout.Token);
            var text = await output;
            Assert.True(process.ExitCode == 0, await error);
            Assert.Contains("Approve it at", text, StringComparison.Ordinal);
            Assert.Contains("paired", text, StringComparison.Ordinal);
        }
        finally
        {
            File.Delete(Path.Combine(Root(), "servers.json"));
        }
    }

    [Fact]
    public async Task ServeAspNetCoreServesTheFilesOfAFolder()
    {
        var folder = Directory.CreateTempSubdirectory("lantern-games-");
        try
        {
            await File.WriteAllBytesAsync(Path.Combine(folder.FullName, "0100AB1200010000.nsp"), Encoding.UTF8.GetBytes("a fictional game"));
            var port = FreePort();
            using var process = Start("serve_aspnetcore", folder.FullName, port.ToString(System.Globalization.CultureInfo.InvariantCulture));
            using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(3));
            var line = await process.StandardOutput.ReadLineAsync(timeout.Token);
            Assert.StartsWith("serving on http://127.0.0.1:", line, StringComparison.Ordinal);
            try
            {
                using var transport = new HttpTransport();
                var client = new LanternClient($"http://127.0.0.1:{port}/", transport, new ClientOptions { Platform = "switch" });
                var apps = new List<App>();
                await foreach (var app in client.AppsAsync(cancellationToken: timeout.Token))
                {
                    apps.Add(app);
                }

                var one = Assert.Single(apps);
                Assert.Equal("0100AB1200010000", one.AppId);
                Assert.Equal(16, one.Size);
            }
            finally
            {
                process.Kill(entireProcessTree: true);
            }
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    private static int FreePort()
    {
        using var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }
}
