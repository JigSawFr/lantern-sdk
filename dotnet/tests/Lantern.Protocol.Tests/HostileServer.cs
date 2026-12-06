// SPDX-License-Identifier: MIT

using System.Diagnostics;
using System.Text.Json;
using Xunit;

namespace Lantern.Tests;

/// <summary>A request the malicious server read.</summary>
internal sealed record Seen(string Method, string Path, string? Authorization, bool Injected = false);

/// <summary>
/// One scenario of the malicious server (python/tools/hostile_server.py), started from its command line as every
/// language's CI does. <c>LANTERN_PYTHON</c> names a Python with the <c>cryptography</c> package; without it the tests
/// that need a server are skipped.
/// </summary>
internal sealed class HostileServer : IDisposable
{
    private readonly Process _process;
    private readonly List<string> _source;

    private HostileServer(Process process, JsonElement info, List<string> errors)
    {
        _process = process;
        _source = errors;
        Info = info;
    }

    public static string? Python => Environment.GetEnvironmentVariable("LANTERN_PYTHON");

    public JsonElement Info { get; }

    public string Url => Info.GetProperty("url").GetString()!;

    public string Token => Info.GetProperty("token").GetString()!;

    public string? Pin => Info.TryGetProperty("pin", out var pin) && pin.ValueKind == JsonValueKind.String ? pin.GetString() : null;

    public string Expect => Info.GetProperty("expect").GetString()!;

    public static string Root
    {
        get
        {
            for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
            {
                if (File.Exists(Path.Combine(dir.FullName, "python", "tools", "hostile_server.py")))
                {
                    return dir.FullName;
                }
            }

            throw new InvalidOperationException("the repository's root is not above the tests");
        }
    }

    public static void RequirePython() => Assert.SkipWhen(Python is null, "LANTERN_PYTHON is not set: no server to start");

    /// <summary>Starts a scenario on a port of its own.</summary>
    public static async Task<HostileServer> StartAsync(string scenario)
    {
        RequirePython();
        var start = new ProcessStartInfo(Python!)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        start.ArgumentList.Add(Path.Combine(Root, "python", "tools", "hostile_server.py"));
        start.ArgumentList.Add(scenario);
        start.ArgumentList.Add("--port");
        start.ArgumentList.Add("0");
        var process = Process.Start(start) ?? throw new InvalidOperationException("the server did not start");
        var errors = new List<string>();
        process.ErrorDataReceived += (_, e) =>
        {
            if (e.Data is { } line)
            {
                lock (errors)
                {
                    errors.Add(line);
                }
            }
        };
        process.BeginErrorReadLine();
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            var first = await process.StandardOutput.ReadLineAsync(timeout.Token) ?? throw new InvalidOperationException("the server printed nothing");
            var server = new HostileServer(process, JsonDocument.Parse(first).RootElement.Clone(), errors);
            return server;
        }
        catch
        {
            process.Kill(entireProcessTree: true);
            process.Dispose();
            throw;
        }
    }

    /// <summary>The requests it has read.</summary>
    public List<Seen> Requests
    {
        get
        {
            string[] lines;
            lock (_source)
            {
                lines = [.. _source];
            }

            return
            [
                .. lines.Where(l => l.StartsWith('{')).Select(l =>
                {
                    var o = JsonDocument.Parse(l).RootElement;
                    return new Seen(
                        o.GetProperty("method").GetString()!,
                        o.GetProperty("path").GetString()!,
                        o.TryGetProperty("authorization", out var a) && a.ValueKind == JsonValueKind.String ? a.GetString() : null,
                        o.TryGetProperty("injected", out var i) && i.ValueKind == JsonValueKind.True);
                }),
            ];
        }
    }

    /// <summary>Waits until the server has logged <paramref name="n"/> requests, then a moment more: a request a client must not send has no line to wait for.</summary>
    public async Task<List<Seen>> WaitForAsync(int n)
    {
        var end = DateTime.UtcNow.AddSeconds(10);
        while (Requests.Count < n && DateTime.UtcNow < end)
        {
            await Task.Delay(20);
        }

        await Task.Delay(200);
        return Requests;
    }

    public void Dispose()
    {
        try
        {
            _process.Kill(entireProcessTree: true);
            _process.WaitForExit(10_000);
        }
        catch (InvalidOperationException)
        {
        }

        _process.Dispose();
    }
}
