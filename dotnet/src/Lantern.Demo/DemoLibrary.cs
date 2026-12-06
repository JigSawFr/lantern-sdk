// SPDX-License-Identifier: MIT

// A small fictional library: games and an Android app that do not exist, for the server's tests and the
// conformance runs (Program.cs). The bytes of a file are made from its name, so they are the same on each run, and
// are no real game's.

using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Lantern.Server;

namespace Lantern.Demo;

/// <summary>The demo's fictional library.</summary>
public static class DemoLibrary
{
    /// <summary>The demo server's <c>uid</c>.</summary>
    public const string Uid = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";

    /// <summary>The path its routes live under.</summary>
    public const string Base = "/api/lantern";

    /// <summary>The origin of the page the conformance suite plays (SPEC.md § 2.5): the demo allows this one.</summary>
    public const string Origin = "https://app.example.org";

    /// <summary><paramref name="size"/> bytes, the same on each run, that are no real game's.</summary>
    public static byte[] Blob(string label, int size)
    {
        var output = new byte[size];
        var at = 0;
        for (var counter = 0; at < size; counter++)
        {
            var block = SHA256.HashData(Encoding.UTF8.GetBytes(label + ":" + counter.ToString(CultureInfo.InvariantCulture)));
            var take = Math.Min(block.Length, size - at);
            block.AsSpan(0, take).CopyTo(output.AsSpan(at));
            at += take;
        }

        return output;
    }

    /// <summary>
    /// The demo's library: Switch games (a base, two updates and an add-on, a second game, variants that need what
    /// a device may lack, a package that includes an update, a name with accents) and an Android app.
    /// </summary>
    public static MemoryLibrary Create(Action<Span<byte>>? entropy = null, Func<long>? clock = null)
    {
        var library = new MemoryLibrary(Base, entropy, clock);

        // name, title id, app id, type, version code, version name, format, size
        (string Name, string TitleId, string AppId, string Type, long Code, string VersionName, string Format, int Size)[] games =
        [
            ("Lumen Drift", "0100AB1200010000", "0100AB1200010000", "base", 0, "1.0.0", "nsp", 5000),
            ("Lumen Drift", "0100AB1200010000", "0100AB1200010800", "update", 65536, "1.1.0", "nsz", 1200),
            ("Lumen Drift", "0100AB1200010000", "0100AB1200010800", "update", 131072, "1.2.0", "nsz", 1500),
            ("Lumen Drift: Comet Pack", "0100AB1200010000", "0100AB1200011001", "dlc", 0, string.Empty, "nsp", 600),
            ("Copper Moth", "0100CD3400020000", "0100CD3400020000", "base", 0, "1.0.0", "xci", 4000),
            ("Copper Moth", "0100CD3400020000", "0100CD3400020800", "update", 196608, "1.3.0", "nsp", 900),
            ("Quiet Tide", "0100EF5600030000", "0100EF5600030000", "base", 0, "1.0.0", "nsp", 0),
            ("Éclat du Verger", "0100AA7800040000", "0100AA7800040000", "base", 0, "1.0.0", "nsp", 2500),
        ];
        for (var i = 0; i < games.Length; i++)
        {
            var (name, titleId, appId, type, code, versionName, format, size) = games[i];
            var added = FormattableString.Invariant($"2026-10-{10 + i:00}T12:00:00Z");
            library.AddAppBytes(
                Make(name, titleId, appId, type, code, versionName.Length == 0 ? null : versionName, format, added),
                Blob(FormattableString.Invariant($"{appId}v{code}"), size));
        }

        library.AddAppBytes(
            Make("Quiet Tide", "0100EF5600030000", "0100EF5600030000", "base", 0, "1.0.0", "nsz", "2026-10-16T12:00:00Z", requires: ["fs-compression"]),
            Blob("0100EF5600030000v0z", 0));
        library.AddAppBytes(
            Make(
                "Copper Moth", "0100CD3400020000", "0100CD3400020000", "base", 0, "1.3.0", "xcz", "2026-10-17T12:00:00Z",
                requires: ["fs-compression", "sigpatch"],
                includes: [new AppIncludes { AppId = "0100CD3400020800", VersionCode = 196608 }]),
            Blob("0100CD3400020000v0xcz", 3000));
        library.AddAppBytes(
            Make("Lumen Android", "org.example.lumen", "org.example.lumen", "base", 12, "1.2", "apk", "2026-10-20T12:00:00Z", platform: "android"),
            Blob("lumen-android", 2048));
        return library;
    }

    private static App Make(
        string name, string titleId, string appId, string type, long code, string? versionName, string format, string added,
        string platform = "switch", IReadOnlyList<string>? requires = null, IReadOnlyList<AppIncludes>? includes = null) => new()
        {
            Id = string.Empty,
            Platform = platform,
            TitleId = titleId,
            AppId = appId,
            Type = type,
            VersionCode = code,
            VersionName = versionName,
            Name = name,
            Size = 0,
            Format = format,
            Requires = requires,
            Includes = includes,
            Sha256 = string.Empty,
            Added = added,
            File = string.Empty,
        };
}
