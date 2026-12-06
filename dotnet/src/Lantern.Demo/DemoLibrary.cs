// SPDX-License-Identifier: MIT

// A small fictional library: games and an Android app that do not exist, for the server's tests and the
// conformance runs (Program.cs). The bytes of a file are made from its name, so they are the same on each run, and
// are no real game's.

using System.Globalization;
using System.IO.Compression;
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
            var app = library.AddAppBytes(
                Make(name, titleId, appId, type, code, versionName.Length == 0 ? null : versionName, format, added),
                Blob(FormattableString.Invariant($"{appId}v{code}"), size));

            // Their chunk indexes (SPEC.md § 22.1), for the family `deltas`
            library.AddChunkIndexAsync(app.Id).GetAwaiter().GetResult();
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
        var android = library.AddAppBytes(
            Make("Lumen Android", "org.example.lumen", "org.example.lumen", "base", 12, "1.2", "apk", "2026-10-20T12:00:00Z", platform: "android"),
            Blob("lumen-android", 2048));
        AddExtras(library, android);
        return library;
    }

    /// <summary>A 1 by 1 PNG: the demo's cover art, which is no game's.</summary>
    private static readonly byte[] Pixel =
    [
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
        0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4, 0x89, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0xf8, 0xcf, 0xc0, 0xf0,
        0x1f, 0x00, 0x05, 0x00, 0x01, 0xff, 0x56, 0xc7, 0x2f, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
    ];

    private static Title MakeTitle(string name, string titleId, string[] genres, (string System, string Value) rating, Image cover) => new()
    {
        Platform = "switch",
        TitleId = titleId,
        Language = "en",
        Name = name,
        Publisher = "Fjord Works",
        Release = "2025-03-14",
        Updated = "2026-10-28T19:02:11Z",
        Genres = genres,
        Tags = ["co-op", "winter"],
        Players = new Players { Min = 1, Max = 4, Online = false },
        Ratings = [new Rating { System = rating.System, RatingValue = rating.Value }],
        Summary = name + ", a fictional game.",
        Icon = cover,
    };

    /// <summary>A homebrew whose only package is one file at <paramref name="path"/>, of the format <paramref name="format"/>.</summary>
    private static (Homebrew Entry, Dictionary<string, LibraryFile> Files) MakeHomebrew(
        string id, string name, string kind, string format, string path, int build, byte[] data)
    {
        var file = LibraryFile.FromBytes(data);
        var manifest = new ManifestEntry { Path = path, Size = file.Size, Sha256 = file.Sha256 };
        return (
            new Homebrew
            {
                Id = id,
                Platform = "switch",
                Kind = kind,
                Name = name,
                Author = "Noor",
                Version = FormattableString.Invariant($"1.{build}.0"),
                Build = build,
                License = "MIT",
                Language = "en",
                Summary = name + ", a fictional homebrew.",
                Package = new Package
                {
                    Format = format,
                    File = "package",
                    Size = file.Size,
                    Sha256 = file.Sha256,
                    ManifestSha256 = HomebrewRules.ManifestDigest([manifest]),
                    Path = path,
                },
            },
            new Dictionary<string, LibraryFile> { ["package"] = file });
    }

    /// <summary>A homebrew that is an archive of <paramref name="files"/>, each installed at <c>/</c> and its name.</summary>
    private static (Homebrew Entry, Dictionary<string, LibraryFile> Files) MakeArchived(string id, string name, int build, (string Path, byte[] Data)[] files)
    {
        using var packed = new MemoryStream();
        using (var zip = new ZipArchive(packed, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (path, data) in files)
            {
                var entry = zip.CreateEntry(path, CompressionLevel.NoCompression);
                entry.LastWriteTime = new DateTimeOffset(1980, 1, 1, 0, 0, 0, TimeSpan.Zero);
                using var stream = entry.Open();
                stream.Write(data);
            }
        }

        var file = LibraryFile.FromBytes(packed.ToArray());
        List<ManifestEntry> manifest = [.. files.Select(f => new ManifestEntry { Path = "/" + f.Path, Size = f.Data.Length, Sha256 = Digests.Sha256Hex(f.Data) })];
        return (
            new Homebrew
            {
                Id = id,
                Platform = "switch",
                Kind = "game",
                Genres = ["puzzle"],
                Name = name,
                Author = "Noor",
                Version = FormattableString.Invariant($"0.{build}.0"),
                Build = build,
                Package = new Package
                {
                    Format = "zip",
                    File = "package",
                    Size = file.Size,
                    Sha256 = file.Sha256,
                    ManifestSha256 = HomebrewRules.ManifestDigest(manifest),
                    InstalledSize = manifest.Sum(m => m.Size),
                    Manifest = manifest,
                },
            },
            new Dictionary<string, LibraryFile> { ["package"] = file });
    }

    /// <summary>What the other families serve: the sheets of the games, three homebrew, a cheat set and a shelf.</summary>
    private static void AddExtras(MemoryLibrary library, App android)
    {
        var name = library.AddMedia(Pixel, "png");
        var cover = new Image { Url = MemoryLibrary.MediaPath(Base, name), Width = 1, Height = 1, Sha256 = name[..^4] };
        library.AddTitle(MakeTitle("Lumen Drift", "0100AB1200010000", ["racing", "puzzle"], ("PEGI", "7"), cover));
        library.AddTitle(MakeTitle("Copper Moth", "0100CD3400020000", ["adventure"], ("ESRB", "T"), cover));
        library.AddTitle(MakeTitle("Éclat du Verger", "0100AA7800040000", ["simulation"], ("PEGI", "3"), cover));
        var (pad, padFiles) = MakeHomebrew(
            "org.example.lumenpad", "Lumen Pad", "app", "nro", "/switch/org.example.lumenpad/org.example.lumenpad.nro", 3, Blob("lumenpad", 900));
        library.AddHomebrew(pad, padFiles);
        var (clock, clockFiles) = MakeHomebrew(
            "org.example.lumenclock", "lumen clock", "overlay", "ovl", "/switch/.overlays/lumen-clock.ovl", 7, Blob("lumenclock", 400));
        library.AddHomebrew(clock, clockFiles);
        var (pack, packFiles) = MakeArchived(
            "org.example.lumenpack",
            "Lumen Pack",
            2,
            [("switch/org.example.lumenpack/pack.nro", Blob("pack-nro", 600)), ("config/org.example.lumenpack/settings.ini", Blob("pack-ini", 96))]);
        library.AddHomebrew(pack, packFiles);
        library.AddCheat(new CheatDraft("switch", "0100AB1200010000", "Community list", "[Endless lamp oil]\n04000000 0123ABCD 00000063\n")
        {
            BuildId = "4A1B2C3D4E5F6071",
            Note = "Endless lamp oil",
        });
        library.AddSection("new", "New", [android.Id]);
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
