// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Text.RegularExpressions;

namespace Lantern;

/// <summary>Where a client writes a cheat set (Annex A): <see cref="Path"/> with <c>{title_id}</c>, <c>{build_id}</c> and <c>{format}</c>.</summary>
public sealed class CheatsProfile
{
    /// <summary>The cheat format.</summary>
    public required string Format { get; init; }

    /// <summary>The path, with its placeholders.</summary>
    public required string Path { get; init; }

    /// <summary>The form of a build id, when the platform has one.</summary>
    public Regex? BuildId { get; init; }
}

/// <summary>One platform's profile (Annex A).</summary>
public sealed class Profile
{
    /// <summary>The platform's name.</summary>
    public required string Platform { get; init; }

    /// <summary>Still to be reviewed by someone who knows the platform.</summary>
    public bool Draft { get; init; } = true;

    /// <summary>A title id's form; <c>null</c> where the core's is all there is (Linux).</summary>
    public Regex? TitleId { get; init; }

    /// <summary>An app's id, by its type (<c>""</c>: any type).</summary>
    public IReadOnlyDictionary<string, Regex> AppIds { get; init; } = new Dictionary<string, Regex>();

    /// <summary>The app types; <c>null</c> where the profile has no apps (Linux).</summary>
    public IReadOnlyList<string>? Types { get; init; } = ["base", "update", "dlc"];

    /// <summary>The package formats; <c>null</c> where the profile has no apps (Linux).</summary>
    public IReadOnlyList<string>? Formats { get; init; }

    /// <summary>A newer package of the same <c>app_id</c> replaces the base: it is the update (Android, SPEC.md § 6.3).</summary>
    public bool NewerBaseReplaces { get; init; }

    /// <summary>Each homebrew format: a single file's path (<c>{id}</c>, <c>{file}</c>), <see cref="Profiles.Archive"/> or <see cref="Profiles.System"/>.</summary>
    public IReadOnlyDictionary<string, string> HomebrewFormats { get; init; } = new Dictionary<string, string>();

    /// <summary>The roots a homebrew writes to without asking (<c>{id}</c>: its id).</summary>
    public IReadOnlyList<string> FreeRoots { get; init; } = [];

    /// <summary>The roots that need consent.</summary>
    public IReadOnlyList<string> ConsentRoots { get; init; } = [];

    /// <summary>Where a port's <c>data_root</c> may lie; <c>null</c> where the user picks a folder (Android).</summary>
    public IReadOnlyList<string>? DataAreas { get; init; } = [];

    /// <summary>The architectures of <c>arch</c>; <c>null</c> on a platform of one architecture, where a package has none.</summary>
    public IReadOnlyList<string>? Arches { get; init; }

    /// <summary>The platform's own keys of <c>requires.min</c> (SPEC.md § 8.7).</summary>
    public IReadOnlyList<string> RequiresMin { get; init; } = [];

    /// <summary>The platform's own id of installed software (SPEC.md § 8.1).</summary>
    public bool SystemId { get; init; }

    /// <summary>The save kinds (SPEC.md § 9.1).</summary>
    public IReadOnlyList<string> SaveKinds { get; init; } = [];

    /// <summary>Where cheats go, when the platform has them.</summary>
    public CheatsProfile? Cheats { get; init; }

    /// <summary>Whether a client may install apps of it (Linux: homebrew only, Annex A.6).</summary>
    public bool InstallsApps { get; init; } = true;
}

/// <summary>What a Switch app id is, by its lowest 13 bits (Annex A.1).</summary>
public enum SwitchKind
{
    /// <summary>The base game: its id ends in 000.</summary>
    Base,

    /// <summary>Its update: 800.</summary>
    Update,

    /// <summary>An add-on.</summary>
    Dlc,
}

/// <summary>
/// Platform profiles (SPEC.md Annex A): what the core leaves open, per platform. The Switch's is complete;
/// the 3DS's, the Vita's, the PS4's, Android's and Linux's are drafts (<see cref="Profile.Draft"/> is true),
/// still to be reviewed by someone who knows the platform. The other platforms have no profile yet:
/// <see cref="Get"/> gives <c>null</c>, and a client installs nothing of them (§ 4.3). The same tables as the
/// other languages.
/// </summary>
public static class Profiles
{
    /// <summary>A homebrew format the platform's own installer installs: no path, an empty manifest (SPEC.md § 8.2).</summary>
    public const string System = "system";

    /// <summary>A homebrew format that is an archive with a manifest (SPEC.md § 8.2).</summary>
    public const string Archive = "archive";

    private const string SwitchId = "^[0-9A-F]{16}$";
    private const string SwitchTitle = "^[0-9A-F]{12}[02468ACE]000$";
    private const string N3dsTitle = "^0004000[02][0-9A-F]{8}$";
    private const string VitaTitle = "^[A-Z0-9]{9}$";
    private const string VitaContent = "^[A-Z]{2}[0-9]{4}-[A-Z0-9]{9}_[0-9]{2}-[A-Z0-9]{16}$";
    private const string Ps4Title = "^[A-Z]{4}[0-9]{5}$";
    private const string Ps4Content = "^[A-Z]{2}[0-9]{4}-[A-Z]{4}[0-9]{5}_[0-9]{2}-[A-Z0-9]{16}$";
    private const string AndroidId = "^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+$";

    private static readonly Profile[] All =
    [
        new()
        {
            Platform = "switch",
            Draft = false,
            TitleId = Re(SwitchTitle),
            AppIds = new Dictionary<string, Regex>
            {
                [string.Empty] = Re(SwitchId),
                ["base"] = Re(SwitchTitle),
                ["update"] = Re("^[0-9A-F]{12}[02468ACE]800$"),
            },
            Formats = ["nsp", "nsz", "xci", "xcz", "nup"],
            HomebrewFormats = new Dictionary<string, string>
            {
                ["nro"] = "/switch/{id}/{id}.nro",
                ["ovl"] = "/switch/.overlays/{file}",
                ["zip"] = Archive,
            },
            FreeRoots = ["/switch/{id}/", "/config/{id}/"],
            ConsentRoots = ["/atmosphere/", "/switch/.overlays/"],
            DataAreas = ["/switch/", "/config/"],
            RequiresMin = ["firmware", "atmosphere"],
            SaveKinds = ["account", "device", "bcat", "cache", "other"],
            Cheats = new CheatsProfile
            {
                Format = "atmosphere",
                Path = "/atmosphere/contents/{title_id}/cheats/{build_id}.txt",
                BuildId = Re("^[0-9A-F]{1,64}$"),
            },
        },
        new()
        {
            Platform = "3ds",
            TitleId = Re(N3dsTitle),
            AppIds = new Dictionary<string, Regex>
            {
                [string.Empty] = Re("^0004(0000|0002|000E|008C)[0-9A-F]{8}$"),
                ["base"] = Re(N3dsTitle),
                ["update"] = Re("^0004000E[0-9A-F]{8}$"),
                ["dlc"] = Re("^0004008C[0-9A-F]{8}$"),
            },
            Formats = ["cia"],
            HomebrewFormats = new Dictionary<string, string>
            {
                ["3dsx"] = "/3ds/{id}/{id}.3dsx",
                ["zip"] = Archive,
                ["cia"] = System,
            },
            FreeRoots = ["/3ds/{id}/"],
            ConsentRoots = ["/luma/", "/boot.firm", "/boot.3dsx", "/gm9/"],
            DataAreas = ["/3ds/"],
            RequiresMin = ["firmware", "luma"],
            SystemId = true,
            SaveKinds = ["device", "other"],
            Cheats = new CheatsProfile { Format = "gateshark", Path = "/cheats/{title_id}.txt" },
        },
        new()
        {
            Platform = "vita",
            TitleId = Re(VitaTitle),
            AppIds = new Dictionary<string, Regex>
            {
                [string.Empty] = Either(VitaTitle, VitaContent),
                ["base"] = Re(VitaTitle),
                ["update"] = Re(VitaTitle),
                ["dlc"] = Re(VitaContent),
            },
            Formats = ["vpk", "pkg"],
            HomebrewFormats = new Dictionary<string, string> { ["vpk"] = System },
            FreeRoots = ["/ux0/data/{id}/"],
            ConsentRoots = ["/ux0/tai/", "/ur0/tai/"],
            DataAreas = ["/ux0/data/"],
            SystemId = true,
            SaveKinds = ["device"],
            Cheats = new CheatsProfile { Format = "psv", Path = "/ux0/vitacheat/db/{title_id}.psv" },
        },
        new()
        {
            Platform = "ps4",
            TitleId = Re(Ps4Title),
            AppIds = new Dictionary<string, Regex>
            {
                [string.Empty] = Either(Ps4Title, Ps4Content),
                ["base"] = Re(Ps4Title),
                ["update"] = Re(Ps4Title),
                ["dlc"] = Re(Ps4Content),
            },
            Formats = ["pkg"],
            HomebrewFormats = new Dictionary<string, string> { ["pkg"] = System },
            FreeRoots = ["/data/{id}/"],
            ConsentRoots = ["/data/GoldHEN/"],
            DataAreas = ["/data/"],
            RequiresMin = ["firmware", "goldhen"],
            SystemId = true,
            SaveKinds = ["account"],
            Cheats = new CheatsProfile
            {
                Format = "json",
                Path = "/data/GoldHEN/cheats/{format}/{title_id}_{build_id}.{format}",
                BuildId = Re("^[0-9]{2}\\.[0-9]{2}(_.+)?$"),
            },
        },
        new()
        {
            Platform = "android",
            TitleId = Re(AndroidId),
            AppIds = new Dictionary<string, Regex> { [string.Empty] = Re(AndroidId) },
            Types = ["base"],
            Formats = ["apk", "apks"],
            NewerBaseReplaces = true,
            HomebrewFormats = new Dictionary<string, string> { ["apk"] = System, ["apks"] = System },
            DataAreas = null,
            Arches = ["aarch64", "armhf", "x86", "x86_64"],
            RequiresMin = ["sdk"],
            SystemId = true,
        },
        new()
        {
            Platform = "linux",
            Types = null,
            HomebrewFormats = new Dictionary<string, string> { ["zip"] = Archive },
            FreeRoots = ["/{id}/"],
            ConsentRoots = ["/"],
            DataAreas = ["/"],
            Arches = Vocabulary.ArchNames,
            RequiresMin = ["glibc", "ram_mb", "screen"],
            InstallsApps = false,
        },
    ];

    /// <summary>Platforms named by SPEC.md § 4.3 that have no profile yet (Annex A.7).</summary>
    public static IReadOnlyList<string> OpenPlatforms { get; } = ["ios", "windows", "macos", "web", "steam", "gog", "xbox"];

    /// <summary>The platform's profile, or <c>null</c> when it has none (a client installs nothing of it).</summary>
    public static Profile? Get(string platform) => All.FirstOrDefault(p => p.Platform == platform);

    /// <summary>A title id of the core's form, and of the platform's profile when it has one.</summary>
    public static bool TitleIdOk(string platform, string titleId)
    {
        ArgumentNullException.ThrowIfNull(titleId);
        if (!Vocabulary.CoreIdPattern().IsMatch(titleId))
        {
            return false;
        }

        var form = Get(platform)?.TitleId;
        return form is null || form.IsMatch(titleId);
    }

    /// <summary>An app id of the core's form, and of the platform's profile (for its type, when given).</summary>
    public static bool AppIdOk(string platform, string appId, string? appType = null)
    {
        ArgumentNullException.ThrowIfNull(appId);
        if (!Vocabulary.CoreIdPattern().IsMatch(appId))
        {
            return false;
        }

        if (Get(platform) is not { } p)
        {
            return true;
        }

        Regex? form = null;
        if (appType is not null)
        {
            p.AppIds.TryGetValue(appType, out form);
        }

        form ??= p.AppIds.GetValueOrDefault(string.Empty);
        return form is null || form.IsMatch(appId);
    }

    /// <summary>Where a single-file package of <paramref name="format"/> goes (Annex A), or <c>null</c> for an archive or the system's installer.</summary>
    public static string? SingleFilePath(Profile profile, string format, string homebrewId, string fileName)
    {
        ArgumentNullException.ThrowIfNull(profile);
        if (!profile.HomebrewFormats.TryGetValue(format, out var place) || place is System or Archive)
        {
            return null;
        }

        return place.Replace("{id}", homebrewId, StringComparison.Ordinal).Replace("{file}", fileName, StringComparison.Ordinal);
    }

    /// <summary>The free and the consent roots of a homebrew's manifest, its id put in.</summary>
    public static (IReadOnlyList<string> Free, IReadOnlyList<string> Consent) Roots(Profile profile, string homebrewId)
    {
        ArgumentNullException.ThrowIfNull(profile);
        string[] Put(IReadOnlyList<string> roots) =>
            [.. roots.Select(r => r.Replace("{id}", homebrewId, StringComparison.Ordinal))];
        return (Put(profile.FreeRoots), Put(profile.ConsentRoots));
    }

    /// <summary>The title id and the kind of a Switch app id (Annex A.1).</summary>
    /// <exception cref="DocumentException"><paramref name="appId"/> is not 16 upper-case hex digits.</exception>
    public static (string TitleId, SwitchKind Kind) SwitchIds(string appId)
    {
        var n = SwitchNumber(appId, SwitchId, "a Switch id");
        var low = n & 0x1fff;
        var kind = low switch
        {
            0 => SwitchKind.Base,
            0x800 => SwitchKind.Update,
            _ => SwitchKind.Dlc,
        };
        return (Hex16(n - low), kind);
    }

    /// <summary>The app id of a Switch game's update: its title id plus 800 (hex).</summary>
    /// <exception cref="DocumentException"><paramref name="titleId"/> is not a Switch game's.</exception>
    public static string SwitchUpdateId(string titleId) =>
        Hex16(SwitchNumber(titleId, SwitchTitle, "a Switch game's title id") + 0x800);

    /// <summary>A Switch title version as the system reads it, from <c>v196608</c> or <c>196608</c> (Annex A.1).</summary>
    /// <exception cref="DocumentException">It is neither, or is above 32 bits.</exception>
    public static long SwitchVersionCode(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var trimmed = text.Trim();
        var digits = trimmed.StartsWith('v') ? trimmed[1..] : trimmed;
        if (digits.Length is 0 or > 10 || !digits.All(char.IsAsciiDigit))
        {
            throw new DocumentException(string.Empty, $"{text} is not a Switch title version");
        }

        var n = long.Parse(digits, CultureInfo.InvariantCulture);
        return n <= 0xffffffff ? n : throw new DocumentException(string.Empty, $"{text} is not a Switch title version");
    }

    /// <summary><c>APP_VER</c> <c>XX.YY</c> as XX*100+YY: a Vita's or a PS4's <c>version_code</c> (Annex A.3, A.4).</summary>
    /// <exception cref="DocumentException">It is not <c>XX.YY</c>.</exception>
    public static long AppVerCode(string appVer)
    {
        ArgumentNullException.ThrowIfNull(appVer);
        var text = appVer.Trim();
        var dot = text.IndexOf('.', StringComparison.Ordinal);
        if (dot < 0)
        {
            throw Bad(appVer);
        }

        static bool Two(string s) => s.Length == 2 && s.All(char.IsAsciiDigit);
        var (head, tail) = (text[..dot], text[(dot + 1)..]);
        return Two(head) && Two(tail)
            ? (int.Parse(head, CultureInfo.InvariantCulture) * 100) + int.Parse(tail, CultureInfo.InvariantCulture)
            : throw Bad(appVer);

        static DocumentException Bad(string v) => new(string.Empty, $"{v} is not an APP_VER (XX.YY)");
    }

    /// <summary>A 3DS title version's name (Annex A.2): its top 6 bits, next 6 and low 4, <c>2069</c> being <c>2.1.5</c>.</summary>
    /// <exception cref="DocumentException">It is above 16 bits.</exception>
    public static string N3dsVersionName(long versionCode)
    {
        if (versionCode is < 0 or > 0xffff)
        {
            throw new DocumentException(string.Empty, Text.Format($"{versionCode} is not a 16-bit title version"));
        }

        return Text.Format($"{versionCode >> 10}.{(versionCode >> 4) & 0x3f}.{versionCode & 0xf}");
    }

    /// <summary>
    /// Where a client writes a cheat set (Annex A). On a Switch, Atmosphère names the file with the first 16
    /// digits of the build id.
    /// </summary>
    /// <exception cref="DocumentException">The platform has no cheats, or an id is not of its form.</exception>
    public static string CheatPath(string platform, string titleId, string? buildId = null, string? format = null)
    {
        var cheats = Get(platform)?.Cheats ?? throw new DocumentException(string.Empty, $"no cheats on {platform}");
        if (cheats.BuildId is { } form && !(buildId is not null && form.IsMatch(buildId)))
        {
            throw new DocumentException(string.Empty, $"{buildId ?? string.Empty} is not a {platform} build id");
        }

        if (!TitleIdOk(platform, titleId))
        {
            throw new DocumentException(string.Empty, $"{titleId} is not a {platform} title id");
        }

        var build = buildId ?? string.Empty;
        if (platform == "switch" && build.Length > 16)
        {
            build = build[..16];
        }

        return cheats.Path
            .Replace("{title_id}", titleId, StringComparison.Ordinal)
            .Replace("{build_id}", build, StringComparison.Ordinal)
            .Replace("{format}", format ?? cheats.Format, StringComparison.Ordinal);
    }

    // A pattern as the specification writes it: `$` is the end of the text, not before a final line feed.
    private static string Anchored(string pattern) => pattern.EndsWith('$') ? pattern[..^1] + "\\z" : pattern;

    private static Regex Re(string pattern) => new(Anchored(pattern), RegexOptions.CultureInvariant);

    private static Regex Either(string a, string b) =>
        new($"(?:{Anchored(a)})|(?:{Anchored(b)})", RegexOptions.CultureInvariant);

    private static ulong SwitchNumber(string text, string form, string what)
    {
        if (Re(form).IsMatch(text) && ulong.TryParse(text, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var n))
        {
            return n;
        }

        throw new DocumentException(string.Empty, $"{text} is not {what}");
    }

    private static string Hex16(ulong n) => n.ToString("X16", CultureInfo.InvariantCulture);
}
