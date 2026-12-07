// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Lantern;

/// <summary>What pinning says about the key an entry offers (SPEC.md § 8.4).</summary>
public enum PinState
{
    /// <summary>The first install of this <c>id</c>: pin the key (or that it had none).</summary>
    First,

    /// <summary>The same key, or still none.</summary>
    Same,

    /// <summary>Another key, none after a key, or a key after none: refused unless the user accepts.</summary>
    Changed,
}

/// <summary>The answer of <see cref="HomebrewRules.CheckAuthorPin"/>: with both short fingerprints when the key changed.</summary>
/// <param name="State">What pinning says.</param>
/// <param name="Pinned">The pinned key's short fingerprint, <c>null</c> when it was unsigned.</param>
/// <param name="Offered">The offered key's short fingerprint, <c>null</c> when unsigned.</param>
public sealed record PinCheck(PinState State, string? Pinned = null, string? Offered = null);

/// <summary>Where a package writes: the paths a client writes without asking, and those it shows the user first.</summary>
/// <param name="Free">The paths under the profile's free roots.</param>
/// <param name="Consent">The paths under its consent roots.</param>
public sealed record InstallPlan(IReadOnlyList<string> Free, IReadOnlyList<string> Consent);

/// <summary>Whether a client offers a package (SPEC.md § 8.7).</summary>
public enum Decision
{
    /// <summary>Nothing is in the way.</summary>
    Offer,

    /// <summary>A condition it cannot read: it still offers, naming it, and shows the text.</summary>
    Warn,

    /// <summary>A condition the device fails.</summary>
    Refuse,
}

/// <summary>What <see cref="HomebrewRules.Offer"/> says: the decision, and the conditions that led to it.</summary>
/// <param name="Decision">Offer, warn or refuse.</param>
/// <param name="Conditions">What failed (a refusal) or could not be read (a warning).</param>
public sealed record Offered(Decision Decision, IReadOnlyList<string> Conditions);

/// <summary>
/// Homebrew (SPEC.md § 8): device paths, manifests and their digest, the bytes an author signs, the key a client
/// pins at the first install of an <c>id</c>, where a package writes (Annex A) and what a device can run.
/// Nothing here reads a file or the network: the client downloads the package
/// (<see cref="LanternClient.DownloadPackageAsync"/>) and these functions say whether what it holds is what the
/// entry promised.
/// </summary>
public static partial class HomebrewRules
{
    /// <summary>What an author signs with (SPEC.md § 8.4).</summary>
    public const string Purpose = "lantern-homebrew-1";

    /// <summary>The keys of <c>requires.min</c> that are dotted versions.</summary>
    public static IReadOnlyList<string> DottedKeys { get; } = ["glibc", "firmware", "atmosphere", "luma", "goldhen", "sdk"];

    /// <summary>The graphics interfaces of <c>requires.gpu</c> (SPEC.md § 8.7).</summary>
    public static IReadOnlyList<string> GpuNames { get; } = ["gles2", "gles3", "gl", "vulkan"];

    [GeneratedRegex("^[0-9]+(\\.[0-9]+){0,3}\\z", RegexOptions.CultureInvariant)]
    private static partial Regex DottedPattern();

    [GeneratedRegex("^([1-9][0-9]{0,5})x([1-9][0-9]{0,5})$", RegexOptions.CultureInvariant)]
    private static partial Regex ScreenPattern();

    private static readonly JsonSerializerOptions Plain = new() { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    // A JSON string, its letters as they are (the canonical form of SPEC.md § 8.2 keeps UTF-8).
    private static string Quote(string text) => JsonSerializer.Serialize(text, Plain);

    /// <summary>Why <paramref name="path"/> is not a device path (SPEC.md § 8.2), or <c>null</c> when it is one.</summary>
    public static string? PathProblem(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        var shown = Quote(Text.Clip(path, 80));
        if (!path.StartsWith('/'))
        {
            return shown + " is not absolute";
        }

        if (Encoding.UTF8.GetByteCount(path) > Limits.MaxPath)
        {
            return Text.Format($"{shown}: above {Limits.MaxPath} bytes");
        }

        foreach (var part in path[1..].Split('/'))
        {
            if (part.Length == 0 || part == "." || part == "..")
            {
                return shown + " has an empty, . or .. part";
            }

            if (Encoding.UTF8.GetByteCount(part) > Limits.MaxPathPart)
            {
                return Text.Format($"{shown} has a part above {Limits.MaxPathPart} bytes");
            }

            foreach (var rune in part.EnumerateRunes())
            {
                var c = rune.Value;
                if (c == 0x5c || c == 0x3a || c == 0x22 || c < 0x20 || (c >= 0x7f && c < 0xa0))
                {
                    return shown + " has a \\, :, \" or control character";
                }
            }
        }

        return null;
    }

    /// <summary>Whether <paramref name="path"/> is a device path (SPEC.md § 8.2).</summary>
    /// <exception cref="DocumentException">Which rule it breaks.</exception>
    public static void CheckPath(string path)
    {
        if (PathProblem(path) is { } problem)
        {
            throw new DocumentException("path", problem);
        }
    }

    // The letters whose default case folding is not their lower-case form.
    private static readonly (string From, string To)[] Folds =
    [
        ("ß", "ss"), ("ẞ", "ss"), ("ſ", "s"), ("ς", "σ"), ("µ", "μ"),
        ("ͅ", "ι"), ("ι", "ι"), ("ϐ", "β"), ("ϑ", "θ"), ("ϕ", "φ"),
        ("ϖ", "π"), ("ϰ", "κ"), ("ϱ", "ρ"), ("ϵ", "ε"), ("ẛ", "ṡ"),
        ("ŉ", "ʼn"), ("ﬀ", "ff"), ("ﬁ", "fi"), ("ﬂ", "fl"), ("ﬃ", "ffi"),
        ("ﬄ", "ffl"), ("ﬅ", "st"), ("ﬆ", "st"),
    ];

    /// <summary>
    /// The key two paths are compared by: Unicode's canonical caseless match (NFD, default case folding, NFD;
    /// SPEC.md § 2.3). .NET has no case folding of its own: the folding is the lower-case form with the letters
    /// whose fold differs (<c>ß</c> is <c>ss</c>, <c>ς</c> is <c>σ</c>, the Latin ligatures split) put right.
    /// </summary>
    public static string CaselessKey(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var folded = text.Normalize(NormalizationForm.FormD).ToLowerInvariant();
        foreach (var (from, to) in Folds)
        {
            folded = folded.Replace(from, to, StringComparison.Ordinal);
        }

        return folded.Normalize(NormalizationForm.FormD);
    }

    /// <summary>
    /// Whether a manifest breaks § 8.2: a path that is not one, a digest that is not 64 lower-case hex digits, a
    /// negative size, or two paths the same when case is ignored.
    /// </summary>
    /// <exception cref="DocumentException">The entry it breaks.</exception>
    public static void CheckManifest(IReadOnlyList<ManifestEntry> manifest)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var entry in manifest)
        {
            CheckPath(entry.Path);
            if (entry.Size < 0)
            {
                throw new DocumentException("size", "a size is not negative");
            }

            if (!Vocabulary.IsLowerSha256(entry.Sha256))
            {
                throw new DocumentException("sha256", "a sha256 is 64 lower-case hex digits");
            }

            if (!seen.Add(CaselessKey(entry.Path)))
            {
                throw new DocumentException("path", "two paths are the same when case is ignored");
            }
        }
    }

    /// <summary>
    /// The canonical form of a manifest (SPEC.md § 8.2): the entries sorted by path as UTF-8 bytes, each
    /// <c>{"path","sha256","size"}</c> in that order, no space.
    /// </summary>
    public static string ManifestCanonical(IReadOnlyList<ManifestEntry> manifest)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        var sorted = manifest.Select(e => (Entry: e, Bytes: Encoding.UTF8.GetBytes(e.Path))).ToList();
        sorted.Sort((a, b) => a.Bytes.AsSpan().SequenceCompareTo(b.Bytes));
        var items = sorted.Select(s => string.Concat(
            "{\"path\":", Quote(s.Entry.Path),
            ",\"sha256\":", Quote(s.Entry.Sha256),
            ",\"size\":", s.Entry.Size.ToString(CultureInfo.InvariantCulture), "}"));
        return "[" + string.Join(',', items) + "]";
    }

    /// <summary><c>manifest_sha256</c>: the SHA-256, lower-case hex, of the canonical form.</summary>
    public static string ManifestDigest(IReadOnlyList<ManifestEntry> manifest) =>
        Digests.Sha256Hex(Encoding.UTF8.GetBytes(ManifestCanonical(manifest)));

    /// <summary>A package's manifest: its own, a single file's (its <c>path</c>), or none (the platform's installer installs it).</summary>
    public static IReadOnlyList<ManifestEntry> ManifestOf(Package package)
    {
        ArgumentNullException.ThrowIfNull(package);
        if (package.Manifest is { } own)
        {
            return [.. own];
        }

        return package.Path is { } path
            ? [new ManifestEntry { Path = path, Size = package.Size, Sha256 = package.Sha256 }]
            : [];
    }

    /// <summary>The bytes an author signs for <paramref name="package"/> of <paramref name="entry"/> (SPEC.md § 8.4).</summary>
    public static string SignedBytes(Homebrew entry, Package package)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(package);
        return string.Concat(
            "{\"build\":", entry.Build.ToString(CultureInfo.InvariantCulture),
            ",\"id\":", Quote(entry.Id),
            ",\"manifest_sha256\":", Quote(package.ManifestSha256),
            ",\"platform\":", Quote(entry.Platform),
            ",\"purpose\":\"", Purpose,
            "\",\"sha256\":", Quote(package.Sha256), "}");
    }

    private static byte[]? FromBase64(string text)
    {
        var buffer = new byte[text.Length];
        return Convert.TryFromBase64String(text, buffer, out var written) ? buffer[..written] : null;
    }

    /// <summary>
    /// Whether <paramref name="signature"/> is the author's over <paramref name="package"/> of <paramref name="entry"/>:
    /// the key and the signature decode, the key is not of small order, <c>S</c> is reduced, and the equation holds
    /// (SPEC.md § 8.4, <c>vectors/ed25519-refused.json</c>).
    /// </summary>
    public static bool SignatureOk(Homebrew entry, Package package, Signature signature)
    {
        ArgumentNullException.ThrowIfNull(signature);
        if (signature.Alg != Signatures.Alg)
        {
            return false;
        }

        var key = FromBase64(signature.PublicKey);
        var value = FromBase64(signature.Value);
        return key is not null && value is not null
            && Signatures.Ed25519Verify(key, Encoding.UTF8.GetBytes(SignedBytes(entry, package)), value);
    }

    /// <summary>
    /// What a client checks before it downloads <paramref name="package"/> of <paramref name="entry"/> (SPEC.md
    /// §§ 8.2, 8.3, 8.4): the manifest follows the rules and has the digest the package says, and the signature,
    /// where there is one, verifies. The signature is the package's own, else the entry's when the package is the
    /// entry's own; a package of <c>packages</c> is signed by the entry's key, or by none when the entry has none.
    /// </summary>
    /// <exception cref="DocumentException">A manifest that breaks the rules.</exception>
    /// <exception cref="IntegrityException">A digest or a signature that does not verify.</exception>
    public static void CheckPackage(Homebrew entry, Package package)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(package);
        if (!Vocabulary.IsLowerSha256(package.Sha256))
        {
            throw new DocumentException("sha256", "a sha256 is 64 lower-case hex digits");
        }

        if (package.Manifest is { } manifest)
        {
            CheckManifest(manifest);
            if (ManifestDigest(manifest) != package.ManifestSha256)
            {
                throw new IntegrityException("the manifest is not the one manifest_sha256 names");
            }
        }

        var own = ReferenceEquals(package, entry.Package);
        var signature = package.Signature ?? (own ? entry.Signature : null);
        if (signature is not null)
        {
            if (entry.Signature is { } pinned && signature.PublicKey != pinned.PublicKey)
            {
                throw new IntegrityException("the package is not signed by the entry's key");
            }

            if (!SignatureOk(entry, package, signature))
            {
                throw new IntegrityException("the author's signature does not verify");
            }
        }
        else if (!own && entry.Signature is not null)
        {
            throw new IntegrityException("the entry is signed and this package is not");
        }
    }

    /// <summary>
    /// The packages of <paramref name="entry"/> a device of <paramref name="arch"/> may take (SPEC.md § 8.2): the
    /// ones whose <c>arch</c> lists it, else the ones with no <c>arch</c>.
    /// </summary>
    public static IReadOnlyList<Package> PackagesFor(Homebrew entry, string arch)
    {
        ArgumentNullException.ThrowIfNull(entry);
        return [.. new[] { entry.Package }.Concat(entry.Packages ?? []).Where(p => p.Arch is null || p.Arch.Contains(arch))];
    }

    /// <summary>
    /// Compares the pinned key of an installed <c>id</c> (<paramref name="installed"/> false when it is not
    /// installed; <paramref name="pinned"/> <c>null</c> when it was installed unsigned) with the key
    /// <paramref name="offered"/> (base64) by a new version (SPEC.md § 8.4).
    /// </summary>
    public static PinCheck CheckAuthorPin(bool installed, string? pinned = null, string? offered = null)
    {
        if (!installed)
        {
            return new PinCheck(PinState.First);
        }

        if (pinned == offered)
        {
            return new PinCheck(PinState.Same);
        }

        static string? Print(string? key) =>
            key is null || FromBase64(key) is not { } raw ? null : Signatures.ShortKeyFingerprint(raw);

        return new PinCheck(PinState.Changed, Print(pinned), Print(offered));
    }

    private static bool Under(string path, string root) =>
        root.EndsWith('/') ? path.StartsWith(root, StringComparison.Ordinal) : path == root;

    /// <summary>
    /// Where <paramref name="package"/> (the entry's own by default) writes, by the profile's roots (Annex A).
    /// </summary>
    /// <exception cref="RefusedHomebrewException">
    /// The platform has no profile (or none for homebrew), a path breaks § 8.2, a manifest is not the one it
    /// names, or a path lies outside every root.
    /// </exception>
    public static InstallPlan PlanInstall(Homebrew entry, Package? package = null)
    {
        ArgumentNullException.ThrowIfNull(entry);
        var p = package ?? entry.Package;
        var profile = Profiles.Get(entry.Platform);
        if (profile is null || profile.HomebrewFormats.Count == 0)
        {
            throw new RefusedHomebrewException(Text.Format($"no profile for {entry.Platform} homebrew: nothing of it is installed"));
        }

        if (!profile.HomebrewFormats.TryGetValue(p.Format, out var place))
        {
            throw new RefusedHomebrewException(Text.Format($"{p.Format} is not a homebrew format of {entry.Platform}"));
        }

        var manifest = p.Manifest;
        if (place == Profiles.Archive && manifest is null)
        {
            throw new RefusedHomebrewException("an archive without its manifest");
        }

        if (place == Profiles.System && (p.Path is not null || manifest is { Count: > 0 }))
        {
            throw new RefusedHomebrewException(Text.Format($"{p.Format} is installed by the platform's installer: no path, an empty manifest"));
        }

        if (place != Profiles.Archive && place != Profiles.System && p.Path is null)
        {
            throw new RefusedHomebrewException(Text.Format($"a single {p.Format} file without its path"));
        }

        if (p.Path is { } path && manifest is not null
            && (manifest.Count != 1 || manifest[0].Path != path || manifest[0].Size != p.Size || manifest[0].Sha256 != p.Sha256))
        {
            throw new RefusedHomebrewException("a path, and a manifest that is not that one file");
        }

        var all = ManifestOf(p);
        try
        {
            CheckManifest(all);
        }
        catch (DocumentException error)
        {
            throw new RefusedHomebrewException(error.Message);
        }

        if (ManifestDigest(all) != p.ManifestSha256)
        {
            throw new RefusedHomebrewException("manifest_sha256 is not the digest of the manifest");
        }

        var (free, consent) = Profiles.Roots(profile, entry.Id);
        List<string> freePaths = [];
        List<string> consentPaths = [];
        foreach (var e in all)
        {
            if (free.Any(r => Under(e.Path, r)))
            {
                freePaths.Add(e.Path);
            }
            else if (consent.Any(r => Under(e.Path, r)))
            {
                consentPaths.Add(e.Path);
            }
            else
            {
                throw new RefusedHomebrewException(Text.Format($"{Quote(e.Path)} is outside {entry.Platform}'s roots"));
            }
        }

        return new InstallPlan(freePaths, consentPaths);
    }

    private static long? AsLong(object? value) => value switch
    {
        int i => i,
        long l => l,
        JsonValue v when v.TryGetValue(out long l) => l,
        _ => null,
    };

    private static string? AsString(object? value) => value switch
    {
        string s => s,
        JsonValue v when v.TryGetValue(out string? s) => s,
        _ => null,
    };

    private static List<string>? AsStrings(object? value) => value switch
    {
        IEnumerable<string> list => [.. list],
        JsonArray array => [.. array.Select(n => n is JsonValue v && v.TryGetValue(out string? s) ? s : string.Empty)],
        _ => null,
    };

    /// <summary>Every way an entry's <c>requires</c> breaks SPEC.md § 8.7's shapes, for the keys this library knows.</summary>
    public static IReadOnlyList<string> RequiresProblems(Homebrew entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        if (entry.Requires is not { } r)
        {
            return [];
        }

        List<string> problems = [];
        if (r.Text.Length == 0)
        {
            problems.Add("requires has no text");
        }

        foreach (var (key, value) in (r.Min ?? new Dictionary<string, JsonNode?>()).OrderBy(k => k.Key, StringComparer.Ordinal))
        {
            var text = AsString(value);
            if (key == "ram_mb")
            {
                if (AsLong(value) is not { } n || n < 1)
                {
                    problems.Add($"requires.min.ram_mb {value?.ToJsonString()} is not a positive integer");
                }
            }
            else if (key == "screen")
            {
                if (text is null || !ScreenPattern().IsMatch(text))
                {
                    problems.Add($"requires.min.screen {value?.ToJsonString()} is not <width>x<height>");
                }
            }
            else if (DottedKeys.Contains(key) && (text is null || !DottedPattern().IsMatch(text)))
            {
                problems.Add($"requires.min.{key} {value?.ToJsonString()} is not a dotted version");
            }
        }

        if (r.Gpu is { Count: 0 })
        {
            problems.Add("requires.gpu is empty");
        }

        return problems;
    }

    /// <summary>Two dotted versions compared part by part, as numbers, a missing part being 0: -1, 0 or 1.</summary>
    public static int CompareDotted(string a, string b)
    {
        ArgumentNullException.ThrowIfNull(a);
        ArgumentNullException.ThrowIfNull(b);
        var pa = a.Split('.');
        var pb = b.Split('.');
        for (var i = 0; i < Math.Max(pa.Length, pb.Length); i++)
        {
            long x = 0;
            long y = 0;
            if (i < pa.Length)
            {
                _ = long.TryParse(pa[i], NumberStyles.None, CultureInfo.InvariantCulture, out x);
            }

            if (i < pb.Length)
            {
                _ = long.TryParse(pb[i], NumberStyles.None, CultureInfo.InvariantCulture, out y);
            }

            if (x != y)
            {
                return x > y ? 1 : -1;
            }
        }

        return 0;
    }

    private static readonly HashSet<string> KnownRequires = ["text", "min", "gpu", "homebrew"];

    /// <summary>
    /// Whether a client offers <paramref name="entry"/>'s package on a device (SPEC.md § 8.7), and why not or what
    /// it could not read. <paramref name="device"/> is what the device knows of itself, each key absent when it
    /// does not know it: <c>"glibc"</c> (<c>"2.31"</c>), <c>"ram_mb"</c> (<c>1024</c>), <c>"screen"</c>
    /// (<c>"1280x720"</c>), <c>"gpu"</c> (a list of names) and the profile's keys (<c>"firmware"</c>). A refusal
    /// wins over a warning; a vendor's <c>x-</c> key is ignored.
    /// </summary>
    public static Offered Offer(Homebrew entry, IReadOnlyDictionary<string, object?> device)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(device);
        if (entry.Requires is not { } r)
        {
            return new Offered(Decision.Offer, []);
        }

        List<string> fails = [];
        List<string> unknown = [];
        object? Mine(string key) => device.GetValueOrDefault(key);
        foreach (var (key, value) in (r.Min ?? new Dictionary<string, JsonNode?>()).OrderBy(k => k.Key, StringComparer.Ordinal))
        {
            var want = AsString(value);
            if (key == "ram_mb" && AsLong(value) is { } ram)
            {
                if (AsLong(Mine(key)) is not { } have)
                {
                    unknown.Add(Text.Format($"ram_mb {ram} (this device's memory is unknown)"));
                }
                else if (have < ram)
                {
                    fails.Add(Text.Format($"ram_mb: {ram} MiB or more; this device has {have}"));
                }
            }
            else if (key == "screen" && want is not null && ScreenPattern().Match(want) is { Success: true } wanted)
            {
                var mine = AsString(Mine(key));
                var have = mine is null ? null : ScreenPattern().Match(mine);
                if (have is not { Success: true })
                {
                    unknown.Add(Text.Format($"screen {want} (this device's screen is unknown)"));
                }
                else if (int.Parse(have.Groups[1].Value, CultureInfo.InvariantCulture) < int.Parse(wanted.Groups[1].Value, CultureInfo.InvariantCulture)
                    || int.Parse(have.Groups[2].Value, CultureInfo.InvariantCulture) < int.Parse(wanted.Groups[2].Value, CultureInfo.InvariantCulture))
                {
                    fails.Add(Text.Format($"screen: {want} or larger; this device's is {mine}"));
                }
            }
            else if (DottedKeys.Contains(key) && want is not null && DottedPattern().IsMatch(want))
            {
                var mine = AsString(Mine(key));
                if (mine is null || !DottedPattern().IsMatch(mine))
                {
                    unknown.Add(Text.Format($"{key} {want} (this device's is unknown)"));
                }
                else if (CompareDotted(mine, want) < 0)
                {
                    fails.Add(Text.Format($"{key}: {want} or later; this device has {mine}"));
                }
            }
            else
            {
                unknown.Add(Text.Format($"min.{key} {value?.ToJsonString() ?? "null"}"));
            }
        }

        if (r.Gpu is { } gpu)
        {
            var known = gpu.Where(GpuNames.Contains).ToList();
            var other = gpu.Where(g => !GpuNames.Contains(g)).ToList();
            var have = AsStrings(Mine("gpu"));
            var matched = have is not null && known.Any(have.Contains);
            if (have is null)
            {
                unknown.Add($"gpu {string.Join(", ", gpu)} (this device's graphics are unknown)");
            }
            else if (!matched && known.Count > 0 && known.Count == gpu.Count)
            {
                fails.Add($"gpu: one of {string.Join(", ", gpu)}; this device has {(have.Count == 0 ? "none" : string.Join(", ", have))}");
            }
            else if (!matched)
            {
                unknown.Add("gpu " + string.Join(", ", other));
            }
        }

        unknown.AddRange(r.Extra.Keys.Where(k => !KnownRequires.Contains(k) && !k.StartsWith("x-", StringComparison.Ordinal)).Order(StringComparer.Ordinal));
        if (fails.Count > 0)
        {
            return new Offered(Decision.Refuse, fails);
        }

        return unknown.Count > 0 ? new Offered(Decision.Warn, unknown) : new Offered(Decision.Offer, []);
    }
}
