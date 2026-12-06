// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.RegularExpressions;

namespace Lantern;

/// <summary>Whether a client installs an app, and if not why.</summary>
public sealed record InstallDecision
{
    /// <summary>The client installs it.</summary>
    public static InstallDecision Install { get; } = new();

    /// <summary>Why the client cannot: the reasons are those of the reference client. Empty when it installs.</summary>
    public IReadOnlyList<string> Reasons { get; init; } = [];

    /// <summary>Whether the client installs the app.</summary>
    public bool Installs => Reasons.Count == 0;
}

/// <summary>
/// Packages a device cannot use, and variants of one game (SPEC.md § 6.1, Annex A.1 and B.15): whether a client
/// installs an app, the update an installed app already includes, which variant it prefers by default, and the
/// <c>requires</c> of a Switch <c>.nsp</c> stored with the firmware's compression layer.
/// </summary>
public static class Variants
{
    /// <summary>What a Switch <c>.nsp</c> stored with the firmware's compression layer takes (Annex A.1).</summary>
    public static IReadOnlyList<string> SwitchLz4Requires { get; } = ["fs-compression", "sigpatch"];

    /// <summary>
    /// Whether an update that an installed app <c>includes</c>, at its version or above, is <paramref name="app"/>
    /// (L-6.1-5): only an app of type <c>update</c> is ever one.
    /// </summary>
    public static bool Included(App app, IEnumerable<App> installed)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(installed);
        return app.Type == "update"
            && installed.Any(other => (other.Includes ?? []).Any(i => i.AppId == app.AppId && i.VersionCode >= app.VersionCode));
    }

    /// <summary>
    /// Whether a client installs <paramref name="app"/> (SPEC.md § 6.1). <paramref name="formats"/>: the package
    /// formats the client knows; <paramref name="satisfies"/>: the <c>requires</c> tokens it knows and the device
    /// provides; <paramref name="installed"/>: the apps the device has installed. A format or a token the client
    /// does not know is refused as one it cannot satisfy (L-6.1-3, L-6.1-4), and so is an update that an
    /// installed app includes (L-6.1-5).
    /// </summary>
    public static InstallDecision Decide(App app, IEnumerable<string> formats, IEnumerable<string> satisfies, IEnumerable<App> installed)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(formats);
        ArgumentNullException.ThrowIfNull(satisfies);
        var known = formats.ToHashSet();
        var provided = satisfies.ToHashSet();
        var reasons = new List<string>();
        if (!known.Contains(app.Format))
        {
            reasons.Add($"format '{app.Format}'");
        }

        foreach (var token in app.Requires ?? [])
        {
            if (!provided.Contains(token))
            {
                reasons.Add($"requires '{token}'");
            }
        }

        if (Included(app, installed))
        {
            reasons.Add("already included by an installed app");
        }

        return reasons.Count == 0 ? InstallDecision.Install : new InstallDecision { Reasons = reasons };
    }

    /// <summary>
    /// The variant a client installs by default among apps that share an <c>app_id</c> and a <c>version_code</c>
    /// (Annex B.15): the fewest <c>requires</c>, then the smallest <c>size</c>, then the smaller <c>id</c>, so
    /// that two clients agree. <c>null</c> for no variant.
    /// </summary>
    public static App? Prefer(IEnumerable<App> variants)
    {
        ArgumentNullException.ThrowIfNull(variants);
        App? best = null;
        foreach (var app in variants)
        {
            if (best is null || Before(app, best))
            {
                best = app;
            }
        }

        return best;
    }

    /// <summary>
    /// The <c>requires</c> of a package a toolkit finds by its file name (Annex A.1): a Switch <c>.nsp</c> whose
    /// name holds <c>[LZ4]</c> (any case) is stored with the firmware's compression layer and takes
    /// fs-compression and sigpatch; <c>null</c> for any other file.
    /// </summary>
    public static IReadOnlyList<string>? RequiresOfName(string platform, string fileName)
    {
        ArgumentNullException.ThrowIfNull(fileName);
        var name = fileName[(fileName.LastIndexOf('/') + 1)..].ToLowerInvariant();
        return platform == "switch" && name.EndsWith(".nsp", StringComparison.Ordinal) && name.Contains("[lz4]", StringComparison.Ordinal)
            ? [.. SwitchLz4Requires]
            : null;
    }

    /// <summary><c>requires</c> without duplicates, in order (§ 6.1).</summary>
    public static IReadOnlyList<string> UniqueTokens(IEnumerable<string> tokens)
    {
        ArgumentNullException.ThrowIfNull(tokens);
        var seen = new HashSet<string>();
        return [.. tokens.Where(seen.Add)];
    }

    private static bool Before(App a, App b)
    {
        var byRequires = (a.Requires?.Count ?? 0).CompareTo(b.Requires?.Count ?? 0);
        if (byRequires != 0)
        {
            return byRequires < 0;
        }

        var bySize = a.Size.CompareTo(b.Size);
        return bySize != 0 ? bySize < 0 : CompareBytes(a.Id, b.Id) < 0;
    }

    // Ids are compared as UTF-8 bytes (code points), as the other languages do
    private static int CompareBytes(string a, string b) =>
        Encoding.UTF8.GetBytes(a).AsSpan().SequenceCompareTo(Encoding.UTF8.GetBytes(b));
}
