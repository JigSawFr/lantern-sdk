// SPDX-License-Identifier: MIT

namespace Lantern.Server;

/// <summary>What a device is missing (SPEC.md § 6.3), computed over a whole listing as a server does.</summary>
public static class Missing
{
    /// <summary>
    /// What a device of <paramref name="platform"/> is missing, among <paramref name="apps"/> (those of other
    /// platforms are left out): for each installed game its newest update above the highest version installed (with
    /// <c>update</c> in <paramref name="want"/>), the add-ons it lacks (<c>dlc</c>), the games it lacks (<c>base</c>).
    /// An installed app that is one of <paramref name="apps"/> also installs what it includes (L-6.3-4). An app id
    /// listed twice counts by its highest version code, and one the library does not know is ignored.
    /// <paramref name="formats"/> and <paramref name="satisfies"/>, when not <c>null</c>, are applied last and leave
    /// out the apps the device cannot install (L-6.3-3): <c>null</c> is no filter, an empty list leaves out every
    /// app. The result keeps the order of <paramref name="apps"/>.
    /// </summary>
    public static IReadOnlyList<App> Apps(
        IReadOnlyList<App> apps,
        string platform,
        IReadOnlyList<InstalledApp> installed,
        IReadOnlyCollection<string> want,
        IReadOnlyCollection<string>? formats = null,
        IReadOnlyCollection<string>? satisfies = null)
    {
        ArgumentNullException.ThrowIfNull(apps);
        ArgumentNullException.ThrowIfNull(installed);
        ArgumentNullException.ThrowIfNull(want);
        var mine = apps.Where(a => a.Platform == platform).ToList();
        var have = installed.Select(i => (i.AppId, i.VersionCode)).ToList();
        foreach (var i in installed)
        {
            foreach (var a in mine.Where(a => a.AppId == i.AppId && a.VersionCode == i.VersionCode))
            {
                foreach (var inc in a.Includes ?? [])
                {
                    have.Add((inc.AppId, inc.VersionCode));
                }
            }
        }

        var replaces = Profiles.Get(platform)?.NewerBaseReplaces ?? false;
        var byApp = new Dictionary<string, App>(StringComparer.Ordinal);
        foreach (var a in mine)
        {
            byApp.TryAdd(a.AppId, a);
        }

        // A game's (title id) highest installed base or update.
        var highest = new Dictionary<string, long>(StringComparer.Ordinal);
        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (appId, code) in have)
        {
            ids.Add(appId);
            string title;
            string kind;
            if (byApp.TryGetValue(appId, out var known))
            {
                title = known.TitleId;
                kind = known.Type;
            }
            else if (platform == "switch")
            {
                try
                {
                    var (t, k) = Profiles.SwitchIds(appId);
                    title = t;
                    kind = k switch
                    {
                        SwitchKind.Base => "base",
                        SwitchKind.Update => "update",
                        _ => "dlc",
                    };
                }
                catch (DocumentException)
                {
                    continue; // a game this server does not know
                }
            }
            else
            {
                continue;
            }

            if (kind is "base" or "update")
            {
                highest[title] = highest.TryGetValue(title, out var current) && current >= code ? current : code;
            }
        }

        var chosen = new HashSet<string>(StringComparer.Ordinal); // by id of the listing
        var wantsUpdate = want.Contains("update");
        var wantsDlc = want.Contains("dlc");
        foreach (var (title, code) in highest)
        {
            var updates = new List<App>();
            var newest = -1L;
            foreach (var a in mine.Where(a => a.TitleId == title))
            {
                var isUpdate = replaces ? a.Type == "base" && ids.Contains(a.AppId) : a.Type == "update";
                if (isUpdate)
                {
                    updates.Add(a);
                    newest = Math.Max(newest, a.VersionCode);
                }
            }

            if (wantsUpdate && newest > code)
            {
                foreach (var a in updates.Where(a => a.VersionCode == newest))
                {
                    chosen.Add(a.Id);
                }
            }

            if (wantsDlc)
            {
                foreach (var a in mine.Where(a => a.TitleId == title && a.Type == "dlc" && !ids.Contains(a.AppId)))
                {
                    chosen.Add(a.Id);
                }
            }
        }

        if (want.Contains("base"))
        {
            foreach (var a in mine.Where(a => a.Type == "base" && !highest.ContainsKey(a.TitleId)))
            {
                chosen.Add(a.Id);
            }
        }

        return [.. mine.Where(a => chosen.Contains(a.Id) && Installable(a, formats, satisfies))];
    }

    private static bool Installable(App app, IReadOnlyCollection<string>? formats, IReadOnlyCollection<string>? satisfies) =>
        (formats is null || formats.Contains(app.Format)) &&
        (satisfies is null || (app.Requires ?? []).All(satisfies.Contains));
}
