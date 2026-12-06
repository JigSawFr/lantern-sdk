// SPDX-License-Identifier: MIT

namespace Lantern;

/// <summary>
/// Rating caps (SPEC.md § 5.6): the age a rating is read as, the age of a title or a homebrew for a cap, and
/// whether a cap hides it. A server hides what is above a token's cap everywhere; a client shows the cap its
/// token carries (the handshake's <c>account.rating_cap</c>). Test vectors: <c>vectors/rating-caps.json</c>.
/// </summary>
public static class Ratings
{
    /// <summary>The age each rating of each system is read as (SPEC.md § 5.6).</summary>
    public static IReadOnlyDictionary<string, IReadOnlyDictionary<string, int>> Ages { get; } =
        new Dictionary<string, IReadOnlyDictionary<string, int>>
        {
            ["PEGI"] = new Dictionary<string, int> { ["3"] = 3, ["7"] = 7, ["12"] = 12, ["16"] = 16, ["18"] = 18 },
            ["ESRB"] = new Dictionary<string, int> { ["EC"] = 3, ["E"] = 6, ["E10+"] = 10, ["T"] = 13, ["M"] = 17, ["AO"] = 18 },
            ["CERO"] = new Dictionary<string, int> { ["A"] = 0, ["B"] = 12, ["C"] = 15, ["D"] = 17, ["Z"] = 18 },
            ["USK"] = new Dictionary<string, int> { ["0"] = 0, ["6"] = 6, ["12"] = 12, ["16"] = 16, ["18"] = 18 },
            ["ACB"] = new Dictionary<string, int> { ["G"] = 0, ["PG"] = 8, ["M"] = 15, ["MA15+"] = 15, ["R18+"] = 18, ["X18+"] = 18 },
            ["CLASSIND"] = new Dictionary<string, int> { ["L"] = 0, ["10"] = 10, ["12"] = 12, ["14"] = 14, ["16"] = 16, ["18"] = 18 },
            ["GRAC"] = new Dictionary<string, int> { ["ALL"] = 0, ["12"] = 12, ["15"] = 15, ["18"] = 18 },
        };

    /// <summary>The age of one rating; <c>null</c> for a system or a rating the table does not list.</summary>
    public static int? AgeOfRating(string system, string rating) =>
        Ages.TryGetValue(system, out var table) && table.TryGetValue(rating, out var age) ? age : null;

    /// <summary>The age a cap allows: its <c>age</c>, or its rating's; <c>null</c> when the table cannot read it.</summary>
    public static int? CapAge(RatingCap cap)
    {
        ArgumentNullException.ThrowIfNull(cap);
        if (cap.Age is { } age)
        {
            return (int)Math.Clamp(age, int.MinValue, int.MaxValue);
        }

        return cap.System is { } system && cap.Rating is { } rating ? AgeOfRating(system, rating) : null;
    }

    /// <summary>
    /// The one cap that holds both <paramref name="a"/> and <paramref name="b"/> (a token's and its account's):
    /// the lower age, and <c>hide</c> for the unrated when either hides them. A cap the table cannot read hides
    /// everything rated (see <see cref="HiddenByCap"/>), so it is the stricter; between equal ages
    /// <paramref name="a"/> stays. <c>null</c> is no cap.
    /// </summary>
    public static RatingCap? StricterCap(RatingCap? a, RatingCap? b)
    {
        if (a is null)
        {
            return b;
        }

        if (b is null)
        {
            return a;
        }

        var hide = HidesUnrated(a) || HidesUnrated(b);
        var ageA = CapAge(a);
        var ageB = CapAge(b);
        var chosen = ageA is null || (ageB is not null && ageA <= ageB) ? a : b;
        return hide && !HidesUnrated(chosen)
            ? new RatingCap { Age = chosen.Age, System = chosen.System, Rating = chosen.Rating, Unrated = "hide", Extra = chosen.Extra }
            : chosen;
    }

    /// <summary>
    /// The age of what has <paramref name="ratings"/>, for <paramref name="cap"/>: its rating of the cap's
    /// system when it has one the table reads, otherwise the highest age of its ratings the table reads;
    /// <c>null</c> when it is unrated.
    /// </summary>
    public static int? AgeOf(IEnumerable<Rating> ratings, RatingCap? cap = null)
    {
        ArgumentNullException.ThrowIfNull(ratings);
        var list = ratings as IReadOnlyList<Rating> ?? [.. ratings];
        return (cap?.System is { } system ? Highest(list, system) : null) ?? Highest(list, null);
    }

    /// <summary>
    /// Whether a token of <paramref name="cap"/> must not see what has <paramref name="ratings"/> (SPEC.md § 5.6):
    /// above the cap's age, or unrated with <c>unrated</c> <c>hide</c>. A cap the table cannot read hides
    /// everything rated, so that it never loosens.
    /// </summary>
    public static bool HiddenByCap(IEnumerable<Rating> ratings, RatingCap? cap = null)
    {
        if (cap is null)
        {
            return false;
        }

        var age = AgeOf(ratings, cap);
        if (age is null)
        {
            return HidesUnrated(cap);
        }

        var limit = CapAge(cap);
        return limit is null || age > limit;
    }

    /// <summary>Why <paramref name="cap"/> is not a rating cap (SPEC.md § 5.6); <c>null</c> when it is one.</summary>
    public static string? CapProblem(RatingCap cap)
    {
        ArgumentNullException.ThrowIfNull(cap);
        if (cap.Extra.Count > 0)
        {
            return "a rating cap is {age} or {system, rating}, and unrated";
        }

        if (cap.Unrated is { } unrated && unrated != "show" && unrated != "hide")
        {
            return "unrated is show or hide";
        }

        const string AgeProblem = "a rating cap's age is 0 to 99, alone";
        if (cap.Age is { } age)
        {
            return cap.System is null && cap.Rating is null && age is >= 0 and <= 99 ? null : AgeProblem;
        }

        if (cap.System is { } system && cap.Rating is { } rating)
        {
            return AgeOfRating(system, rating) is not null ? null : "a rating cap's rating is one of its system's table";
        }

        return "a rating cap is an age, or a system and its rating";
    }

    private static bool HidesUnrated(RatingCap cap) => cap.Unrated == "hide";

    private static int? Highest(IReadOnlyList<Rating> ratings, string? only)
    {
        int? best = null;
        foreach (var r in ratings)
        {
            if (only is not null && r.System != only)
            {
                continue;
            }

            if (AgeOfRating(r.System, r.RatingValue) is { } age && (best is null || age > best))
            {
                best = age;
            }
        }

        return best;
    }
}
