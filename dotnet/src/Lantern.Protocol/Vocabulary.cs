// SPDX-License-Identifier: MIT

using System.Text.RegularExpressions;

namespace Lantern;

/// <summary>
/// The open vocabularies SPEC.md lists in its text rather than in its schemas (the ones the schemas
/// enumerate are generated, in the same class). A reader takes a value it does not know as the
/// specification says (an unknown kind is an app, an unknown <c>assets</c> is <c>user_owned</c>, an unknown
/// architecture is never its own); a later version may add values.
/// </summary>
public static partial class Vocabulary
{
    /// <summary>A homebrew's kinds (SPEC.md § 8.1).</summary>
    public static IReadOnlyList<string> Kinds { get; } =
        ["app", "game", "port", "emulator", "tool", "overlay", "sysmodule", "theme"];

    /// <summary>Where a port's assets come from (SPEC.md § 8.6).</summary>
    public static IReadOnlyList<string> Assets { get; } =
        ["included", "demo_included", "free_external", "user_owned"];

    /// <summary>The architectures a package may name (SPEC.md § 8.2).</summary>
    public static IReadOnlyList<string> ArchNames { get; } = ["aarch64", "armhf", "x86", "x86_64", "riscv64"];

    /// <summary>The families of the handshake's <c>features</c> (SPEC.md § 4.2).</summary>
    public static IReadOnlyList<string> Families { get; } =
    [
        "library", "titles", "changes", "sections", "homebrew", "saves", "cheats", "requests",
        "pairing", "signatures", "admin", "events", "peers", "sync", "encrypted_saves", "deltas",
    ];

    /// <summary>The pairing alphabet (SPEC.md § 5.2), also a save key's (§ 9.4): 5 bits a symbol, no 0, O, 1 or I.</summary>
    public const string CodeAlphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

    /// <summary>The form of an architecture's name, this version's or a later one's (SPEC.md § 8.2).</summary>
    [GeneratedRegex(@"^[a-z0-9_]{1,32}\z", RegexOptions.CultureInvariant)]
    public static partial Regex ArchPattern();

    /// <summary>A platform's name (SPEC.md § 4.3).</summary>
    [GeneratedRegex(@"^[a-z0-9][a-z0-9-]{0,31}\z", RegexOptions.CultureInvariant)]
    public static partial Regex PlatformPattern();

    /// <summary>A title or an app id, the core's form (SPEC.md § 6.1).</summary>
    [GeneratedRegex(@"^[A-Za-z0-9._-]{1,128}\z", RegexOptions.CultureInvariant)]
    public static partial Regex CoreIdPattern();

    /// <summary>A lower-case word: a filter's kind or genre, an app's type (SPEC.md § 6.1, § 8.5).</summary>
    [GeneratedRegex(@"^[a-z][a-z0-9_]{0,31}\z", RegexOptions.CultureInvariant)]
    public static partial Regex WordPattern();

    /// <summary>A cheat set's build id, the core's form (SPEC.md § 10).</summary>
    [GeneratedRegex(@"^[A-Za-z0-9._-]{1,64}\z", RegexOptions.CultureInvariant)]
    public static partial Regex BuildIdPattern();

    /// <summary>A SHA-256, lower-case hex.</summary>
    [GeneratedRegex(@"^[0-9a-f]{64}\z", RegexOptions.CultureInvariant)]
    public static partial Regex Sha256Pattern();

    /// <summary>A package format (SPEC.md § 6.1): the words of <c>formats</c>, and of the listing's <c>format</c> filter.</summary>
    [GeneratedRegex(@"^[a-z0-9]{1,16}\z", RegexOptions.CultureInvariant)]
    public static partial Regex FormatWordPattern();

    /// <summary>A token of an app's <c>requires</c> (SPEC.md § 6.1), and of a request's <c>satisfies</c>.</summary>
    [GeneratedRegex(@"^[a-z0-9][a-z0-9-]{0,31}\z", RegexOptions.CultureInvariant)]
    public static partial Regex RequiresTokenPattern();

    [GeneratedRegex(@"^[a-z][a-z0-9_-]*(?:\.[a-z0-9][a-z0-9_-]*)+\z", RegexOptions.CultureInvariant)]
    private static partial Regex HomebrewIdPattern();

    /// <summary>
    /// Whether <paramref name="id"/> is a homebrew's id (SPEC.md § 8.1): 1 to 128 bytes, a lower-case letter
    /// first, dot-separated parts (at least two).
    /// </summary>
    public static bool IsHomebrewId(string id) =>
        id.Length is > 0 and <= 128 && HomebrewIdPattern().IsMatch(id);

    /// <summary>Whether <paramref name="name"/> is a platform's name (SPEC.md § 4.3).</summary>
    public static bool IsPlatform(string name) => PlatformPattern().IsMatch(name);

    /// <summary>Whether <paramref name="text"/> is a SHA-256 in lower-case hex.</summary>
    public static bool IsLowerSha256(string text) => Sha256Pattern().IsMatch(text);
}
