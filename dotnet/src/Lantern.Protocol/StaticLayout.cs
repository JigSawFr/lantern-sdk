// SPDX-License-Identifier: MIT

namespace Lantern;

/// <summary>
/// The layout of a static library (SPEC.md § 21.1): the file of each read route, relative to the library's root, and
/// the rule for the paths its documents hold. Each method throws a <see cref="DocumentException"/> when a part is
/// empty, holds a <c>/</c> or a <c>\</c>, or is <c>.</c> or <c>..</c>; for a page below 1; for a file that is not named
/// by a lower-case SHA-256.
/// </summary>
public static class StaticLayout
{
    /// <summary>The handshake's file (SPEC.md § 21.1).</summary>
    public const string HandshakeFile = "lantern.json";

    private const int PathMax = 4096;

    /// <summary>
    /// The families a static library cannot offer (SPEC.md § 21.2, L-21.2-1): its handshake gives <c>0</c> to each.
    /// </summary>
    public static IReadOnlyList<string> NotStatic { get; } =
    [
        "changes", "sections", "saves", "encrypted_saves", "requests", "pairing", "signatures", "admin", "events",
        "peers", "sync",
    ];

    /// <summary>The handshake, <c>lantern.json</c>.</summary>
    public static string Handshake() => HandshakeFile;

    /// <summary>Page <paramref name="page"/> (from 1) of a platform's apps.</summary>
    public static string Apps(string platform, int page) =>
        Text.Format($"v1/apps/{Segment(platform, "platform")}/pages/{Page(page)}.json");

    /// <summary>Page <paramref name="page"/> (from 1) of a platform's titles.</summary>
    public static string Titles(string platform, int page) =>
        Text.Format($"v1/titles/{Segment(platform, "platform")}/pages/{Page(page)}.json");

    /// <summary>Page <paramref name="page"/> (from 1) of a platform's homebrew.</summary>
    public static string HomebrewPage(string platform, int page) =>
        Text.Format($"v1/homebrew/{Segment(platform, "platform")}/pages/{Page(page)}.json");

    /// <summary>One title.</summary>
    public static string Title(string platform, string titleId) =>
        "v1/titles/" + Segment(platform, "platform") + "/" + Segment(titleId, "title id") + ".json";

    /// <summary>One homebrew entry, with its manifests.</summary>
    public static string Homebrew(string platform, string id) =>
        "v1/homebrew/" + Segment(platform, "platform") + "/" + Segment(id, "homebrew id") + ".json";

    /// <summary>A title's cheat sets.</summary>
    public static string Cheats(string platform, string titleId) =>
        "v1/cheats/" + Segment(platform, "platform") + "/" + Segment(titleId, "title id") + ".json";

    /// <summary>A cheat set's text.</summary>
    public static string CheatText(string id) => "v1/cheats/" + Segment(id, "cheat set id") + ".txt";

    /// <summary>A file, named by its SHA-256 (lower-case hex).</summary>
    public static string Blob(string sha256) => "v1/blobs/sha256/" + Named(sha256, "a blob");

    /// <summary>A file's chunk index, named by the file's SHA-256 (lower-case hex).</summary>
    public static string Chunks(string sha256) => "v1/chunks/sha256/" + Named(sha256, "a chunk index") + ".json";

    /// <summary>
    /// Whether a document's <c>file</c> or image <c>url</c> is a path relative to the root (SPEC.md § 21.1,
    /// L-21.1-2): no scheme, no leading <c>/</c>, no <c>..</c> part, no <c>\</c>, no query.
    /// </summary>
    public static bool RelativeOk(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        if (path.Length == 0 || path[0] == '/' || path.Contains('\\', StringComparison.Ordinal)
            || path.Contains('?', StringComparison.Ordinal) || path.Contains('#', StringComparison.Ordinal)
            || path.AsSpan().IndexOfAnyInRange('\0', '\u001f') >= 0 || path.Contains('\u007f', StringComparison.Ordinal)
            || path.EnumerateRunes().Count() > PathMax)
        {
            return false;
        }

        if (AsciiAlpha(path[0]))
        {
            foreach (var c in path.AsSpan(1))
            {
                if (!SchemeChar(c))
                {
                    if (c == ':')
                    {
                        return false; // a scheme
                    }

                    break;
                }
            }
        }

        return !path.Split('/').Contains("..");
    }

    private static bool AsciiAlpha(char c) => c is >= 'A' and <= 'Z' or >= 'a' and <= 'z';

    private static bool SchemeChar(char c) => AsciiAlpha(c) || c is >= '0' and <= '9' or '+' or '.' or '-';

    private static string Segment(string value, string what)
    {
        ArgumentNullException.ThrowIfNull(value);
        return value.Length == 0 || value.Contains('/', StringComparison.Ordinal) || value.Contains('\\', StringComparison.Ordinal)
            || value is "." or ".."
            ? throw new DocumentException("path", "a " + what + " is needed")
            : value;
    }

    private static int Page(int page) => page < 1 ? throw new DocumentException("page", "pages count from 1") : page;

    private static string Named(string sha256, string what)
    {
        ArgumentNullException.ThrowIfNull(sha256);
        return Vocabulary.IsLowerSha256(sha256) ? sha256 : throw new DocumentException("path", what + " is named by its SHA-256");
    }
}
