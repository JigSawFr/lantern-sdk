// SPDX-License-Identifier: MIT

namespace Lantern;

/// <summary>
/// The limits of SPEC.md § 13, which a client bounds what it reads with and a server stays within.
/// </summary>
public static class Limits
{
    /// <summary>Chunks in a chunk index (SPEC.md § 22.1).</summary>
    public const int MaxChunks = 100000;

    /// <summary>A chunk index, in bytes (SPEC.md § 22.1).</summary>
    public const int MaxChunkIndex = 8 << 20;

    /// <summary>The most pages a client follows in one list: a server that never stops giving them is refused.</summary>
    public const int MaxPages = 10000;

    /// <summary>A JSON document, in bytes.</summary>
    public const int MaxJsonDocument = 32 << 20;

    /// <summary>A JSON document's nesting.</summary>
    public const int MaxDepth = 16;

    /// <summary>The most an encrypted backup may weigh for a client that holds it in memory (the default of a caller's own limit).</summary>
    public const long MaxEncryptedSave = 512L << 20;

    /// <summary>A string field, in UTF-8 bytes.</summary>
    public const int MaxString = 4096;

    /// <summary><c>name</c>, in UTF-8 bytes.</summary>
    public const int MaxName = 512;

    /// <summary><c>note</c>, in UTF-8 bytes.</summary>
    public const int MaxNote = 120;

    /// <summary><c>profile</c>, in UTF-8 bytes.</summary>
    public const int MaxProfile = 64;

    /// <summary>The items of a page.</summary>
    public const int MaxPageItems = 1000;

    /// <summary>The titles read at once (SPEC.md § 7.2).</summary>
    public const int MaxTitlesAtOnce = 100;

    /// <summary>The files of a manifest.</summary>
    public const int MaxManifestFiles = 4096;

    /// <summary>A manifest's path, in bytes.</summary>
    public const int MaxPath = 1024;

    /// <summary>A part of a path, in bytes.</summary>
    public const int MaxPathPart = 255;

    /// <summary>A homebrew's packages.</summary>
    public const int MaxPackages = 16;

    /// <summary>The tags of a title or a homebrew.</summary>
    public const int MaxTags = 32;

    /// <summary>A tag, in bytes.</summary>
    public const int MaxTag = 64;

    /// <summary>The files of a port's <c>requires_data</c>, alternatives included.</summary>
    public const int MaxRequiredData = 256;

    /// <summary>The accepted versions of a port's data file.</summary>
    public const int MaxAccept = 32;

    /// <summary>The tokens of an app's <c>requires</c> (SPEC.md § 6.1).</summary>
    public const int MaxRequires = 8;

    /// <summary>The versions an app includes (SPEC.md § 6.1).</summary>
    public const int MaxIncludes = 16;

    /// <summary>The words of a missing request's formats and of its satisfies (SPEC.md § 6.3).</summary>
    public const int MaxWords = 16;

    /// <summary>A cheat set's text, in bytes.</summary>
    public const int MaxCheatSet = 1 << 20;

    /// <summary>An upload's <c>chunk_size</c>, in bytes: the largest chunk SPEC.md § 13 allows anywhere.</summary>
    public const int MaxUploadChunk = 16 << 20;

    /// <summary>A discovery datagram, in bytes.</summary>
    public const int MaxDatagram = 1200;

    /// <summary>The largest integer an I-JSON document holds (SPEC.md § 2.3), 2^53 - 1.</summary>
    public const long MaxIJsonInteger = (1L << 53) - 1;

    /// <summary>The bounds of the string fields whose bound is not <see cref="MaxString"/>, by name.</summary>
    public static IReadOnlyDictionary<string, int> StringCaps { get; } = new Dictionary<string, int>
    {
        ["name"] = MaxName,
        ["note"] = MaxNote,
        ["profile"] = MaxProfile,
    };
}
