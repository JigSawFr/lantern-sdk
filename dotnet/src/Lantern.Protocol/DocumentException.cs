// SPDX-License-Identifier: MIT

namespace Lantern;

/// <summary>
/// A document that breaks the specification: malformed JSON, a missing field, a field of the wrong
/// type, or one beyond the limits of SPEC.md § 13.
/// </summary>
public sealed class DocumentException : LanternException
{
    /// <summary>Makes the error for a document (or a field of it, as a path) and what is wrong with it.</summary>
    public DocumentException(string where, string reason, Exception? inner = null)
        : base(where.Length == 0 ? reason : where + ": " + reason, inner)
    {
        Where = where;
        Reason = reason;
    }

    /// <summary>Which document or field, as a path (<c>homebrew.package.manifest[2].path</c>).</summary>
    public string Where { get; }

    /// <summary>What is wrong with it.</summary>
    public string Reason { get; }
}
