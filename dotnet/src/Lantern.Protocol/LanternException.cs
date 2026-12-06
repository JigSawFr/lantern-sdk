// SPDX-License-Identifier: MIT

namespace Lantern;

/// <summary>
/// What went wrong, whatever the library was doing. Every error the library throws on purpose is one of its
/// subclasses: a document it refuses is a <see cref="DocumentException"/>, a server's error answer a
/// <see cref="ProblemException"/>.
/// </summary>
public abstract class LanternException : Exception
{
    /// <summary>Makes an error with its message.</summary>
    protected LanternException(string message, Exception? inner = null)
        : base(message, inner)
    {
    }
}

/// <summary>
/// A document of a newer <c>schema</c> than this library reads: by SPEC.md § 3.2 it is absent (the feature is
/// unavailable), not an error of the server.
/// </summary>
public sealed class NewerSchemaException : LanternException
{
    /// <summary>Makes the error for what was read and its <c>schema</c>.</summary>
    public NewerSchemaException(string what, long schema)
        : base(Text.Format($"{what}: schema {schema}, newer than this library reads: treated as absent"))
    {
        What = what;
        Schema = schema;
    }

    /// <summary>What was read.</summary>
    public string What { get; }

    /// <summary>Its <c>schema</c>.</summary>
    public long Schema { get; }
}
