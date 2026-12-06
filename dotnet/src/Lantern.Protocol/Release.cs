// SPDX-License-Identifier: MIT

namespace Lantern;

/// <summary>
/// The SDK's version and the draft of the specification this library follows. The SDK has one version for every
/// language (RELEASING.md); release-please writes it into <see cref="Version"/> and into
/// <c>Directory.Build.props</c>, which gives the package its version.
/// </summary>
public static class Release
{
    /// <summary>The SDK's version, the one of the package.</summary>
    public const string Version = "0.5.0"; // x-release-please-version

    /// <summary>The draft of the Lantern specification the library follows (<c>sdk.json</c> states the same).</summary>
    public const string SpecDraft = "0.11";

    /// <summary>The <c>User-Agent</c> a client sends by default.</summary>
    public const string UserAgent = "lantern-protocol/" + Version + " (dotnet)";
}
