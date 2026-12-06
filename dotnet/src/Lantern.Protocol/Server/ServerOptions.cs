// SPDX-License-Identifier: MIT

using System.Security.Cryptography;

namespace Lantern.Server;

/// <summary>What is told of a failure in the server: the request, and what failed.</summary>
public delegate void ErrorHook(ServerRequest request, Exception error);

/// <summary>What a <see cref="LanternServer"/> is made with.</summary>
public sealed record ServerOptions
{
    /// <summary>The server's <c>uid</c>, a random UUID of version 4 or 7 that never changes (SPEC.md § 4.2).</summary>
    public required string Uid { get; init; }

    /// <summary>The server's name.</summary>
    public required string Name { get; init; }

    /// <summary>The path every route lives under (<c>/api/lantern</c> by default).</summary>
    public string Base { get; init; } = "/api/lantern";

    /// <summary>The application's name, as the handshake says it; empty is left out.</summary>
    public string SoftwareName { get; init; } = string.Empty;

    /// <summary>Its version; empty is left out.</summary>
    public string SoftwareVersion { get; init; } = string.Empty;

    /// <summary>A message for people (SPEC.md § 4.2), in <see cref="Language"/>; empty is none.</summary>
    public string Motd { get; init; } = string.Empty;

    /// <summary>The language of <see cref="Motd"/> (<c>en</c> by default).</summary>
    public string Language { get; init; } = "en";

    /// <summary>The most items on a page, 1 to 1000 (500 by default).</summary>
    public int PageLimit { get; init; } = 500;

    /// <summary>What a request without <c>page_size</c> gets (100 by default).</summary>
    public int DefaultPageSize { get; init; } = 100;

    /// <summary>
    /// The secret that seals cursors; random bytes by default, so a cursor given before a restart is then refused
    /// as one the server never gave. Keep one for cursors that survive restarts.
    /// </summary>
    public byte[]? Secret { get; init; }

    /// <summary>How long a cursor is good, seconds (one hour by default).</summary>
    public int CursorLifetime { get; init; } = 3600;

    /// <summary>Fixes the handshake's list of platforms; by default, those of the library's apps.</summary>
    public IReadOnlyList<string>? Platforms { get; init; }

    /// <summary>The origins whose pages may read the server (<c>https://app.example.org</c>), or <c>*</c>; none until named (SPEC.md § 2.5).</summary>
    public IReadOnlyList<string> CorsOrigins { get; init; } = [];

    /// <summary>Sends <c>Strict-Transport-Security</c> on every answer, over TLS or not (behind a proxy that ends it); an answer over TLS always carries it.</summary>
    public bool Hsts { get; init; }

    /// <summary>Its <c>max-age</c> in seconds (31536000 by default, six months at least).</summary>
    public int HstsMaxAge { get; init; } = 31536000;

    /// <summary>
    /// How the server knows who calls and pairs devices (SPEC.md § 5); <c>null</c>, the default, serves the library
    /// to everyone and takes no token.
    /// </summary>
    public ServerAuth? Auth { get; init; }

    /// <summary>
    /// Save backups (SPEC.md § 9, and § 9.4 for encrypted ones): where they are kept and the limits. They belong to
    /// accounts, so <see cref="Auth"/> is needed.
    /// </summary>
    public SaveOptions? Saves { get; init; }

    /// <summary>Where the requests for games (SPEC.md § 11) are kept. They belong to accounts, so <see cref="Auth"/> is needed.</summary>
    public IRequestStore? Requests { get; init; }

    /// <summary>Told of what fails in the server (a library's error), before it answers 500.</summary>
    public ErrorHook? OnError { get; init; }

    /// <summary>The clock, in Unix seconds, for the cursors; the system's by default.</summary>
    public Func<long>? Clock { get; init; }

    /// <summary>Draws the cursors' secret when none is given.</summary>
    public Action<Span<byte>> Entropy { get; init; } = RandomNumberGenerator.Fill;
}
