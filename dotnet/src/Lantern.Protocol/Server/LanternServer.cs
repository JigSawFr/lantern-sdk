// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Lantern.Server;

/// <summary>Who calls, as the request says.</summary>
public enum CallerState
{
    /// <summary>No token.</summary>
    Anonymous,

    /// <summary>A token of an account that works.</summary>
    Active,

    /// <summary>A token of a frozen account.</summary>
    Frozen,
}

/// <summary>Who calls and what they may do.</summary>
public sealed record Caller(CallerState State, IReadOnlyList<string> Scopes)
{
    /// <summary>The account's name, when there is a token.</summary>
    public string? Name { get; init; }

    /// <summary>Whether the token is bound to a device key.</summary>
    public bool Bound { get; init; }

    /// <summary>The cap on what is rated.</summary>
    public RatingCap? RatingCap { get; init; }

    /// <summary>The device's name, when there is a token.</summary>
    public string? Device { get; init; }

    /// <summary>The device's id, when there is a token.</summary>
    public string? DeviceId { get; init; }

    /// <summary>The word the handshake says for <see cref="State"/>.</summary>
    public string Word => State switch
    {
        CallerState.Anonymous => "anonymous",
        CallerState.Active => "active",
        _ => "frozen",
    };
}

/// <summary>
/// A library served over Lantern (SPEC.md): a <see cref="LanternServer"/> answers a <see cref="ServerRequest"/> with
/// a <see cref="ServerReply"/>, over a <see cref="LanternLibrary"/> the application implements.
/// </summary>
/// <remarks>
/// The server listens to nothing itself: whatever listens (the ASP.NET Core adapter, <c>Lantern.Server.AspNetCore</c>,
/// or a few lines over any HTTP server) hands it requests. This version serves the family <c>library</c> (the
/// handshake, the apps, what a device is missing, the files with ranges and their digest). Without
/// <see cref="ServerOptions.Auth"/> it serves them to everyone, the scope <c>library</c> for each, and refuses a
/// request that carries a token with 401, as § 4.2 says of a token the server does not know. With it, it knows
/// accounts and tokens, pairs devices (SPEC.md § 5.2), takes the invitations of an administration (§ 5.5) and checks
/// the signed requests of the tokens bound to a device key (§ 5.4). TLS is the application's (SPEC.md § 2): the
/// server does not check that a plain request comes from a loopback address, whatever listens does.
/// </remarks>
public sealed partial class LanternServer
{
    /// <summary>A request body above this many bytes is a 413 here, well within SPEC.md § 13's 32 MiB.</summary>
    public const int BodyLimit = 3 << 20;

    /// <summary>The path of the handshake at the root of an origin (SPEC.md § 4.2).</summary>
    public const string WellKnown = "/.well-known/lantern";

    private const int DocumentLimit = 1 << 20;
    private const int HstsMin = 15552000;

    private static readonly Regex UidForm = UidPattern();

    private readonly LanternLibrary _library;
    private readonly string _name;
    private readonly (string Name, string? Version)? _software;
    private readonly (string Text, string Language)? _motd;
    private readonly int _limit;
    private readonly int _size;
    private readonly string[]? _fixed;
    private readonly Cursors _cursors;
    private readonly HashSet<string> _origins;
    private readonly bool _hsts;
    private readonly int _hstsAge;
    private readonly ErrorHook? _onError;
    private readonly Func<long> _clock;
    private readonly Sealer _forms;
    private readonly Gate? _gate;

    /// <summary>A server over <paramref name="library"/>.</summary>
    /// <exception cref="DocumentException">An option is not what SPEC.md allows: a <c>uid</c> that is not a random UUID, a <c>base</c> that is not a path, a page limit beyond 1000, a platform or an origin that is not one.</exception>
    public LanternServer(LanternLibrary library, ServerOptions options)
    {
        ArgumentNullException.ThrowIfNull(library);
        ArgumentNullException.ThrowIfNull(options);
        if (!UidForm.IsMatch(options.Uid))
        {
            throw new DocumentException(
                "uid", "a random UUID of version 4 or 7 in lower case (SPEC.md § 4.2), never one from a hardware address");
        }

        if (options.Name.Length == 0)
        {
            throw new DocumentException("name", "a server needs a name");
        }

        if (!options.Base.StartsWith('/') || options.Base.EndsWith('/'))
        {
            throw new DocumentException("base", "a path such as /api/lantern");
        }

        if (options.PageLimit < 1 || options.PageLimit > Limits.MaxPageItems)
        {
            throw new DocumentException("page_limit", Text.Format($"1 to {Limits.MaxPageItems} (SPEC.md § 13)"));
        }

        if (options.DefaultPageSize < 1)
        {
            throw new DocumentException("default_page_size", "a positive integer");
        }

        if (options.HstsMaxAge < HstsMin)
        {
            throw new DocumentException("hsts_max_age", "15552000 seconds (six months) or more (SPEC.md § 2, L-2-11)");
        }

        if (options.Auth is { } auth && ValidAuth(auth) is { } bad)
        {
            throw new DocumentException(bad.Name, bad.Detail);
        }

        if (options.Secret is { Length: 0 })
        {
            throw new DocumentException("secret", "no secret for the cursors");
        }

        if (options.CursorLifetime < 1)
        {
            throw new DocumentException("cursor_lifetime", "a lifetime above zero");
        }

        if (options.Platforms is { } platforms)
        {
            foreach (var p in platforms.Where(p => !Vocabulary.IsPlatform(p)))
            {
                throw new DocumentException("platforms", Text.Format($"\"{p}\" is not a platform's name"));
            }

            _fixed = [.. platforms.Distinct().Order(StringComparer.Ordinal)];
        }

        _origins = [];
        foreach (var origin in options.CorsOrigins)
        {
            if (origin != "*" && !OriginForm.IsMatch(origin))
            {
                throw new DocumentException("cors_origins", Text.Format($"\"{origin}\" is not an origin (https://app.example.org) or *"));
            }

            _origins.Add(origin);
        }

        var secret = options.Secret;
        if (secret is null)
        {
            secret = new byte[32];
            options.Entropy(secret);
        }

        _library = library;
        Uid = options.Uid;
        _name = Text.Clip(options.Name, Limits.MaxName);
        Base = options.Base;
        _software = options.SoftwareName.Length == 0
            ? null
            : (options.SoftwareName, options.SoftwareVersion.Length == 0 ? null : options.SoftwareVersion);
        _motd = options.Motd.Length == 0 ? null : (options.Motd, options.Language);
        _limit = options.PageLimit;
        _size = options.DefaultPageSize;
        _clock = options.Clock ?? (() => DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        _cursors = new Cursors(new Sealer(secret), options.CursorLifetime, _clock);
        _hsts = options.Hsts;
        _hstsAge = options.HstsMaxAge;
        _onError = options.OnError;
        _forms = new Sealer(secret);
        _gate = options.Auth is null ? null : new Gate(options.Auth);
    }

    /// <summary>The server's <c>uid</c>.</summary>
    public string Uid { get; }

    /// <summary>The server's name, as the handshake says it.</summary>
    public string Name => _name;

    /// <summary>The path every route lives under.</summary>
    public string Base { get; }

    /// <summary>The path of the pairing page (<see cref="ServerAuth.PairPath"/>), or <c>null</c> when the server does not pair: whatever listens hands it requests to this path too.</summary>
    public string? PairPath => _gate?.Auth.PairPath;

    /// <summary>The most a request body may be: a longer one is a 413.</summary>
    public static int RequestBodyLimit => BodyLimit;

    /// <summary>Whether <paramref name="path"/> is one of the server's: the handshake, or below its base.</summary>
    public bool Owns(string path) => path == WellKnown || CorsRoute(path) || (_gate is not null && _gate.Auth.PairPath == path);

    /// <summary>The answer to <paramref name="request"/>. It never throws but for a cancellation: a failure of the server answers 500 <c>internal</c> (SPEC.md § 12).</summary>
    public async Task<ServerReply> HandleAsync(ServerRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ServerReply reply;
        try
        {
            reply = await DispatchAsync(request, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception error)
        {
            reply = ProblemReply(request, Failed(request, error));
        }

        Decorate(request, reply);
        return reply;
    }

    private ServerProblemException Failed(ServerRequest request, Exception error)
    {
        try
        {
            _onError?.Invoke(request, error);
        }
#pragma warning disable CA1031 // A hook that fails changes nothing for the caller
        catch (Exception)
#pragma warning restore CA1031
        {
        }

        return ServerProblemException.Internal();
    }

    private long Now() => _clock();

    private async Task<ServerReply> DispatchAsync(ServerRequest request, CancellationToken ct)
    {
        if (request.Method == "OPTIONS" && CorsRoute(request.Path))
        {
            return Preflight(request);
        }

        try
        {
            return await RouteAsync(request, ct).ConfigureAwait(false);
        }
        catch (ServerProblemException problem)
        {
            return ProblemReply(request, problem);
        }
    }

    private async Task<ServerReply> RouteAsync(ServerRequest request, CancellationToken ct)
    {
        var path = request.Path;
        var notFound = ServerProblemException.NotFound("No such route on this server.");
        if (_gate is { } page && path == page.Auth.PairPath)
        {
            return await PairPageAsync(request, ct).ConfigureAwait(false);
        }

        var v1 = Base + "/v1";
        if (path == WellKnown || path == v1 || path == v1 + "/")
        {
            var caller = await CallerOfAsync(request, ct).ConfigureAwait(false);
            if (request.Method is not ("GET" or "HEAD"))
            {
                throw ServerProblemException.MethodNotAllowed(["GET", "HEAD"]);
            }

            Query(request);
            return await HandshakeAsync(request, caller, ct).ConfigureAwait(false);
        }

        if (!path.StartsWith(v1 + "/", StringComparison.Ordinal))
        {
            throw notFound;
        }

        var segments = new List<string>();
        foreach (var part in path[(v1.Length + 1)..].Split('/'))
        {
            segments.Add(PercentDecode(part) ?? throw notFound);
        }

        if (_gate is not null)
        {
            // Pairing is for whoever reaches the server (SPEC.md § 4.2): it takes no token.
            if (segments is ["pairing"])
            {
                return request.Method == "POST"
                    ? await PairStartAsync(request, ct).ConfigureAwait(false)
                    : throw ServerProblemException.MethodNotAllowed(["POST"]);
            }

            if (segments is ["pairing", { Length: > 0 }])
            {
                return request.Method == "GET"
                    ? await PairPollAsync(request, segments[1], ct).ConfigureAwait(false)
                    : throw ServerProblemException.MethodNotAllowed(["GET"]);
            }
        }

        var routes = new List<Route>();
        if (segments is ["apps"])
        {
            routes.Add(new Route("library", ["GET", "HEAD"], (r, c, _, t) => AppsAsync(r, c, t)));
        }

        if (segments is ["apps", "missing"])
        {
            routes.Add(new Route("library", ["POST"], (r, c, _, t) => MissingAsync(r, c, t)));
        }

        if (segments is ["files", { Length: > 0 }])
        {
            routes.Add(new Route("library", ["GET", "HEAD"], (r, c, s, t) => FileAsync(r, c, s[1], t)));
        }

        if (routes.Count == 0)
        {
            throw notFound;
        }

        var who = await CallerOfAsync(request, ct).ConfigureAwait(false);
        var route = routes.Find(r => r.Methods.Contains(request.Method))
            ?? throw ServerProblemException.MethodNotAllowed(routes.SelectMany(r => r.Methods));
        Allow(who, route.Family);
        return await route.Handler(request, who, segments, ct).ConfigureAwait(false);
    }

    private sealed record Route(string Family, string[] Methods, Func<ServerRequest, Caller, IReadOnlyList<string>, CancellationToken, Task<ServerReply>> Handler);

    private static void Allow(Caller caller, string family)
    {
        if (caller.State == CallerState.Anonymous && caller.Scopes.Count == 0)
        {
            throw ServerProblemException.Unauthorized("This server asks for a token: pair this device first.");
        }

        if (caller.State == CallerState.Frozen)
        {
            throw new ServerProblemException(403, "account_frozen", "This account may do nothing for now.");
        }

        if (!caller.Scopes.Contains(family))
        {
            throw new ServerProblemException(403, "forbidden", Text.Format($"This account lacks the scope {family}."));
        }
    }

    private static bool Allows(Caller caller, string family)
    {
        try
        {
            Allow(caller, family);
            return true;
        }
        catch (ServerProblemException)
        {
            return false;
        }
    }

    /// <summary>The platforms the server has something for (SPEC.md § 4.2): those of its apps, but <c>web</c> (Annex A.7).</summary>
    private string[] PlatformsOf(IEnumerable<App> apps) =>
        _fixed ?? [.. apps.Select(a => a.Platform).Where(p => p != "web").Distinct().Order(StringComparer.Ordinal)];

    /// <summary>An app with its <c>file</c> completed with the base when it holds an id alone.</summary>
    private App Complete(App app) =>
        app.File.Contains('/', StringComparison.Ordinal) ? app : AppCopy.With(app, file: LanternLibrary.FilePath(Base, app.File));

    private async Task<List<App>> AllAppsAsync(CancellationToken ct) =>
        [.. (await _library.AppsAsync(ct).ConfigureAwait(false)).Where(a => a.Platform != "web").Select(Complete)]; // nothing is of `web` (Annex A.7)

    /// <summary>The handshake (SPEC.md § 4.2): the same at <c>/.well-known/lantern</c> and at <c>&lt;base&gt;/v1/</c>, for every caller.</summary>
    private async Task<ServerReply> HandshakeAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        var apps = await AllAppsAsync(ct).ConfigureAwait(false);
        var features = Vocabulary.Families.ToDictionary(f => f, _ => 0L, StringComparer.Ordinal);

        // A family is offered to the callers that hold its scope (SPEC.md § 4.2).
        if (Allows(caller, "library"))
        {
            features["library"] = Documents.Schema;
        }

        // Whoever reaches the server may pair, with a key (SPEC.md § 4.2).
        if (_gate is not null)
        {
            features["pairing"] = Documents.Schema;
            features["signatures"] = Documents.Schema;
        }

        var hello = new Handshake
        {
            Schema = Documents.Schema,
            Uid = Uid,
            Name = _name,
            Software = _software is { } s ? new Software { Name = s.Name, Version = s.Version } : null,
            Base = Base,
            Versions = [1],
            Platforms = PlatformsOf(apps),
            Motd = _motd?.Text,
            Account = new Account
            {
                Name = caller.Name,
                State = caller.Word,
                Scopes = caller.Scopes,
                Bound = caller.Name is null ? null : caller.Bound,
                RatingCap = caller.RatingCap,
            },
            Auth = _gate is null ? null : new HandshakeAuth { BearerOnly = _gate.Auth.BearerOnly, Skew = _gate.Auth.Skew },
            Features = features,
            Limits = new HandshakeLimits { PageSize = _limit },
            Language = _motd?.Language,
        };
        var reply = JsonReply(request, 200, hello.ToJson());
        if (_motd is { } motd)
        {
            reply.Headers.Set("Content-Language", motd.Language);
        }

        return reply;
    }

    private ServerReply AppsPage(ServerRequest request, Dictionary<string, string> q, IReadOnlyList<App> apps, string scope, SortOrder sort)
    {
        var size = Listings.PageSize(q.GetValueOrDefault("page_size"), _size, _limit);
        var page = _cursors.Paginate(apps, sort.Key, size, q.GetValueOrDefault("cursor"), scope);
        return JsonReply(request, 200, new AppsPage
        {
            Schema = Documents.Schema,
            Total = page.Total,
            Items = page.Items,
            Next = page.Next,
        }.ToJson());
    }

    private async Task<List<App>> VisibleAppsAsync(Caller caller, CancellationToken ct)
    {
        var apps = await AllAppsAsync(ct).ConfigureAwait(false);
        var cap = caller.RatingCap;

        // This library describes no titles, so nothing it serves is rated.
        return cap is null ? apps : [.. apps.Where(_ => !Ratings.HiddenByCap([], cap))];
    }
}
