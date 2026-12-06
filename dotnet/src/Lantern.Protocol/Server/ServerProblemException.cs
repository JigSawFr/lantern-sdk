// SPDX-License-Identifier: MIT

using System.Text.Json.Nodes;

namespace Lantern.Server;

/// <summary>
/// An error answer (SPEC.md § 12): its <see cref="Status"/>, its <see cref="Code"/>, what to tell people, and the
/// headers it needs. A library throws one to answer with it (<see cref="NotFound"/>, <see cref="Gone"/>…);
/// anything else it throws is a 500 <c>internal</c>, told to <see cref="ServerOptions.OnError"/>.
/// </summary>
public sealed class ServerProblemException : Exception
{
    private const string TypePrefix = "https://lantern.boreale.dev/errors/";

    private readonly List<(string Name, string Value)> _headers = [];

    /// <summary>An error answer.</summary>
    public ServerProblemException(int status, string code, string detail, string? title = null)
        : base(Text.Format($"{status} {code}") + (detail.Length == 0 ? string.Empty : ": " + detail))
    {
        Status = status;
        Code = code;
        Detail = detail;
        Title = title ?? TitleOf(status);
    }

    /// <summary>The language the server's error texts are in.</summary>
    public static string Language => "en";

    /// <summary>The HTTP status.</summary>
    public int Status { get; }

    /// <summary>The error code of SPEC.md § 12.</summary>
    public string Code { get; }

    /// <summary>What to tell people.</summary>
    public string Detail { get; }

    /// <summary>A short title; the status's by default.</summary>
    public string? Title { get; }

    /// <summary>The headers the answer carries (<c>Retry-After</c>, <c>Allow</c>…).</summary>
    public IReadOnlyList<(string Name, string Value)> Headers => _headers;

    /// <summary>404 <c>not_found</c>.</summary>
    public static ServerProblemException NotFound(string detail) => new(404, "not_found", detail);

    /// <summary>410 <c>gone</c>.</summary>
    public static ServerProblemException Gone(string detail) => new(410, "gone", detail);

    /// <summary>400 <c>bad_request</c>.</summary>
    public static ServerProblemException BadRequest(string detail) => new(400, "bad_request", detail);

    /// <summary>500 <c>internal</c>.</summary>
    public static ServerProblemException Internal() => new(500, "internal", "The server failed; try again later.");

    /// <summary>503 <c>unavailable</c>, with <c>Retry-After</c> when <paramref name="retryAfter"/> is above zero.</summary>
    public static ServerProblemException Unavailable(string detail, int retryAfter = 0)
    {
        var problem = new ServerProblemException(503, "unavailable", detail);
        if (retryAfter > 0)
        {
            problem._headers.Add(("Retry-After", Text.Format($"{retryAfter}")));
        }

        return problem;
    }

    /// <summary>401 <c>unauthorized</c>, with the <c>Bearer</c> challenge of RFC 6750.</summary>
    public static ServerProblemException Unauthorized(string detail, bool invalidToken = false)
    {
        var problem = new ServerProblemException(401, "unauthorized", detail);
        problem._headers.Add((
            "WWW-Authenticate",
            invalidToken ? "Bearer realm=\"lantern\", error=\"invalid_token\"" : "Bearer realm=\"lantern\""));
        return problem;
    }

    /// <summary>405, with <c>Allow</c>.</summary>
    public static ServerProblemException MethodNotAllowed(IEnumerable<string> allowed)
    {
        var problem = new ServerProblemException(405, "bad_request", "This route does not take that method.");
        problem._headers.Add(("Allow", string.Join(", ", allowed)));
        return problem;
    }

    /// <summary>429 <c>slow_down</c>, with <c>Retry-After</c>.</summary>
    public static ServerProblemException SlowDown(int wait, string detail)
    {
        var problem = new ServerProblemException(429, "slow_down", detail);
        problem._headers.Add(("Retry-After", Text.Format($"{Math.Max(wait, 1)}")));
        return problem;
    }

    /// <summary>A header the answer carries, besides those of the kind of error.</summary>
    public ServerProblemException WithHeader(string name, string value)
    {
        _headers.Add((name, value));
        return this;
    }

    /// <summary>The error document (SPEC.md § 12).</summary>
    public Problem Document => new()
    {
        Schema = Documents.Schema,
        Type = TypePrefix + Code.Replace('_', '-'),
        Title = Title,
        Status = Status,
        Detail = Detail.Length == 0 ? null : Detail,
        Code = Code,
        Language = Language,
    };

    /// <summary>The document as JSON.</summary>
    internal JsonObject ToJson() => Document.ToJson();

    private static string? TitleOf(int status) => status switch
    {
        400 => "Bad request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not found",
        405 => "Method not allowed",
        409 => "Conflict",
        410 => "Gone",
        413 => "Too large",
        416 => "Range not satisfiable",
        422 => "Unprocessable",
        429 => "Slow down",
        500 => "Internal error",
        503 => "Unavailable",
        _ => null,
    };
}
