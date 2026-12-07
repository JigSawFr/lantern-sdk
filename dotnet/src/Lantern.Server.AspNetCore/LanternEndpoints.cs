// SPDX-License-Identifier: MIT

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;

namespace Lantern.Server;

/// <summary>Puts a <see cref="LanternServer"/> on the routes of an ASP.NET Core application.</summary>
public static class LanternEndpoints
{
    /// <summary>
    /// Maps the server's routes: the handshake at <c>/.well-known/lantern</c> and everything below its
    /// <see cref="LanternServer.Base"/>, and the pairing page when the server pairs, for every method. The server answers whatever it is asked, errors
    /// included, so a request that reaches a route is the server's to answer. The application keeps TLS (SPEC.md
    /// § 2): plain HTTP is for a loopback address only.
    /// </summary>
    public static IEndpointConventionBuilder MapLantern(this IEndpointRouteBuilder endpoints, LanternServer server)
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentNullException.ThrowIfNull(server);
        var group = endpoints.MapGroup(string.Empty);
        RequestDelegate handle = context => HandleAsync(server, context);
        group.Map(LanternServer.WellKnown, handle);
        group.Map(server.Base, handle);
        group.Map(server.Base + "/{**rest}", handle);
        if (server.PairPath is { } page)
        {
            group.Map(page, handle);
        }

        return group;
    }

    /// <summary>Answers one request with <paramref name="server"/>.</summary>
    public static async Task HandleAsync(LanternServer server, HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(server);
        ArgumentNullException.ThrowIfNull(context);
        var ct = context.RequestAborted;
        try
        {
            var request = await ReadAsync(server, context, ct).ConfigureAwait(false);
            var reply = await server.HandleAsync(request, ct).ConfigureAwait(false);
            try
            {
                await WriteAsync(context, reply, ct).ConfigureAwait(false);
            }
            finally
            {
                // A stream holds a slot from the moment the server answers: whatever fails before it is read gives it back
                if (reply.Body is LiveBody live)
                {
                    await live.DisposeAsync().ConfigureAwait(false);
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // The caller went away.
        }
    }

    /// <summary>
    /// What to reserve for a body before any of it arrived: what the client announces is not a promise, so a held
    /// connection that announces the limit and sends nothing costs one page, not the limit.
    /// </summary>
    internal static int InitialCapacity(long? announced, int limit) => (int)Math.Min(announced ?? 0, Math.Min(limit + 1L, 1 << 16));

    private static async Task<ServerRequest> ReadAsync(LanternServer server, HttpContext context, CancellationToken ct)
    {
        var http = context.Request;

        // The target as it came, percent-encoded: Kestrel decodes the path it hands the application.
        var target = context.Features.Get<IHttpRequestFeature>()?.RawTarget ?? http.Path.Value + http.QueryString.Value;
        var scheme = target.IndexOf("://", StringComparison.Ordinal);
        if (scheme > 0 && !target.StartsWith('/'))
        {
            var slash = target.IndexOf('/', scheme + 3);
            target = slash < 0 ? "/" : target[slash..]; // an absolute-form target with no path is the root
        }

        var cut = target.IndexOf('?', StringComparison.Ordinal);
        var headers = new Headers();
        foreach (var (name, values) in http.Headers)
        {
            foreach (var value in values)
            {
                if (value is not null)
                {
                    headers.Add(name, value);
                }
            }
        }

        // Read no more than the server will look at, and less before it knows who sends it
        var limit = server.BodyLimitBeforeAuth(headers);
        byte[] body = [];
        if (http.ContentLength is null or > 0)
        {
            using var memory = new MemoryStream(InitialCapacity(http.ContentLength, limit));
            var buffer = new byte[1 << 14];
            while (memory.Length <= limit)
            {
                var room = (int)Math.Min(buffer.Length, limit + 1 - memory.Length);
                var got = await http.Body.ReadAsync(buffer.AsMemory(0, room), ct).ConfigureAwait(false);
                if (got == 0)
                {
                    break;
                }

                memory.Write(buffer, 0, got);
            }

            body = memory.ToArray();
        }

        var remote = context.Connection.RemoteIpAddress;
        return new ServerRequest(http.Method, cut < 0 ? target : target[..cut])
        {
            Query = cut < 0 ? string.Empty : target[(cut + 1)..],
            Headers = headers,
            Body = body,
            Secure = http.IsHttps,
            Remote = remote is null ? null : (remote.IsIPv4MappedToIPv6 ? remote.MapToIPv4() : remote).ToString(),
        };
    }

    private static async Task WriteAsync(HttpContext context, ServerReply reply, CancellationToken ct)
    {
        var response = context.Response;
        response.StatusCode = reply.Status;
        foreach (var (name, value) in reply.Headers.Entries)
        {
            if (name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
            {
                response.ContentLength = long.Parse(value, System.Globalization.CultureInfo.InvariantCulture);
            }
            else
            {
                response.Headers.Append(name, value);
            }
        }

        switch (reply.Body)
        {
            case BytesBody bytes:
                await response.Body.WriteAsync(bytes.Bytes, ct).ConfigureAwait(false);
                break;
            case StreamBody stream:
                await using (stream.Stream.ConfigureAwait(false))
                {
                    await stream.Stream.CopyToAsync(response.Body, ct).ConfigureAwait(false);
                }

                break;
            case LiveBody live:
                await using (live.ConfigureAwait(false))
                {
                    // A stream ends with its connection: a client reads the end of it from the socket
                    response.Headers.Connection = "close";
                    await response.Body.FlushAsync(ct).ConfigureAwait(false);
                    await foreach (var chunk in live.ReadAsync(ct).ConfigureAwait(false))
                    {
                        await response.Body.WriteAsync(chunk, ct).ConfigureAwait(false);
                        await response.Body.FlushAsync(ct).ConfigureAwait(false);
                    }
                }

                break;
        }
    }
}
