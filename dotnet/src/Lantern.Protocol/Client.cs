// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Lantern;

/// <summary>A route or schema a server said is going away (SPEC.md § 3.4).</summary>
/// <param name="What">What was called.</param>
/// <param name="Since"><c>Deprecation</c>.</param>
/// <param name="Sunset"><c>Sunset</c>, when the server said.</param>
/// <param name="Link">The <c>Link</c> of <c>rel="deprecation"</c>, when there is one.</param>
public sealed record Deprecation(string What, string Since, string? Sunset, string? Link);

/// <summary>What a client is made with; every option has a default.</summary>
public sealed record ClientOptions
{
    /// <summary>The caller's platform (<c>Lantern-Platform</c>).</summary>
    public string? Platform { get; init; }

    /// <summary><c>Accept-Language</c>.</summary>
    public string? AcceptLanguage { get; init; }

    /// <summary>The wait for an answer's headers, then between two reads of its body.</summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary><c>User-Agent</c>.</summary>
    public string UserAgent { get; init; } = Release.UserAgent;

    /// <summary>The time, in Unix seconds; the system clock by default.</summary>
    public Func<double> Clock { get; init; } = () => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0;

    /// <summary>Fills a buffer with random bytes; the platform's by default.</summary>
    public Action<Span<byte>> Entropy { get; init; } = RandomNumberGenerator.Fill;

    /// <summary>The server's base path when it is known (otherwise the handshake gives it).</summary>
    public string? Base { get; init; }
}

/// <summary>
/// A client of one server (SPEC.md § 4 to § 5): its handshake, its token and device key, the requests it signs.
/// It does no input or output of its own: bytes go through the <see cref="ITransport"/> it is given, random bytes
/// and the time come from <see cref="ClientOptions"/>. Plain HTTP is refused unless the address is a loopback one,
/// and credentials and signatures go to the server's own origin alone.
/// </summary>
public sealed partial class LanternClient
{
    private const int ErrorBody = 1 << 16;

    private readonly ClientOptions _options;
    private readonly string _root;
    private readonly Origin _server;
    private readonly Lock _gate = new();
    private readonly List<Deprecation> _deprecations = [];
    private string? _base;
    private Handshake? _hello;
    private string? _token;
    private SigningKey? _key;
    private double _clockOffset;
    private string? _lastSpki;

    /// <summary>A client of the server at <paramref name="url"/> (its origin).</summary>
    /// <exception cref="InsecureTransportException">Plain HTTP to an address that is not a loopback one (SPEC.md § 2).</exception>
    /// <exception cref="DocumentException"><paramref name="url"/> is not an http(s) address, or <c>options.Base</c> is not a path.</exception>
    public LanternClient(string url, ITransport transport, ClientOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(url);
        ArgumentNullException.ThrowIfNull(transport);
        if (!Origins.PlainHttpAllowed(url))
        {
            throw new InsecureTransportException(Insecure(url));
        }

        Transport = transport;
        _options = options ?? new ClientOptions();
        _server = Origins.OriginOf(url);
        var standard = _server.Scheme == "https" ? 443 : 80;
        _root = _server.Port == standard
            ? _server.Scheme + "://" + _server.Host
            : Text.Format($"{_server.Scheme}://{_server.Host}:{_server.Port}");
        _base = _options.Base is { } configured ? CheckBase(configured) : null;
    }

    /// <summary>The transport.</summary>
    public ITransport Transport { get; }

    /// <summary>The server's origin, without a trailing slash.</summary>
    public string Root => _root;

    /// <summary>The handshake, once read.</summary>
    public Handshake? Hello
    {
        get
        {
            lock (_gate)
            {
                return _hello;
            }
        }
    }

    /// <summary>The deprecations the server announced.</summary>
    public IReadOnlyList<Deprecation> Deprecations
    {
        get
        {
            lock (_gate)
            {
                return [.. _deprecations];
            }
        }
    }

    /// <summary>The fingerprint of the TLS key the last answer came over (hex).</summary>
    public string? LastSpki
    {
        get
        {
            lock (_gate)
            {
                return _lastSpki;
            }
        }
    }

    /// <summary>The time to sign with, in Unix seconds: the clock's, corrected by its offset to the server's <c>Date</c>.</summary>
    public double Now
    {
        get
        {
            lock (_gate)
            {
                return _options.Clock() + _clockOffset;
            }
        }
    }

    private int Skew => (int?)Hello?.Auth?.Skew ?? Signatures.DefaultSkew;

    /// <summary>
    /// Takes a token and, if it is bound, the device key that signs with it (SPEC.md § 5.4). <c>null</c> forgets both.
    /// </summary>
    /// <exception cref="DocumentException"><paramref name="token"/> is not opaque text.</exception>
    public void SetToken(string? token, SigningKey? key = null)
    {
        if (token is not null && !Origins.TokenOk(token))
        {
            throw new DocumentException("token", "a token is opaque text without spaces");
        }

        lock (_gate)
        {
            _token = token;
            _key = token is null ? null : key;
        }
    }

    private static string Insecure(string url) =>
        Text.Clip(url, 100) + ": plain HTTP is allowed only to a loopback address (SPEC.md § 2)";

    internal static string CheckBase(string value)
    {
        if (!value.StartsWith('/') || value.StartsWith("//", StringComparison.Ordinal) || value.Contains('?', StringComparison.Ordinal)
            || value.Contains('#', StringComparison.Ordinal))
        {
            throw new DocumentException("base", Text.Format($"base \"{Text.Clip(value, 80)}\" is not a path on the server's origin"));
        }

        return value.TrimEnd('/');
    }

    internal string V1(string path)
    {
        var b = _base ?? throw new DocumentException("base", "no base yet: read the handshake first");
        return _root + b + "/v1" + path;
    }

    /// <summary>An address a document gave, made absolute: it must be on the server's origin.</summary>
    internal string OnOriginUrl(string address, string what)
    {
        var joined = Join(address, what);
        return Origins.OnOrigin(joined, _server)
            ? joined
            : throw new UnexpectedResponseException(Text.Format($"{what}: \"{Text.Clip(address, 100)}\" is not on the server's origin"));
    }

    internal string Join(string address, string what)
    {
        // A space or a control character (CR, LF, NUL, DEL) would end the request line it goes into: refused as it
        // is, not left to Uri to escape.
        if (address.Any(c => c <= ' ' || c == '\u007f'))
        {
            throw new UnexpectedResponseException(Text.Format($"{what}: \"{Text.Clip(address, 100)}\" is not an address"));
        }

        if (!Uri.TryCreate(new Uri(_root + "/"), address, out var joined))
        {
            throw new UnexpectedResponseException(Text.Format($"{what}: \"{Text.Clip(address, 100)}\" is not an address"));
        }

        return joined.AbsoluteUri;
    }

    /// <summary>One call to the server.</summary>
    internal sealed class Call(string what, string path)
    {
        internal string What { get; } = what;

        internal string Path { get; } = path;

        internal string Method { get; set; } = "GET";

        internal string? Url { get; set; }

        internal List<(string Name, string Value)> Query { get; set; } = [];

        internal bool WellKnown { get; set; }

        internal byte[]? Body { get; set; }

        internal bool JsonBody { get; set; }

        internal bool Anonymous { get; set; }

        internal SigningKey? Signer { get; set; }

        internal List<(string Name, string Value)> Headers { get; } = [];

        internal int[] Statuses { get; set; } = [200];

        /// <summary>The statuses that carry no document: what is read of them is their headers.</summary>
        internal int[] EmptyStatuses { get; set; } = [];

        /// <summary>The wait for the answer, when it is not the client's.</summary>
        internal TimeSpan? Timeout { get; set; }
    }

    /// <summary>An answer the client accepted.</summary>
    internal sealed record Reply(int Status, byte[] Body, Headers Headers);

    private string NewNonce()
    {
        Span<byte> random = stackalloc byte[16];
        _options.Entropy(random);
        return Signatures.NewNonce(random);
    }

    internal TransportRequest Prepare(Call call, string url)
    {
        if (!Origins.PlainHttpAllowed(url))
        {
            throw new InsecureTransportException(Insecure(url));
        }

        var headers = new Headers()
            .Set("User-Agent", _options.UserAgent)
            .Set("Accept", Origins.JsonType)
            .Set("Accept-Encoding", "identity")
            .Set("Accept-Schema", string.Join(", ", Vocabulary.Families.Select(f => Text.Format($"{f}={Documents.Schema}"))));
        if (_options.AcceptLanguage is { } language)
        {
            headers.Set("Accept-Language", language);
        }

        if (_options.Platform is { } platform)
        {
            headers.Set(Origins.PlatformHeader, platform);
        }

        var body = call.Body ?? [];
        if (call.JsonBody)
        {
            headers.Set("Content-Type", Origins.JsonType);
        }

        foreach (var (name, value) in call.Headers)
        {
            headers.Set(name, value);
        }

        // Credentials and the signature go to the server's origin alone.
        if (Origins.OnOrigin(url, _server))
        {
            string? token;
            SigningKey? key;
            lock (_gate)
            {
                token = call.Anonymous ? null : _token;
                key = call.Signer ?? (call.Anonymous ? null : _key);
            }

            if (token is not null)
            {
                headers.Set("Authorization", "Bearer " + token);
            }

            if (key is not null)
            {
                var now = Now;
                var signed = key.SignRequest(call.Method, url, headers["Authorization"], body, now < 0 ? 0 : (long)now, NewNonce());
                if (signed.ContentDigest is { } digest)
                {
                    headers.Set("Content-Digest", digest);
                }

                headers.Set("Signature-Input", signed.SignatureInput).Set("Signature", signed.Signature);
            }
        }

        return new TransportRequest(call.Method, url, headers, body);
    }

    private double? ServerOffset(Headers headers)
    {
        var date = headers["Date"];
        var when = date is null ? null : ParseHttpDate(date);
        return when - _options.Clock();
    }

    private bool AdjustClock(Headers headers)
    {
        var offset = ServerOffset(headers);
        lock (_gate)
        {
            if (offset is { } o && Math.Abs(o - _clockOffset) >= 1)
            {
                _clockOffset = o;
                return true;
            }
        }

        return false;
    }

    private void Note(string what, Headers headers)
    {
        var since = headers["Deprecation"];
        if (since is null)
        {
            return;
        }

        string? link = null;
        foreach (var part in (headers["Link"] ?? string.Empty).Split(','))
        {
            if (part.Contains("rel=\"deprecation\"", StringComparison.Ordinal))
            {
                var target = part.Split(';')[0].Trim().TrimStart('<').TrimEnd('>');
                link = target.Length == 0 ? null : target;
                break;
            }
        }

        var sunset = headers["Sunset"];
        var found = new Deprecation(what, Text.Printable(since, 64), sunset is null ? null : Text.Printable(sunset, 64), link);
        lock (_gate)
        {
            if (!_deprecations.Contains(found))
            {
                _deprecations.Add(found);
            }
        }
    }

    internal static LanternException Error(string what, int status, Headers headers, byte[] body)
    {
        if (status is >= 300 and < 400)
        {
            return new UnexpectedResponseException(Text.Format($"{what}: a redirect ({status}), which Lantern never sends"), status);
        }

        return status >= 400
            ? ProblemException.From(status, body, headers["Retry-After"])
            : new UnexpectedResponseException(Text.Format($"{what}: status {status}"), status);
    }

    internal async Task<string> CallUrlAsync(Call call, CancellationToken cancellationToken)
    {
        if (call.WellKnown)
        {
            return _root + "/.well-known/lantern";
        }

        if (call.Url is { } explicitUrl)
        {
            return explicitUrl;
        }

        if (_base is null)
        {
            await HandshakeAsync(cancellationToken).ConfigureAwait(false);
        }

        var url = new StringBuilder(V1(call.Path));
        if (call.Query.Count > 0)
        {
            url.Append('?').Append(string.Join('&', call.Query.Select(q => Origins.Quote(q.Name) + "=" + Origins.Quote(q.Value).Replace("%2C", ",", StringComparison.Ordinal))));
        }

        return url.ToString();
    }

    internal async Task<Reply> SendAsync(Call call, CancellationToken cancellationToken)
    {
        var url = await CallUrlAsync(call, cancellationToken).ConfigureAwait(false);
        for (var attempt = 0; attempt < 2; attempt++)
        {
            var request = Prepare(call, url);
            using var response = await Transport.SendAsync(request, call.Timeout ?? _options.Timeout, cancellationToken).ConfigureAwait(false);
            lock (_gate)
            {
                _lastSpki = response.Spki;
            }

            var signed = request.Headers.Contains("Signature");
            try
            {
                return await FinishAsync(call, response, cancellationToken).ConfigureAwait(false);
            }
            catch (ProblemException error) when (attempt == 0 && signed && Retry(error, response.Headers))
            {
                // sign again, once, with the clock or the nonce the refusal asked for
            }
        }

        throw new DocumentException(call.What, "the request could not be signed");
    }

    private bool Retry(ProblemException error, Headers headers) => error.Kind switch
    {
        ProblemKind.SignatureExpired => AdjustClock(headers),
        ProblemKind.SignatureReplayed => true,
        _ => false,
    };

    private async Task<Reply> FinishAsync(Call call, TransportResponse response, CancellationToken cancellationToken)
    {
        var headers = response.Headers;
        Note(call.What, headers);
        var status = response.Status;
        if (call.EmptyStatuses.Contains(status))
        {
            await Bodies.ReadAsync(response.Body, ErrorBody, call.What, cancellationToken).ConfigureAwait(false);
            return new Reply(status, [], headers);
        }

        if (call.Statuses.Contains(status))
        {
            if (status == 202)
            {
                // accepted, still waiting: there is nothing to read (a pairing that is not approved yet)
                return new Reply(status, [], headers);
            }

            if (Origins.MediaType(headers["Content-Type"]) != Origins.JsonType)
            {
                throw new UnexpectedResponseException(
                    Text.Format($"{call.What}: Content-Type \"{headers["Content-Type"] ?? string.Empty}\", not JSON"),
                    status);
            }

            var body = await Bodies.ReadAsync(response.Body, Limits.MaxJsonDocument, call.What, cancellationToken).ConfigureAwait(false);
            if (call.WellKnown)
            {
                AcceptHandshake(body, headers);
            }

            return new Reply(status, body, headers);
        }

        byte[] error;
        try
        {
            error = await Bodies.ReadAsync(response.Body, ErrorBody, call.What, cancellationToken).ConfigureAwait(false);
        }
        catch (LanternException)
        {
            error = [];
        }

        throw Error(call.What, status, headers, error);
    }

    internal static T Document<T>(byte[] body, string what, Func<JsonElement, string, T> from)
        where T : class
    {
        var value = LanternJson.Load(body, new LoadOptions { Where = what });
        var found = Documents.SchemaOf(value, what);
        return found > Documents.Schema ? throw new NewerSchemaException(what, found) : from(value, what);
    }

    private void AcceptHandshake(byte[] body, Headers headers)
    {
        var hello = Document(body, "handshake", Handshake.FromJson);
        if (!hello.Versions.Contains(1))
        {
            throw new DocumentException("handshake", "the server does not serve version 1 of the protocol");
        }

        var checkedBase = CheckBase(hello.Base);
        var offset = ServerOffset(headers);
        lock (_gate)
        {
            _base ??= checkedBase;
            _hello = hello;

            // After the handshake (Annex B.9): a clock off by half the server's window or more signs with the
            // server's time.
            if (offset is { } o && Math.Abs(o) >= Skew / 2.0)
            {
                _clockOffset = o;
            }
        }
    }

    /// <summary>
    /// Reads the handshake (SPEC.md § 4.2), at <c>/.well-known/lantern</c>: the server's name, base path, versions,
    /// features, account and limits.
    /// </summary>
    /// <exception cref="ProblemException">The server answered with an error.</exception>
    /// <exception cref="DocumentException">It is not a handshake this library reads, or does not serve version 1.</exception>
    /// <exception cref="NewerSchemaException">It is of a newer schema.</exception>
    public async Task<Handshake> HandshakeAsync(CancellationToken cancellationToken = default)
    {
        await SendAsync(new Call("handshake", string.Empty) { WellKnown = true }, cancellationToken).ConfigureAwait(false);
        return Hello ?? throw new DocumentException("handshake", "no handshake");
    }

    /// <summary>Whether the server offers a feature family at a level this library reads (<c>features</c>, SPEC.md § 4.2).</summary>
    public async Task<bool> OffersAsync(string family, CancellationToken cancellationToken = default)
    {
        if (Hello is null)
        {
            await HandshakeAsync(cancellationToken).ConfigureAwait(false);
        }

        return Hello?.Features.TryGetValue(family, out var level) == true && level > 0 && level <= Documents.Schema;
    }

    internal static double? ParseHttpDate(string text) =>
        DateTimeOffset.TryParseExact(
            text.Trim(),
            "ddd, dd MMM yyyy HH:mm:ss 'GMT'",
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
            out var when)
            ? when.ToUnixTimeSeconds()
            : null;
}
