// SPDX-License-Identifier: MIT

using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

namespace Lantern;

/// <summary>
/// The transport over <c>HttpClient</c> (SPEC.md § 2, § 5.3): redirects are not followed, content codings are not
/// decoded, and the key of the connection is reported with every answer. Three ways to trust a server:
/// the system's roots (the default, plus any CA given); a pinned key (the SHA-256 of its SPKI), which replaces the
/// chain, so that a changed key fails whatever certificate carries it; or, with <c>verify</c> off, any key, which
/// a client then pins at pairing (<see cref="PinSeen"/>).
/// </summary>
public sealed class HttpTransport : ITransport, IDisposable
{
    private readonly HttpClient _http;
    private readonly bool _verify;
    private readonly X509Certificate2Collection _ca;
    // The key the last handshake saw, by "host:port": concurrent requests to one host share an entry, so the
    // key read back for a request is the last one seen for that host, not necessarily its own connection's.
    private readonly ConcurrentDictionary<string, string> _seen = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, (string Seen, string Pinned)> _mismatches = new(StringComparer.Ordinal);
    private volatile string? _pin;

    /// <summary>A transport.</summary>
    /// <param name="verify">Whether the system's roots (and <paramref name="ca"/>) must vouch for the certificate; off, any key is taken and reported.</param>
    /// <param name="pin">The SHA-256 of the server key's SPKI (hex) to pin; then only that key is taken.</param>
    /// <param name="ca">Certificates (DER or PEM bytes) to trust besides the system's roots; ignored with a pin or without <paramref name="verify"/>.</param>
    /// <param name="handler">A handler of one's own (a test's, or a proxy's); the transport sets its certificate check.</param>
    /// <exception cref="DocumentException"><paramref name="pin"/> is not a SHA-256 in hex.</exception>
    public HttpTransport(bool verify = true, string? pin = null, IEnumerable<ReadOnlyMemory<byte>>? ca = null, HttpClientHandler? handler = null)
    {
        if (pin is not null && !Spki.IsSha256Hex(pin))
        {
            throw new DocumentException("pin", "pin is the SHA-256 of the server key's SPKI, hex");
        }

        _verify = verify;
        _pin = pin?.ToLowerInvariant();
        _ca = [];
        foreach (var item in ca ?? [])
        {
            _ca.Add(X509CertificateLoader.LoadCertificate(item.Span));
        }

        var h = handler ?? new HttpClientHandler();
        h.AllowAutoRedirect = false;
        h.AutomaticDecompression = DecompressionMethods.None;
        h.UseCookies = false;
        h.ServerCertificateCustomValidationCallback = Check;
        _http = new HttpClient(h, disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };
    }

    /// <summary>The key pinned (hex), when there is one.</summary>
    public string? Pin => _pin;

    private static string KeyOf(string host, int port) => host.ToLowerInvariant() + ":" + port.ToString(System.Globalization.CultureInfo.InvariantCulture);

    private bool Check(HttpRequestMessage message, X509Certificate2? certificate, X509Chain? chain, SslPolicyErrors errors)
    {
        var target = message.RequestUri;
        string seen;
        try
        {
            if (certificate is null)
            {
                return false;
            }

            seen = Spki.Sha256(certificate.RawData);
        }
        catch (LanternException)
        {
            return false;
        }

        var key = target is null ? null : KeyOf(target.Host, target.Port);
        if (key is not null)
        {
            _seen[key] = seen;
        }

        var pinned = _pin;
        if (pinned is not null)
        {
            if (Spki.CheckPin(seen, pinned))
            {
                return true;
            }

            if (key is not null)
            {
                _mismatches[key] = (seen, pinned);
            }

            return false;
        }

        if (!_verify)
        {
            return true;
        }

        return errors == SslPolicyErrors.None || (_ca.Count > 0 && TrustedByGivenCa(certificate, chain, errors));
    }

    private bool TrustedByGivenCa(X509Certificate2 certificate, X509Chain? chain, SslPolicyErrors errors)
    {
        if ((errors & ~SslPolicyErrors.RemoteCertificateChainErrors) != SslPolicyErrors.None)
        {
            return false;
        }

        using var own = new X509Chain();
        own.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        own.ChainPolicy.CustomTrustStore.AddRange(_ca);
        own.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        if (chain is not null)
        {
            foreach (var element in chain.ChainElements)
            {
                own.ChainPolicy.ExtraStore.Add(element.Certificate);
            }
        }

        return own.Build(certificate);
    }

    /// <inheritdoc />
    public async Task<TransportResponse> SendAsync(TransportRequest request, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var uri = new Uri(request.Url);
        var key = KeyOf(uri.Host, uri.Port);
        _mismatches.TryRemove(key, out _);
        using var message = new HttpRequestMessage(new HttpMethod(request.Method), uri) { Version = HttpVersion.Version11 };
        if (uri.Scheme == Uri.UriSchemeHttps && (!_verify || _pin is not null))
        {
            // The key seen belongs to the handshake of this request: a connection kept for the next one, or shared
            // with a request that runs at the same time, would report a key that was not checked for this one.
            message.Headers.ConnectionClose = true;
        }
        HttpContent? content = null;
        if (!request.Body.IsEmpty)
        {
            content = new ReadOnlyMemoryContent(request.Body);
            message.Content = content;
        }

        foreach (var (name, value) in request.Headers.Entries)
        {
            if (!message.Headers.TryAddWithoutValidation(name, value))
            {
                content?.Headers.TryAddWithoutValidation(name, value);
            }
        }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(timeout);
        HttpResponseMessage answer;
        try
        {
            answer = await _http.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, deadline.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TransportException(Text.Clip(request.Url, 100) + Text.Format($": no answer within {(int)timeout.TotalSeconds} s"));
        }
        catch (Exception error) when (error is HttpRequestException or IOException or InvalidOperationException)
        {
            if (_mismatches.TryRemove(key, out var mismatch))
            {
                throw new PinMismatchException(mismatch.Seen, mismatch.Pinned);
            }

            throw new TransportException(Text.Clip(request.Url, 100) + ": " + Text.Clip(error.Message, 300), error);
        }

        var headers = new Headers();
        foreach (var header in answer.Headers.Concat(answer.Content.Headers))
        {
            foreach (var value in header.Value)
            {
                headers.Add(header.Key, value);
            }
        }

        string? spki = null;
        if (uri.Scheme == Uri.UriSchemeHttps && _seen.TryGetValue(key, out var found))
        {
            spki = found;
        }

        var body = await answer.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        return new TransportResponse((int)answer.StatusCode, headers, new TimedStream(body, timeout, answer), spki);
    }

    /// <inheritdoc />
    public void PinSeen(string spki)
    {
        ArgumentNullException.ThrowIfNull(spki);
        if (!_verify && _pin is null)
        {
            _pin = spki.ToLowerInvariant();
        }
    }

    /// <inheritdoc />
    public void Dispose() => _http.Dispose();

    /// <summary>A body whose reads are each given the time of the call to say something.</summary>
    private sealed class TimedStream(Stream inner, TimeSpan timeout, IDisposable owner) : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer) => inner.Read(buffer);

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            limit.CancelAfter(timeout);
            try
            {
                return await inner.ReadAsync(buffer, limit.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                throw new TransportException(Text.Format($"no data for {(int)timeout.TotalSeconds} s: the connection is cut"));
            }
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                inner.Dispose();
                owner.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}
