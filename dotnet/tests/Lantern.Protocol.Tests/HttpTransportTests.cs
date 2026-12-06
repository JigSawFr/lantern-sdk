// SPDX-License-Identifier: MIT

using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Xunit;

namespace Lantern.Tests;

/// <summary>The transport over a real TLS connection (SPEC.md § 5.3): a pinned key, a changed key, trust on first use.</summary>
public sealed class HttpTransportTests
{
    private static X509Certificate2 SelfSigned()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Lantern test server", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddIpAddress(IPAddress.Loopback);
        names.AddDnsName("localhost");
        request.CertificateExtensions.Add(names.Build());
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null);
    }

    private static async Task<(WebApplication App, string Url)> Serve(X509Certificate2? certificate, Func<HttpContext, Task> handler)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(kestrel => kestrel.Listen(IPAddress.Loopback, 0, listen =>
        {
            if (certificate is not null)
            {
                listen.UseHttps(certificate);
            }
        }));
        var app = builder.Build();
        app.Run(new RequestDelegate(handler));
        await app.StartAsync();
        var address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();
        return (app, address.Replace("[::]", "127.0.0.1", StringComparison.Ordinal) + "/");
    }

    private static TransportRequest Get(string url, string path = "x") => new("GET", url + path, new Headers().Set("Accept", "application/json"));

    private static string Hex(X509Certificate2 certificate) => Spki.Sha256(certificate.RawData);

    private static Task Json(HttpContext context)
    {
        context.Response.ContentType = "application/json";
        return context.Response.WriteAsync("""{"ok":true}""");
    }

    [Fact]
    public async Task AKeyThatTheSystemDoesNotKnowIsRefusedUnlessPinned()
    {
        using var certificate = SelfSigned();
        var (app, url) = await Serve(certificate, Json);
        await using var _ = app;

        // the system's roots do not vouch for it
        using (var strict = new HttpTransport())
        {
            await Assert.ThrowsAsync<TransportException>(() => strict.SendAsync(Get(url), TimeSpan.FromSeconds(10)));
        }

        // the pinned key is taken, and reported
        using (var pinned = new HttpTransport(pin: Hex(certificate).ToUpperInvariant()))
        {
            using var answer = await pinned.SendAsync(Get(url), TimeSpan.FromSeconds(10));
            Assert.Equal(200, answer.Status);
            Assert.Equal(Hex(certificate), answer.Spki);
            Assert.Equal("""{"ok":true}""", Encoding.UTF8.GetString(await Bodies.ReadAsync(answer.Body, 100, "x")));
            Assert.Equal("application/json", Origins.MediaType(answer.Headers["Content-Type"]));
        }

        // a changed key fails, whatever certificate carries it
        using (var changed = new HttpTransport(pin: new string('0', 64)))
        {
            var error = await Assert.ThrowsAsync<PinMismatchException>(() => changed.SendAsync(Get(url), TimeSpan.FromSeconds(10)));
            Assert.Equal(Hex(certificate), error.Seen);
            Assert.Equal(new string('0', 64), error.Pinned);
        }

        // a CA given by the program is trusted
        using (var ca = new HttpTransport(ca: [certificate.RawData]))
        {
            using var answer = await ca.SendAsync(Get(url), TimeSpan.FromSeconds(10));
            Assert.Equal(200, answer.Status);
        }

        Assert.Throws<DocumentException>(() => new HttpTransport(pin: "abc"));
    }

    [Fact]
    public async Task TrustOnFirstUsePinsTheKeySeenAndNoOtherAfterwards()
    {
        using var first = SelfSigned();
        using var second = SelfSigned();
        var (appFirst, urlFirst) = await Serve(first, Json);
        var (appSecond, urlSecond) = await Serve(second, Json);
        await using var _1 = appFirst;
        await using var _2 = appSecond;
        using var transport = new HttpTransport(verify: false);
        Assert.Null(transport.Pin);
        using (var answer = await transport.SendAsync(Get(urlFirst), TimeSpan.FromSeconds(10)))
        {
            Assert.Equal(Hex(first), answer.Spki);
            transport.PinSeen(answer.Spki!);
        }

        Assert.Equal(Hex(first), transport.Pin);
        using (await transport.SendAsync(Get(urlFirst, "again"), TimeSpan.FromSeconds(10)))
        {
        }

        await Assert.ThrowsAsync<PinMismatchException>(() => transport.SendAsync(Get(urlSecond), TimeSpan.FromSeconds(10)));

        // a pin is replaced by pairing again, never by seeing another key
        transport.PinSeen(Hex(second));
        Assert.Equal(Hex(first), transport.Pin);
    }

    [Fact]
    public async Task ARealClientPairsOverTlsPinsAndRefusesAChangedKey()
    {
        using var certificate = SelfSigned();
        var key = SigningKey.FromSeed(Enumerable.Repeat((byte)3, 32).ToArray());
        var nonces = new NonceCache();
        string? origin = null;
        var polls = 0;
        var (app, url) = await Serve(certificate, async context =>
        {
            var path = context.Request.Path.Value!;
            if (path == "/.well-known/lantern")
            {
                await Reply(context, 200, Say.Handshake(o => { o["base"] = "/api/lantern"; }));
            }
            else if (path == "/api/lantern/v1/pairing" && context.Request.Method == "POST")
            {
                await Reply(context, 200, Say.PairingCode(change: o =>
                {
                    o["verify"] = origin + "pair";
                    o["verify_complete"] = origin + "pair?code=KQ4M-7TXD";
                }));
            }
            else if (path == "/api/lantern/v1/pairing/p_4Fh2")
            {
                var uri = Signatures.ReceivedUri("https", context.Request.Host.Value!, context.Request.Path + context.Request.QueryString);
                Signatures.VerifyRequest("GET", uri, new RequestHeaders(null, null, context.Request.Headers["Signature-Input"], context.Request.Headers["Signature"]), key.PublicKey.Span, false, false, nonces, DateTimeOffset.UtcNow.ToUnixTimeSeconds());
                if (polls++ == 0)
                {
                    context.Response.StatusCode = 202;
                    return;
                }

                await Reply(context, 200, Say.Token());
            }
            else
            {
                context.Response.StatusCode = 404;
            }
        });
        await using var _ = app;
        origin = url;
        using var transport = new HttpTransport(verify: false);
        var client = new LanternClient(url, transport);
        var pairing = await client.PairAsync("Den", ["library"], new PairOptions { Key = key });
        Assert.Equal(Hex(certificate), pairing.Spki);
        Assert.Equal(Hex(certificate), transport.Pin);
        var record = await client.WaitForPairingAsync(pairing, wait: (_, _) => Task.CompletedTask);
        Assert.Equal(Hex(certificate), record.Spki);
        Assert.Equal("et_c8V1nQ0xYb", record.Token);
        Assert.Equal(2, polls);

        // the same key again: fine; another key at the same address: an alarm
        await client.HandshakeAsync();
        using var other = SelfSigned();
        var (appOther, urlOther) = await Serve(other, Json);
        await using var _2 = appOther;
        await Assert.ThrowsAsync<PinMismatchException>(() => new LanternClient(urlOther, transport).HandshakeAsync());
    }

    private static async Task Reply(HttpContext context, int status, string body)
    {
        context.Response.StatusCode = status;
        context.Response.ContentType = "application/json";
        await context.Response.WriteAsync(body);
    }

    [Fact]
    public async Task PlainHttpToTheLoopbackWorksAndARedirectIsNotFollowed()
    {
        var (app, url) = await Serve(null, context =>
        {
            if (context.Request.Path == "/x")
            {
                return Json(context);
            }

            context.Response.StatusCode = 302;
            context.Response.Headers.Location = "/x";
            return Task.CompletedTask;
        });
        await using var _ = app;
        using var transport = new HttpTransport();
        using (var ok = await transport.SendAsync(Get(url), TimeSpan.FromSeconds(10)))
        {
            Assert.Equal(200, ok.Status);
            Assert.Null(ok.Spki);
        }

        using var redirect = await transport.SendAsync(Get(url, "elsewhere"), TimeSpan.FromSeconds(10));
        Assert.Equal(302, redirect.Status);
        Assert.Equal("/x", redirect.Headers["Location"]);
    }

    [Fact]
    public async Task ASlowServerIsGivenUpOn()
    {
        var (app, url) = await Serve(null, async context =>
        {
            await Task.Delay(TimeSpan.FromSeconds(5), context.RequestAborted).ContinueWith(_ => { }, TaskScheduler.Default);
        });
        await using var _ = app;
        using var transport = new HttpTransport();
        var error = await Assert.ThrowsAsync<TransportException>(() => transport.SendAsync(Get(url), TimeSpan.FromMilliseconds(300)));
        Assert.Contains("no answer within", error.Message, StringComparison.Ordinal);
        using var refused = new HttpTransport();
        await Assert.ThrowsAsync<TransportException>(() => refused.SendAsync(Get("http://127.0.0.1:1/"), TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public async Task ABodyIsReadWithinItsLimit()
    {
        var (app, url) = await Serve(null, context => context.Response.WriteAsync(new string('a', 5000)));
        await using var _ = app;
        using var transport = new HttpTransport();
        using var answer = await transport.SendAsync(Get(url), TimeSpan.FromSeconds(10));
        await Assert.ThrowsAsync<DocumentException>(() => Bodies.ReadAsync(answer.Body, 100, "a body"));
    }
}
