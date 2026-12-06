// SPDX-License-Identifier: MIT

using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Lantern.Demo;
using Lantern.Server;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;

namespace Lantern.Tests;

/// <summary>What the review of December 2026 asked for: no connection shared across keys, no secret printed, no unbounded buffer.</summary>
public sealed class HardeningTests
{
    private const string Secret = "ABCD-EFGH-JKMN-PQRS";

    [Fact]
    public async Task APinnedOrTrustedOnFirstUseConnectionIsNotReused()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Lantern test server", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        using var self = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        using var certificate = X509CertificateLoader.LoadPkcs12(self.Export(X509ContentType.Pfx), null);

        var connections = new List<string>();
        var asked = new List<string?>();
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(kestrel => kestrel.Listen(IPAddress.Loopback, 0, listen => listen.UseHttps(certificate)));
        await using var app = builder.Build();
        app.Run(context =>
        {
            lock (connections)
            {
                connections.Add(context.Connection.Id);
                asked.Add(context.Request.Headers.Connection.ToString());
            }

            return context.Response.WriteAsync("{}");
        });
        await app.StartAsync();
        var url = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First()
            .Replace("[::]", "127.0.0.1", StringComparison.Ordinal) + "/";

        foreach (var transport in new[] { new HttpTransport(pin: Spki.Sha256(certificate.RawData)), new HttpTransport(verify: false) })
        {
            using (transport)
            {
                connections.Clear();
                asked.Clear();
                for (var i = 0; i < 2; i++)
                {
                    using var answer = await transport.SendAsync(
                        new TransportRequest("GET", url + "x", new Headers().Set("Accept", "application/json")), TimeSpan.FromSeconds(10));
                    Assert.Equal(200, answer.Status);
                }

                Assert.Equal(2, connections.Distinct().Count());
                Assert.All(asked, a => Assert.Contains("close", a, StringComparison.OrdinalIgnoreCase));
            }
        }
    }

    [Fact]
    public void ASecretIsNotPrinted()
    {
        var invitation = new AccountInvitation { Id = "i_1", Code = Secret, User = "mila", Scopes = ["library"], Expires = 2, Devices = 1, Created = 1 };
        var pending = new PendingPairing("pr_1", Secret, "Console", ["library"], null, 1, 2);
        var link = new InvitationLink("https://example.org/", Secret, null);
        var options = new PairOptions { Invitation = Secret };
        foreach (var text in new[] { invitation.ToString(), pending.ToString(), link.ToString(), options.ToString() })
        {
            Assert.DoesNotContain(Secret, text, StringComparison.Ordinal);
            Assert.DoesNotContain("EFGH", text, StringComparison.Ordinal);
        }

        // the rest of a record still prints, and equality still sees the secret
        Assert.Contains("mila", invitation.ToString(), StringComparison.Ordinal);
        Assert.Contains("Console", pending.ToString(), StringComparison.Ordinal);
        Assert.NotEqual(link, link with { Code = "ZZZZ" });
    }

    [Fact]
    public async Task AMemorySinkHasAnEnd()
    {
        var sink = new MemorySink(10);
        await sink.AppendAsync(new byte[10]);
        await Assert.ThrowsAsync<IntegrityException>(async () => await sink.AppendAsync(new byte[1]));
        Assert.Equal(10, sink.Bytes.Length);
        Assert.Throws<IntegrityException>(() => new MemorySink(3).Preload(new byte[4]));
        await new MemorySink().AppendAsync(new byte[100]);
        Assert.Throws<ArgumentOutOfRangeException>(() => new MemorySink(-1));
    }

    [Fact]
    public async Task AnEncryptedBackupBeyondWhatTheCallerAllowsIsNotFetched()
    {
        var o = JsonNode.Parse(Spec.ExampleText("save"))!.AsObject();
        o["size"] = 1L << 40;
        o["encryption"] = new JsonObject { ["scheme"] = "lantern-save-e2e-1", ["key_id"] = SaveKey.FromBytes(new byte[32]).KeyId };
        using var doc = System.Text.Json.JsonDocument.Parse(o.ToJsonString());
        var save = Save.FromJson(doc.RootElement);
        var calls = 0;
        var transport = new CountingTransport(() => calls++);
        var client = new LanternClient("https://example.org/", transport, new ClientOptions { Platform = "switch" });
        await Assert.ThrowsAsync<RefusedBackupException>(() => client.SaveDownloadEncryptedAsync(save, SaveKey.FromBytes(new byte[32])));
        await Assert.ThrowsAsync<RefusedBackupException>(() => client.SaveDownloadEncryptedAsync(save, SaveKey.FromBytes(new byte[32]), maxSize: 100));
        Assert.Equal(0, calls);
    }

    private sealed class CountingTransport(Action count) : ITransport
    {
        public Task<TransportResponse> SendAsync(TransportRequest request, TimeSpan timeout, CancellationToken cancellationToken = default)
        {
            count();
            throw new TransportException("no network in this test");
        }

        public void PinSeen(string spki)
        {
        }
    }

    [Fact]
    public async Task ABodyWithoutCredentialsIsNotReadBeyondAForm()
    {
        var auth = new ServerAuth(new MemoryAccounts(), new MemoryTokens());
        var server = new LanternServer(DemoLibrary.Create(), Served.Options() with { Auth = auth });
        var read = new List<long>();
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(kestrel => kestrel.Listen(IPAddress.Loopback, 0));
        await using var app = builder.Build();
        app.Use(async (context, next) =>
        {
            var counting = new CountingStream(context.Request.Body);
            context.Request.Body = counting;
            await next();
            lock (read)
            {
                read.Add(counting.Total);
            }
        });
        app.MapLantern(server);
        await app.StartAsync();
        var url = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First()
            .Replace("[::]", "127.0.0.1", StringComparison.Ordinal);
        using var http = new HttpClient();
        var path = url + DemoLibrary.Base + "/v1/pairing";

        using var big = new ByteArrayContent(new byte[1 << 20]);
        big.Headers.ContentType = System.Net.Http.Headers.MediaTypeHeaderValue.Parse("application/json; charset=utf-8");
        using var anonymous = await http.PostAsync(path, big);
        Assert.True(anonymous.StatusCode == HttpStatusCode.RequestEntityTooLarge, await anonymous.Content.ReadAsStringAsync());

        using var bearer = new HttpRequestMessage(HttpMethod.Post, path) { Content = new ByteArrayContent(new byte[1 << 20]) };
        bearer.Content.Headers.ContentType = System.Net.Http.Headers.MediaTypeHeaderValue.Parse("application/json; charset=utf-8");
        bearer.Headers.TryAddWithoutValidation("Authorization", "Bearer nope");
        using var other = await http.SendAsync(bearer);

        // The middleware records a request once its response is done, which the client can see first
        Assert.True(SpinWait.SpinUntil(() => { lock (read) { return read.Count >= 2; } }, TimeSpan.FromSeconds(10)), "both requests were counted");
        long[] counted;
        lock (read)
        {
            counted = [.. read];
        }

        Assert.True(counted[0] <= 70_000, $"{counted[0]} bytes read before a 413");
        Assert.True(counted[1] > 1 << 19, "a request with credentials is read as before");
    }

    private sealed class CountingStream(Stream inner) : Stream
    {
        public long Total { get; private set; }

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

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var n = await inner.ReadAsync(buffer, cancellationToken);
            Total += n;
            return n;
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
