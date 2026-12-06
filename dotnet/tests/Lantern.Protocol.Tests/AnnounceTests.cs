// SPDX-License-Identifier: MIT

using System.Net;
using System.Net.Sockets;
using System.Text;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>The server's side of LAN discovery (SPEC.md § 4.1): the datagram answer, and DNS-SD (RFC 6762, RFC 6763).</summary>
public sealed class AnnounceTests
{
    private const string Uid = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";

    private static byte[]? Reply(string request, string address = "192.168.1.20", DiscoveryLimiter? limiter = null, long now = 0) =>
        DnsSd.DiscoveryReply(Uid, "Living room shelf", "/api/lantern", 8443, Encoding.UTF8.GetBytes(request), address, limiter ?? new DiscoveryLimiter(), now);

    private static Advertised Ad() => new(
        DnsSd.ServerService, "Living room shelf", "shelf.local.", 8443,
        new Dictionary<string, string> { ["uid"] = Uid, ["path"] = "/api/lantern", ["v"] = "1" }, ["192.168.1.20", "fe80::1"]);

    [Fact]
    public void AClientIsAnsweredWithWhatItNeedsToReachTheServer()
    {
        var reply = Reply("""{"schema":1,"lantern":"discover"}""")!;
        var found = ServerDiscovery.ReadReply(reply, "192.168.1.20")!;
        Assert.Equal(Uid, found.Uid);
        Assert.Equal("Living room shelf", found.Name);
        Assert.Equal(8443, found.Port);
        Assert.Equal("/api/lantern", found.Base);
        Assert.Equal([1], found.Versions);
        Assert.True(reply.Length <= Limits.MaxDatagram);
    }

    [Theory]
    [InlineData("""{"schema":1,"lantern":"peer"}""")]
    [InlineData("""{"schema":2,"lantern":"discover"}""")]
    [InlineData("""{"lantern":"discover"}""")]
    [InlineData("""[1]""")]
    [InlineData("not json")]
    [InlineData("")]
    public void WhatIsNotAnAskIsNotAnswered(string request) => Assert.Null(Reply(request));

    [Theory]
    [InlineData("8.8.8.8")]
    [InlineData("2001:db8::1")]
    [InlineData("172.32.0.1")]
    [InlineData("100.128.0.1")]
    [InlineData("nope")]
    public void AnAddressOutsideTheLocalNetworkIsNotAnswered(string address) =>
        Assert.Null(Reply("""{"schema":1,"lantern":"discover"}""", address));

    [Theory]
    [InlineData("10.1.2.3")]
    [InlineData("127.0.0.1")]
    [InlineData("172.16.0.1")]
    [InlineData("192.168.0.9")]
    [InlineData("169.254.1.1")]
    [InlineData("100.64.0.1")]
    [InlineData("::1")]
    [InlineData("fe80::1%eth0")]
    [InlineData("fd12:3456::1")]
    [InlineData("::ffff:192.168.1.5")]
    public void ALocalAddressIsOne(string address) => Assert.True(DnsSd.IsLocalAddress(address));

    [Fact]
    public void AnAddressIsAnsweredOnlySoOften()
    {
        var limiter = new DiscoveryLimiter(count: 2, window: 1000);
        var request = """{"schema":1,"lantern":"discover"}""";
        Assert.NotNull(Reply(request, limiter: limiter, now: 0));
        Assert.NotNull(Reply(request, limiter: limiter, now: 10));
        Assert.Null(Reply(request, limiter: limiter, now: 20));
        Assert.NotNull(Reply(request, "192.168.1.21", limiter, 20));
        Assert.NotNull(Reply(request, limiter: limiter, now: 1500));
    }

    [Fact]
    public void AFullTableIsPurgedOncePerWindowAndKeepsItsCounts()
    {
        var limiter = new DiscoveryLimiter(count: 1, window: 1000);
        for (var i = 0; i < 10001; i++)
        {
            Assert.True(limiter.Allow($"10.1.{i / 256}.{i % 256}", 0));
        }

        Assert.True(limiter.Allow("10.0.0.1", 1500));
        Assert.False(limiter.Allow("10.0.0.1", 1600));
        Assert.True(limiter.Allow("10.1.0.0", 1700));
    }

    [Fact]
    public void ADatagramThatIsTooBigIsNotAnswered() =>
        Assert.Null(Reply("{\"schema\":1,\"lantern\":\"discover\",\"x\":\"" + new string('a', 1300) + "\"}"));

    [Fact]
    public async Task TheResponderAnswersOverUdp()
    {
        await using var responder = DiscoveryResponder.Start(Uid, "Shelf", "/api/lantern", 443, port: 0, host: IPAddress.Loopback);
        using var client = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        await client.SendAsync(ServerDiscovery.Request.ToArray(), new IPEndPoint(IPAddress.Loopback, responder.Port));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var got = await client.ReceiveAsync(timeout.Token);
        var found = ServerDiscovery.ReadReply(got.Buffer, "127.0.0.1")!;
        Assert.Equal(Uid, found.Uid);
        Assert.Equal(443, found.Port);
        var sent = Encoding.UTF8.GetBytes("""{"schema":1,"lantern":"discover","peers":true}""");
        await client.SendAsync(sent, new IPEndPoint(IPAddress.Loopback, responder.Port));
        Assert.NotNull(ServerDiscovery.ReadReply((await client.ReceiveAsync(timeout.Token)).Buffer, "127.0.0.1"));
    }

    private static byte[] Query(string name, int type, bool unicast = false, int id = 0)
    {
        var message = new List<byte> { (byte)(id >> 8), (byte)id, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
        foreach (var label in name.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            message.Add((byte)label.Length);
            message.AddRange(Encoding.UTF8.GetBytes(label));
        }

        message.AddRange([0, (byte)(type >> 8), (byte)type, (byte)(unicast ? 0x80 : 0), 1]);
        return [.. message];
    }

    [Fact]
    public void AQuestionAboutTheServiceIsAnsweredWithTheInstanceAndItsAddresses()
    {
        var query = DnsSd.ReadQuery(Query("_lantern._tcp.local", DnsSd.PointerType, unicast: true, id: 7))!;
        Assert.Equal(7, query.Id);
        var question = Assert.Single(query.Questions);
        Assert.True(question.Unicast);
        var answers = DnsSd.AnswerTo(Ad(), question);
        Assert.Equal(5, answers.Count); // PTR, SRV, TXT, A, AAAA
        var records = DnsSd.ReadMessage(DnsSd.Respond(0, answers))!;
        Assert.Equal([12, 33, 16, 1, 28], records.Select(r => r.Type));
        var srv = records[1];
        Assert.Equal(8443, (srv.Data[4] << 8) | srv.Data[5]);
        Assert.Equal(["shelf", "local"], srv.NameAt(6));
        Assert.Equal(["Living room shelf", "_lantern", "_tcp", "local"], records[0].NameAt(0));
        Assert.All(records, r => Assert.Equal(120, r.Ttl));
        Assert.Equal([192, 168, 1, 20], records[3].Data);

        var legacy = DnsSd.Respond(query.Id, answers, query.Section);
        Assert.Equal(7, (legacy[0] << 8) | legacy[1]);
        Assert.Equal(1, (legacy[4] << 8) | legacy[5]);
    }

    [Fact]
    public void AQuestionAboutTheInstanceOrTheHostIsAnsweredForWhatItAsks()
    {
        var ad = Ad();
        var instance = DnsSd.ReadQuery(Query("Living room shelf._lantern._tcp.local", 33))!.Questions[0];
        Assert.Equal(1 + 2, DnsSd.AnswerTo(ad, instance).Count); // SRV and the addresses
        Assert.Equal(2 + 2, DnsSd.AnswerTo(ad, instance with { Type = DnsSd.Any }).Count);
        Assert.Empty(DnsSd.AnswerTo(ad, instance with { Type = 1 }));
        var host = DnsSd.ReadQuery(Query("SHELF.local", 1))!.Questions[0];
        Assert.Single(DnsSd.AnswerTo(ad, host));
        Assert.Single(DnsSd.AnswerTo(ad, host with { Type = 28 }));
        Assert.Equal(2, DnsSd.AnswerTo(ad, host with { Type = DnsSd.Any }).Count);
        Assert.Empty(DnsSd.AnswerTo(ad, host with { Name = "other.local" }));
        Assert.Empty(DnsSd.AnswerTo(ad, host with { Name = "_lantern._tcp.local", Type = 1 }));
    }

    [Fact]
    public void AnotherHostWithTheSameNameAndOtherRecordsIsAConflict()
    {
        var ad = Ad();
        Assert.False(DnsSd.ConflictsWith(ad, DnsSd.Respond(0, DnsSd.AnswerTo(ad, new DnsQuestion("_lantern._tcp.local", DnsSd.PointerType, false)))));
        var other = ad with { Port = 9000 };
        Assert.True(DnsSd.ConflictsWith(ad, DnsSd.Respond(0, DnsSd.AnswerTo(other, new DnsQuestion("_lantern._tcp.local", DnsSd.PointerType, false)))));
        var elsewhere = ad with { Host = "other.local." };
        Assert.True(DnsSd.ConflictsWith(ad, DnsSd.Respond(0, DnsSd.AnswerTo(elsewhere, new DnsQuestion("_lantern._tcp.local", DnsSd.PointerType, false)))));
        var text = ad with { Txt = new Dictionary<string, string> { ["uid"] = "x" } };
        Assert.True(DnsSd.ConflictsWith(ad, DnsSd.Respond(0, DnsSd.AnswerTo(text, new DnsQuestion("_lantern._tcp.local", DnsSd.PointerType, false)))));

        // A goodbye is none, a probe is not a response, another instance is another name
        Assert.False(DnsSd.ConflictsWith(ad, DnsSd.Respond(0, DnsSd.AnswerTo(other, new DnsQuestion("_lantern._tcp.local", DnsSd.PointerType, false), 0))));
        Assert.False(DnsSd.ConflictsWith(ad, DnsSd.Probe(ad)));
        Assert.False(DnsSd.ConflictsWith(ad, DnsSd.Respond(0, DnsSd.AnswerTo(other.Named("Kitchen"), new DnsQuestion("_lantern._tcp.local", DnsSd.PointerType, false)))));
        Assert.False(DnsSd.ConflictsWith(ad, [1, 2, 3]));
    }

    [Fact]
    public void AProbeAsksForTheNameWithWhatItWouldClaim()
    {
        var probe = DnsSd.Probe(Ad());
        Assert.Equal(1, (probe[4] << 8) | probe[5]);
        Assert.Equal(2, (probe[8] << 8) | probe[9]);
        Assert.Null(DnsSd.ReadQuery(DnsSd.Respond(0, [])));
    }

    [Fact]
    public void MessagesThatCannotBeReadAreLeftOut()
    {
        Assert.Null(DnsSd.ReadQuery([]));
        Assert.Null(DnsSd.ReadQuery(new byte[11]));
        Assert.Null(DnsSd.ReadQuery(new byte[9001]));
        var cut = Query("_lantern._tcp.local", 12);
        Assert.Null(DnsSd.ReadQuery(cut[..^3]));

        // A name that points to itself, or forward
        var loop = new byte[] { 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 12, 0, 1 };
        Assert.Null(DnsSd.ReadQuery(loop));
        Assert.Null(DnsSd.ReadMessage(Query("x", 1)));
        Assert.Null(DnsSd.ReadMessage(new byte[] { 0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, (byte)'x', 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 9 }));

        // A response of many questions or an error
        var many = DnsSd.Respond(0, []);
        many[5] = 17;
        Assert.Null(DnsSd.ReadMessage(many));
        var failed = DnsSd.Respond(0, []);
        failed[3] = 3;
        Assert.Null(DnsSd.ReadMessage(failed));
    }

    [Fact]
    public void WhatIsAdvertisedIsCheckedBeforeItIsWritten()
    {
        Assert.Throws<FormatException>(() => DnsSd.Records(Ad() with { Instance = new string('a', 64) }, 120));
        Assert.Throws<FormatException>(() => DnsSd.Records(Ad() with { Txt = new Dictionary<string, string> { ["k"] = new string('v', 255) } }, 120));
        Assert.Throws<FormatException>(() => DnsSd.Records(Ad() with { Addresses = ["not an address"] }, 120));
        Assert.Throws<FormatException>(() => DnsSd.PackAddress("1.2.3"));
        Assert.Equal(16, DnsSd.PackAddress("fe80::1%eth0").Length);
        Assert.Equal([10, 0, 0, 1], DnsSd.PackAddress("10.0.0.1"));
    }

    [Fact]
    public void TheNameOfAnInstanceIsALabel()
    {
        Assert.Equal("Living room shelf", DnssdAdvertiser.InstanceLabel("Living room shelf", "Lantern"));
        Assert.Equal("Salon-é-1", DnssdAdvertiser.InstanceLabel("Salon.é/1", "Lantern"));
        Assert.Equal("Lantern", DnssdAdvertiser.InstanceLabel("   ", "Lantern"));
        Assert.True(Encoding.UTF8.GetByteCount(DnssdAdvertiser.InstanceLabel(new string('é', 100), "Lantern")) <= 63);
    }

    [Fact]
    public async Task TheAdvertiserAnswersAQuestionOnItsPortAndSaysTheServiceByItsRecords()
    {
        int port;
        using (var probe = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
        {
            port = ((IPEndPoint)probe.Client.LocalEndPoint!).Port;
        }

        await using var advertiser = await DnssdAdvertiser.StartAsync(
            "Living room shelf", 8443,
            new Dictionary<string, string> { ["uid"] = Uid, ["path"] = "/api/lantern", ["v"] = "1" },
            addresses: ["127.0.0.1"], hostname: "shelf.example", multicast: false, mdnsPort: port, host: IPAddress.Loopback, ipVersion: IpVersion.V4);
        Assert.Equal("shelf.local.", advertiser.Advertised.Host);
        using var client = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        await client.SendAsync(Query("_lantern._tcp.local", DnsSd.PointerType, id: 9), new IPEndPoint(IPAddress.Loopback, port));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var got = await client.ReceiveAsync(timeout.Token);

        // A legacy unicast question (its source is not 5353) is answered to its source, repeating its question
        Assert.Equal(9, (got.Buffer[0] << 8) | got.Buffer[1]);
        Assert.Equal(1, (got.Buffer[4] << 8) | got.Buffer[5]);
        var records = DnsSd.ReadMessage(got.Buffer)!;
        var txt = records.Single(r => r.Type == 16);
        Assert.Contains("uid=" + Uid, Encoding.UTF8.GetString(txt.Data), StringComparison.Ordinal);
        Assert.All(records, r => Assert.True(r.Ttl <= 10));
        var found = ServerDiscovery.FromTxt("127.0.0.1", 8443, new Dictionary<string, string> { ["uid"] = Uid, ["path"] = "/api/lantern", ["v"] = "1" }, "Living room shelf")!;
        Assert.Equal(Uid, found.Uid);
    }

    [Fact]
    public async Task TheAdvertiserClaimsItsNameWhenNobodyAnswers()
    {
        var ad = Ad();
        int port;
        using (var probe = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
        {
            port = ((IPEndPoint)probe.Client.LocalEndPoint!).Port;
        }

        await using var advertiser = await DnssdAdvertiser.StartAsync(
            "Living room shelf", 8443, ad.Txt, addresses: ["127.0.0.1"], multicast: false, mdnsPort: port, host: IPAddress.Loopback, ipVersion: IpVersion.V4);
        Assert.Equal("Living room shelf", advertiser.Advertised.Instance);
    }
}
