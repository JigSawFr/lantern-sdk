// SPDX-License-Identifier: MIT

using System.Net;
using System.Net.Sockets;
using System.Text;
using Xunit;

namespace Lantern.Tests;

/// <summary>Discovery on the LAN (SPEC.md § 4.1): the datagram, the replies, the DNS-SD record.</summary>
public sealed class DiscoveryTests
{
    private static string Reply(Func<System.Text.Json.Nodes.JsonObject, System.Text.Json.Nodes.JsonObject>? change = null)
    {
        var o = System.Text.Json.Nodes.JsonNode.Parse(Spec.ExampleText("discovery"))!.AsObject();
        return (change?.Invoke(o) ?? o).ToJsonString();
    }

    private static FoundServer? Read(string text, string address = "192.168.1.20") =>
        ServerDiscovery.ReadReply(Encoding.UTF8.GetBytes(text), address);

    [Fact]
    public void TheRequestIsTheDatagramOfTheSpecification() =>
        Assert.Equal("""{"schema":1,"lantern":"discover"}""", Encoding.UTF8.GetString(ServerDiscovery.Request));

    [Fact]
    public void AReplyIsRead()
    {
        var found = Read(Reply())!;
        Assert.Equal("192.168.1.20", found.Address);
        Assert.Equal(443, found.Port);
        Assert.Equal("6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14", found.Uid);
        Assert.Equal("Living room shelf", found.Name);
        Assert.Equal("/api/lantern", found.Base);
        Assert.Equal([1], found.Versions);
        Assert.Equal("https://192.168.1.20/", found.Url);
        Assert.Equal("https://192.168.1.20:8443/", (found with { Port = 8443 }).Url);
        Assert.Equal("https://[fe80::1]:8443/", (found with { Address = "fe80::1", Port = 8443 }).Url);
    }

    [Fact]
    public void WhatIsNotAServerOfOursIsLeftOut()
    {
        Assert.Null(Read("not json"));
        Assert.Null(Read(Reply(o => { o["schema"] = 2; return o; })));
        Assert.Null(Read(Reply(o => { o["schema"] = 1.5; return o; })));
        Assert.Null(Read(Reply(o => { o["lantern"] = "peer"; return o; })));
        Assert.Null(Read(Reply(o => { o.Remove("uid"); return o; })));
        Assert.Null(Read(Reply(o => { o["uid"] = new string('a', 65); return o; })));
        Assert.Null(Read(Reply(o => { o["port"] = 70000; return o; })));
        Assert.Null(Read(Reply(o => { o["port"] = 0; return o; })));
        Assert.Null(Read(Reply(o => { o["base"] = "api"; return o; })));
        Assert.Null(Read(Reply(o => { o["base"] = "//host"; return o; })));
        Assert.Null(Read(Reply(o => { o["versions"] = new System.Text.Json.Nodes.JsonArray(); return o; })));
        Assert.Null(Read(Reply(o => { o["versions"] = new System.Text.Json.Nodes.JsonArray("1"); return o; })));
        Assert.Null(Read(Reply(o => { o["versions"] = new System.Text.Json.Nodes.JsonArray(0); return o; })));
        Assert.Null(ServerDiscovery.ReadReply(new byte[Limits.MaxDatagram + 1], "10.0.0.1"));
        Assert.NotNull(Read(Reply(o => { o["extra"] = "kept out of the way"; return o; })));
    }

    [Fact]
    public void ANameIsMadePrintable()
    {
        Assert.Equal("a b", Read(Reply(o => { o["name"] = "a\nb"; return o; }))!.Name);
    }

    [Fact]
    public void ADnsSdRecordIsRead()
    {
        var found = ServerDiscovery.FromTxt("10.0.0.5", 8443, new Dictionary<string, string> { ["uid"] = "u1", ["path"] = "/api/lantern", ["v"] = "1,2" }, "Den shelf")!;
        Assert.Equal("10.0.0.5", found.Address);
        Assert.Equal(8443, found.Port);
        Assert.Equal([1, 2], found.Versions);
        Assert.Equal("Den shelf", found.Name);
        Assert.Null(ServerDiscovery.FromTxt("a", 1, new Dictionary<string, string> { ["path"] = "/x", ["v"] = "1" }, "n"));
        Assert.Null(ServerDiscovery.FromTxt("a", 1, new Dictionary<string, string> { ["uid"] = "u", ["path"] = "x", ["v"] = "1" }, "n"));
        Assert.Null(ServerDiscovery.FromTxt("a", 1, new Dictionary<string, string> { ["uid"] = "u", ["path"] = "/x", ["v"] = "1,x" }, "n"));
        Assert.Null(ServerDiscovery.FromTxt("a", 0, new Dictionary<string, string> { ["uid"] = "u", ["path"] = "/x", ["v"] = "1" }, "n"));
        Assert.Equal("_lantern._tcp", ServerDiscovery.ServiceType);
    }

    [Fact]
    public void TheDirectedBroadcast()
    {
        Assert.Equal("192.168.1.255", ServerDiscovery.DirectedBroadcast("192.168.1.20", 24));
        Assert.Equal("10.255.255.255", ServerDiscovery.DirectedBroadcast("10.1.2.3", 8));
        Assert.Equal("255.255.255.255", ServerDiscovery.DirectedBroadcast("10.1.2.3", 0));
        Assert.Equal("10.1.2.3", ServerDiscovery.DirectedBroadcast("10.1.2.3", 32));
        Assert.Throws<DocumentException>(() => ServerDiscovery.DirectedBroadcast("::1", 64));
        Assert.Throws<DocumentException>(() => ServerDiscovery.DirectedBroadcast("10.1.2.3", 33));
    }

    [Fact]
    public async Task ServersAnswerTheDatagramAndAreFoundOnce()
    {
        using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var port = ((IPEndPoint)server.Client.LocalEndPoint!).Port;
        var answered = Task.Run(async () =>
        {
            var received = await server.ReceiveAsync();
            Assert.Equal(ServerDiscovery.Request.ToArray(), received.Buffer);
            var reply = Encoding.UTF8.GetBytes(Reply());
            await server.SendAsync(reply, received.RemoteEndPoint);
            await server.SendAsync(reply, received.RemoteEndPoint);
            await server.SendAsync(Encoding.UTF8.GetBytes("noise"), received.RemoteEndPoint);
        });
        var found = await ServerDiscovery.DiscoverAsync(["127.0.0.1"], new DiscoveryOptions { Port = port, Timeout = TimeSpan.FromMilliseconds(500) });
        await answered;
        var one = Assert.Single(found);
        Assert.Equal("127.0.0.1", one.Address);
        Assert.Equal(["127.0.0.1"], ServerDiscovery.Addresses(found));
        await Assert.ThrowsAsync<DocumentException>(() => ServerDiscovery.DiscoverAsync(["not an address"]));
    }
}
