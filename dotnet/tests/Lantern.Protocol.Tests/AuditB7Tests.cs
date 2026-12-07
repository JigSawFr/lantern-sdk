// SPDX-License-Identifier: MIT

using Lantern.Demo;
using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>The second SDK audit (slice B7): inputs a hostile client sends, answered with a 4xx and never a 500.</summary>
public sealed class AuditB7Tests
{
    private const string Api = DemoLibrary.Base + "/v1";

    // N6: \d accepts every Unicode decimal digit; int.Parse then throws and the server answers 500.
    [Theory]
    [InlineData("since=١٢&wait=0")]
    [InlineData("since=x&wait=٣")]
    public async Task UnicodeDigitsInAChangesQueryAreABadRequest(string query)
    {
        var rig = new ServerEventsTests.Rig();
        var (token, _) = await rig.TokenAsync("mila", ["library", "events"]);
        var (reply, _) = await rig.AskAsync(token, "GET", Api + "/changes", query);
        Assert.Equal(400, reply.Status);
    }

    [Fact]
    public async Task UnicodeDigitsInASyncRevisionAreABadRequest()
    {
        var rig = new ServerEventsTests.Rig();
        var (token, _) = await rig.TokenAsync("mila", ["library", "sync.read"]);
        var (reply, _) = await rig.AskAsync(token, "GET", Api + "/sync/wishes", "since=١٢");
        Assert.Equal(400, reply.Status);
    }

    [Fact]
    public void UnicodeDigitsInADateAreNotADate()
    {
        Assert.Null(ServerTime.ParseRfc3339("٢٠٢٦-12-01T10:00:00Z"));
        Assert.NotNull(ServerTime.ParseRfc3339("2026-12-01T10:00:00Z"));
    }

    // N5: nothing was appended, so there is no .part and Commit threw FileNotFoundException.
    [Fact]
    public async Task AnEmptyFileCommitsThroughTheFileSink()
    {
        var dir = Directory.CreateTempSubdirectory("lantern-b7-");
        try
        {
            var dest = Path.Combine(dir.FullName, "empty.bin");
            var sink = new FileSink(dest);
            await sink.CommitAsync();
            Assert.True(File.Exists(dest));
            Assert.Empty(await File.ReadAllBytesAsync(dest));
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    // N13: the same relative-path rule as Python: no control character.
    [Theory]
    [InlineData("v1/files/a\nb")]
    [InlineData("v1/files/a\u0000b")]
    [InlineData("v1/files/a\u007fb")]
    public void ARelativePathHoldsNoControlCharacter(string path)
    {
        Assert.False(StaticLayout.RelativeOk(path));
        Assert.True(StaticLayout.RelativeOk("v1/files/ab"));
    }

    // N2: a client announcing a body of the limit and sending none held `limit` bytes per connection.
    [Theory]
    [InlineData(null, 1 << 20, 0)]
    [InlineData(100L, 1 << 20, 100)]
    [InlineData(1L << 30, 1 << 30, 1 << 16)]
    [InlineData(1L << 30, 1000, 1001)]
    public void ABodyIsNotReservedForWhatIsOnlyAnnounced(long? announced, int limit, int expected) =>
        Assert.Equal(expected, LanternEndpoints.InitialCapacity(announced, limit));

    // N3: the pairing limits counted the whole IPv6 address: a host changes its low 64 bits at will.
    [Theory]
    [InlineData("2001:db8:1:2:aaaa:bbbb:cccc:dddd", "2001:db8:1:2::/64")]
    [InlineData("2001:db8:1:2::1", "2001:db8:1:2::/64")]
    [InlineData("2001:db8:1:2::1%eth0", "2001:db8:1:2::/64")]
    [InlineData("::ffff:192.0.2.7", "192.0.2.7")]
    [InlineData("192.0.2.7", "192.0.2.7")]
    [InlineData("not an address", "not an address")]
    public void PairingLimitsKeyAnIpv6AddressByItsSlash64(string address, string expected) =>
        Assert.Equal(expected, LanternServer.Unmap(address));

    // N1: an account could hold any number of uploads open (the Rust server stops at 16).
    [Fact]
    public async Task AnAccountHoldsSixteenUploadsOpenAtMost()
    {
        var rig = new ServerEventsTests.Rig();
        var (token, _) = await rig.TokenAsync("mila", ["library", "saves"]);
        var body = new System.Text.Json.Nodes.JsonObject
        {
            ["schema"] = 1,
            ["size"] = 10,
            ["sha256"] = new string('a', 64),
        };
        for (var i = 0; i < 16; i++)
        {
            var (ok, _) = await rig.AskAsync(token, "POST", Api + "/saves/0100ABCD00010000/uploads", "platform=switch", body.DeepClone().AsObject());
            Assert.Equal(201, ok.Status);
        }

        var (full, _) = await rig.AskAsync(token, "POST", Api + "/saves/0100ABCD00010000/uploads", "platform=switch", body.DeepClone().AsObject());
        Assert.Equal(429, full.Status);
    }
}
