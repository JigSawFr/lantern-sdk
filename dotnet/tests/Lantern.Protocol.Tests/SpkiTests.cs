// SPDX-License-Identifier: MIT

using Xunit;

namespace Lantern.Tests;

/// <summary>The fingerprint of a server's key (SPEC.md § 5.3) against <c>vectors/spki.json</c>, and the addresses a client may talk to.</summary>
public sealed class SpkiTests
{
    [Fact]
    public void TheVectorsFingerprints()
    {
        var certificates = Spec.Vectors("spki").GetProperty("certificates").EnumerateArray().ToArray();
        Assert.NotEmpty(certificates);
        foreach (var c in certificates)
        {
            var name = c.GetProperty("name").GetString();
            var whole = Spki.Sha256Pem(c.GetProperty("pem").GetString()!);
            Assert.True(c.GetProperty("spki_sha256").GetString() == whole, name);
            Assert.True(c.GetProperty("short").GetString() == Spki.ShortFingerprint(whole), name);
        }
    }

    [Fact]
    public void WhatIsNotACertificateIsRefused()
    {
        Assert.Throws<CertificateException>(() => Spki.Sha256Pem("nothing"));
        Assert.Throws<CertificateException>(() => Spki.Sha256Pem("-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----"));
        Assert.Throws<CertificateException>(() => Spki.Sha256([]));
        Assert.Throws<CertificateException>(() => Spki.Sha256([0x31, 0x00]));
        Assert.Throws<CertificateException>(() => Spki.Sha256([0x30, 0x84, 0xff, 0xff, 0xff, 0xff]));
        Assert.Throws<CertificateException>(() => Spki.Sha256([0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x01]));
    }

    [Fact]
    public void PinsCompareWithoutRegardToCase()
    {
        var pin = new string('a', 64);
        Assert.True(Spki.CheckPin(pin.ToUpperInvariant(), pin));
        Assert.False(Spki.CheckPin(new string('b', 64), pin));
        Assert.True(Spki.IsSha256Hex(pin));
        Assert.False(Spki.IsSha256Hex("abc"));
        Assert.False(Spki.IsSha256Hex(new string('g', 64)));
        Assert.Null(Spki.ShortFingerprint("abc"));
    }

    [Theory]
    [InlineData("localhost", true)]
    [InlineData("127.0.0.1", true)]
    [InlineData("127.255.0.9", true)]
    [InlineData("[::1]", true)]
    [InlineData("::ffff:127.0.0.1", true)]
    [InlineData("128.0.0.1", false)]
    [InlineData("127.0.0", false)]
    [InlineData("127.0.0.256", false)]
    [InlineData("+127.0.0.1", false)]
    [InlineData("shelf.example.org", false)]
    [InlineData("::2", false)]
    public void Loopback(string host, bool expected) => Assert.Equal(expected, Origins.IsLoopback(host));

    [Fact]
    public void OriginsAreComparedByTheirParts()
    {
        var a = Origins.OriginOf("HTTPS://Shelf.Example.org/x");
        Assert.Equal(new Origin("https", "shelf.example.org", 443), a);
        Assert.True(Origins.OnOrigin("https://shelf.example.org:443/y?z", a));
        Assert.False(Origins.OnOrigin("https://shelf.example.org:8443/y", a));
        Assert.False(Origins.OnOrigin("http://shelf.example.org/y", a));
        Assert.False(Origins.OnOrigin("nonsense", a));
        Assert.Throws<DocumentException>(() => Origins.OriginOf("https://user@shelf.example.org/"));
        Assert.Throws<DocumentException>(() => Origins.OriginOf("file:///etc"));
        Assert.Equal(new Origin("http", "[::1]", 8080), Origins.OriginOf("http://[::1]:8080/"));
        Assert.True(Origins.PlainHttpAllowed("http://127.0.0.1:1/"));
        Assert.False(Origins.PlainHttpAllowed("http://192.168.1.2/"));
        Assert.True(Origins.PlainHttpAllowed("https://192.168.1.2/"));
    }

    [Fact]
    public void QuotingAndTokens()
    {
        Assert.Equal("a%20b%2Fc%C3%A9~-_.", Origins.Quote("a b/cé~-_."));
        Assert.True(Origins.TokenOk("et_c8V1nQ0xYb"));
        Assert.False(Origins.TokenOk(string.Empty));
        Assert.False(Origins.TokenOk("a b"));
        Assert.False(Origins.TokenOk("a\u2028b"));
        Assert.False(Origins.TokenOk(new string('a', 4097)));
        Assert.Equal("application/json", Origins.MediaType("Application/JSON; charset=utf-8"));
    }
}
