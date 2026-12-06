// SPDX-License-Identifier: MIT

using Lantern.Server;
using Xunit;

namespace Lantern.Tests;

/// <summary>The cache of compressed documents (SPEC.md § 2.1): kept by digest and coding, bounded.</summary>
public sealed class CompressionCacheTests
{
    private static byte[] Bytes(byte n, int length = 1) => Enumerable.Repeat(n, length).ToArray();

    [Fact]
    public void ADocumentIsCompressedOncePerCodingAndDigest()
    {
        var cache = new CompressionCache();
        var calls = 0;
        byte[] Make(byte n)
        {
            calls++;
            return Bytes(n);
        }

        Assert.Equal(Bytes(1), cache.Packed("a", "gzip", () => Make(1)));
        Assert.Equal(Bytes(1), cache.Packed("a", "gzip", () => Make(2)));
        Assert.Equal(1, calls);
        Assert.Equal(Bytes(3), cache.Packed("a", "br", () => Make(3)));
        Assert.Equal(Bytes(4), cache.Packed("b", "gzip", () => Make(4)));
        Assert.Equal(3, calls);
    }

    [Fact]
    public void TheOldestEntryGoesOutFirstWhenThereAreTooMany()
    {
        var cache = new CompressionCache(maxEntries: 3);
        for (byte i = 0; i < 4; i++)
        {
            cache.Packed("d" + i, "gzip", () => Bytes(i));
        }

        Assert.Equal(3, cache.Count);
        var again = false;
        cache.Packed("d0", "gzip", () =>
        {
            again = true;
            return Bytes(0);
        });
        Assert.True(again);
    }

    [Fact]
    public void TheBytesKeptAreBounded()
    {
        var cache = new CompressionCache(maxBytes: 10, maxEntry: 6);
        cache.Packed("a", "gzip", () => Bytes(1, 6));
        cache.Packed("b", "gzip", () => Bytes(2, 6));
        Assert.Equal(1, cache.Count);
    }

    [Fact]
    public void AnEntryAboveTheLimitIsNotKept()
    {
        var cache = new CompressionCache(maxEntry: 4);
        Assert.Equal(Bytes(1, 5), cache.Packed("a", "gzip", () => Bytes(1, 5)));
        Assert.Equal(0, cache.Count);
    }

    [Fact]
    public void AFailedCompressionIsNotKept()
    {
        var cache = new CompressionCache();
        Assert.Throws<InvalidOperationException>(() => cache.Packed("a", "gzip", () => throw new InvalidOperationException()));
        Assert.Equal(0, cache.Count);
        Assert.Equal(Bytes(1), cache.Packed("a", "gzip", () => Bytes(1)));
    }
}
