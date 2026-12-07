// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using Xunit;

namespace Lantern.Tests;

/// <summary>Device keys and signed requests (SPEC.md § 5.4) against the vectors <c>signatures</c> and <c>ed25519-refused</c>, the ones the other languages read.</summary>
public sealed class SignatureTests
{
    private static string? Header(JsonElement request, string name) =>
        request.GetProperty("headers").TryGetProperty(name, out var v) ? v.GetString() : null;

    private static SigningKey VectorKey(JsonElement file) =>
        SigningKey.FromSeed(Convert.FromHexString(file.GetProperty("key").GetProperty("seed").GetString()!));

    private static string? Check(JsonElement request, SigningKey key, NonceCache cache, double now)
    {
        var headers = new RequestHeaders(Header(request, "Authorization"), Header(request, "Content-Digest"), Header(request, "Signature-Input"), Header(request, "Signature"));
        try
        {
            Signatures.VerifyRequest(
                request.GetProperty("method").GetString()!,
                Signatures.TargetUri(request.GetProperty("uri").GetString()!),
                headers,
                key.PublicKey.Span,
                headers.Authorization is not null,
                request.GetProperty("body").GetString()!.Length > 0,
                cache,
                now);
            return null;
        }
        catch (SignatureRefusedException refused)
        {
            return refused.Code;
        }
    }

    [Fact]
    public void TheKeyOfTheVectors()
    {
        var file = Spec.Vectors("signatures");
        var key = VectorKey(file);
        var expected = file.GetProperty("key");
        Assert.Equal(expected.GetProperty("public_key").GetString(), key.PublicKeyBase64);
        Assert.Equal(expected.GetProperty("keyid").GetString(), key.KeyId);
        Assert.Equal(expected.GetProperty("short_fingerprint").GetString(), key.Fingerprint);
        Assert.Equal("ed25519", key.Document.Alg);
        Assert.Equal(key.PublicKeyBase64, key.Document.PublicKey);
        Assert.Equal(key.KeyId, SigningKey.FromSeedBase64(key.SeedBase64).KeyId);
        Assert.DoesNotContain(key.SeedBase64, key.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void SignedRequestsMatchTheVectors()
    {
        var file = Spec.Vectors("signatures");
        var key = VectorKey(file);
        foreach (var c in file.GetProperty("accepted").EnumerateArray())
        {
            var input = Header(c, "Signature-Input")!;
            var nonce = System.Text.RegularExpressions.Regex.Match(input, "nonce=\"([^\"]+)\"").Groups[1].Value;
            var signed = key.SignRequest(
                c.GetProperty("method").GetString()!,
                c.GetProperty("uri").GetString()!,
                Header(c, "Authorization"),
                Encoding.UTF8.GetBytes(c.GetProperty("body").GetString()!),
                file.GetProperty("server_time").GetInt64(),
                nonce);
            var name = c.GetProperty("name").GetString();
            Assert.True(input == signed.SignatureInput, name);
            Assert.True(Header(c, "Signature") == signed.Signature, name);
            Assert.True(Header(c, "Content-Digest") == signed.ContentDigest, name);
        }
    }

    [Fact]
    public void AServerTakesTheAcceptedAndRefusesTheRest()
    {
        var file = Spec.Vectors("signatures");
        var key = VectorKey(file);
        var now = (double)file.GetProperty("server_time").GetInt64();
        var accepted = file.GetProperty("accepted").EnumerateArray().ToArray();
        var cache = new NonceCache();
        foreach (var c in accepted)
        {
            Assert.Null(Check(c, key, cache, now));
        }

        var refused = file.GetProperty("refused").EnumerateArray().ToArray();
        Assert.NotEmpty(refused);
        foreach (var c in refused)
        {
            var fresh = new NonceCache();
            if (c.TryGetProperty("after", out var after))
            {
                foreach (var name in after.EnumerateArray())
                {
                    var earlier = accepted.First(a => a.GetProperty("name").GetString() == name.GetString());
                    Assert.Null(Check(earlier, key, fresh, now));
                }
            }

            Assert.True(c.GetProperty("code").GetString() == Check(c.GetProperty("request"), key, fresh, now), c.GetProperty("name").GetString());
        }
    }

    [Fact]
    public void SmallOrderAndMalleableSignaturesAreRefused()
    {
        var file = Spec.Vectors("ed25519-refused");
        var cases = file.GetProperty("cases").EnumerateArray().ToArray();
        Assert.NotEmpty(cases);
        foreach (var c in cases)
        {
            Assert.True(
                c.GetProperty("verifies").GetBoolean() == Signatures.Ed25519Verify(
                    Convert.FromHexString(c.GetProperty("public_key").GetString()!),
                    Encoding.UTF8.GetBytes(c.GetProperty("message").GetString()!),
                    Convert.FromHexString(c.GetProperty("signature").GetString()!)),
                c.GetProperty("name").GetString());
        }

        var small = file.GetProperty("small_order").EnumerateArray().Select(s => Convert.FromHexString(s.GetString()!)).ToArray();
        Assert.Equal(8, small.Length);
        foreach (var a in small)
        {
            foreach (var r in small)
            {
                var signature = r.Concat(new byte[32]).ToArray();
                foreach (var m in file.GetProperty("messages").EnumerateArray())
                {
                    Assert.False(Signatures.Ed25519Verify(a, Encoding.UTF8.GetBytes(m.GetString()!), signature));
                }
            }
        }

        Assert.False(file.GetProperty("small_order_pairs_verify").GetBoolean());
    }

    [Fact]
    public void SizesAreChecked()
    {
        var key = SigningKey.FromSeed(Enumerable.Repeat((byte)7, 32).ToArray());
        var message = Encoding.UTF8.GetBytes("Lantern");
        var signature = key.Sign(message);
        Assert.True(Signatures.Ed25519Verify(key.PublicKey.Span, message, signature));
        Assert.False(Signatures.Ed25519Verify(key.PublicKey.Span, Encoding.UTF8.GetBytes("Lantern!"), signature));
        Assert.False(Signatures.Ed25519Verify(key.PublicKey.Span, message, signature.AsSpan(1)));
        Assert.False(Signatures.Ed25519Verify(key.PublicKey.Span[1..], message, signature));
        Assert.Throws<DocumentException>(() => SigningKey.FromSeed(new byte[] { 1, 2, 3 }));
        Assert.Throws<DocumentException>(() => SigningKey.FromSeedBase64("AAAA"));
        Assert.Throws<DocumentException>(() => SigningKey.FromSeedBase64("not base64!"));
    }

    [Fact]
    public void GeneratedKeysTakeTheEntropyTheyAreGiven()
    {
        var a = SigningKey.Generate(buffer => buffer.Fill(9));
        var b = SigningKey.Generate(buffer => buffer.Fill(9));
        Assert.Equal(a.KeyId, b.KeyId);
        Assert.NotEqual(SigningKey.Generate().KeyId, SigningKey.Generate().KeyId);
    }

    [Fact]
    public void TargetUrisAndAcceptSignature()
    {
        Assert.Equal("https://shelf.example.org/a/b?x=%2F&y=1", Signatures.TargetUri("HTTPS://Shelf.Example.org:443/a/b?x=%2F&y=1#frag"));
        Assert.Equal("http://h:8080/", Signatures.TargetUri("http://h:8080"));
        Assert.Equal("http://[::1]/x", Signatures.TargetUri("http://[::1]:80/x"));
        Assert.Throws<DocumentException>(() => Signatures.TargetUri("ftp://h/"));
        Assert.Throws<DocumentException>(() => Signatures.TargetUri("https://u@h/"));
        Assert.Throws<DocumentException>(() => Signatures.TargetUri("/relative"));
        Assert.Equal("https://shelf.example.org/x?y", Signatures.ReceivedUri("https", "Shelf.example.org", "/x?y"));
        Assert.Throws<DocumentException>(() => Signatures.ReceivedUri("https", "a/b", "/x"));
        var header = Signatures.AcceptSignatureHeader(true, true, "abc");
        var parsed = Signatures.ParseAcceptSignature(header)!;
        Assert.Equal(["@method", "@target-uri", "authorization", "content-digest"], parsed.Components);
        Assert.Equal("abc", parsed.KeyId);
        Assert.Equal("ed25519", parsed.Alg);
        Assert.Null(Signatures.ParseAcceptSignature("sig=()"));
        Assert.Null(Signatures.ParseAcceptSignature(null));
        Assert.Equal("abc", Signatures.ParseAcceptSignature("other=(\"@method\"), " + header)!.KeyId);
    }

    [Fact]
    public void ANonceIs16BytesInBase64UrlAndABadOneIsNotSigned()
    {
        var nonce = Signatures.NewNonce(Enumerable.Range(0, 16).Select(i => (byte)(i * 16)).ToArray());
        Assert.Equal(22, nonce.Length);
        Assert.Throws<DocumentException>(() => Signatures.NewNonce(new byte[] { 1, 2 }));
        var key = SigningKey.FromSeed(Enumerable.Repeat((byte)1, 32).ToArray());
        Assert.Throws<DocumentException>(() => key.SignRequest("get", "https://h/", null, [], 1, "short"));
    }

    [Fact]
    public void TheNonceCacheRefusesRatherThanEvicts()
    {
        var cache = new NonceCache(keep: 10, limit: 3);
        Assert.True(cache.Take("k", "a", 0));
        Assert.False(cache.Take("k", "a", 1));
        Assert.True(cache.Take("k", "b", 2));
        Assert.True(cache.Take("k", "c", 3));

        // Full of live nonces: a new one is refused, none goes before its time
        Assert.Throws<NonceCacheFullException>(() => cache.Take("k", "d", 4));
        Assert.Equal(3, cache.Count);
        Assert.False(cache.Take("k", "a", 9));
        Assert.False(cache.Take("k", "c", 9));

        // The window is over: they go, and room is made
        Assert.True(cache.Take("k", "d", 11)); // a went at 10
        Assert.Equal(3, cache.Count);
        Assert.True(cache.Take("k", "a", 13)); // b and c went at 12 and 13
        Assert.Equal(2, cache.Count);

        // Another key's nonce is another nonce
        Assert.True(new NonceCache().Take("k2", "a", 0));
    }

    [Fact]
    public void OneKeyCannotFillTheNonceCacheForTheOthers()
    {
        var cache = new NonceCache(keep: 10, limit: 8); // a key holds 6 at most
        for (var i = 0; i < 6; i++)
        {
            Assert.True(cache.Take("noisy", "n" + i, 0));
        }

        Assert.Throws<NonceCacheFullException>(() => cache.Take("noisy", "n6", 0));

        // The others still get in, and the noisy one's own are still replays
        Assert.True(cache.Take("quiet", "n6", 0));
        Assert.False(cache.Take("noisy", "n0", 1));

        // Its share is given back with the window
        Assert.True(cache.Take("noisy", "n7", 11));
        Assert.Equal(1, cache.Count);
    }

    [Fact]
    public void TheHeadersOfARequestAreCapped()
    {
        var key = SigningKey.FromSeed(Enumerable.Repeat((byte)1, 32).ToArray());
        string? Run(RequestHeaders headers)
        {
            try
            {
                Signatures.VerifyRequest("GET", "https://h/", headers, key.PublicKey.Span, false, false, new NonceCache(), 0);
                return null;
            }
            catch (SignatureRefusedException r)
            {
                return r.Code;
            }
        }

        Assert.Equal("signature_required", Run(new RequestHeaders()));
        Assert.Equal("signature_invalid", Run(new RequestHeaders(SignatureInput: new string('x', 2000), Signature: "y")));
        Assert.Equal("signature_invalid", Run(new RequestHeaders(SignatureInput: "x", Signature: "y")));
    }
}
