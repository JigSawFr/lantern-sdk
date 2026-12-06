// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json.Nodes;
using Xunit;

namespace Lantern.Tests;

public class CanonicalTests
{
    public static TheoryData<string> VectorNames()
    {
        var data = new TheoryData<string>();
        foreach (var c in Spec.Vectors("canonical-json").GetProperty("cases").EnumerateArray())
        {
            data.Add(c.GetProperty("name").GetString()!);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(VectorNames))]
    public void VectorsOfTheSpecification(string name)
    {
        var c = Spec.Vectors("canonical-json").GetProperty("cases").EnumerateArray()
            .Single(x => x.GetProperty("name").GetString() == name);
        var value = LanternJson.Load(Encoding.UTF8.GetBytes(c.GetProperty("json").GetString()!));
        var got = Canonical.Serialize(value);
        Assert.Equal(c.GetProperty("canonical").GetString(), Encoding.UTF8.GetString(got));
        Assert.Equal(c.GetProperty("sha256").GetString(), Digests.Sha256Hex(got));
    }

    [Theory]
    [InlineData("0", 0.0)]
    [InlineData("1", 1.0)]
    [InlineData("-1", -1.0)]
    [InlineData("0.5", 0.5)]
    [InlineData("100", 100.0)]
    [InlineData("1e+21", 1e21)]
    [InlineData("1e-7", 1e-7)]
    [InlineData("0.000001", 1e-6)]
    [InlineData("123456789012345680000", 123456789012345678901.0)]
    [InlineData("1.5e+300", 1.5e300)]
    [InlineData("5e-324", 5e-324)]
    [InlineData("4.5", 4.5)]
    [InlineData("-0.1", -0.1)]
    [InlineData("1.7976931348623157e+308", double.MaxValue)]
    [InlineData("100000000000000000000", 1e20)]
    public void NumbersAsEcmaScriptWritesThem(string want, double x) =>
        Assert.Equal(want, Canonical.Number(x));

    [Theory]
    [InlineData(double.NaN)]
    [InlineData(double.PositiveInfinity)]
    [InlineData(double.NegativeInfinity)]
    public void NumberRefusesWhatJsonDoesNotHave(double x) =>
        Assert.Throws<ArgumentException>(() => Canonical.Number(x));

    [Fact]
    public void RefusesWhatIsNotJson() =>
        Assert.Throws<ArgumentException>(() => Canonical.Serialize(JsonValue.Create(double.NaN)));

    [Fact]
    public void SerializesATree()
    {
        var tree = new JsonObject { ["b"] = 1, ["a"] = new JsonArray("x", null, true), ["\U0001F600"] = 1.5, ["\uFF5E"] = 2 };
        // Members by UTF-16 code units: the emoji's surrogate (D83D) sorts before U+FF5E
        Assert.Equal("{\"a\":[\"x\",null,true],\"b\":1,\"\U0001F600\":1.5,\"\uFF5E\":2}",
            Encoding.UTF8.GetString(Canonical.Serialize(tree)));
    }
}

public class LoadTests
{
    private static byte[] Utf8(string text) => Encoding.UTF8.GetBytes(text);

    public static TheoryData<string, string> Refused() => new()
    {
        { "nested too deep", new string('[', 17) + new string(']', 17) },
        { "integer beyond I-JSON", "{\"a\": 9007199254740992}" },
        { "a name twice", "{\"a\": 1, \"a\": 2}" },
        { "a lone surrogate", "{\"a\": \"\\ud800\"}" },
        { "a lone low surrogate", "{\"a\": \"\\udc00x\"}" },
        { "a cut document", "{\"a\": " },
        { "data after", "{} {}" },
        { "NaN", "{\"a\": NaN}" },
        { "a string too long", "{\"x\": \"" + new string('a', 4097) + "\"}" },
        { "a name too long", "{\"name\": \"" + new string('a', 513) + "\"}" },
        { "too many items", "{\"items\": [" + string.Concat(Enumerable.Repeat("0,", 1000)) + "0]}" },
        { "a comment", "{\"a\": 1 /* x */}" },
        { "a trailing comma", "{\"a\": 1,}" },
    };

    public static TheoryData<string, string> Taken() => new()
    {
        { "16 deep", new string('[', 16) + new string(']', 16) },
        { "a pair", "{\"a\": \"\U0001F600\"}" },
        { "an escaped backslash then u", "{\"a\": \"\\\\ud800\"}" },
        { "2^53-1", "{\"a\": 9007199254740991, \"b\": -9007199254740991, \"c\": 1.5e300}" },
        { "1000 items", "{\"items\": [" + string.Concat(Enumerable.Repeat("0,", 999)) + "0]}" },
    };

    [Theory]
    [MemberData(nameof(Refused))]
    public void KeepsToTheLimits(string _, string raw) =>
        Assert.Throws<DocumentException>(() => LanternJson.Load(Utf8(raw)));

    [Theory]
    [MemberData(nameof(Taken))]
    public void TakesWhatIsWithinThem(string _, string raw) =>
        LanternJson.Load(Utf8(raw));

    [Fact]
    public void RefusesBadUtf8() =>
        Assert.Throws<DocumentException>(() => LanternJson.Load([(byte)'{', (byte)'"', (byte)'a', (byte)'"', (byte)':', (byte)'"', 0xFF, (byte)'"', (byte)'}']));

    [Fact]
    public void KeepsTheByteLimit()
    {
        var e = Assert.Throws<DocumentException>(() => LanternJson.Load(Utf8("{\"a\": 1}"), new LoadOptions { Limit = 3 }));
        Assert.Equal("document", e.Where);
    }

    [Fact]
    public void ErrorsNameTheDocument()
    {
        var e = Assert.Throws<DocumentException>(() => LanternJson.Load(Utf8("{"), new LoadOptions { Where = "handshake" }));
        Assert.StartsWith("handshake: not JSON", e.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void CanonicalFormIsStable()
    {
        var value = LanternJson.Load(Utf8("{\"z\": [1.0, 2.50, {\"b\": 1e2, \"a\": null}], \"y\": \"\\u00e9\\n\"}"));
        var once = Canonical.Serialize(value);
        var again = Canonical.Serialize(LanternJson.Load(once));
        Assert.Equal(once, again);
        Assert.Equal("{\"y\":\"é\\n\",\"z\":[1,2.5,{\"a\":null,\"b\":100}]}", Encoding.UTF8.GetString(once));
    }
}

public class TextTests
{
    [Fact]
    public void PrintableAndClip()
    {
        Assert.Equal("ab[31mc\nd", Text.Printable("a\0b\u001b[31mc\u0085\nd\u007f", 100));
        Assert.Equal("h", Text.Clip("héllo", 2));
        Assert.Equal("hé", Text.Clip("héllo", 3));
        Assert.Equal("a", Text.Clip("a\U0001F600", 4));
        Assert.Equal("a\U0001F600", Text.Clip("a\U0001F600", 5));
    }
}

public class DigestTests
{
    private const string Abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    [Fact]
    public void Sha256AndTheDigestField()
    {
        Assert.Equal(Abc, Digests.Sha256Hex("abc"u8));
        var field = Digests.FormatDigest(Abc);
        Assert.Equal("sha-256=:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=:", field);
        Assert.Equal(Abc, Digests.DigestSha256(field));
        Assert.Equal(Abc, Digests.DigestSha256("sha-512=:AAAA:, " + field + ";x=1"));
        Assert.Equal(Abc, Digests.DigestSha256(Digests.FormatDigest(Abc.ToUpperInvariant())));
    }

    [Theory]
    [InlineData("")]
    [InlineData("sha-256=:AAAA:")]
    [InlineData("sha-256=ungWv48Bz")]
    [InlineData("sha-256=:!!!!:")]
    [InlineData("SHA-256=:AAAA:")]
    public void MalformedDigestsGiveNothing(string bad) =>
        Assert.Equal(string.Empty, Digests.DigestSha256(bad));

    [Fact]
    public void FormatRefusesWhatIsNotHex() =>
        Assert.Throws<ArgumentException>(() => Digests.FormatDigest("zz"));

    [Fact]
    public async Task StreamedDigestCountsBytes()
    {
        using var a = new Sha256("a"u8.ToArray());
        a.Write("bc"u8);
        Assert.Equal(Abc, a.Hex());
        Assert.Equal(3, a.Size);
        using var stream = new MemoryStream("abc"u8.ToArray());
        using var r = await Digests.Sha256StreamAsync(stream, TestContext.Current.CancellationToken);
        Assert.Equal(Abc, r.Hex());
    }
}
