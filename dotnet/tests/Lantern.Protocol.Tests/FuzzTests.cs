// SPDX-License-Identifier: MIT

using System.Text;
using Xunit;

namespace Lantern.Tests;

/// <summary>
/// Seeded fuzzing of what reads bytes from a peer: a JSON document and a relative path. The same targets as the
/// Go library's Fuzz* tests, without a fuzzing engine: a fixed seed and a mutation of known inputs, so a failure
/// repeats.
/// </summary>
public sealed class FuzzTests
{
    private const int Rounds = 4000;

    private static readonly string[] JsonSeeds =
    [
        "{}", "[1,2.5,\"x\",null,true]", "{\"a\":{\"b\":[{}]}}", "{\"a\":\"\U0001F600\"}", "9007199254740991", "\"\\ud800\"",
    ];

    private static readonly string[] PathSeeds =
    [
        "v1/blobs/sha256/ab", "../x", "/x", "a:b", "a/../b", "a\\b", "a?b", "a#b", string.Empty, "é/ü", "a/./b",
    ];

    private static readonly string[] Splices =
    [
        "{", "}", "[", "]", "\"", "\\u", "1e400", "-0", "ÿ", "\\ud800", "\n", "\0",
    ];

    [Fact]
    public void LoadIsADocumentOrADocumentException()
    {
        var next = Prng(0x4C414E54);
        for (var i = 0; i < Rounds; i++)
        {
            var raw = Encoding.UTF8.GetBytes(Mutate(next, JsonSeeds[(int)(next() % (uint)JsonSeeds.Length)]));
            System.Text.Json.JsonElement value;
            try
            {
                value = LanternJson.Load(raw);
            }
            catch (DocumentException)
            {
                continue;
            }

            // A loaded value has a canonical form, which loads again and is stable.
            var first = Canonical.Serialize(value);
            try
            {
                var again = LanternJson.Load(first);
                Assert.Equal(first, Canonical.Serialize(again));
            }
            catch (DocumentException e)
            {
                Assert.True(e.Message.Contains("2**53", StringComparison.Ordinal), Encoding.UTF8.GetString(first) + ": " + e.Message);
            }
        }
    }

    [Theory]
    [InlineData("1e400")]
    [InlineData("-1e400")]
    [InlineData("{\"a\":[1e999]}")]
    public void ANumberBeyondADoubleIsNotADocument(string text) =>
        Assert.Throws<DocumentException>(() => LanternJson.Load(Encoding.UTF8.GetBytes(text)));

    [Fact]
    public void RelativeOkNeverNamesAnotherAddress()
    {
        var next = Prng(11);
        for (var i = 0; i < Rounds; i++)
        {
            var path = Mutate(next, PathSeeds[(int)(next() % (uint)PathSeeds.Length)]);
            if (!StaticLayout.RelativeOk(path))
            {
                continue;
            }

            Assert.False(path.StartsWith('/'), path);
            Assert.False(path.Length > 1 && char.IsAsciiLetter(path[0]) && path.IndexOf(':', StringComparison.Ordinal) > 0
                && path.Take(path.IndexOf(':', StringComparison.Ordinal)).All(c => char.IsAsciiLetterOrDigit(c) || c is '+' or '.' or '-'), path);
            Assert.DoesNotContain("..", path.Split('/'));
            Assert.False(path.Any(c => c is '\\' or '?' or '#' or '\u007f' || c < ' '), path);
        }
    }

    /// <summary>xorshift32: the same sequence on every run.</summary>
    private static Func<uint> Prng(uint seed)
    {
        var s = seed == 0 ? 1u : seed;
        return () =>
        {
            s ^= s << 13;
            s ^= s >> 17;
            s ^= s << 5;
            return s;
        };
    }

    private static string Mutate(Func<uint> next, string seed)
    {
        var text = seed;
        for (var n = (int)(next() % 5); n > 0; n--)
        {
            var at = (int)(next() % (uint)(text.Length + 1));
            switch (next() % 4)
            {
                case 0:
                    text = text[..at] + (char)(next() % 256) + (at < text.Length ? text[(at + 1)..] : string.Empty);
                    break;
                case 1:
                    text = text[..at] + (char)(next() % 256) + text[at..];
                    break;
                case 2:
                    text = text[..at] + text[Math.Min(text.Length, at + 1 + (int)(next() % 3))..];
                    break;
                default:
                    text = text[..at] + Splices[(int)(next() % (uint)Splices.Length)] + text[at..];
                    break;
            }
        }

        return text;
    }
}
