// SPDX-License-Identifier: MIT

using System.Text.Json;
using System.Text.Json.Nodes;
using Xunit;

namespace Lantern.Tests;

/// <summary>The specification's test vectors (<c>spec/vectors</c>), the same ones the other languages read.</summary>
public class VectorTests
{
    private static long Code(string platform, JsonElement version)
    {
        var text = version.ValueKind == JsonValueKind.String ? version.GetString()! : version.GetRawText();
        switch (platform)
        {
            case "switch":
                return Profiles.SwitchVersionCode(text);
            case "vita" or "ps4":
                return Profiles.AppVerCode(text);
            case "3ds":
                var n = version.ValueKind == JsonValueKind.Number && version.TryGetInt64(out var v) ? v : -1;
                _ = Profiles.N3dsVersionName(n);
                return n;
            default:
                return version.ValueKind == JsonValueKind.Number && version.TryGetInt64(out var any)
                    ? any
                    : throw new DocumentException(string.Empty, "not a version");
        }
    }

    [Fact]
    public void VersionCodes()
    {
        var file = Spec.Vectors("version-codes");
        var cases = file.GetProperty("cases").EnumerateArray().ToArray();
        Assert.NotEmpty(cases);
        foreach (var c in cases)
        {
            var platform = c.GetProperty("platform").GetString()!;
            var code = Code(platform, c.GetProperty("version"));
            Assert.Equal(c.GetProperty("version_code").GetInt64(), code);
            if (platform == "3ds")
            {
                Assert.Equal(c.GetProperty("version_name").GetString(), Profiles.N3dsVersionName(code));
            }
        }

        var refused = file.GetProperty("refused").EnumerateArray().ToArray();
        Assert.NotEmpty(refused);
        foreach (var c in refused)
        {
            Assert.Throws<DocumentException>(() => Code(c.GetProperty("platform").GetString()!, c.GetProperty("version")));
        }
    }

    private static App AppOf(JsonElement value)
    {
        // The vectors give an app's decisive fields only: the others are filled in
        var node = JsonNode.Parse(value.GetRawText())!.AsObject();
        node["sha256"] = new string('0', 64);
        node["file"] = "file";
        return App.FromJson(JsonDocument.Parse(node.ToJsonString()).RootElement);
    }

    private static string[] Strings(JsonElement list) => [.. list.EnumerateArray().Select(e => e.GetString()!)];

    [Fact]
    public void NupPlacement()
    {
        // [L-A.1-2] [L-A.1-4] Where a nup is written, and in which parts
        var cases = Spec.Vectors("nup-placement").GetProperty("cases").EnumerateArray().ToArray();
        Assert.NotEmpty(cases);
        foreach (var c in cases)
        {
            var name = c.GetProperty("name").GetString();
            var got = Variants.NupFiles(
                c.GetProperty("title").GetString()!,
                c.GetProperty("app_id").GetString()!,
                c.GetProperty("version_code").GetInt64(),
                c.GetProperty("size").GetInt64(),
                c.GetProperty("fat32").GetBoolean());
            var want = c.GetProperty("files").EnumerateArray()
                .Select(f => new NupFile(f.GetProperty("path").GetString()!, f.GetProperty("size").GetInt64()))
                .ToArray();
            Assert.True(want.SequenceEqual(got), name);
            Assert.Equal(c.GetProperty("size").GetInt64(), got.Sum(f => f.Size));
        }
    }

    [Fact]
    public void AppInstallDecisions()
    {
        var file = Spec.Vectors("app-requires");
        var cases = file.GetProperty("install").EnumerateArray().ToArray();
        Assert.NotEmpty(cases);
        foreach (var c in cases)
        {
            var decision = Variants.Decide(
                AppOf(c.GetProperty("app")),
                Strings(c.GetProperty("formats")),
                Strings(c.GetProperty("satisfies")),
                [.. c.GetProperty("installed").EnumerateArray().Select(AppOf)]);
            var name = c.GetProperty("name").GetString();
            Assert.True(
                c.GetProperty("decision").GetString() == (decision.Installs ? "install" : "unavailable"),
                name);
            Assert.True(c.GetProperty("reasons").GetInt32() == decision.Reasons.Count, name);
        }

        var variants = file.GetProperty("variants");
        var apps = variants.GetProperty("apps").EnumerateArray().Select(AppOf).ToArray();
        Assert.Equal(variants.GetProperty("preferred").GetString(), Variants.Prefer(apps)?.Id);
        Assert.Null(Variants.Prefer([]));
    }

    [Fact]
    public void RatingCaps()
    {
        var file = Spec.Vectors("rating-caps");
        foreach (var system in file.GetProperty("ages").EnumerateObject())
        {
            foreach (var rating in system.Value.EnumerateObject())
            {
                Assert.Equal(rating.Value.GetInt32(), Ratings.AgeOfRating(system.Name, rating.Name));
            }
        }

        Assert.Null(Ratings.AgeOfRating("PEGI", "RP"));
        Assert.Null(Ratings.AgeOfRating("Unknown", "12"));
        foreach (var c in file.GetProperty("cases").EnumerateArray())
        {
            var ratings = c.GetProperty("ratings").EnumerateArray().Select(r => Rating.FromJson(r)).ToArray();
            var cap = RatingCap.FromJson(c.GetProperty("cap"));
            var name = c.GetProperty("name").GetString();
            int? age = c.GetProperty("age").ValueKind == JsonValueKind.Null ? null : c.GetProperty("age").GetInt32();
            Assert.True(age == Ratings.AgeOf(ratings, cap), name);
            Assert.True(c.GetProperty("hidden").GetBoolean() == Ratings.HiddenByCap(ratings, cap), name);
            Assert.False(Ratings.HiddenByCap(ratings), name);
        }
    }
}
