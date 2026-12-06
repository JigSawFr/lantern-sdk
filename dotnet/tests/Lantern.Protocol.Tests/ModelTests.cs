// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xunit;

namespace Lantern.Tests;

public class ModelTests
{
    private static JsonElement Parse(string json) => JsonDocument.Parse(json).RootElement.Clone();

    private static string Canon(JsonNode? node) => Encoding.UTF8.GetString(Canonical.Serialize(node));

    [Fact]
    public void AFieldThisVersionDoesNotKnowIsKept()
    {
        var json = """{"schema":1,"items":[],"next":null,"from_the_future":{"a":[1,2]}}""";
        var page = AppsPage.FromJson(Parse(json));
        Assert.Contains("from_the_future", page.Extra.Keys);
        Assert.Equal(Canon(JsonNode.Parse(json)), Canon(page.ToJson()));
    }

    [Fact]
    public void ANullStaysNullAndAnAbsenceStaysAbsent()
    {
        var withNull = """{"schema":1,"titles":[],"unknown":[],"next":null}""";
        var without = """{"schema":1,"titles":[],"unknown":[]}""";
        Assert.Equal(Canon(JsonNode.Parse(withNull)), Canon(Titles.FromJson(Parse(withNull)).ToJson()));
        Assert.Equal(Canon(JsonNode.Parse(without)), Canon(Titles.FromJson(Parse(without)).ToJson()));
    }

    [Fact]
    public void ADocumentOfTheWrongShapeIsRefusedWithWhere()
    {
        var error = Assert.Throws<DocumentException>(() => AppsPage.FromJson(Parse("""{"schema":"one","items":[]}""")));
        Assert.Contains("AppsPage.schema", error.Where, StringComparison.Ordinal);
        Assert.Throws<DocumentException>(() => AppsPage.FromJson(Parse("[]")));
        var missing = Assert.Throws<DocumentException>(() => AppsPage.FromJson(Parse("""{"schema":1}""")));
        Assert.Contains("items", missing.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void ANumberWithAFractionIsNotAnInteger()
    {
        Assert.Throws<DocumentException>(() => AppsPage.FromJson(Parse("""{"schema":1.5,"items":[],"next":null}""")));
        Assert.Equal(1, AppsPage.FromJson(Parse("""{"schema":1.0,"items":[],"next":null}""")).Schema);
    }

    [Fact]
    public void ANameThatIsNoDocumentIsNotRead()
    {
        Assert.Null(Documents.RoundTrip("nothing", Parse("{}")));
    }

    [Fact]
    public void AnOpenVocabularyIsReadAsTheSpecificationSays()
    {
        var page = HomebrewPage.FromJson(Parse(Spec.ExampleText("homebrew-page")));
        var port = page.Items.First(h => h.Kind == "port" && h.Port is not null);
        Assert.Equal("port", port.EffectiveKind);
        Assert.Equal(port.Port!.Assets, port.Port.EffectiveAssets);

        var odd = JsonNode.Parse(port.ToJson().ToJsonString())!.AsObject();
        odd["kind"] = "from-the-future";
        odd["port"]!["assets"] = "from-the-future";
        var read = Homebrew.FromJson(Parse(odd.ToJsonString()));
        Assert.Equal("app", read.EffectiveKind);
        Assert.Equal("user_owned", read.Port!.EffectiveAssets);
        Assert.Equal("from-the-future", read.Kind);
    }

    [Fact]
    public void AKindThatIsMissingIsAnApp()
    {
        var entry = JsonNode.Parse(HomebrewPage.FromJson(Parse(Spec.ExampleText("homebrew-page"))).Items[0].ToJson().ToJsonString())!.AsObject();
        entry.Remove("kind");
        Assert.Equal("app", Homebrew.FromJson(Parse(entry.ToJsonString())).EffectiveKind);
    }

    [Fact]
    public void AGenreItDoesNotKnowIsOther()
    {
        var node = JsonNode.Parse(Spec.ExampleText("title"))!.AsObject();
        node["genres"] = new JsonArray("puzzle", "from-the-future", "puzzle");
        Assert.Equal(["puzzle", "other"], Title.FromJson(Parse(node.ToJsonString())).EffectiveGenres);
    }

    [Fact]
    public void ARequiredDataIsAFileOrAGroup()
    {
        var file = RequiredData.FromJson(Parse("""{"path":"data/a.bin","size":10,"accept":[{"sha256":"0000000000000000000000000000000000000000000000000000000000000000","label":"1.0"}],"hint":"Where the game is."}"""));
        Assert.IsType<RequiredFile>(file);
        var group = RequiredData.FromJson(Parse("""{"one_of":[[{"path":"data/a.bin","size":10,"accept":[{"sha256":"0000000000000000000000000000000000000000000000000000000000000000","label":"1.0"}],"hint":"Where the game is."}]],"hint":"Either."}"""));
        Assert.IsType<RequiredDataGroup>(group);
    }
}
