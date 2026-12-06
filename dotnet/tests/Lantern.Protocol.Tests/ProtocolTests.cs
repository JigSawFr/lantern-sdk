// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using Xunit;

namespace Lantern.Tests;

public class DocumentsTests
{
    private static JsonElement Parse(string json) => JsonDocument.Parse(json).RootElement.Clone();

    [Fact]
    public void SchemaOfIsAnIntegerOfOneOrMore()
    {
        Assert.Equal(1, Documents.SchemaOf(Parse("""{"schema":1}""")));
        Assert.Equal(7, Documents.SchemaOf(Parse("""{"schema":7.0}""")));
        Assert.Throws<DocumentException>(() => Documents.SchemaOf(Parse("""{"schema":0}""")));
        Assert.Throws<DocumentException>(() => Documents.SchemaOf(Parse("""{"schema":"1"}""")));
        Assert.Throws<DocumentException>(() => Documents.SchemaOf(Parse("""{"schema":1.5}""")));
        Assert.Throws<DocumentException>(() => Documents.SchemaOf(Parse("{}")));
        Assert.Throws<DocumentException>(() => Documents.SchemaOf(Parse("[]")));
    }

    [Fact]
    public void ADocumentOfANewerSchemaIsAbsent()
    {
        var newer = Parse("""{"schema":2,"items":"not even the shape","next":null}""");
        Assert.True(Documents.IsNewer(newer));
        Assert.Null(Documents.Read(newer, AppsPage.FromJson));
        Assert.NotNull(Documents.Read(Parse("""{"schema":1,"items":[],"next":null}"""), AppsPage.FromJson));
        Assert.Null(Documents.Parse("""{"schema":3}"""u8, AppsPage.FromJson));
        Assert.NotNull(Documents.Parse("""{"schema":1,"items":[],"next":null}"""u8, AppsPage.FromJson));
        Assert.Throws<DocumentException>(() => Documents.Parse("not json"u8, AppsPage.FromJson));
    }

    [Fact]
    public void ANewerSchemaErrorSaysWhat()
    {
        var error = new NewerSchemaException("apps", 2);
        Assert.Contains("apps", error.Message, StringComparison.Ordinal);
        Assert.Equal(2, error.Schema);
    }
}

public class ProblemTests
{
    private static byte[] Body(string code, string? detail = "Gone for good", int status = 410) =>
        Encoding.UTF8.GetBytes($$"""{"schema":1,"title":"T","status":{{status}},"code":"{{code}}","detail":{{JsonSerializer.Serialize(detail)}}}""");

    [Theory]
    [InlineData(400, ProblemKind.BadRequest)]
    [InlineData(405, ProblemKind.BadRequest)]
    [InlineData(416, ProblemKind.BadRequest)]
    [InlineData(401, ProblemKind.Unauthorized)]
    [InlineData(403, ProblemKind.Forbidden)]
    [InlineData(404, ProblemKind.NotFound)]
    [InlineData(409, ProblemKind.Conflict)]
    [InlineData(410, ProblemKind.Gone)]
    [InlineData(412, ProblemKind.PreconditionFailed)]
    [InlineData(413, ProblemKind.TooLarge)]
    [InlineData(422, ProblemKind.Unprocessable)]
    [InlineData(429, ProblemKind.SlowDown)]
    [InlineData(500, ProblemKind.ServerError)]
    [InlineData(502, ProblemKind.ServerError)]
    [InlineData(503, ProblemKind.Unavailable)]
    [InlineData(302, ProblemKind.Other)]
    public void AnAnswerIsItsStatusWhateverItsBody(int status, ProblemKind kind)
    {
        Assert.Equal(kind, ProblemException.From(status, []).Kind);
        Assert.Equal(kind, ProblemException.From(status, "<html>"u8).Kind);
        Assert.Equal(kind, ProblemException.From(status, Body("a_code_of_the_future", status: status)).Kind);
    }

    [Theory]
    [InlineData(401, "signature_required", ProblemKind.SignatureRequired)]
    [InlineData(401, "signature_invalid", ProblemKind.SignatureInvalid)]
    [InlineData(401, "signature_expired", ProblemKind.SignatureExpired)]
    [InlineData(401, "signature_replayed", ProblemKind.SignatureReplayed)]
    [InlineData(403, "account_frozen", ProblemKind.AccountFrozen)]
    public void ACodeRefinesA401OrA403(int status, string code, ProblemKind kind)
    {
        var error = ProblemException.From(status, Body(code, status: status));
        Assert.Equal(kind, error.Kind);
        Assert.Equal(code, error.Code);
        Assert.Equal(kind is not ProblemKind.AccountFrozen, error.IsSignature);
    }

    [Fact]
    public void ACodeTheLibraryDoesNotKnowIsReadByItsStatus()
    {
        var error = ProblemException.From(404, Body("a_code_of_the_future", status: 404));
        Assert.Null(error.Code);
        Assert.NotNull(error.Problem);
        Assert.Equal("a_code_of_the_future", error.Problem.Code);
    }

    [Fact]
    public void TheDetailIsBoundedAndWithoutControlCharacters()
    {
        var error = ProblemException.From(404, Body("not_found", "bad\u0007 news\n" + new string('x', 2000), 404));
        Assert.NotNull(error.Detail);
        Assert.True(Encoding.UTF8.GetByteCount(error.Detail) <= 512);
        Assert.DoesNotContain('\u0007', error.Detail);
        Assert.Contains("bad news", error.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("30", 30L)]
    [InlineData(" 7 ", 7L)]
    [InlineData("-1", null)]
    [InlineData("soon", null)]
    [InlineData("", null)]
    [InlineData("99999999999", null)]
    [InlineData(null, null)]
    public void RetryAfterIsSeconds(string? header, long? seconds)
    {
        Assert.Equal(seconds, ProblemException.From(429, [], header).RetryAfter);
    }
}

public class UidTests
{
    [Fact]
    public void AUuidHasItsCanonicalForm()
    {
        Assert.True(Uid.IsUuid("018f3c5e-7b1a-7cc2-9d4e-0123456789ab"));
        Assert.True(Uid.IsUuid("018F3C5E-7B1A-7CC2-9D4E-0123456789AB"));
        Assert.False(Uid.IsUuid("018f3c5e7b1a7cc29d4e0123456789ab"));
        Assert.False(Uid.IsUuid("018f3c5e-7b1a-7cc2-9d4e-0123456789a"));
        Assert.False(Uid.IsUuid("018f3c5e-7b1a-7cc2-9d4e-0123456789ag"));
    }

    [Fact]
    public void AVersion4FromSixteenRandomBytes()
    {
        var id = Uid.V4(new byte[16].Select(_ => (byte)0xff).ToArray());
        Assert.Equal("ffffffff-ffff-4fff-bfff-ffffffffffff", id);
        Assert.Equal("00000000-0000-4000-8000-000000000000", Uid.V4(new byte[16]));
        Assert.Throws<ArgumentException>(() => Uid.V4(new byte[15]));
    }

    [Fact]
    public void AVersion7FromTheClockAndTenRandomBytes()
    {
        var id = Uid.V7(0x018f3c5e7b1aL, new byte[10]);
        Assert.Equal("018f3c5e-7b1a-7000-8000-000000000000", id);
        Assert.True(Uid.IsUuid(Uid.V7(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), new byte[10])));
        Assert.Throws<ArgumentException>(() => Uid.V7(0, new byte[9]));
        Assert.Throws<ArgumentOutOfRangeException>(() => Uid.V7(-1, new byte[10]));
        Assert.Throws<ArgumentOutOfRangeException>(() => Uid.V7(1L << 48, new byte[10]));
    }
}

public class VocabularyTests
{
    [Fact]
    public void TheVocabulariesTheSchemasEnumerateAreThere()
    {
        Assert.Contains("adventure", Vocabulary.Genres);
        Assert.Contains("other", Vocabulary.Genres);
        Assert.Contains("library", Vocabulary.Scopes);
        Assert.Contains("not_found", Vocabulary.ErrorCodes);
        Assert.Contains("account", Vocabulary.SaveKinds);
        Assert.Contains("vulkan", Vocabulary.GpuNames);
        Assert.NotEmpty(Vocabulary.AccountStates);
        Assert.NotEmpty(Vocabulary.RequestStatuses);
        Assert.Contains("library", Vocabulary.Families);
        Assert.Equal(32, Vocabulary.CodeAlphabet.Length);
    }

    [Theory]
    [InlineData("org.example.frostline", true)]
    [InlineData("org.example", true)]
    [InlineData("example", false)]
    [InlineData("Org.example.app", false)]
    [InlineData("org..example", false)]
    [InlineData("org.example.app\n", false)]
    [InlineData("", false)]
    public void HomebrewIds(string id, bool ok) => Assert.Equal(ok, Vocabulary.IsHomebrewId(id));

    [Fact]
    public void AHomebrewIdIsAtMost128Bytes()
    {
        Assert.True(Vocabulary.IsHomebrewId("org." + new string('a', 124)));
        Assert.False(Vocabulary.IsHomebrewId("org." + new string('a', 125)));
    }

    [Fact]
    public void PlatformsAndDigests()
    {
        Assert.True(Vocabulary.IsPlatform("switch"));
        Assert.True(Vocabulary.IsPlatform("3ds"));
        Assert.False(Vocabulary.IsPlatform("Switch"));
        Assert.False(Vocabulary.IsPlatform("switch\n"));
        Assert.True(Vocabulary.IsLowerSha256(new string('a', 64)));
        Assert.False(Vocabulary.IsLowerSha256(new string('A', 64)));
    }
}

public class ProfilesTests
{
    private static readonly string[] Drafts = ["3ds", "vita", "ps4", "android", "linux"];

    [Fact]
    public void OnlyTheSwitchProfileIsComplete()
    {
        Assert.False(Profiles.Get("switch")!.Draft);
        Assert.All(Drafts, p => Assert.True(Profiles.Get(p)!.Draft));
        Assert.All(Profiles.OpenPlatforms, p => Assert.Null(Profiles.Get(p)));
        Assert.False(Profiles.Get("linux")!.InstallsApps);
    }

    [Fact]
    public void IdsAreOfTheCoreAndOfThePlatform()
    {
        Assert.True(Profiles.TitleIdOk("switch", "0100ABCD00010000"));
        Assert.False(Profiles.TitleIdOk("switch", "0100ABCD00010800"));
        Assert.False(Profiles.TitleIdOk("switch", "0100abcd00010000"));
        Assert.False(Profiles.TitleIdOk("switch", "0100ABCD00010000\n"));
        Assert.True(Profiles.TitleIdOk("linux", "any.thing-goes"));
        Assert.True(Profiles.TitleIdOk("web", "any.thing-goes"));
        Assert.False(Profiles.TitleIdOk("web", "not ok"));
        Assert.True(Profiles.AppIdOk("switch", "0100ABCD00010800", "update"));
        Assert.False(Profiles.AppIdOk("switch", "0100ABCD00010000", "update"));
        Assert.True(Profiles.AppIdOk("switch", "0100ABCD00010801"));
        Assert.True(Profiles.AppIdOk("vita", "PCSE00000"));
        Assert.True(Profiles.AppIdOk("web", "anything"));
        Assert.False(Profiles.AppIdOk("web", "not ok"));
    }

    [Fact]
    public void SwitchIdsAndUpdates()
    {
        Assert.Equal(("0100ABCD00010000", SwitchKind.Base), Profiles.SwitchIds("0100ABCD00010000"));
        Assert.Equal(("0100ABCD00010000", SwitchKind.Update), Profiles.SwitchIds("0100ABCD00010800"));
        Assert.Equal(("0100ABCD00010000", SwitchKind.Dlc), Profiles.SwitchIds("0100ABCD00010001"));
        Assert.Equal("0100ABCD00010800", Profiles.SwitchUpdateId("0100ABCD00010000"));
        Assert.Throws<DocumentException>(() => Profiles.SwitchIds("0100abcd00010000"));
        Assert.Throws<DocumentException>(() => Profiles.SwitchUpdateId("0100ABCD00010800"));
    }

    [Fact]
    public void VersionsAsThePlatformsWriteThem()
    {
        Assert.Equal(196608, Profiles.SwitchVersionCode("v196608"));
        Assert.Equal(0xffffffffL, Profiles.SwitchVersionCode("4294967295"));
        Assert.Throws<DocumentException>(() => Profiles.SwitchVersionCode("4294967296"));
        Assert.Throws<DocumentException>(() => Profiles.SwitchVersionCode("v"));
        Assert.Equal(103, Profiles.AppVerCode("01.03"));
        Assert.Throws<DocumentException>(() => Profiles.AppVerCode("1.3"));
        Assert.Equal("2.1.5", Profiles.N3dsVersionName(2069));
        Assert.Throws<DocumentException>(() => Profiles.N3dsVersionName(65536));
    }

    [Fact]
    public void WhereAHomebrewAndItsCheatsGo()
    {
        var p = Profiles.Get("switch")!;
        Assert.Equal("/switch/org.example.app/org.example.app.nro", Profiles.SingleFilePath(p, "nro", "org.example.app", "x.nro"));
        Assert.Equal("/switch/.overlays/x.ovl", Profiles.SingleFilePath(p, "ovl", "org.example.app", "x.ovl"));
        Assert.Null(Profiles.SingleFilePath(p, "zip", "org.example.app", "x.zip"));
        var (free, consent) = Profiles.Roots(p, "org.example.app");
        Assert.Equal(["/switch/org.example.app/", "/config/org.example.app/"], free);
        Assert.Contains("/atmosphere/", consent);
        Assert.Equal(
            "/atmosphere/contents/0100ABCD00010000/cheats/0123456789ABCDEF.txt",
            Profiles.CheatPath("switch", "0100ABCD00010000", "0123456789ABCDEF0123456789ABCDEF"));
        Assert.Equal("/cheats/0004000012345678.txt", Profiles.CheatPath("3ds", "0004000012345678"));
        Assert.Throws<DocumentException>(() => Profiles.CheatPath("android", "com.example.app"));
        Assert.Throws<DocumentException>(() => Profiles.CheatPath("switch", "0100ABCD00010000", "xyz"));
    }

    [Fact]
    public void ARequiresOfAnLz4Package()
    {
        Assert.Equal(["fs-compression", "sigpatch"], Variants.RequiresOfName("switch", "/games/Frostline [LZ4].NSP"));
        Assert.Null(Variants.RequiresOfName("switch", "Frostline.nsp"));
        Assert.Null(Variants.RequiresOfName("3ds", "Frostline [LZ4].nsp"));
        Assert.Equal(["a", "b"], Variants.UniqueTokens(["a", "b", "a"]));
    }
}

public class SchemasTests
{
    private static JsonElement Parse(string json) => JsonDocument.Parse(json).RootElement.Clone();

    [Fact]
    public void NamesAreTheDocuments()
    {
        Assert.Contains("homebrew", Schemas.Names);
        Assert.DoesNotContain("common", Schemas.Names);
        Assert.NotNull(Schemas.Raw("common"));
        Assert.Null(Schemas.Raw("nothing"));
        Assert.Throws<ArgumentException>(() => Schemas.Validate("nothing", Parse("{}")));
        Assert.Throws<ArgumentException>(() => Schemas.Validate("common", Parse("{}")));
        Assert.Throws<ArgumentException>(() => Schemas.Definition("nothing", Parse("{}")));
    }

    [Theory]
    [InlineData("sha256", "0000000000000000000000000000000000000000000000000000000000000000", true)]
    [InlineData("sha256", "000000000000000000000000000000000000000000000000000000000000000", false)]
    [InlineData("sha256", "0000000000000000000000000000000000000000000000000000000000000000\n", false)]
    [InlineData("time", "2026-10-30T09:12:00Z", true)]
    [InlineData("time", "2026-10-30 09:12:00", false)]
    [InlineData("time", "2026-13-30T09:12:00Z", false)]
    [InlineData("device_path", "/switch/app/app.nro", true)]
    [InlineData("device_path", "/switch/../app.nro", false)]
    [InlineData("device_path", "switch/app.nro", false)]
    [InlineData("data_path", "data/a.bin", true)]
    [InlineData("data_path", "/data/a.bin", false)]
    [InlineData("data_path", "data/./a.bin", false)]
    public void DefinitionsOfTheCommonSchema(string name, string value, bool ok)
    {
        var json = JsonSerializer.Serialize(value);
        Assert.Equal(ok, Schemas.Definition(name, Parse(json)).Count == 0);
    }

    [Fact]
    public void AProblemSaysWhereAndWhat()
    {
        var problems = Schemas.Validate("problem", Parse("""{"schema":1,"status":"x","code":"nope"}"""));
        Assert.Contains(problems, p => p.StartsWith("$.status:", StringComparison.Ordinal));
        Assert.Contains(problems, p => p.StartsWith("$.code:", StringComparison.Ordinal));
        Assert.True(Schemas.IsValid("problem", Parse("""{"schema":1,"status":404,"code":"not_found"}""")));
    }
}
