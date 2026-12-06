// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xunit;

namespace Lantern.Tests;

/// <summary>Homebrew (SPEC.md § 8): paths, manifests, signatures, the plan, pinning and what a device can run.</summary>
public sealed class HomebrewTests
{
    private static Homebrew Entry(string json) => Homebrew.FromJson(JsonDocument.Parse(json).RootElement);

    private static ManifestEntry File(string path, long size = 1, string? sha = null) =>
        new() { Path = path, Size = size, Sha256 = sha ?? new string('1', 64) };

    [Fact]
    public void PathsAreAcceptedOrRefusedAsTheVectorsSay()
    {
        foreach (var v in Spec.Vectors("paths").GetProperty("paths").EnumerateArray())
        {
            var path = v.GetProperty("path").GetString()!;
            var problem = HomebrewRules.PathProblem(path);
            Assert.Equal(v.GetProperty("accepted").GetBoolean(), problem is null);
            if (problem is not null)
            {
                Assert.Throws<DocumentException>(() => HomebrewRules.CheckPath(path));
            }
        }
    }

    [Fact]
    public void ManifestsThatDifferOnlyByCaseAreRefused()
    {
        foreach (var v in Spec.Vectors("paths").GetProperty("manifests").EnumerateArray())
        {
            var manifest = v.GetProperty("manifest").EnumerateArray()
                .Select(e => ManifestEntry.FromJson(e)).ToArray();
            if (v.GetProperty("accepted").GetBoolean())
            {
                HomebrewRules.CheckManifest(manifest);
            }
            else
            {
                Assert.Throws<DocumentException>(() => HomebrewRules.CheckManifest(manifest));
            }
        }

        // case folding beyond ASCII: ß is ss, ς is σ, a ligature splits, a decomposed é is an é
        Assert.Equal(HomebrewRules.CaselessKey("STRASSE"), HomebrewRules.CaselessKey("Straße"));
        Assert.Equal(HomebrewRules.CaselessKey("ΣΊΣΥΦΟΣ"), HomebrewRules.CaselessKey("σίσυφος"));
        Assert.Equal(HomebrewRules.CaselessKey("office"), HomebrewRules.CaselessKey("oﬃce"));
        Assert.Equal(HomebrewRules.CaselessKey("É"), HomebrewRules.CaselessKey("é"));
    }

    [Fact]
    public void ManifestsHaveTheCanonicalBytesAndDigestOfTheVectors()
    {
        var file = Spec.Vectors("homebrew-signatures");
        foreach (var v in file.GetProperty("manifests").EnumerateArray())
        {
            var manifest = v.GetProperty("manifest").EnumerateArray().Select(e => ManifestEntry.FromJson(e)).ToArray();
            Assert.Equal(v.GetProperty("canonical").GetString(), HomebrewRules.ManifestCanonical(manifest));
            Assert.Equal(v.GetProperty("manifest_sha256").GetString(), HomebrewRules.ManifestDigest(manifest));
        }
    }

    [Fact]
    public void AnAuthorsSignatureIsTheVectorsAndATamperedBuildDoesNotVerify()
    {
        var file = Spec.Vectors("homebrew-signatures");
        var seed = Convert.FromHexString(file.GetProperty("author_seed").GetString()!);
        var author = SigningKey.FromSeed(seed);
        foreach (var v in file.GetProperty("signed").EnumerateArray())
        {
            var e = v.GetProperty("entry");
            var package = e.GetProperty("package");
            var entry = new Homebrew
            {
                Id = e.GetProperty("id").GetString()!,
                Platform = e.GetProperty("platform").GetString()!,
                Name = "n",
                Version = "1",
                Build = e.GetProperty("build").GetInt64(),
                Package = new Package
                {
                    Format = "zip",
                    File = "/f",
                    Size = 1,
                    Sha256 = package.GetProperty("sha256").GetString()!,
                    ManifestSha256 = package.GetProperty("manifest_sha256").GetString()!,
                },
            };
            var signature = Signature.FromJson(v.GetProperty("signature"));
            Assert.Equal(v.GetProperty("signed_bytes").GetString(), HomebrewRules.SignedBytes(entry, entry.Package));
            Assert.Equal(v.GetProperty("verifies").GetBoolean(), HomebrewRules.SignatureOk(entry, entry.Package, signature));
            Assert.Equal(v.GetProperty("key_short_fingerprint").GetString(), Signatures.ShortKeyFingerprint(Convert.FromBase64String(signature.PublicKey)));
            if (v.GetProperty("verifies").GetBoolean())
            {
                Assert.Equal(signature.Value, Convert.ToBase64String(author.Sign(Encoding.UTF8.GetBytes(HomebrewRules.SignedBytes(entry, entry.Package)))));
            }
        }
    }

    [Fact]
    public void RequirementsAreOfferedWarnedOrRefusedAsTheVectorsSay()
    {
        foreach (var c in Spec.Vectors("requires").GetProperty("cases").EnumerateArray())
        {
            var entry = new Homebrew
            {
                Id = "org.example.x",
                Platform = "linux",
                Name = "n",
                Version = "1",
                Build = 1,
                Requires = Requires.FromJson(c.GetProperty("requires")),
                Package = new Package { Format = "zip", File = "/f", Size = 1, Sha256 = new string('1', 64), ManifestSha256 = new string('2', 64) },
            };
            var device = c.GetProperty("device").EnumerateObject().ToDictionary(
                p => p.Name,
                p => (object?)JsonNode.Parse(p.Value.GetRawText()));
            var offered = HomebrewRules.Offer(entry, device);
            var name = c.GetProperty("name").GetString();
            Assert.True(
                string.Equals(offered.Decision.ToString(), c.GetProperty("decision").GetString(), StringComparison.OrdinalIgnoreCase),
                $"{name}: {offered.Decision}");
            Assert.True(offered.Conditions.Count == c.GetProperty("conditions").GetInt32(), $"{name}: {string.Join("; ", offered.Conditions)}");
        }

        Assert.Equal(Decision.Warn, HomebrewRules.Offer(Entry(Spec.ExampleText("homebrew")), new Dictionary<string, object?>()).Decision);
    }

    [Fact]
    public void ARequirementThatBreaksTheShapesIsSaid()
    {
        var entry = Entry(Spec.ExampleText("homebrew"));
        Assert.Empty(HomebrewRules.RequiresProblems(entry));
        var bad = new Homebrew
        {
            Id = "org.example.x",
            Platform = "linux",
            Name = "n",
            Version = "1",
            Build = 1,
            Package = entry.Package,
            Requires = new Requires
            {
                Text = string.Empty,
                Min = new Dictionary<string, JsonNode?> { ["ram_mb"] = 0, ["screen"] = "big", ["glibc"] = "2.x" },
                Gpu = [],
            },
        };
        Assert.Equal(5, HomebrewRules.RequiresProblems(bad).Count);
    }

    [Fact]
    public void DottedVersionsCompareAsNumbers()
    {
        Assert.Equal(1, HomebrewRules.CompareDotted("2.31", "2.4"));
        Assert.Equal(0, HomebrewRules.CompareDotted("1.7", "1.7.0"));
        Assert.Equal(-1, HomebrewRules.CompareDotted("18.1.0", "19"));
    }

    private static Package Archive(params ManifestEntry[] manifest) => new()
    {
        Format = "zip",
        File = "/f",
        Size = 10,
        Sha256 = new string('a', 64),
        Manifest = manifest,
        ManifestSha256 = HomebrewRules.ManifestDigest(manifest),
    };

    private static Homebrew Hb(string platform, Package package) =>
        new() { Id = "org.example.frostline", Platform = platform, Name = "n", Version = "1", Build = 1, Package = package };

    [Fact]
    public void AnInstallKeepsToTheProfilesRoots()
    {
        var good = Archive(File("/switch/org.example.frostline/a.nro"), File("/config/org.example.frostline/s.ini"), File("/atmosphere/x"));
        var plan = HomebrewRules.PlanInstall(Hb("switch", good));
        Assert.Equal(2, plan.Free.Count);
        Assert.Single(plan.Consent);

        var wrongDigest = Archive(File("/switch/org.example.frostline/a")) is var a ? new Package
        {
            Format = a.Format,
            File = a.File,
            Size = a.Size,
            Sha256 = a.Sha256,
            Manifest = a.Manifest,
            ManifestSha256 = new string('0', 64),
        } : null!;
        foreach (var (name, package) in new (string, Package)[]
        {
            ("outside the roots", Archive(File("/switch/other/a.nro"))),
            ("a bad path", Archive(File("/switch/org.example.frostline/../x"))),
            ("a wrong digest", wrongDigest),
            ("no manifest", new Package { Format = "zip", File = "/f", Size = 1, Sha256 = new string('a', 64), ManifestSha256 = new string('0', 64) }),
            ("a format not known", new Package { Format = "exe", File = "/f", Size = 1, Sha256 = new string('a', 64), ManifestSha256 = new string('0', 64) }),
        })
        {
            Assert.Throws<RefusedHomebrewException>(() => HomebrewRules.PlanInstall(Hb("switch", package)));
            _ = name;
        }

        Assert.Throws<RefusedHomebrewException>(() => HomebrewRules.PlanInstall(Hb("nowhere", good)));
    }

    [Fact]
    public void ThePinOfAnAuthorsKeyIsFirstSameOrChanged()
    {
        const string a = "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=";
        const string b = "Lo6XSqeBrOjeAKN/TY95i+sis3qq//8JzbTIncauUa8=";
        Assert.Equal(PinState.First, HomebrewRules.CheckAuthorPin(false, null, a).State);
        Assert.Equal(PinState.Same, HomebrewRules.CheckAuthorPin(true, a, a).State);
        Assert.Equal(PinState.Same, HomebrewRules.CheckAuthorPin(true, null, null).State);
        var changed = HomebrewRules.CheckAuthorPin(true, a, b);
        Assert.Equal(PinState.Changed, changed.State);
        Assert.Equal("5647 5AA7 5463 474C", changed.Pinned);
        Assert.NotNull(changed.Offered);
        Assert.Null(HomebrewRules.CheckAuthorPin(true, a, null).Offered);
    }

    [Fact]
    public void AnArchOnlyTakesTheMatchingPackages()
    {
        var entry = Entry(Spec.ExampleText("homebrew"));
        Assert.Single(HomebrewRules.PackagesFor(entry, "aarch64"));
        var two = new Homebrew
        {
            Id = entry.Id,
            Platform = entry.Platform,
            Name = entry.Name,
            Version = entry.Version,
            Build = entry.Build,
            Package = entry.Package,
            Packages = [Archive(File("/switch/org.example.frostline/a")), Archive(File("/switch/org.example.frostline/b"))],
        };
        Assert.Equal(3, HomebrewRules.PackagesFor(two, "x86_64").Count);
    }

    [Fact]
    public void APackageChecksItsManifestAndItsSignature()
    {
        var file = Spec.Vectors("homebrew-signatures");
        var seed = Convert.FromHexString(file.GetProperty("author_seed").GetString()!);
        var author = SigningKey.FromSeed(seed);
        var manifest = new[] { File("/switch/org.example.frostline/a.nro", 5) };
        var package = Archive(manifest);
        Homebrew Signed(Package p, Signature? entrySignature)
        {
            var e = new Homebrew { Id = "org.example.frostline", Platform = "switch", Name = "n", Version = "1", Build = 3, Package = p, Signature = entrySignature };
            return e;
        }

        Signature Sign(Homebrew e, Package p, SigningKey key) => new()
        {
            Alg = "ed25519",
            PublicKey = key.PublicKeyBase64,
            Value = Convert.ToBase64String(key.Sign(Encoding.UTF8.GetBytes(HomebrewRules.SignedBytes(e, p)))),
        };

        // unsigned: fine
        HomebrewRules.CheckPackage(Signed(package, null), package);

        // signed by the entry: the entry's own package verifies
        var bare = Signed(package, null);
        var entry = Signed(package, Sign(bare, package, author));
        HomebrewRules.CheckPackage(entry, entry.Package);

        // a changed build, a manifest that is not the one named, another key, a signature missing on another package
        var tampered = new Homebrew { Id = entry.Id, Platform = entry.Platform, Name = "n", Version = "1", Build = 4, Package = package, Signature = entry.Signature };
        Assert.Throws<IntegrityException>(() => HomebrewRules.CheckPackage(tampered, tampered.Package));
        var wrongManifest = new Package { Format = "zip", File = "/f", Size = 10, Sha256 = package.Sha256, Manifest = manifest, ManifestSha256 = new string('0', 64) };
        Assert.Throws<IntegrityException>(() => HomebrewRules.CheckPackage(Signed(wrongManifest, null), wrongManifest));
        var other = SigningKey.FromSeed(new byte[32]);
        var elsewhere = new Package
        {
            Format = "zip",
            File = "/f",
            Size = 10,
            Sha256 = package.Sha256,
            Manifest = manifest,
            ManifestSha256 = package.ManifestSha256,
            Signature = Sign(entry, package, other),
        };
        Assert.Throws<IntegrityException>(() => HomebrewRules.CheckPackage(entry, elsewhere));
        Assert.Throws<IntegrityException>(() => HomebrewRules.CheckPackage(entry, Archive(manifest)));
        var badDigest = new Package { Format = "zip", File = "/f", Size = 1, Sha256 = "XYZ", ManifestSha256 = package.ManifestSha256 };
        Assert.Throws<DocumentException>(() => HomebrewRules.CheckPackage(Signed(badDigest, null), badDigest));
    }
}
