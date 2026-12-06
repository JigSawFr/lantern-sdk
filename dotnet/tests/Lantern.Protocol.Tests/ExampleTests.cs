// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using Xunit;

namespace Lantern.Tests;

/// <summary>The specification's examples (<c>spec/examples/v1</c>): read into classes, written back, and checked against the schemas.</summary>
public class ExampleTests
{
    public static TheoryData<string> Examples() => Names(string.Empty);

    public static TheoryData<string> Refused() => Names("invalid");

    private static TheoryData<string> Names(string folder)
    {
        var data = new TheoryData<string>();
        var dir = Path.Combine(Spec.Dir(), "examples", "v1", folder);
        foreach (var file in Directory.GetFiles(dir, "*.json").Order(StringComparer.Ordinal))
        {
            data.Add(Path.GetFileName(file));
        }

        return data;
    }

    private static JsonElement Read(string file, string folder = "")
    {
        // Not LanternJson.Load: a refused example may break the limits it enforces first
        var raw = File.ReadAllBytes(Path.Combine(Spec.Dir(), "examples", "v1", folder, file));
        return JsonDocument.Parse(raw).RootElement.Clone();
    }

    [Theory]
    [MemberData(nameof(Examples))]
    public void ExampleRoundTrips(string file)
    {
        var name = Path.GetFileNameWithoutExtension(file);
        var value = Read(file);
        var back = Documents.RoundTrip(name, value);
        Assert.NotNull(back);
        Assert.Equal(Encoding.UTF8.GetString(Canonical.Serialize(value)), Encoding.UTF8.GetString(Canonical.Serialize(back)));
    }

    [Theory]
    [MemberData(nameof(Examples))]
    public void ExampleIsValid(string file)
    {
        var name = Path.GetFileNameWithoutExtension(file);
        Assert.Empty(Schemas.Validate(name, Read(file)));
    }

    [Theory]
    [MemberData(nameof(Refused))]
    public void RefusedExampleIsRefused(string file)
    {
        var name = file[..file.IndexOf('.', StringComparison.Ordinal)];
        Assert.NotEmpty(Schemas.Validate(name, Read(file, "invalid")));
    }

    [Fact]
    public void EveryDocumentHasAnExample()
    {
        var examples = Names(string.Empty).Select(r => Path.GetFileNameWithoutExtension((string)r.Data)).ToHashSet();
        Assert.True(examples.Count >= 40);
        Assert.All(Schemas.Names, name => Assert.Contains(name, examples));
    }
}
