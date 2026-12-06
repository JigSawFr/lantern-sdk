// SPDX-License-Identifier: MIT

using System.Text.Json;
using Xunit;

namespace Lantern.Tests;

/// <summary>Finds the specification's folder (the submodule at the repository's root) for the tests.</summary>
internal static class Spec
{
    /// <summary>The specification's folder; skips the test when the submodule is not checked out.</summary>
    public static string Dir()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            var spec = Path.Combine(dir.FullName, "spec");
            if (File.Exists(Path.Combine(spec, "SPEC.md")))
            {
                return spec;
            }
        }

        Assert.Skip("the specification is not checked out (git submodule update --init)");
        return string.Empty;
    }

    /// <summary>An example document of the specification, as text.</summary>
    public static string ExampleText(string name) => File.ReadAllText(Path.Combine(Dir(), "examples", "v1", name + ".json"));

    /// <summary>A vectors file of the specification.</summary>
    public static JsonElement Vectors(string name)
    {
        using var stream = File.OpenRead(Path.Combine(Dir(), "vectors", name + ".json"));
        return JsonDocument.Parse(stream).RootElement.Clone();
    }
}
