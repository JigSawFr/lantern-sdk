// SPDX-License-Identifier: MIT

using System.Reflection;
using Xunit;

namespace Lantern.Tests;

public class ReleaseTests
{
    [Fact]
    public void TheConstantIsTheVersionOfTheAssembly()
    {
        // Directory.Build.props gives the package its version, Release.cs the code: release-please writes both
        string? informational = typeof(Release).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        Assert.NotNull(informational);
        Assert.Equal(Release.Version, informational.Split('+')[0]);
    }

    [Fact]
    public void TheUserAgentNamesTheVersion()
    {
        Assert.Equal($"lantern-protocol/{Release.Version} (dotnet)", Release.UserAgent);
    }
}
