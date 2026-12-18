// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

using System.Diagnostics;
using Microsoft.Mxc.Sdk.V1;
using Xunit;

namespace Microsoft.Mxc.Sdk.Tests.V1;

[Collection("MxcLiveHost")]
public class PlatformSupportLinuxHostTests
{
    [Fact]
    public void GetPlatformSupport_ReportsInstalledLinuxBackends()
    {
        LinuxPlatformSupportHost.Require();

        Exception? scenarioFailure = null;
        try
        {
            // Register cache-restored package files with APT before removing them.
            ConfigureDependencies("true", "true", "true");

            foreach (var (scenario, lxc, bubblewrap, slirp4netns) in new[]
            {
                ("neither", "false", "false", "false"),
                ("bubblewrap", "false", "true", "true"),
                ("lxc", "true", "false", "false"),
                ("both", "true", "true", "true"),
                ("missing-proxy-tools", "false", "true", "false"),
            })
            {
                ConfigureDependencies(lxc, bubblewrap, slirp4netns);

                var start = new ProcessStartInfo("dotnet")
                {
                    UseShellExecute = false,
                };
                start.ArgumentList.Add(typeof(PlatformSupportLinuxHostTests).Assembly.Location);
                start.ArgumentList.Add("-method");
                start.ArgumentList.Add(
                    $"{typeof(PlatformSupportLinuxHostTests).FullName}.{nameof(GetPlatformSupport_ReportsConfiguredLinuxBackends)}");
                start.ArgumentList.Add("-explicit");
                start.ArgumentList.Add("only");
                start.ArgumentList.Add("-failSkips");
                start.Environment["MXC_PLATFORM_SUPPORT_TEST_SCENARIO"] = scenario;

                using var child = Process.Start(start)
                    ?? throw new InvalidOperationException(
                        $"Could not start Linux platform-support assertions for {scenario}.");
                child.WaitForExit();
                Assert.True(
                    child.ExitCode == 0,
                    $"Linux platform-support assertions failed for {scenario} with exit code {child.ExitCode}.");
            }
        }
        catch (Exception error)
        {
            scenarioFailure = error;
            throw;
        }
        finally
        {
            try
            {
                ConfigureDependencies("true", "true", "true");
            }
            catch (Exception restorationFailure) when (scenarioFailure is not null)
            {
                throw new AggregateException(scenarioFailure, restorationFailure);
            }
        }
    }

    [Fact(Explicit = true)]
    public void GetPlatformSupport_ReportsConfiguredLinuxBackends()
    {
        LinuxPlatformSupportHost.Require();

        var scenario = Environment.GetEnvironmentVariable("MXC_PLATFORM_SUPPORT_TEST_SCENARIO")
            ?? throw new InvalidOperationException(
                "The Linux platform-support assertion test requires a scenario from the driver.");

        ContainmentBackend[] expectedMethods = scenario switch
        {
            "neither" or "missing-proxy-tools" => [],
            "bubblewrap" => [ContainmentBackend.Bubblewrap],
            "lxc" => [ContainmentBackend.Lxc],
            "both" => [ContainmentBackend.Bubblewrap, ContainmentBackend.Lxc],
            _ => throw new InvalidOperationException($"Unknown platform-support scenario: {scenario}"),
        };

        var support = MxcPlatform.GetPlatformSupport();

        Assert.Equal(expectedMethods.OrderBy(method => method), support.AvailableMethods.OrderBy(method => method));
        Assert.Equal(expectedMethods.Length > 0, support.IsSupported);
        var reason = support.Reason;
        Assert.NotNull(reason);
        if (scenario == "both")
        {
            Assert.Equal(string.Empty, reason);
        }
        Assert.Equal(
            scenario is "neither" or "lxc",
            reason.Contains("(bwrap) is not installed", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(
            scenario == "missing-proxy-tools",
            reason.Contains("slirp4netns", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(
            !expectedMethods.Contains(ContainmentBackend.Lxc),
            reason.Contains("lxc-ls", StringComparison.OrdinalIgnoreCase));
    }

    private static void ConfigureDependencies(string lxc, string bubblewrap, string slirp4netns)
    {
        var start = new ProcessStartInfo("bash")
        {
            UseShellExecute = false,
        };
        start.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "linux-platform-support-host.sh"));
        start.ArgumentList.Add(lxc);
        start.ArgumentList.Add(bubblewrap);
        start.ArgumentList.Add(slirp4netns);

        using var child = Process.Start(start)
            ?? throw new InvalidOperationException("Could not start the Linux dependency setup.");
        child.WaitForExit();
        Assert.True(
            child.ExitCode == 0,
            $"Linux dependency setup failed (LXC={lxc}, Bubblewrap={bubblewrap}, slirp4netns={slirp4netns}) " +
            $"with exit code {child.ExitCode}.");
    }
}
