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

        var scenario = Environment.GetEnvironmentVariable("MXC_PLATFORM_SUPPORT_TEST_SCENARIO");
        if (scenario is null)
        {
            var start = new ProcessStartInfo("bash") { UseShellExecute = false };
            start.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "linux-platform-support-host.sh"));
            start.ArgumentList.Add("dotnet");
            start.ArgumentList.Add(typeof(PlatformSupportLinuxHostTests).Assembly.Location);
            start.ArgumentList.Add("-method");
            start.ArgumentList.Add(
                $"{typeof(PlatformSupportLinuxHostTests).FullName}.{nameof(GetPlatformSupport_ReportsInstalledLinuxBackends)}");
            start.ArgumentList.Add("-failSkips");
            using var child = Process.Start(start)
                ?? throw new InvalidOperationException("Could not start the Linux package fixture.");
            child.WaitForExit();
            Assert.Equal(0, child.ExitCode);
            return;
        }

        ContainmentBackend[] expectedMethods = scenario switch
        {
            "neither" or "missing-proxy-tools" or "failed-lxc-probe" => [],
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
            !expectedMethods.Contains(ContainmentBackend.Bubblewrap) && scenario != "missing-proxy-tools",
            reason.Contains("(bwrap) is not installed", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(
            !expectedMethods.Contains(ContainmentBackend.Lxc) && scenario != "failed-lxc-probe",
            reason.Contains("Either lxc-ls is", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(
            scenario == "failed-lxc-probe",
            reason.Contains("Unable to spawn an lxc container", StringComparison.OrdinalIgnoreCase));
        if (scenario == "missing-proxy-tools")
        {
            Assert.Contains("slirp4netns", reason);
        }
    }
}
