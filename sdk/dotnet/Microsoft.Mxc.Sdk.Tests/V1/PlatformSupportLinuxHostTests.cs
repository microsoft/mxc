// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

using Microsoft.Mxc.Sdk.V1;
using Xunit;

namespace Microsoft.Mxc.Sdk.Tests.V1;

[Collection("MxcLiveHost")]
public class PlatformSupportLinuxHostTests
{
    [Fact]
    public void GetPlatformSupport_MatchesConfiguredLinuxBackends()
    {
        LinuxPlatformSupportHost.Require();

        var expectedBackends = Environment.GetEnvironmentVariable("MXC_PLATFORM_SUPPORT_TEST_BACKENDS")
            ?? throw new InvalidOperationException(
                "MXC_PLATFORM_SUPPORT_TEST_BACKENDS must identify the CI host's available backends; an empty value is valid.");
        var expectedMethods = expectedBackends
            .Split(',', StringSplitOptions.RemoveEmptyEntries)
            .Select(method => Enum.Parse<ContainmentBackend>(method, ignoreCase: true))
            .OrderBy(method => method)
            .ToArray();

        var support = MxcPlatform.GetPlatformSupport();

        Assert.Equal(expectedMethods, support.AvailableMethods.OrderBy(method => method).ToArray());
        Assert.Equal(expectedMethods.Length > 0, support.IsSupported);
        if (expectedMethods.Length == 0)
        {
            Assert.False(
                string.IsNullOrWhiteSpace(support.Reason),
                $"The unsupported CI host must explain its lack of backends; MXC_PLATFORM_SUPPORT_TEST_BACKENDS='{expectedBackends}'.");
        }
    }
}
