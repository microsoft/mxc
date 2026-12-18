// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

using Xunit;

namespace Microsoft.Mxc.Sdk.Tests;

internal static class LinuxPlatformSupportHost
{
    internal static void Require()
    {
        var optedIn = Environment.GetEnvironmentVariable("ENABLE_HOST_CHANGING_TESTS") == "1";

        Assert.SkipUnless(
            OperatingSystem.IsLinux() && optedIn && Environment.IsPrivilegedProcess,
            "SKIP: Linux platform-support tests require ENABLE_HOST_CHANGING_TESTS=1 and root on Linux.");
    }
}
