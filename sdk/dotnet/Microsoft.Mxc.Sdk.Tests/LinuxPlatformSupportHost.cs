// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

using Xunit;

namespace Microsoft.Mxc.Sdk.Tests;

internal static class LinuxPlatformSupportHost
{
    internal static void Require()
    {
        var ci = Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true"
            || Environment.GetEnvironmentVariable("TF_BUILD") == "True";

        Assert.SkipUnless(
            OperatingSystem.IsLinux() && ci && Environment.IsPrivilegedProcess,
            "SKIP: Linux platform-support tests change the host and require root in CI.");
    }
}
