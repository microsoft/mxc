// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Loader;
using Microsoft.Mxc.Sdk.Native;
using Microsoft.Mxc.Sdk.V1;
using Xunit;

namespace Microsoft.Mxc.Sdk.Tests;

public sealed class HostResolverTests
{
    [Fact]
    public void ResolverRegisteredByTheHostIsKeptWithoutAWarning()
    {
        NativeLibraryResolver.Initialize();
        var library = NativeLibrary.Load("mxc_ffi", typeof(MxcPlatform).Assembly, null);

        // An assembly takes one resolver, so register the host's on a second copy.
        var context = new AssemblyLoadContext("host-resolver", isCollectible: true);
        var sdk = context.LoadFromAssemblyPath(typeof(MxcPlatform).Assembly.Location);
        var hostResolverUsed = false;
        NativeLibrary.SetDllImportResolver(sdk, (name, _, _) =>
        {
            hostResolverUsed |= name == "mxc_ffi";
            return library;
        });

        var originalError = Console.Error;
        using var error = new StringWriter();
        Console.SetError(error);
        object? version;
        try
        {
            version = sdk.GetType(typeof(MxcPlatform).FullName!, throwOnError: true)!
                .GetProperty(nameof(MxcPlatform.NativeVersion), BindingFlags.Public | BindingFlags.Static)!
                .GetValue(null);
        }
        finally
        {
            Console.SetError(originalError);
            context.Unload();
        }

        Assert.Equal(MxcPlatform.NativeVersion, version);
        Assert.True(hostResolverUsed);
        Assert.DoesNotContain("native library resolver", error.ToString());
    }
}
