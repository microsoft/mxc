// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

using System;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using Microsoft.Mxc.Sdk.Native;
using Xunit;

namespace Microsoft.Mxc.Sdk.Tests;

public sealed class NativeLibraryResolverTests : IDisposable
{
    private readonly string root = Directory.CreateTempSubdirectory("mxc-resolver-").FullName;

    public void Dispose() => Directory.Delete(root, recursive: true);

    [Fact]
    public void OverrideAndCheckoutSearchAreDebugOnly()
    {
        File.WriteAllText(Path.Combine(Directory.CreateDirectory(Path.Combine(root, "src")).FullName, "Cargo.toml"), "");
        var baseDir = Directory.CreateDirectory(Path.Combine(root, "app", "bin")).FullName;
        var overrideDir = Path.Combine(root, "override");

        var directories = NativeLibraryResolver.CandidatePaths(baseDir, overrideDir)
            .Select(candidate => Path.GetDirectoryName(candidate)!)
            .ToArray();

        string[] expected =
        [
#if DEBUG
            overrideDir,
#endif
            baseDir,
            Path.Combine(baseDir, "runtimes", RuntimeInformation.RuntimeIdentifier, "native"),
#if DEBUG
            Path.Combine(root, "src", "target", "debug"),
            Path.Combine(root, "src", "target", "release"),
#endif
        ];
        Assert.Equal(expected, directories);
    }

    [Fact]
    public void RelativeOverrideIsNeverSearched()
    {
        var baseDir = Directory.CreateDirectory(Path.Combine(root, "app")).FullName;
        var overrideDir = Path.Combine("relative", "ffi");

#if DEBUG
        var error = Assert.Throws<DllNotFoundException>(
            () => NativeLibraryResolver.CandidatePaths(baseDir, overrideDir).ToArray());
        Assert.Contains("MXC_FFI_DIR must be an absolute path", error.Message);
#else
        Assert.DoesNotContain(
            NativeLibraryResolver.CandidatePaths(baseDir, overrideDir),
            candidate => candidate.StartsWith(overrideDir, StringComparison.Ordinal));
#endif
    }
}
