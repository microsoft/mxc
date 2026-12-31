// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

using System.Reflection;
using System.Runtime.InteropServices;

using Microsoft.Mxc.Sdk.V1;

// The Windows default-loader fallback must not search PATH or the working
// directory. Other platforms ignore this attribute.
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.SafeDirectories)]

namespace Microsoft.Mxc.Sdk.Native;

/// <summary>
/// Resolves the native <c>mxc_ffi</c> library at runtime from the application
/// base directory or its <c>runtimes/{rid}/native</c> asset, then falls back to
/// the default loader. Debug builds of the SDK also search an absolute
/// <c>MXC_FFI_DIR</c> override and the Cargo build output
/// (<c>src/target/{debug,release}</c>) of an enclosing checkout.
/// </summary>
internal static class NativeLibraryResolver
{
    private const string LibraryName = "mxc_ffi";
    private const string OverrideVariable = "MXC_FFI_DIR";
    private static int _initialized;

    /// <summary>
    /// Register the resolver once. Called from the static constructor of the
    /// SDK's public entry points so it runs before the first P/Invoke.
    /// </summary>
    internal static void Initialize()
    {
        if (Interlocked.Exchange(ref _initialized, 1) != 0)
        {
            return;
        }

        try
        {
            NativeLibrary.SetDllImportResolver(typeof(NativeLibraryResolver).Assembly, Resolve);
        }
        catch (InvalidOperationException)
        {
            // The host already registered its own resolver, which stays in use.
        }
        catch (Exception ex)
        {
            try
            {
                Console.Error.WriteLine(
                    $"mxc: could not register the native library resolver ({ex.GetType().Name}: {ex.Message}). " +
                    "Falling back to the default loader.");
            }
            catch
            {
            }
        }
    }

    private static IntPtr Resolve(string libraryName, Assembly assembly, DllImportSearchPath? searchPath)
    {
        if (!string.Equals(libraryName, LibraryName, StringComparison.Ordinal))
        {
            return IntPtr.Zero;
        }

#if DEBUG
        var overrideDir = Environment.GetEnvironmentVariable(OverrideVariable);
#else
        string? overrideDir = null;
#endif
        foreach (var candidate in CandidatePaths(AppContext.BaseDirectory, overrideDir))
        {
            if (File.Exists(candidate) && NativeLibrary.TryLoad(candidate, out var handle))
            {
                return handle;
            }
        }

        // Fall back to the default loader (e.g. packaged runtimes/ assets).
        return IntPtr.Zero;
    }

    internal static IEnumerable<string> CandidatePaths(string baseDir, string? overrideDir)
    {
        var file = NativeFileName();
#if DEBUG
        if (!string.IsNullOrEmpty(overrideDir))
        {
            if (!Path.IsPathFullyQualified(overrideDir))
            {
                throw new DllNotFoundException(
                    $"{OverrideVariable} must be an absolute path, but was '{overrideDir}'.");
            }

            yield return Path.Combine(overrideDir, file);
        }
#endif

        yield return Path.Combine(baseDir, file);
        yield return Path.Combine(baseDir, "runtimes", RuntimeInformation.RuntimeIdentifier, "native", file);

#if DEBUG
        var dir = new DirectoryInfo(baseDir);
        var depth = 0;
        while (dir is not null && depth++ < 8)
        {
            if (File.Exists(Path.Combine(dir.FullName, ".git")) ||
                File.Exists(Path.Combine(dir.FullName, "src", "Cargo.toml")))
            {
                yield return Path.Combine(dir.FullName, "src", "target", "debug", file);
                yield return Path.Combine(dir.FullName, "src", "target", "release", file);
                yield break;
            }

            dir = dir.Parent;
        }
#endif
    }

    private static string NativeFileName()
    {
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            return "mxc_ffi.dll";
        }

        if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
        {
            return "libmxc_ffi.dylib";
        }

        return "libmxc_ffi.so";
    }
}
