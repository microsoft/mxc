// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Mxc.Sdk.V1;
using Xunit;
using Dev = Microsoft.Mxc.Sdk.V1.Dev;

namespace Microsoft.Mxc.Sdk.Tests.V1;

[Collection("MxcLiveHost")]
public class MxcLifecycleNvxE2ETests
{
    private const int LargeOutputHalf = 32 * 1024 * 1024;
    private const string CaptureWorkerRecovery = "MXC_NVX_CAPTURE_WORKER_RECOVERY";
    private const string CaptureWorkerResult = "MXC_NVX_CAPTURE_WORKER_RESULT";
    private const string CaptureWorkerStall = "MXC_NVX_CAPTURE_WORKER_STALL";
    private const string WatchdogProbe = "watchdog-probe";
    private const string WatchdogDescendant = "watchdog-descendant";
    private const string WorkerDeadlineMessage = "The NVX capture worker exceeded its deadline.";

    [Fact]
    public async Task DevJson_NvxLifecycleCaptureAndLiveStreams()
    {
        var workerMode = Environment.GetEnvironmentVariable(CaptureWorkerRecovery);
        if (workerMode == WatchdogDescendant)
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, TestContext.Current.CancellationToken);
            return;
        }
        if (workerMode == WatchdogProbe)
        {
            var start = CaptureWorkerStartInfo();
            start.Environment[CaptureWorkerRecovery] = WatchdogDescendant;
            using var descendant = Process.Start(start) ??
                throw new InvalidOperationException("Could not start the watchdog test descendant.");
            var resultPath = Environment.GetEnvironmentVariable(CaptureWorkerResult) ??
                throw new InvalidOperationException("The watchdog probe has no result path.");
            await PublishMarkerAsync(resultPath, descendant.Id.ToString(), TestContext.Current.CancellationToken);
            await Task.Delay(Timeout.InfiniteTimeSpan, TestContext.Current.CancellationToken);
            return;
        }
        Assert.SkipUnless(OperatingSystem.IsWindows() && RuntimeInformation.ProcessArchitecture == Architecture.X64 &&
            Environment.GetEnvironmentVariable("MXC_ENABLE_NVX_TESTS") == "1", "NVX tests require Windows x64 and MXC_ENABLE_NVX_TESTS=1");
        if (workerMode is { } recoveryPath)
        {
            await RunLifecycleScenarioAsync(recoveryPath);
            var resultPath = Environment.GetEnvironmentVariable(CaptureWorkerResult) ??
                throw new InvalidOperationException("The NVX capture worker has no result path.");
            await PublishMarkerAsync(resultPath, "completed", TestContext.Current.CancellationToken);
            return;
        }

        await RunCaptureWorkerAsync(
            TimeSpan.FromMinutes(10), false, false, TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task CaptureWatchdog_TerminatesWorkerAndDescendant()
    {
        var error = await Assert.ThrowsAsync<TimeoutException>(() =>
            RunCaptureWorkerAsync(TimeSpan.FromSeconds(2), true, false, TestContext.Current.CancellationToken));
        Assert.Equal(WorkerDeadlineMessage, error.Message);
    }

    [Fact]
    public async Task CaptureWatchdog_RecoversStartedMicroVm()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows() && RuntimeInformation.ProcessArchitecture == Architecture.X64 &&
            Environment.GetEnvironmentVariable("MXC_ENABLE_NVX_TESTS") == "1", "NVX tests require Windows x64 and MXC_ENABLE_NVX_TESTS=1");
        var error = await Assert.ThrowsAsync<TimeoutException>(() =>
            RunCaptureWorkerAsync(TimeSpan.FromSeconds(2), false, true, TestContext.Current.CancellationToken));
        Assert.Equal(WorkerDeadlineMessage, error.Message);
    }

    private static async Task RunLifecycleScenarioAsync(string recoveryPath)
    {
        var options = new Dev.JsonOptions { Experimental = true };
        const string image = "mcr.microsoft.com/azurelinux/base/core:3.0";
        var stallAfterStart = Environment.GetEnvironmentVariable(CaptureWorkerStall) == "1";
        if (!stallAfterStart)
        {
            var run = JsonSerializer.Serialize(new { version = "1.1.0-alpha", containment = "microvm", microvm = new { image }, process = new { commandLine = "printf 'NVX_ONESHOT\\n'", timeout = 30000 } });
            var oneShot = await Dev.MxcContainer.RunJsonAsync(run, options, TestContext.Current.CancellationToken);
            Assert.Equal(0, oneShot.ExitCode);
            Assert.Contains("NVX_ONESHOT", oneShot.Stdout);
            var largeCommand = $"head -c {LargeOutputHalf} /dev/zero | tr '\\000' a; head -c {LargeOutputHalf + 1} /dev/zero | tr '\\000' b >&2";
            var largeRun = JsonSerializer.Serialize(new { version = "1.1.0-alpha", containment = "microvm", microvm = new { image }, process = new { commandLine = largeCommand, timeout = 0 } });
            var largeOneShot = await Dev.MxcContainer.RunJsonAsync(largeRun, options, TestContext.Current.CancellationToken);
            Assert.False(largeOneShot.TimedOut);
            Assert.Equal(0, largeOneShot.ExitCode);
            Assert.Equal(LargeOutputHalf, largeOneShot.Stdout.Length);
            Assert.Equal(LargeOutputHalf + 1, largeOneShot.Stderr.Length);
            Assert.Equal(-1, largeOneShot.Stdout.AsSpan().IndexOfAnyExcept('a'));
            Assert.Equal(-1, largeOneShot.Stderr.AsSpan().IndexOfAnyExcept('b'));
        }
        var provision = JsonSerializer.Serialize(new { version = "1.1.0-alpha", phase = "provision", containment = "microvm", microvm = new { image } });
        using var response = JsonDocument.Parse(await Dev.MxcLifecycle.ProvisionContainerJsonAsync(provision, options));
        var id = response.RootElement.GetProperty("result").GetProperty("sandboxId").GetString();
        Assert.False(string.IsNullOrEmpty(id));
        string Phase(string phase) => JsonSerializer.Serialize(new { version = "1.0.0", phase, sandboxId = id });
        string Exec(string command) => JsonSerializer.Serialize(new { version = "1.1.0-alpha", phase = "exec", sandboxId = id, process = new { commandLine = command, timeout = 30000 } });
        var started = false;
        try
        {
            await PublishMarkerAsync(recoveryPath, id!, TestContext.Current.CancellationToken);
            await Dev.MxcLifecycle.StartContainerJsonAsync(Phase("start"), options);
            started = true;
            if (stallAfterStart)
            {
                var resultPath = Environment.GetEnvironmentVariable(CaptureWorkerResult) ??
                    throw new InvalidOperationException("The NVX capture worker has no result path.");
                await PublishMarkerAsync(resultPath, "started", TestContext.Current.CancellationToken);
                await Task.Delay(Timeout.InfiniteTimeSpan, TestContext.Current.CancellationToken);
            }
            var captured = await Dev.MxcLifecycle.RunInContainerJsonAsync(Exec("printf 'NVX_CAPTURE\\n'; printf 'NVX_ERROR\\n' >&2"), options, TestContext.Current.CancellationToken);
            Assert.Equal(0, captured.ExitCode);
            Assert.Contains("NVX_CAPTURE", captured.Stdout);
            Assert.Contains("NVX_ERROR", captured.Stderr);
            await RunLargeCaptureAsync(id!);
            using var process = await Dev.MxcLifecycle.SpawnInContainerJsonAsync(Exec("printf 'NVX_LIVE_OUT\\n'; printf 'NVX_LIVE_ERR\\n' >&2; sleep 3"), options, TestContext.Current.CancellationToken);
            using var stdout = new StreamReader(Assert.IsAssignableFrom<Stream>(process.StandardOutput));
            using var stderr = new StreamReader(Assert.IsAssignableFrom<Stream>(process.StandardError));
            var output = Task.WhenAll(stdout.ReadLineAsync(TestContext.Current.CancellationToken).AsTask(), stderr.ReadLineAsync(TestContext.Current.CancellationToken).AsTask());
            var exit = process.WaitAsync(TestContext.Current.CancellationToken);
            Assert.Same(output, await Task.WhenAny(output, exit));
            var lines = await output;
            Assert.Equal("NVX_LIVE_OUT", lines[0]);
            Assert.Equal("NVX_LIVE_ERR", lines[1]);
            Assert.Equal(0, (await exit).ExitCode);
        }
        finally
        {
            try { if (started) await Dev.MxcLifecycle.StopContainerJsonAsync(Phase("stop"), options); }
            finally { await Dev.MxcLifecycle.DeprovisionContainerJsonAsync(Phase("deprovision"), options); }
            File.Delete(recoveryPath);
        }
    }

    private static ProcessStartInfo CaptureWorkerStartInfo()
    {
        var start = new ProcessStartInfo(Environment.ProcessPath!)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        if (Path.GetFileNameWithoutExtension(start.FileName) == "dotnet")
        {
            start.ArgumentList.Add(typeof(MxcLifecycleNvxE2ETests).Assembly.Location);
        }
        start.ArgumentList.Add("-method");
        start.ArgumentList.Add(
            $"{typeof(MxcLifecycleNvxE2ETests).FullName}.{nameof(DevJson_NvxLifecycleCaptureAndLiveStreams)}");
        return start;
    }

    private static async Task PublishMarkerAsync(string path, string value, CancellationToken cancellationToken)
    {
        var pending = $"{path}.pending";
        try
        {
            await File.WriteAllTextAsync(pending, value, cancellationToken);
            File.Move(pending, path);
        }
        finally
        {
            File.Delete(pending);
        }
    }

    private static async Task RunCaptureWorkerAsync(
        TimeSpan timeout, bool watchdogProbe, bool stallAfterStart, CancellationToken cancellationToken)
    {
        var start = CaptureWorkerStartInfo();
        var resultPath = Path.Combine(Path.GetTempPath(), $"mxc-nvx-capture-{Guid.NewGuid():N}");
        var recoveryPath = $"{resultPath}.recovery";
        start.Environment[CaptureWorkerResult] = resultPath;
        start.Environment[CaptureWorkerRecovery] = watchdogProbe ? WatchdogProbe : recoveryPath;
        start.Environment[CaptureWorkerStall] = stallAfterStart ? "1" : "0";

        try
        {
            using var worker = Process.Start(start) ??
                throw new InvalidOperationException("Could not start the NVX capture test worker.");
            var stdout = worker.StandardOutput.ReadToEndAsync();
            var stderr = worker.StandardError.ReadToEndAsync();
            int? descendantId = null;
            try
            {
                if (watchdogProbe || stallAfterStart)
                {
                    var startup = Stopwatch.StartNew();
                    while (!File.Exists(resultPath))
                    {
                        Assert.False(worker.HasExited, "The watchdog probe exited before starting its descendant.");
                        Assert.True(startup.Elapsed < TimeSpan.FromMinutes(3), "The watchdog probe did not start.");
                        await Task.Delay(50, cancellationToken);
                    }
                    if (stallAfterStart)
                    {
                        Assert.Equal("started", await File.ReadAllTextAsync(resultPath, cancellationToken));
                        Assert.True(File.Exists(recoveryPath), "The NVX worker did not publish its sandbox ID.");
                    }
                }
                await worker.WaitForExitAsync(cancellationToken)
                    .WaitAsync(timeout, cancellationToken);
                var output = await stdout.WaitAsync(TimeSpan.FromSeconds(15));
                var error = await stderr.WaitAsync(TimeSpan.FromSeconds(15));
                Assert.True(worker.ExitCode == 0,
                    $"NVX capture worker exited {worker.ExitCode}:\n{output}\n{error}");
                Assert.True(File.Exists(resultPath), "The NVX capture worker did not run its scenarios.");
                Assert.Equal("completed", await File.ReadAllTextAsync(resultPath, cancellationToken));
            }
            catch (TimeoutException error) when (watchdogProbe || stallAfterStart)
            {
                if (watchdogProbe)
                {
                    Assert.True(File.Exists(resultPath), "The watchdog probe did not start its descendant.");
                    Assert.True(int.TryParse(
                        await File.ReadAllTextAsync(resultPath, cancellationToken), out var id));
                    descendantId = id;
                }
                throw new TimeoutException(WorkerDeadlineMessage, error);
            }
            finally
            {
                if (!worker.HasExited)
                {
                    worker.Kill(entireProcessTree: true);
                    await worker.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(15));
                }
                if (descendantId is { } id)
                {
                    Process? descendant;
                    try
                    {
                        descendant = Process.GetProcessById(id);
                    }
                    catch (ArgumentException)
                    {
                        descendant = null;
                    }
                    if (descendant is not null)
                    {
                        using (descendant)
                        {
                            await descendant.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(15));
                        }
                    }
                }
            }
        }
        finally
        {
            File.Delete(resultPath);
            File.Delete($"{resultPath}.pending");
            File.Delete($"{recoveryPath}.pending");
            if (File.Exists(recoveryPath))
            {
                var sandboxId = await File.ReadAllTextAsync(recoveryPath, CancellationToken.None);
                var options = new Dev.JsonOptions { Experimental = true };
                string Phase(string phase) => JsonSerializer.Serialize(new
                {
                    version = "1.0.0",
                    phase,
                    sandboxId,
                });
                var stopTimedOut = false;
                try
                {
                    await Dev.MxcLifecycle.StopContainerJsonAsync(Phase("stop"), options)
                        .WaitAsync(TimeSpan.FromSeconds(30));
                }
                catch (MxcException error) when (error.Code is ErrorCode.NotStarted or ErrorCode.AlreadyStopped)
                {
                }
                catch (TimeoutException error)
                {
                    stopTimedOut = true;
                    throw new TimeoutException(
                        $"NVX recovery stop timed out; the sandbox ID is retained in {recoveryPath}.", error);
                }
                finally
                {
                    if (!stopTimedOut)
                    {
                        try
                        {
                            await Dev.MxcLifecycle.DeprovisionContainerJsonAsync(Phase("deprovision"), options)
                                .WaitAsync(TimeSpan.FromSeconds(30));
                        }
                        catch (TimeoutException error)
                        {
                            throw new TimeoutException(
                                $"NVX recovery deprovision timed out; the sandbox ID is retained in {recoveryPath}.", error);
                        }
                    }
                }
                File.Delete(recoveryPath);
            }
        }
    }

    private static async Task RunLargeCaptureAsync(string sandboxId)
    {
        var options = new Dev.JsonOptions { Experimental = true };
        var cancellationToken = TestContext.Current.CancellationToken;
        string Exec(string command, int timeout = 0) => JsonSerializer.Serialize(new
        {
            version = "1.1.0-alpha",
            phase = "exec",
            sandboxId,
            process = new { commandLine = command, timeout },
        });
        string LargeOutput(int stderrBytes) => Exec(
            $"head -c {LargeOutputHalf} /dev/zero | tr '\\000' a; head -c {stderrBytes} /dev/zero | tr '\\000' b >&2");

        async Task AssertLargeOutputAsync(int stderrBytes, bool synchronous)
        {
            var request = LargeOutput(stderrBytes);
            var result = synchronous
                ? Dev.MxcLifecycle.RunInContainerJson(request, options)
                : await Dev.MxcLifecycle.RunInContainerJsonAsync(request, options, cancellationToken);
            Assert.False(result.TimedOut);
            Assert.Equal(0, result.ExitCode);
            Assert.Equal(LargeOutputHalf, result.Stdout.Length);
            Assert.Equal(stderrBytes, result.Stderr.Length);
            Assert.Equal(-1, result.Stdout.AsSpan().IndexOfAnyExcept('a'));
            Assert.Equal(-1, result.Stderr.AsSpan().IndexOfAnyExcept('b'));
        }

        await AssertLargeOutputAsync(LargeOutputHalf + 1, synchronous: false);
        await AssertLargeOutputAsync(LargeOutputHalf + 1, synchronous: true);

        var reused = await Dev.MxcLifecycle.RunInContainerJsonAsync(
            Exec("printf NVX_REUSED", 30000),
            options, cancellationToken);
        Assert.Equal(0, reused.ExitCode);
        Assert.Contains("NVX_REUSED", reused.Stdout);

        using var stream = await Dev.MxcLifecycle.SpawnInContainerJsonAsync(
            Exec($"head -c {2 * LargeOutputHalf + 1} /dev/zero"), options, cancellationToken);
        using var output = Assert.IsAssignableFrom<Stream>(stream.StandardOutput);
        var wait = stream.WaitAsync(cancellationToken);
        var buffer = new byte[64 * 1024];
        long total = 0;
        int count;
        while ((count = await output.ReadAsync(buffer, cancellationToken)) != 0)
        {
            total += count;
        }
        Assert.Equal(2L * LargeOutputHalf + 1, total);
        Assert.Equal(0, (await wait).ExitCode);
    }
}
