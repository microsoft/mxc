// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

using System.Diagnostics;
using System.Security.Principal;
using System.Text;
using Microsoft.Mxc.Sdk;
using Microsoft.Mxc.Sdk.V1;
using Microsoft.Mxc.Sdk.Tests;
using Dev = Microsoft.Mxc.Sdk.V1.Dev;
using Xunit;

namespace Microsoft.Mxc.Sdk.Tests.V1;

/// <summary>
/// Runs one-shot isolation sessions against a live host through this binding.
/// </summary>
/// <remarks>
/// The engine's own suite covers the backend; these establish that the managed
/// type, the request envelope, the C ABI and the native library agree, which is
/// the part no Rust test can see.
/// </remarks>
[Collection("MxcLiveHost")]
public class MxcContainerIsolationSessionE2ETests
{
    [Fact]
    public async Task DevJson_PtySupportsInteractiveInputAndExitStatus()
    {
        IsolationSessionHost.Require();
        const string request = """
            {
                "version":"1.1.0-alpha",
                "containment":"isolation_session",
                "network":{
                    "egress":{"default":"allow"},
                    "ingress":{"default":"allow","hostLoopback":"allow"}
                },
                "process":{"commandLine":"cmd.exe /q","timeout":30000}
            }
            """;
        using var terminal = Dev.MxcContainer.SpawnWithPtyJson(request,
            new Dev.PtyJsonOptions { Experimental = true, Size = new MxcPtySize(30, 90) });
        using var reader = new StreamReader(terminal.Output, Encoding.UTF8);
        var output = reader.ReadToEndAsync(TestContext.Current.CancellationToken);
        terminal.Resize(new MxcPtySize(40, 100));
        await terminal.Input.WriteAsync(
            Encoding.UTF8.GetBytes("set MXC_DEV_MARK=OK\r\necho DEV_PTY_%MXC_DEV_MARK%\r\nexit /b 13\r\n"),
            TestContext.Current.CancellationToken);
        var result = await terminal.WaitAsync(TestContext.Current.CancellationToken);
        Assert.False(result.TimedOut);
        Assert.Equal(13, result.ExitCode);
        Assert.Contains("DEV_PTY_OK", await output);
    }

    // The backend wraps the command in `cmd.exe /c` itself, so these are bare
    // shell commands. Adding another wrapper nests two shells and the outer one
    // consumes the `&`, which silently changes what runs.
    private static ContainerRequest Request(string command) =>
        new(command)
        {
            // The backend cannot restrict the container's network, so it
            // requires the explicit directional all-allow posture and refuses
            // an absent policy, whose default is a deny it could not enforce.
            Network = new NetworkPolicy
            {
                Egress = new NetworkEgressPolicy { Default = NetworkAction.Allow },
                Ingress = new NetworkIngressPolicy
                {
                    Default = NetworkAction.Allow,
                    HostLoopback = NetworkAction.Allow,
                },
            },
            Containment = new Containment.IsolationSession(),
        };

    [Fact]
    public void Run_ReturnsTheWorkloadsOutputAndExitCode()
    {
        IsolationSessionHost.Require();

        var result = MxcContainer.Run(Request("echo mxc_iso_run_ok & exit /b 3"));

        Assert.False(result.TimedOut);
        Assert.Equal(3, result.ExitCode);
        Assert.Contains("mxc_iso_run_ok", result.Stdout, StringComparison.Ordinal);
    }

    [Fact]
    public void Run_ExecutesUnderADifferentAccount()
    {
        IsolationSessionHost.Require();

        // `/fo csv /nh` prints `"machine\account","SID"`. The SID is compared
        // because it is canonical, and no account is named in a failure message.
        var result = MxcContainer.Run(Request("whoami /user /fo csv /nh"));

        Assert.Equal(0, result.ExitCode);
        var sid = result.Stdout.Trim().Split(',').Last().Trim('"');

        Assert.False(
            string.IsNullOrWhiteSpace(sid),
            "the workload reported no account SID");

        if (OperatingSystem.IsWindows())
        {
            var caller = WindowsIdentity.GetCurrent().User?.Value;
            Assert.False(
                string.Equals(sid, caller, StringComparison.OrdinalIgnoreCase),
                "the workload ran as the caller's own account, so it was not isolated");
        }
    }

    [Fact]
    public void Spawn_StreamsStandardOutput()
    {
        IsolationSessionHost.Require();

        using var proc = MxcContainer.Spawn(Request("echo mxc_iso_stream_ok"));

        var stdout = proc.StandardOutput;
        Assert.NotNull(stdout);
        using var reader = new StreamReader(stdout!, Encoding.UTF8);
        var text = reader.ReadToEnd();

        var result = proc.Wait();
        Assert.False(result.TimedOut);
        Assert.Equal(0, result.ExitCode);
        Assert.Contains("mxc_iso_stream_ok", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task SpawnWithPty_SupportsInteractiveInput()
    {
        IsolationSessionHost.Require();

        using var terminal = MxcContainer.SpawnWithPty(Request(PtyShell.Command));
        var shell = new PtyShell(terminal);

        shell.AssertTypedInputArrives();
        var result = await shell.ExitAsync(7);
        Assert.False(result.TimedOut);
        Assert.Equal(7, result.ExitCode);
    }

    [Fact]
    public async Task SpawnWithPty_ReportsATimeout()
    {
        IsolationSessionHost.Require();
        var request = Request("ping -t 127.0.0.1");
        // The wait includes the session's teardown, which could carry an early
        // report past a short timeout.
        request.TimeoutMs = 20_000;

        var spawned = Stopwatch.StartNew();
        using var terminal = MxcContainer.SpawnWithPty(request);
        var cancellation = TestContext.Current.CancellationToken;
        var result = await terminal.WaitAsync(cancellation).WaitAsync(PtyShell.Bound, cancellation);
        var elapsed = spawned.Elapsed;

        Assert.True(result.TimedOut);
        // The deadline starts after spawn begins, so an earlier report is not
        // the timeout.
        Assert.True(
            elapsed >= TimeSpan.FromMilliseconds(request.TimeoutMs.Value),
            $"the timeout was reported {elapsed} after spawn, before its deadline");
    }
}
