// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Mxc.Sdk;
using Microsoft.Mxc.Sdk.Native;
using Microsoft.Mxc.Sdk.V1;
using Microsoft.Win32.SafeHandles;
using Dev = Microsoft.Mxc.Sdk.V1.Dev;
using Xunit;

namespace Microsoft.Mxc.Sdk.Tests;

public class MxcProcessTests
{
    // Real spawn needs a host that can enforce the default backend. On Windows
    // that is ProcessContainer, which needs a PSEC-capable host; lanes that
    // provide one set MXC_E2E_PSEC_CAPABLE_HOST=1 to opt in. The same switch
    // enables these tests on capable Linux and macOS hosts; elsewhere they skip.
    private static bool HostCanSpawn =>
        Environment.GetEnvironmentVariable("MXC_E2E_PSEC_CAPABLE_HOST") == "1";

    [Theory]
    [InlineData("1.0.0", false)]
    [InlineData("1.1.0-alpha", false)]
    [InlineData("1.1.0-alpha", true)]
    public async Task DevJson_CapturesOutputAndStreamsInput(string version, bool preparePolicy)
    {
        Assert.SkipUnless(HostCanSpawn, "no host backend available");
        if (preparePolicy)
        {
            await RunPreparedFilesystemScenarioAsync(version);
            await RunDriveQueryScenariosAsync(preparePolicy: true);
            return;
        }
        var options = new Dev.JsonOptions();
        var creation = OperatingSystem.IsWindows()
            ? $$$"""{"version":"{{{version}}}","containment":"process","process":{"commandLine":"cmd.exe /c \"echo DEV_CAPTURE_OK & echo DEV_CAPTURE_ERR 1>&2 & exit /b 7\"","timeout":30000}}"""
            : $$$"""{"version":"{{{version}}}","containment":"process","process":{"commandLine":"printf 'DEV_CAPTURE_OK\\n'; printf 'DEV_CAPTURE_ERR\\n' >&2; exit 7","timeout":30000}}""";
        var result = await Dev.MxcContainer.RunJsonAsync(
            creation, options, TestContext.Current.CancellationToken);
        Assert.False(result.TimedOut);
        Assert.Equal(7, result.ExitCode);
        Assert.Contains("DEV_CAPTURE_OK", result.Stdout);
        Assert.Contains("DEV_CAPTURE_ERR", result.Stderr);

        var piped = OperatingSystem.IsWindows()
            ? $$$"""{"version":"{{{version}}}","containment":"process","process":{"commandLine":"cmd.exe /v:on /c \"set /p L= & echo DEV_PIPE:!L! & exit /b 9\"","timeout":30000}}"""
            : $$$"""{"version":"{{{version}}}","containment":"process","process":{"commandLine":"IFS= read -r line; printf 'DEV_PIPE:%s\\n' \"$line\"; exit 9","timeout":30000}}""";
        using var process = await Dev.MxcContainer.SpawnJsonAsync(
            piped, new Dev.JsonOptions { Experimental = true },
            TestContext.Current.CancellationToken);
        using var stdin = process.StandardInput;
        Assert.NotNull(stdin);
        var output = process.WaitForExitWithOutputAsync(TestContext.Current.CancellationToken);
        await stdin.WriteAsync(Encoding.UTF8.GetBytes("ping-pong\r\n"),
            TestContext.Current.CancellationToken);
        stdin.Dispose();
        var (outcome, stdout, _) = await output;
        Assert.False(outcome.TimedOut);
        Assert.Equal(9, outcome.ExitCode);
        Assert.Contains("DEV_PIPE:ping-pong", Encoding.UTF8.GetString(stdout));
        if (OperatingSystem.IsWindows() && version == "1.1.0-alpha")
            await RunDriveQueryScenariosAsync(preparePolicy: false);
    }

    internal static JsonObject DriveQueryRequests()
    {
        var manifest = Environment.GetEnvironmentVariable("MXC_DRIVE_MAPPINGS_FIXTURE");
        Assert.False(string.IsNullOrEmpty(manifest),
            "required shared drive-query fixture; run the ProcessContainer validation suite");
        return JsonNode.Parse(File.ReadAllText(manifest!))!.AsObject();
    }

    internal static void AssertDriveQueryOutput(string stdout, string stderr)
    {
        Assert.Contains("NATIVE_POLICY_OK", stdout);
        Assert.Contains("DRIVE_MAPPING_QUERY_CHECKED:fixed,subst,network;file-denied;network-denied", stderr);
    }

    internal static (string Json, string Sentinel) PrepareDriveQueryRequest()
    {
        var request = DriveQueryRequests()["false"]!.AsObject();
        request["processContainer"]!["driveMappings"]!["allowQuery"] = true;
        var sentinel = Path.Combine(request["process"]!["cwd"]!.GetValue<string>(),
            $"dotnet-drive-query-{Guid.NewGuid():N}.executed");
        request["process"]!["commandLine"] = request["process"]!["commandLine"]!.GetValue<string>()
            + $" -DriveQuerySentinel \"{sentinel}\"";
        var failures = new Dev.PolicyFailures
        {
            Results = [new()
            {
                Outcome = Dev.PolicyFailureOutcomes.Blocked,
                Details = [new()
                {
                    FailureClass = Dev.PolicyFailureClasses.EnforcementMode,
                    FailureReason = Dev.PolicyFailureReasons.CapabilityNotAllowed,
                    RequiredAction = Dev.PolicyFailureActions.RemoveCapability,
                    ResourceKind = Dev.PolicyFailureResourceKinds.Capability,
                    Flags = Dev.PolicyFailureFlags.HasActionableDetails | Dev.PolicyFailureFlags.ResourceComplete,
                    Resource = "driveMappingsQuery",
                }],
            }],
        };
        var prepared = Dev.MxcContainer.PreparePolicyJson(request.ToJsonString(), failures,
            new Dev.PolicyPreparationOptions { Experimental = true });
        Assert.False(File.Exists(sentinel), "preparation launched the workload");
        Assert.False(JsonNode.Parse(prepared.RequestJson)!["processContainer"]!["driveMappings"]!["allowQuery"]!.GetValue<bool>());
        Assert.Equal("/processContainer/driveMappings/allowQuery", Assert.Single(prepared.Changes).Path);
        return (prepared.RequestJson, sentinel);
    }

    private static async Task RunDriveQueryScenariosAsync(bool preparePolicy)
    {
        var options = new Dev.JsonOptions { Experimental = true };
        var prepared = preparePolicy ? PrepareDriveQueryRequest() : default;
        var requests = preparePolicy
            ? new[] { JsonNode.Parse(prepared.Json)!.AsObject() }
            : DriveQueryRequests().Select(entry => entry.Value!.AsObject()).ToArray();
        try
        {
            foreach (var request in requests)
            {
                var captured = await Dev.MxcContainer.RunJsonAsync(
                    request.ToJsonString(), options, TestContext.Current.CancellationToken);
                Assert.False(captured.TimedOut);
                Assert.Equal(0, captured.ExitCode);
                AssertDriveQueryOutput(captured.Stdout, captured.Stderr);
                if (preparePolicy) Assert.True(File.Exists(prepared.Sentinel));
            }
            TestContext.Current.TestOutputHelper?.WriteLine(
                preparePolicy ? "MXC_DRIVE_QUERY_OK:dotnet:prepared:capture" : "MXC_DRIVE_QUERY_OK:dotnet:capture");
            foreach (var request in requests)
            {
                request["process"]!["commandLine"] = request["process"]!["commandLine"]!.GetValue<string>() + " -DriveQueryInput";
                using var process = await Dev.MxcContainer.SpawnJsonAsync(
                    request.ToJsonString(), options, TestContext.Current.CancellationToken);
                using var stdin = process.StandardInput;
                Assert.NotNull(stdin);
                var output = process.WaitForExitWithOutputAsync(TestContext.Current.CancellationToken);
                await stdin.WriteAsync(Encoding.UTF8.GetBytes("ping-pong\r\n"), TestContext.Current.CancellationToken);
                stdin.Dispose();
                var (outcome, stdout, stderr) = await output;
                Assert.False(outcome.TimedOut);
                Assert.Equal(0, outcome.ExitCode);
                var text = Encoding.UTF8.GetString(stdout);
                AssertDriveQueryOutput(text, Encoding.UTF8.GetString(stderr));
                Assert.Contains("DRIVE_MAPPING_PIPE:ping-pong", text);
            }
            TestContext.Current.TestOutputHelper?.WriteLine(
                preparePolicy ? "MXC_DRIVE_QUERY_OK:dotnet:prepared:pipes" : "MXC_DRIVE_QUERY_OK:dotnet:pipes");
            if (preparePolicy) TestContext.Current.TestOutputHelper?.WriteLine("MXC_DRIVE_QUERY_OK:dotnet:prepared");
        }
        finally
        {
            if (preparePolicy && File.Exists(prepared.Sentinel)) File.Delete(prepared.Sentinel);
        }
    }

    private static async Task RunPreparedFilesystemScenarioAsync(string version)
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Skip("policy observations are currently produced only by Windows ProcessContainer");
            return;
        }
        var fixture = Path.Combine(AppContext.BaseDirectory, $"policy-preparation-{Guid.NewGuid():N}");
        var workspace = new DirectoryInfo(Path.Combine(fixture, "workspace"));
        var restricted = Path.Combine(workspace.FullName, "restricted");
        var permitted = Path.Combine(workspace.FullName, "permitted");
        try
        {
            var parent = Directory.CreateDirectory(fixture);
            var inheritedAccess = parent.GetAccessControl();
            inheritedAccess.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.WinBuiltinAnyPackageSid, null),
                FileSystemRights.Modify,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
            parent.SetAccessControl(inheritedAccess);

            // Inherited AppContainer grants must not bypass the policy under test.
            using var caller = WindowsIdentity.GetCurrent();
            var owner = caller.User ?? throw new InvalidOperationException("The caller has no Windows user SID.");
            var privateAccess = new DirectorySecurity();
            privateAccess.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            privateAccess.AddAccessRule(new FileSystemAccessRule(
                owner, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
            workspace.Create(privateAccess);
            Directory.CreateDirectory(restricted);
            Directory.CreateDirectory(permitted);
            var seed = Path.Combine(restricted, "seed.txt");
            var capturedSentinel = Path.Combine(permitted, "captured.txt");
            var pipedSentinel = Path.Combine(permitted, "piped.txt");
            File.WriteAllText(seed, "seed");
            File.WriteAllText(Path.Combine(restricted, "relative.txt"), "ORIGINAL_CWD");
            File.WriteAllText(Path.Combine(permitted, "relative.txt"), "WRONG_CWD");
            var failures = Dev.PolicyFailures.FromJson(new Dev.PolicyFailures
            {
                Results =
                [
                    new()
                    {
                        Outcome = Dev.PolicyFailureOutcomes.Blocked,
                        Details =
                        [
                            new()
                            {
                                FailureClass = Dev.PolicyFailureClasses.Filesystem,
                                FailureReason = Dev.PolicyFailureReasons.AccessExceedsCeiling,
                                RequiredAction = Dev.PolicyFailureActions.RestrictFilesystemAccess,
                                ResourceKind = Dev.PolicyFailureResourceKinds.Path,
                                ValueKind = Dev.PolicyFailureValueKinds.Access,
                                Flags = Dev.PolicyFailureFlags.HasActionableDetails | Dev.PolicyFailureFlags.ResourceComplete,
                                RequestedValue = Dev.PolicyFailureAccessValues.ReadWrite,
                                RequiredValue = Dev.PolicyFailureAccessValues.ReadOnly,
                                Resource = restricted,
                            },
                        ],
                    },
                ],
            }.ToJson());
            var storedFailures = failures.ToJson();
            JsonObject Request(string command) => new()
            {
                ["version"] = version,
                ["containerId"] = $"dotnet-{Path.GetFileName(fixture)}",
                ["containment"] = "processcontainer",
                ["filesystem"] = new JsonObject { ["readwritePaths"] = new JsonArray(restricted, permitted) },
                ["process"] = new JsonObject { ["commandLine"] = command, ["timeout"] = 30_000 },
            };
            string Accept(Dev.PreparedPolicyRequest prepared, JsonObject original)
            {
                var expected = (JsonObject)original.DeepClone();
                expected["filesystem"]!["readwritePaths"] = new JsonArray(permitted);
                expected["filesystem"]!["readonlyPaths"] = new JsonArray(restricted);
                expected["process"]!["cwd"] = restricted;
                Assert.True(JsonNode.DeepEquals(expected, JsonNode.Parse(prepared.RequestJson)));
                Assert.Equal(3, prepared.Changes.Length);
                var changes = prepared.Changes.ToDictionary(change => change.Path, StringComparer.Ordinal);
                var readwrite = changes["/filesystem/readwritePaths"];
                Assert.Equal(Dev.PolicyChangeOperation.Replace, readwrite.Operation);
                Assert.True(JsonNode.DeepEquals(new JsonArray(restricted, permitted),
                    JsonNode.Parse(readwrite.Before.GetRawText())));
                Assert.True(JsonNode.DeepEquals(new JsonArray(permitted),
                    JsonNode.Parse(readwrite.After.GetRawText())));
                var readOnly = changes["/filesystem/readonlyPaths"];
                Assert.Equal(Dev.PolicyChangeOperation.Add, readOnly.Operation);
                Assert.Equal(JsonValueKind.Null, readOnly.Before.ValueKind);
                Assert.True(JsonNode.DeepEquals(new JsonArray(restricted),
                    JsonNode.Parse(readOnly.After.GetRawText())));
                var cwd = changes["/process/cwd"];
                Assert.Equal(Dev.PolicyChangeOperation.Add, cwd.Operation);
                Assert.Equal(JsonValueKind.Null, cwd.Before.ValueKind);
                Assert.Equal(restricted, cwd.After.GetString());
                TestContext.Current.TestOutputHelper?.WriteLine($"MXC_PREPARED_FILESYSTEM_ACCEPTED:{prepared.ToJson()}");
                return prepared.RequestJson;
            }

            var creation = Request(
                $"cmd.exe /d /c echo CHANGED>>\"{seed}\" & echo CONTROL>>\"{capturedSentinel}\""
                + " & type relative.txt & echo DEV_CAPTURE_OK & echo DEV_CAPTURE_ERR 1>&2 & exit /b 7");
            var originalJson = creation.ToJsonString();
            var baseline = await Dev.MxcContainer.RunJsonAsync(
                originalJson, cancellationToken: TestContext.Current.CancellationToken);
            Assert.Equal(7, baseline.ExitCode);
            Assert.Contains("CHANGED", File.ReadAllText(seed));
            Assert.Contains("CONTROL", File.ReadAllText(capturedSentinel));
            TestContext.Current.TestOutputHelper?.WriteLine("MXC_PREPARED_FILESYSTEM_BASELINE_RW_OK");
            File.WriteAllText(seed, "seed");
            File.Delete(capturedSentinel);

            var prepared = await Dev.MxcContainer.PreparePolicyJsonAsync(
                originalJson, failures, cancellationToken: TestContext.Current.CancellationToken);
            Assert.Equal("seed", File.ReadAllText(seed));
            Assert.False(File.Exists(capturedSentinel));
            Assert.Equal(originalJson, creation.ToJsonString());
            var accepted = Accept(prepared, creation);
            var result = await Dev.MxcContainer.RunJsonAsync(
                accepted, cancellationToken: TestContext.Current.CancellationToken);
            Assert.False(result.TimedOut);
            Assert.Equal(7, result.ExitCode);
            Assert.Contains("DEV_CAPTURE_OK", result.Stdout);
            Assert.Contains("ORIGINAL_CWD", result.Stdout);
            Assert.DoesNotContain("WRONG_CWD", result.Stdout);
            Assert.Contains("DEV_CAPTURE_ERR", result.Stderr);
            Assert.Empty(result.Warnings);
            Assert.Equal("seed", File.ReadAllText(seed));
            Assert.Contains("CONTROL", File.ReadAllText(capturedSentinel));

            var piped = Request(
                $"cmd.exe /d /v:on /c set /p L= & echo CHANGED>>\"{seed}\" & echo PIPE_CONTROL>>\"{pipedSentinel}\""
                + " & type relative.txt & echo DEV_PIPE:!L! & echo DEV_PIPE_ERR 1>&2 & exit /b 9");
            var originalPipedJson = piped.ToJsonString();
            prepared = Dev.MxcContainer.PreparePolicyJson(originalPipedJson, failures);
            Assert.False(File.Exists(pipedSentinel));
            Assert.Equal(originalPipedJson, piped.ToJsonString());
            accepted = Accept(prepared, piped);
            using var process = await Dev.MxcContainer.SpawnJsonAsync(
                accepted, cancellationToken: TestContext.Current.CancellationToken);
            using var stdin = process.StandardInput;
            Assert.NotNull(stdin);
            var output = process.WaitForExitWithOutputAsync(TestContext.Current.CancellationToken);
            await stdin.WriteAsync(Encoding.UTF8.GetBytes("ping-pong\r\n"),
                TestContext.Current.CancellationToken);
            stdin.Dispose();
            var (outcome, stdout, stderr) = await output;
            Assert.False(outcome.TimedOut);
            Assert.Equal(9, outcome.ExitCode);
            Assert.Contains("DEV_PIPE:ping-pong", Encoding.UTF8.GetString(stdout));
            Assert.Contains("ORIGINAL_CWD", Encoding.UTF8.GetString(stdout));
            Assert.DoesNotContain("WRONG_CWD", Encoding.UTF8.GetString(stdout));
            Assert.Contains("DEV_PIPE_ERR", Encoding.UTF8.GetString(stderr));
            Assert.Empty(process.Warnings);
            Assert.Equal("seed", File.ReadAllText(seed));
            Assert.Contains("PIPE_CONTROL", File.ReadAllText(pipedSentinel));
            Assert.Equal(storedFailures, failures.ToJson());
            TestContext.Current.TestOutputHelper?.WriteLine(
                $"MXC_PREPARED_FILESYSTEM_STRICT_RUN_SPAWN_OK:{version}:seed=unchanged:permitted=written:cwd=ORIGINAL_CWD");
        }
        finally
        {
            if (Directory.Exists(fixture))
            {
                Directory.Delete(fixture, recursive: true);
            }
        }
    }

    [Theory]
    [InlineData(null, null)]
    [InlineData(0u, null)]
    [InlineData(1u, 1u)]
    public void NormalizeTimeout_TreatsZeroAsNoManagedDeadline(
        uint? timeoutMs,
        uint? expected)
    {
        Assert.Equal(expected, MxcProcess.NormalizeTimeout(timeoutMs));
    }

    [Fact]
    public void Spawn_NullRequest_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => MxcContainer.Spawn(null!));
    }

    [Fact]
    public void SpawnWithExtendedOptions_NullRequest_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => MxcContainer.SpawnWithExtendedOptions(null!));
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(3)]
    [InlineData(int.MaxValue)]
    public void SpawnWithExtendedOptions_RejectsUndefinedStdio(int value)
    {
        var request = new ContainerRequest("must-not-run");
        var stdio = (SpawnStdio)value;
        var typedError = Assert.Throws<MxcException>(() => MxcContainer.SpawnWithExtendedOptions(
            request, new SpawnExtendedOptions { Stdio = stdio }));
        Assert.Equal(ErrorCode.MalformedRequest, typedError.Code);
        var jsonError = Assert.Throws<MxcException>(() => Dev.MxcContainer.SpawnWithExtendedOptionsJson(
            MxcContainer.SerializeRequest(request), new Dev.SpawnExtendedJsonOptions { Stdio = stdio }));
        Assert.Equal(ErrorCode.MalformedRequest, jsonError.Code);
    }

    [Fact]
    public void SpawnWithExtendedOptions_MergedPipesRejectsUnsupportedBackends()
    {
        var request = new ContainerRequest("must-not-run") { Containment = new Containment.Bubblewrap() };
        var typedError = Assert.Throws<MxcException>(() => MxcContainer.SpawnWithExtendedOptions(
            request, new SpawnExtendedOptions { Stdio = SpawnStdio.MergedPipes }));
        Assert.Equal(ErrorCode.UnsupportedContainment, typedError.Code);
        Assert.Contains("merged-stdio", typedError.Message);
        var jsonError = Assert.Throws<MxcException>(() => Dev.MxcContainer.SpawnWithExtendedOptionsJson(
            MxcContainer.SerializeRequest(request),
            new Dev.SpawnExtendedJsonOptions { Stdio = SpawnStdio.MergedPipes }));
        Assert.Equal(ErrorCode.UnsupportedContainment, jsonError.Code);
        Assert.Contains("merged-stdio", jsonError.Message);
    }

    [Fact]
    public async Task SpawnWithExtendedOptions_ConnectsPipesAndCallerStdio()
    {
        Assert.SkipUnless(HostCanSpawn, "no host backend available");
        var hostVariant = Environment.GetEnvironmentVariable(InheritedStdioHostVariable);
        if (hostVariant is not null)
        {
            RunInheritedStdioHost(hostVariant);
            return;
        }

        using (var piped = MxcContainer.SpawnWithExtendedOptions(
            new ContainerRequest(InheritedStdioCommand("PIPES")) { TimeoutMs = 30_000 }))
        {
            var cancellation = TestContext.Current.CancellationToken;
            var stdin = piped.StandardInput;
            Assert.NotNull(stdin);
            var output = piped.WaitForExitWithOutputAsync(cancellation);
            await stdin.WriteAsync(Encoding.UTF8.GetBytes(
                InheritedStdioInput + (OperatingSystem.IsWindows() ? "\r\n" : "\n")), cancellation);
            stdin.Dispose();
            var (outcome, pipedOut, pipedErr) = await output;
            Assert.Equal(7, outcome.ExitCode);
            Assert.Contains($"PIPES_OUT:{InheritedStdioInput}", Encoding.UTF8.GetString(pipedOut));
            Assert.Contains("PIPES_ERR", Encoding.UTF8.GetString(pipedErr));
        }

        foreach (var variant in new[] { "typed", "1.0.0", "1.1.0-alpha" })
        {
            var start = new ProcessStartInfo(Environment.ProcessPath!)
            {
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
            };
            if (Path.GetFileNameWithoutExtension(start.FileName) == "dotnet")
            {
                start.ArgumentList.Add(typeof(MxcProcessTests).Assembly.Location);
            }
            start.ArgumentList.Add("-method");
            start.ArgumentList.Add(
                $"{typeof(MxcProcessTests).FullName}.{nameof(SpawnWithExtendedOptions_ConnectsPipesAndCallerStdio)}");
            start.Environment[InheritedStdioHostVariable] = variant;

            using var host = Process.Start(start)!;
            var cancellation = TestContext.Current.CancellationToken;
            var stdout = host.StandardOutput.ReadToEndAsync(cancellation);
            var stderr = host.StandardError.ReadToEndAsync(cancellation);
            await host.StandardInput.WriteAsync(
                (InheritedStdioInput + (OperatingSystem.IsWindows() ? "\r\n" : "\n")).AsMemory(),
                cancellation);
            host.StandardInput.Close();
            await host.WaitForExitAsync(cancellation).WaitAsync(TimeSpan.FromMinutes(2), cancellation);
            var output = await stdout;
            var error = await stderr;
            var marker = InheritedStdioMarker(variant);
            Assert.True(host.ExitCode == 0, $"{variant} host exited {host.ExitCode}:\n{output}\n{error}");
            Assert.Contains($"{marker}_OUT:{InheritedStdioInput}", output);
            Assert.Contains($"{marker}_ERR", error);
        }
    }

    [Fact]
    public async Task SpawnWithExtendedOptions_MergedPipesPreservesOrderAndStdinEof()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows() && HostCanSpawn, "requires a PSEC-capable Windows host");
        var workspace = Directory.CreateTempSubdirectory("mxc-managed-merged-stdio-");
        try
        {
            var (request, expected) = MergedPipesRequest(workspace.FullName);
            foreach (var variant in new[] { "typed", "1.0.0", "1.1.0-alpha" })
            {
                var json = JsonNode.Parse(MxcContainer.SerializeRequest(request))!.AsObject();
                if (variant != "typed")
                {
                    json["version"] = variant;
                }
                using var process = variant == "typed"
                    ? MxcContainer.SpawnWithExtendedOptions(
                        request, new SpawnExtendedOptions { Stdio = SpawnStdio.MergedPipes })
                    : Dev.MxcContainer.SpawnWithExtendedOptionsJson(
                        json.ToJsonString(), new Dev.SpawnExtendedJsonOptions { Stdio = SpawnStdio.MergedPipes });
                Assert.Null(process.StandardError);
                var stdin = process.StandardInput;
                var stdout = process.StandardOutput;
                Assert.NotNull(stdin);
                Assert.NotNull(stdout);
                using var reader = new StreamReader(stdout, Encoding.UTF8, leaveOpen: true);
                try
                {
                    var cancellation = TestContext.Current.CancellationToken;
                    var read = reader.ReadToEndAsync(cancellation);
                    await stdin.WriteAsync(Encoding.UTF8.GetBytes(expected[0] + "\r\n"), cancellation);
                    await stdin.FlushAsync(cancellation);
                    stdin.Dispose();
                    var output = await read.WaitAsync(TimeSpan.FromSeconds(20), cancellation);
                    Assert.Equal(expected, output.Split(
                        new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).Select(line => line.Trim()));
                    var outcome = await process.WaitAsync(cancellation).WaitAsync(TimeSpan.FromSeconds(20), cancellation);
                    Assert.False(outcome.TimedOut);
                    Assert.Equal(7, outcome.ExitCode);
                }
                finally
                {
                    process.Dispose();
                }
            }
            using var captured = MxcContainer.SpawnWithExtendedOptions(
                request, new SpawnExtendedOptions { Stdio = SpawnStdio.MergedPipes });
            captured.StandardInput!.Dispose();
            var (result, combinedOutput, separateError) = await captured
                .WaitForExitWithOutputAsync(TestContext.Current.CancellationToken)
                .WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);
            Assert.False(result.TimedOut);
            Assert.Equal(7, result.ExitCode);
            Assert.Empty(separateError);
            Assert.Equal(expected.Skip(1), Encoding.UTF8.GetString(combinedOutput).Split(
                new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).Select(line => line.Trim()));
        }
        finally
        {
            workspace.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task NativeMergedPipes_PreservesOrderAndStdinEof()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows() && HostCanSpawn, "requires a PSEC-capable Windows host");
        var workspace = Directory.CreateTempSubdirectory("mxc-native-merged-stdio-");
        try
        {
            var (request, expected) = MergedPipesRequest(workspace.FullName);
            using var process = SpawnNativeMergedPipes(request, out var inputHandle, out var outputHandle);
            using var stdinHandle = inputHandle;
            using var stdoutHandle = outputHandle;
            using var stdin = new FileStream(stdinHandle, FileAccess.Write);
            using var stdout = new StreamReader(new FileStream(stdoutHandle, FileAccess.Read), Encoding.UTF8);
            try
            {
                var cancellation = TestContext.Current.CancellationToken;
                var read = stdout.ReadToEndAsync(cancellation);
                await stdin.WriteAsync(Encoding.UTF8.GetBytes(expected[0] + "\r\n"), cancellation);
                await stdin.FlushAsync(cancellation);
                stdin.Dispose();

                // EOF must arrive before waiting for or freeing the native sandbox.
                var output = await read.WaitAsync(TimeSpan.FromSeconds(20), cancellation);
                Assert.Equal(expected, output.Split(
                    new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).Select(line => line.Trim()));
                var outcome = await process.WaitAsync(cancellation).WaitAsync(TimeSpan.FromSeconds(20), cancellation);
                Assert.False(outcome.TimedOut);
                Assert.Equal(7, outcome.ExitCode);
            }
            finally
            {
                // Unblock a pending pipe read before disposing its stream on failure.
                process.Dispose();
            }
        }
        finally
        {
            workspace.Delete(recursive: true);
        }
    }

    private static (ContainerRequest Request, string[] Expected) MergedPipesRequest(string workspace)
    {
        var expected = Enumerable.Range(0, 32)
            .SelectMany(index => new[] { $"out-{index}", $"err-{index}" })
            .Prepend("native-stdin-eof").ToArray();
        var writes = string.Join("& ", expected.Skip(1).Select((line, index) =>
            $"echo {line}" + (index % 2 == 0 ? "" : " 1>&2")));
        var request = new ContainerRequest($"cmd.exe /d /c \"more & {writes}& exit /b 7\"")
        {
            Containment = new Containment.ProcessContainer(),
            WorkingDirectory = workspace,
            TimeoutMs = 30_000,
            Filesystem = new FilesystemPolicy
            {
                ReadwritePaths = new() { workspace },
                ReadonlyPaths = new() { Environment.GetFolderPath(Environment.SpecialFolder.Windows) },
            },
        };
        return (request, expected);
    }

    private static unsafe MxcProcess SpawnNativeMergedPipes(
        ContainerRequest request, out SafeFileHandle stdin, out SafeFileHandle stdout)
    {
        var requestBytes = Encoding.UTF8.GetBytes(MxcContainer.SerializeRequest(request) + "\0");
        MxcSandboxHandle? sandbox = null;
        SafeFileHandle? inputHandle = null;
        SafeFileHandle? outputHandle = null;
        MxcNativeStdio native = default;
        try
        {
            fixed (byte* requestPtr = requestBytes)
            {
                Microsoft.Mxc.Sdk.Native.MxcSandbox* handle = null;
                MxcErrorDetail error = default;
                var status = NativeMethods.mxc_spawn_extended_json(requestPtr, 0, 2, &handle, &error);
                sandbox = MxcSandboxHandle.FromRaw(handle);
                try
                {
                    if (status != (int)ErrorCode.Success)
                    {
                        throw NativeError.ToException(status, error, "spawning native merged pipes failed");
                    }
                }
                finally
                {
                    NativeMethods.mxc_error_detail_free(&error);
                }
            }
            Assert.False(sandbox.IsInvalid);
            Assert.Equal((int)ErrorCode.Success,
                NativeMethods.mxc_sandbox_take_native_stdio(sandbox.Ptr, &native));
            Assert.Equal(nint.Zero, native.stderr_handle);
            inputHandle = new SafeFileHandle(native.stdin_handle, ownsHandle: true);
            native.stdin_handle = 0;
            outputHandle = new SafeFileHandle(native.stdout_handle, ownsHandle: true);
            native.stdout_handle = 0;
            Assert.False(inputHandle.IsInvalid);
            Assert.False(outputHandle.IsInvalid);

            var process = new MxcProcess(sandbox, request.TimeoutMs);
            sandbox = null;
            stdin = inputHandle;
            inputHandle = null;
            stdout = outputHandle;
            outputHandle = null;
            return process;
        }
        finally
        {
            sandbox?.Dispose();
            inputHandle?.Dispose();
            outputHandle?.Dispose();
            NativeMethods.mxc_native_pipe_close(native.stdin_handle);
            NativeMethods.mxc_native_pipe_close(native.stdout_handle);
            NativeMethods.mxc_native_pipe_close(native.stderr_handle);
        }
    }

    private const string InheritedStdioHostVariable = "MXC_DOTNET_INHERITED_STDIO_HOST";
    private const string InheritedStdioInput = "INHERITED_STDIN_LINE";

    private static string InheritedStdioMarker(string variant) =>
        "INHERITED_STDIO_" + variant.Replace('.', '_').Replace('-', '_');

    private static string InheritedStdioCommand(string marker) =>
        OperatingSystem.IsWindows()
            ? $"cmd.exe /v:on /c \"set /p L= & echo {marker}_OUT:!L! & echo {marker}_ERR 1>&2 & exit /b 7\""
            : $"IFS= read -r line; printf '{marker}_OUT:%s\\n' \"$line\"; printf '{marker}_ERR\\n' >&2; exit 7";

    private static void RunInheritedStdioHost(string variant)
    {
        var command = InheritedStdioCommand(InheritedStdioMarker(variant));
        using var process = variant == "typed"
            ? MxcContainer.SpawnWithExtendedOptions(
                new ContainerRequest(command) { TimeoutMs = 30_000 },
                new SpawnExtendedOptions { Stdio = SpawnStdio.Inherit })
            : Dev.MxcContainer.SpawnWithExtendedOptionsJson(
                new JsonObject
                {
                    ["version"] = variant,
                    ["containment"] = "process",
                    ["process"] = new JsonObject { ["commandLine"] = command, ["timeout"] = 30_000 },
                }.ToJsonString(),
                new Dev.SpawnExtendedJsonOptions { Stdio = SpawnStdio.Inherit });
        Assert.Null(process.StandardInput);
        Assert.Null(process.StandardOutput);
        Assert.Null(process.StandardError);
        var result = process.Wait();
        Assert.False(result.TimedOut);
        Assert.Equal(7, result.ExitCode);
    }

    [Fact]
    public void Spawn_NullCommand_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => new ContainerRequest(null!));
    }

    [Fact]
    public void Spawn_MalformedPolicy_ThrowsMalformedRequest()
    {
        var request = new ContainerRequest("echo hi")
        {
            Network = new NetworkPolicy
            {
                Egress = new NetworkEgressPolicy
                {
                    Default = NetworkAction.Deny,
                    Allow =
                    [
                        new NetworkRulePolicy
                        {
                            To = [new NetworkPeerPolicy("not-a-cidr")],
                        },
                    ],
                },
            },
        };

        var ex = Assert.Throws<MxcException>(() => MxcContainer.Spawn(request));
        Assert.Equal(ErrorCode.MalformedRequest, ex.Code);
        Assert.False(string.IsNullOrEmpty(ex.Message));
    }

    [Fact]
    public void StandardOutputCloser_RequiresTakingTheStreamFirst()
    {
        Assert.SkipUnless(HostCanSpawn, "no host backend available");
        using var proc = MxcContainer.Spawn(new ContainerRequest(BlockerCommand));

        Assert.Throws<InvalidOperationException>(() => proc.StandardOutputCloser);
    }

    [Fact]
    public async Task StandardOutputCloser_UnblocksReadWithoutKillingChild()
    {
        Assert.SkipUnless(HostCanSpawn, "no host backend available");
        using var proc = MxcContainer.Spawn(new ContainerRequest(BlockerCommand));
        var stdout = proc.StandardOutput;
        var closer = proc.StandardOutputCloser;
        Assert.NotNull(stdout);
        Assert.NotNull(closer);

        using var readStarted = new ManualResetEventSlim();
        var read = Task.Run(() =>
        {
            var buffer = new byte[1];
            readStarted.Set();
            return stdout!.Read(buffer, 0, buffer.Length);
        });
        readStarted.Wait(TestContext.Current.CancellationToken);
        closer!.Close();

        Assert.Equal(0, await read);
        Assert.False(proc.TryGetExitCode(out _));
        proc.Kill();
        proc.Wait();
    }

    [Fact]
    public void StreamingWarnings_AreAvailableImmediately()
    {
        Assert.SkipUnless(HostCanSpawn, "no host backend available");
        using var proc = MxcContainer.Spawn(new ContainerRequest(BlockerCommand));

        Assert.Empty(proc.Warnings);
        proc.Kill();
        proc.Wait();
    }

    [Fact]
    public void StreamingEchoRoundTrip_ReadsStdout_AndExitsZero()
    {
        Assert.SkipUnless(HostCanSpawn, "no host backend available");
        var command = OperatingSystem.IsWindows()
            ? @"C:\Windows\System32\cmd.exe /c echo mxc_stream_ok"
            : "echo mxc_stream_ok";

        using var proc = MxcContainer.Spawn(new ContainerRequest(command));

        var stdout = proc.StandardOutput;
        Assert.NotNull(stdout);
        using var reader = new StreamReader(stdout!, Encoding.UTF8);
        var text = reader.ReadToEnd();

        var result = proc.Wait();
        Assert.False(result.TimedOut);
        Assert.Equal(0, result.ExitCode);
        Assert.Contains("mxc_stream_ok", text);
    }

    [Fact]
    public async Task StreamingEcho_WaitForExitWithOutputAsync_CapturesStdout()
    {
        Assert.SkipUnless(HostCanSpawn, "no host backend available");
        var command = OperatingSystem.IsWindows()
            ? @"C:\Windows\System32\cmd.exe /c echo mxc_async_ok"
            : "echo mxc_async_ok";

        using var proc = MxcContainer.Spawn(new ContainerRequest(command));
        var (result, stdout, _) = await proc.WaitForExitWithOutputAsync(
            TestContext.Current.CancellationToken);

        Assert.False(result.TimedOut);
        Assert.Equal(0, result.ExitCode);
        Assert.Contains("mxc_async_ok", Encoding.UTF8.GetString(stdout));
    }

    [Fact]
    public async Task TryGetExitCode_ReportsRunningThenExited()
    {
        Assert.SkipUnless(HostCanSpawn, "no host backend available");
        using var proc = MxcContainer.Spawn(new ContainerRequest(BlockerCommand));
        using var stdin = proc.StandardInput;
        Assert.NotNull(stdin);

        Assert.False(proc.TryGetExitCode(out var runningExitCode));
        Assert.Equal(0, runningExitCode);

        proc.Kill();
        while (!proc.TryGetExitCode(out _))
        {
            await Task.Delay(10, TestContext.Current.CancellationToken);
        }

        Assert.True(proc.TryGetExitCode(out var exitCode));
        var result = proc.Wait();
        Assert.Equal(result.ExitCode, exitCode);
    }

    [Fact]
    public async Task Streaming_WritesStdin_AndReadsEchoedStdout()
    {
        Assert.SkipUnless(HostCanSpawn, "no host backend available");

        // A cmd builtin (set /p) reads one stdin line and echoes it with delayed
        // expansion — no external process spawn, so it is robust to the sandbox
        // cwd. Exercises the stdin write path with the stdout read path.
        var command = OperatingSystem.IsWindows()
            ? @"C:\Windows\System32\cmd.exe /v:on /c set /p L= & echo GOT:!L!"
            : "cat";

        using var proc = MxcContainer.Spawn(new ContainerRequest(command));

        var stdin = proc.StandardInput;
        Assert.NotNull(stdin);
        var stdoutTask = Task.Run(() =>
        {
            using var reader = new StreamReader(proc.StandardOutput!);
            return reader.ReadToEnd();
        });

        var bytes = System.Text.Encoding.UTF8.GetBytes("mxc_stdin_echo\n");
        stdin!.Write(bytes, 0, bytes.Length);
        stdin.Flush();
        stdin.Dispose(); // close stdin -> EOF so the child produces output and exits

        var stdout = await stdoutTask;
        var result = proc.Wait();

        Assert.Equal(0, result.ExitCode);
        Assert.Contains("mxc_stdin_echo", stdout);
    }

    [Fact]
    public void Wait_IgnoringOutput_DoesNotDeadlock_AndExitsZero()
    {
        Assert.SkipUnless(HostCanSpawn, "no host backend available");

        // The caller never touches StandardOutput/Error; Wait() must drain the
        // untaken streams so a chatty child cannot wedge on a full pipe.
        var command = OperatingSystem.IsWindows()
            ? @"C:\Windows\System32\cmd.exe /c echo a& echo b& echo c"
            : "printf 'a\\nb\\nc\\n'";

        using var proc = MxcContainer.Spawn(new ContainerRequest(command));
        var result = proc.Wait();

        Assert.False(result.TimedOut);
        Assert.Equal(0, result.ExitCode);
    }

    [Fact]
    public void Dispose_AfterSpawn_IsIdempotent()
    {
        Assert.SkipUnless(HostCanSpawn, "no host backend available");
        var command = OperatingSystem.IsWindows()
            ? @"C:\Windows\System32\cmd.exe /c echo bye"
            : "echo bye";

        var proc = MxcContainer.Spawn(new ContainerRequest(command));
        proc.Wait();
        proc.Dispose();
        proc.Dispose(); // second dispose must be a no-op, not a double-free
    }

    [Fact]
    public async Task Dispose_WhileReadingStdout_DoesNotCrash()
    {
        Assert.SkipUnless(HostCanSpawn, "no host backend available");

        // Regression guard for the stream use-after-free: take stdout, start a
        // blocking read on a background thread, then dispose the process from
        // this thread. The SafeHandle refcount must keep the native stream alive
        // across the in-flight read; the read completes (EOF once the child is
        // killed) or throws ObjectDisposedException — never a crash / UAF.
        var command = OperatingSystem.IsWindows()
            ? @"C:\Windows\System32\cmd.exe /c echo hi & ping -n 3 127.0.0.1 >nul"
            : "sh -c 'echo hi; sleep 2'";

        var proc = MxcContainer.Spawn(new ContainerRequest(command));
        var stdout = proc.StandardOutput!;
        Exception? readError = null;
        using var readStarted = new ManualResetEventSlim();
        var reader = Task.Run(() =>
        {
            try
            {
                var buf = new byte[64];
                // Loop until EOF (0) — Dispose kills the child, closing the pipe.
                readStarted.Set();
                while (stdout.Read(buf, 0, buf.Length) > 0) { }
            }
            catch (ObjectDisposedException)
            {
                // Acceptable: the handle was disposed while we read.
            }
            catch (Exception e)
            {
                readError = e;
            }
        }, TestContext.Current.CancellationToken);

        readStarted.Wait(TestContext.Current.CancellationToken);
        proc.Dispose();

        var finished = await Task.WhenAny(
            reader,
            Task.Delay(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken)) == reader;
        Assert.True(finished, "reader should finish after dispose");
        Assert.Null(readError);
    }

    // A cmd builtin that blocks reading a line from stdin. Holding StandardInput
    // open (never writing/closing it) keeps the child parked here, so tests can
    // kill / cancel a genuinely-running process without depending on an external
    // sleep (unavailable under the sandbox's invalid cwd on an un-prepped host).
    private const string BlockerCommand =
        @"C:\Windows\System32\cmd.exe /v:on /c set /p x= & echo BLOCKER_DONE";

    [Fact]
    public void Kill_TerminatesRunningChild()
    {
        Assert.SkipUnless(HostCanSpawn, "no host backend available");
        using var proc = MxcContainer.Spawn(new ContainerRequest(BlockerCommand));
        var stdin = proc.StandardInput; // hold stdin open so the child blocks
        Assert.NotNull(stdin);

        proc.Kill();
        var result = proc.Wait();
        // The child was killed while blocked, so it did not reach the clean exit.
        Assert.NotEqual(0, result.ExitCode);
    }

    [Fact]
    public async Task Kill_DuringWaitAsync_Unblocks()
    {
        Assert.SkipUnless(HostCanSpawn, "no host backend available");

        // The poll-based Wait design exists so Kill stays responsive during a
        // WaitAsync from another thread; prove the await completes after Kill.
        using var proc = MxcContainer.Spawn(new ContainerRequest(BlockerCommand));
        var stdin = proc.StandardInput; // hold stdin open so the child blocks
        Assert.NotNull(stdin);

        var waitTask = proc.WaitAsync(TestContext.Current.CancellationToken);
        Assert.False(waitTask.IsCompleted, "child should still be running");

        proc.Kill();

        var finished = await Task.WhenAny(
            waitTask,
            Task.Delay(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        Assert.Same(waitTask, finished);
        var result = await waitTask;
        Assert.NotEqual(0, result.ExitCode);
    }

    [Fact]
    public async Task WaitAsync_Cancellation_AbandonsWithoutKilling()
    {
        Assert.SkipUnless(HostCanSpawn, "no host backend available");

        // Cancelling WaitAsync abandons the wait (throwing) without killing the
        // child — the exact path that previously triggered the stream UAF.
        using var proc = MxcContainer.Spawn(new ContainerRequest(BlockerCommand));
        var stdin = proc.StandardInput; // hold stdin open so the child blocks
        Assert.NotNull(stdin);

        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => proc.WaitAsync(cts.Token));

        // The child is still alive (cancellation did not kill it); Kill cleans up.
        proc.Kill();
        Assert.NotEqual(0, proc.Wait().ExitCode);
    }

    [Fact]
    public async Task StandardError_IsReadable()
    {
        Assert.SkipUnless(HostCanSpawn, "no host backend available");
        // Write one line to stdout and one to stderr (both cmd builtins).
        var command = @"C:\Windows\System32\cmd.exe /c echo to-out& echo to-err 1>&2";
        using var proc = MxcContainer.Spawn(new ContainerRequest(command));

        var (result, stdout, stderr) =
            await proc.WaitForExitWithOutputAsync(TestContext.Current.CancellationToken);

        Assert.Equal(0, result.ExitCode);
        Assert.Contains("to-out", Encoding.UTF8.GetString(stdout));
        Assert.Contains("to-err", Encoding.UTF8.GetString(stderr));
    }

    [Fact]
    public async Task OutputHeavyChild_DoesNotDeadlock()
    {
        Assert.SkipUnless(HostCanSpawn, "no host backend available");

        // Emit well over a pipe buffer (~64KB) on BOTH stdout and stderr. If the
        // streams were not drained concurrently the child would wedge on a full
        // pipe; WaitForExitWithOutputAsync must return both in full.
        var command =
            @"C:\Windows\System32\cmd.exe /c for /L %i in (1,1,12000) do @(echo out-%i& echo err-%i 1>&2)";
        using var proc = MxcContainer.Spawn(new ContainerRequest(command));

        var (result, stdout, stderr) = await proc.WaitForExitWithOutputAsync(
            TestContext.Current.CancellationToken);

        Assert.Equal(0, result.ExitCode);
        Assert.True(stdout.Length > 64 * 1024, $"stdout was {stdout.Length} bytes");
        Assert.True(stderr.Length > 64 * 1024, $"stderr was {stderr.Length} bytes");
        Assert.Contains("out-12000", Encoding.UTF8.GetString(stdout));
        Assert.Contains("err-12000", Encoding.UTF8.GetString(stderr));
    }

    [Fact]
    public void Wait_EnforcesPolicyTimeout()
    {
        Assert.SkipUnless(HostCanSpawn, "no host backend available");

        // A short policy timeout must be honoured by the polling Wait() path:
        // try_wait never kills and spawn starts no native watchdog, so without
        // managed enforcement the blocked child would hang Wait() indefinitely.
        var request = new ContainerRequest(BlockerCommand) { TimeoutMs = 1000 };
        using var proc = MxcContainer.Spawn(request);
        var stdin = proc.StandardInput; // hold stdin open so the child blocks
        Assert.NotNull(stdin);

        var sw = System.Diagnostics.Stopwatch.StartNew();
        var result = proc.Wait();
        sw.Stop();

        Assert.True(result.TimedOut, "Wait should report the policy timeout");

        // Bounded at 1.5x the policy timeout. The old 20x bound could not
        // distinguish correct enforcement from handing off to a native wait that
        // restarts the budget, which costs ~2x. Legitimate overshoot is one poll
        // interval (50ms cap) plus the kill and reap.
        var budget = TimeSpan.FromMilliseconds(request.TimeoutMs!.Value * 1.5);
        Assert.True(sw.Elapsed < budget, $"Wait took {sw.Elapsed}, budget {budget}");
    }

    [Fact]
    public void StandardOutput_AfterWaitDrains_Throws()
    {
        Assert.SkipUnless(HostCanSpawn, "no host backend available");

        // Wait() drains any untaken standard stream on an internal task. Handing
        // that same stream back to the caller afterwards would race the drainer on
        // one native handle, so StandardOutput/Error must refuse it.
        var command = @"C:\Windows\System32\cmd.exe /c echo drained";
        using var proc = MxcContainer.Spawn(new ContainerRequest(command));

        proc.Wait(); // drains stdout/stderr internally
        Assert.Throws<InvalidOperationException>(() => proc.StandardOutput);
        Assert.Throws<InvalidOperationException>(() => proc.StandardError);
    }

    [Fact]
    public async Task WaitForExitWithOutputAsync_Cancellation_DoesNotDeadlock()
    {
        Assert.SkipUnless(HostCanSpawn, "no host backend available");

        // Cancelling while the child is blocked (its pipes never reach EOF) must
        // not deadlock: the cancellation path closes the readers so the parked
        // native reads return, then surfaces cancellation without killing the
        // child. Previously it awaited the reads before unblocking them and hung
        // forever, leaking the native child.
        using var proc = MxcContainer.Spawn(new ContainerRequest(BlockerCommand));
        var stdin = proc.StandardInput; // hold stdin open so the child blocks
        Assert.NotNull(stdin);

        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));
        var call = proc.WaitForExitWithOutputAsync(cts.Token);
        var finished = await Task.WhenAny(
            call,
            Task.Delay(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        Assert.Same(call, finished);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => call);
        Assert.False(proc.TryGetExitCode(out _), "cancellation must not kill the child");
        proc.Kill();
        proc.Wait();
    }
}
