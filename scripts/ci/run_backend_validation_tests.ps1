<#
.SYNOPSIS
Runs a Windows backend test from a downloaded CI artifact.

.DESCRIPTION
Takes the matrix backend id straight from the catalog, so there is no
id-to-command mapping to keep in sync. 

.PARAMETER AllowMachineMutation
Allows suites that change host state outside MXC. WSLC needs it to run the Node
and C# suites, whose cleanup stops every wslcsession.exe on the host, including
WSLC sessions MXC did not start. Without it, those suites are skipped.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet(
        'process',
        'isolation-session',
        'windows-sandbox',
        'wslc',
        'microvm'
    )]
    [string]$Backend,

    [Parameter(Mandatory)]
    [string]$BinaryDirectory,

    [Parameter(Mandatory)]
    [ValidateSet('x64', 'arm64')]
    [string]$Architecture,

    [string]$TempDirectory,

    [switch]$AllowMachineMutation
)

$ErrorActionPreference = 'Stop'

$scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $scriptRoot 'lib\TestSuiteResults.ps1')
$repoRoot = Split-Path -Parent (Split-Path -Parent $scriptRoot)
$testScriptRoot = Join-Path $repoRoot 'tests\scripts'
$binaryDirectoryPath = (Resolve-Path -LiteralPath $BinaryDirectory).Path
$wxc = Join-Path $binaryDirectoryPath 'wxc-exec.exe'

function Assert-File {
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Required CI artifact file is missing: $Path"
    }
}

# The suites, and MXC itself, write logs and scratch trees under $env:TEMP,
# which is not the directory CI uploads from. Rather than enumerate every
# artifact and copy it afterwards, point TEMP at the upload directory for the
# duration of the run: parameter defaults, .NET GetTempPath(), and child
# processes all follow it, so anything temp-rooted lands where CI collects it.
# CI passes the upload directory as -TempDirectory.
function Redirect-Temp {
    if (-not $TempDirectory) {
        return
    }
    $directory = (New-Item -ItemType Directory -Force -Path $TempDirectory).FullName
    $env:TEMP = $directory
    $env:TMP  = $directory
    Write-Host "Redirected TEMP to $directory so test logs are collected."
}

function Invoke-TestScript {
    param(
        [Parameter(Mandatory)][string]$Path,
        # Splat a hashtable, not an array. Array splatting binds elements
        # positionally, so '-BinDir' would be passed as the first positional
        # value rather than naming the parameter.
        [hashtable]$Arguments = @{}
    )

    # PowerShell scripts do not always replace a previous native exit code.
    # Reset it so a successful script cannot inherit a stale failure.
    $global:LASTEXITCODE = 0
    & $Path @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Backend test failed with exit code $LASTEXITCODE`: $Path"
    }
}

Assert-File -Path $wxc

function Invoke-ProcessContainerTests {
    $probe = & $wxc --probe | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) {
        throw "ProcessContainer probe failed with exit code $LASTEXITCODE."
    }
    if (-not $probe.probes.baseContainerApiPresent -or $probe.tier -ne 'base-container') {
        throw 'ProcessContainer CI requires an enabled native PSEC contract.'
    }

    $scratch = Join-Path $env:TEMP ("mxc-native-process-container-ci-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $scratch | Out-Null
    $configPath = Join-Path $scratch 'config.json'
    @{
        version = '1.0.0'
        containment = 'processcontainer'
        process = @{
            commandLine = 'cmd.exe /d /s /c "echo native-process-container-ok>native-smoke.txt && type native-smoke.txt"'
            cwd = $scratch
        }
        filesystem = @{
            readwritePaths = @($scratch)
        }
    } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $configPath

    $output = (& $wxc $configPath | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $output -cne 'native-process-container-ok' -or
        (Get-Content -LiteralPath (Join-Path $scratch 'native-smoke.txt') -Raw).Trim() -cne $output) {
        throw "Native ProcessContainer read/write smoke failed: exit=$LASTEXITCODE; output=$output"
    }
    Write-Host $output
    # Separate suites, so a failure in one cannot hide the other.
    Invoke-NamedSuites -Backend 'process' -Suites ([ordered]@{
            'PowerShell samples' = { Invoke-ProcessContainerSampleTests }
            'Backend'            = { Invoke-ProcessContainerBackendTests | Out-Host }
        })
}

function Invoke-ProcessContainerBackendTests {
    Invoke-ProcessContainerStreamingTests
    Invoke-TestScript -Path (Join-Path $testScriptRoot 'run_base_container_network_tests.ps1') `
        -Arguments @{ BinDir = $binaryDirectoryPath }
    $finalPathProbe = Join-Path $binaryDirectoryPath 'windows-sdk-bundle\inproc\mxc-final-path-probe.exe'
    Assert-File -Path $finalPathProbe
    Invoke-TestScript -Path (Join-Path $testScriptRoot 'run_processcontainer_policy_tests.ps1') `
        -Arguments @{ BinDir = $binaryDirectoryPath; FinalPathProbe = $finalPathProbe }
    # Last, so failures here cannot hide the suites above.
    Invoke-TestScript -Path (Join-Path $testScriptRoot 'run_processcontainer_filesystem_matrix_test.ps1') `
        -Arguments @{
            BinDir = $binaryDirectoryPath; RequireSymlink = $true
            RequireDeniedPaths = $true; RequireEnumeratePaths = $true
        }
}

# These samples run PowerShell, which cannot start under the default UI policy.
function Invoke-ProcessContainerSampleTests {
    $bundle = Join-Path $binaryDirectoryPath 'windows-sdk-bundle'
    $node = Join-Path $bundle 'node\node.exe'
    $samples = @(
        @{ Name = 'network'; DotNet = 'Mxc.Sample.RunWithContainmentOfNetwork.exe'; Node = 'run-with-containment-of-network'
            Expected = @('network access blocked by policy') }
        @{ Name = 'streaming'; DotNet = 'Mxc.Sample.RunWithIoStdioStreaming.exe'; Node = 'run-with-io-stdio-streaming'
            Expected = @('first', 'second') }
    )
    # PowerShell can also fail to start when the host runs in session 0.
    Write-Host "Host session: $((Get-Process -Id $PID).SessionId)"
    $failures = @()
    foreach ($sample in $samples) {
        $dotnetSample = Join-Path $bundle "dotnet-samples\$($sample.DotNet)"
        $nodeSample = Join-Path $bundle "sdk-integration\samples\$($sample.Node)\main.js"
        foreach ($file in $node, $dotnetSample, $nodeSample) { Assert-File -Path $file }

        foreach ($run in @(
                @{ Language = 'dotnet'; Command = @{ FilePath = $dotnetSample } }
                @{ Language = 'node'; Command = @{ FilePath = $node; ArgumentList = "`"$nodeSample`"" } })) {
            $name = "$($run.Language) $($sample.Name) sample"
            $log = Join-Path $env:TEMP "process-container-$($run.Language)-$($sample.Name)-sample.log"
            $command = $run.Command
            $process = Start-Process @command -NoNewWindow -PassThru `
                -RedirectStandardOutput $log -RedirectStandardError "$log.stderr"
            $null = $process.Handle # Keeps ExitCode available after the process exits.
            $exited = $process.WaitForExit(120000)
            if (-not $exited) {
                $process.Kill($true)
                $null = $process.WaitForExit(30000)
            }
            Get-Content -LiteralPath $log, "$log.stderr" | Out-Host
            if (-not $exited) {
                $failures += "$name did not exit within 120 seconds"
                continue
            }
            if ($process.ExitCode -ne 0) {
                $failures += '{0} exited {1} (0x{1:X8})' -f $name, $process.ExitCode
                continue
            }
            $lines = @(Get-Content -LiteralPath $log | Where-Object { $_ -cin $sample.Expected })
            if (($lines -join "`n") -cne ($sample.Expected -join "`n")) {
                $failures += "$name did not print the expected lines to stdout: $($sample.Expected -join ', ')"
            }
        }
    }
    if ($failures) { throw ($failures -join '; ') }
}

# stderr is read apart from stdout: wxc-exec can report host cleanup there
# before the probe's JSON.
function Get-IsolationSessionProbe {
    param([string[]]$IsoSessionArgs, [string]$WxcExePath = $wxc)
    $errFile = [System.IO.Path]::GetTempFileName()
    $ErrorActionPreference = 'Continue'
    try {
        $stdout = (& $WxcExePath @IsoSessionArgs --probe 2>$errFile) | Out-String
        $exitCode = $LASTEXITCODE
        $stderr = Get-Content -LiteralPath $errFile -Raw
    }
    finally {
        Remove-Item -LiteralPath $errFile -Force -ErrorAction SilentlyContinue
    }
    if ($exitCode -ne 0) {
        return @{ Status = 'error'; Detail = "wxc-exec --probe exited $exitCode. $stderr" }
    }
    try {
        $value = ($stdout | ConvertFrom-Json).probes.isolationSessionAvailable
    }
    catch {
        return @{ Status = 'error'; Detail = "wxc-exec --probe did not emit valid JSON. $stderr" }
    }
    if ($value -isnot [bool]) {
        return @{ Status = 'error'; Detail = "wxc-exec --probe reported no boolean probes.isolationSessionAvailable. $stderr" }
    }
    return @{ Status = $(if ($value) { 'available' } else { 'unavailable' }) }
}

function Invoke-LoggedNative {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [string[]]$ArgumentList = @(),
        [Parameter(Mandatory)][string]$LogName
    )

    $log = Join-Path $env:TEMP $LogName
    $ErrorActionPreference = 'Continue'
    $global:LASTEXITCODE = 0
    & $FilePath @ArgumentList 2>&1 | ForEach-Object { "$_" } | Tee-Object -FilePath $log | Out-Host
    return @{ ExitCode = $LASTEXITCODE; Log = $log }
}

function Invoke-ScriptSuite {
    param(
        [Parameter(Mandatory)][string]$Name,
        [hashtable]$Arguments = @{},
        [string]$WxcExePath = $wxc
    )

    $skipped = $null
    $global:LASTEXITCODE = 0
    & (Join-Path $testScriptRoot $Name) -WxcExePath $WxcExePath @Arguments 6>&1 | ForEach-Object {
        if ($_.MessageData -is [System.Management.Automation.HostInformationMessage]) {
            if ($_.MessageData.Message -match '^SKIPPED:') { $skipped = $_.MessageData.Message }
            Write-Host $_.MessageData.Message -NoNewline:$_.MessageData.NoNewLine
        }
        else {
            $_
        }
    } | Out-Host
    if ($LASTEXITCODE -ne 0) { return "exited $LASTEXITCODE" }
    $skipped
}

function Invoke-ProcessContainerStreamingTests {
    $bundle = Join-Path $binaryDirectoryPath 'windows-sdk-bundle'
    $rustTests = Join-Path $bundle 'inproc\mxc-sdk-process-container-streaming-tests.exe'
    $dotnetTests = Join-Path $bundle 'dotnet\Microsoft.Mxc.Sdk.Tests.exe'
    $node = Join-Path $bundle 'node\node.exe'
    $nodeSuiteRoot = Join-Path $bundle 'sdk-integration'
    foreach ($file in $rustTests, $dotnetTests, $node, (Join-Path $nodeSuiteRoot 'dist\windows-process-container.test.js'), (Join-Path $nodeSuiteRoot 'dist\dev.test.js')) {
        Assert-File -Path $file
    }

    foreach ($rustCase in 'streaming_processcontainer_bidirectional_stdio', 'dev_json_processcontainer_capture_and_pipes',
        'dev_json_processcontainer_policy_feedback_restricts_current_request',
        'inherited_stdio_processcontainer_uses_caller_stdio',
        'merged_pipes_processcontainer_preserves_order_and_stdin_eof',
        'merged_pipes_processcontainer_keeps_other_output_handle_open',
        'merged_pipes_rejects_unsupported_backends_before_launch') {
        $arguments = @('--include-ignored', '--exact', $rustCase, '--test-threads=1')
        $requiredOutput = @()
        if ($rustCase -eq 'dev_json_processcontainer_policy_feedback_restricts_current_request') {
            $arguments += '--show-output'
            $requiredOutput = @('0.9.0-alpha', '1.0.0', '1.1.0-alpha') |
                ForEach-Object { "MXC_POLICY_PREPARATION_STRICT_CREATE_OK:$_" }
        }
        $run = Invoke-LoggedNative -FilePath $rustTests -LogName "process-container-rust-$rustCase.log" `
            -ArgumentList $arguments
        $failure = Get-LibtestFailure -Run $run -RequiredTests $rustCase -RequiredOutputLines $requiredOutput
        if ($failure) { throw "Rust ProcessContainer streaming: $failure" }
    }

    $previousPsec = $env:MXC_E2E_PSEC_CAPABLE_HOST
    $previousSkip = $env:MXC_SKIP_OS_BUILD_DEPENDENT_TESTS
    try {
        $env:MXC_E2E_PSEC_CAPABLE_HOST = '1'
        $env:MXC_SKIP_OS_BUILD_DEPENDENT_TESTS = '0'
        $resultXml = Join-Path $env:TEMP 'process-container-dotnet-streaming.xml'
        if (Test-Path -LiteralPath $resultXml) { Remove-Item -LiteralPath $resultXml }
        $run = Invoke-LoggedNative -FilePath $dotnetTests -LogName 'process-container-dotnet-streaming.log' `
            -ArgumentList @('-class', '*.MxcProcessTests', '-class', '*.DevEntryPointTests', '-result-xml', $resultXml)
        if ($run.ExitCode -ne 0) { throw ".NET ProcessContainer streaming exited $($run.ExitCode)." }
        $failure = Get-XunitSuiteFailure -ResultXml $resultXml -Classes 'MxcProcessTests' -RejectSkipped `
            -RequiredMethods @('Streaming_WritesStdin_AndReadsEchoedStdout', 'OutputHeavyChild_DoesNotDeadlock',
                'Kill_DuringWaitAsync_Unblocks', 'Wait_EnforcesPolicyTimeout',
                'WaitForExitWithOutputAsync_Cancellation_DoesNotDeadlock',
                'DevJson_CapturesOutputAndStreamsInput',
                'SpawnWithExtendedOptions_ConnectsPipesAndCallerStdio',
                'SpawnWithExtendedOptions_MergedPipesPreservesOrderAndStdinEof',
                'NativeMergedPipes_PreservesOrderAndStdinEof') `
            -RequiredOutputText @('MXC_PREPARED_FILESYSTEM_BASELINE_RW_OK',
                'MXC_PREPARED_FILESYSTEM_ACCEPTED:',
                'MXC_PREPARED_FILESYSTEM_STRICT_RUN_SPAWN_OK:1.1.0-alpha:seed=unchanged:permitted=written')
        if ($failure) { throw ".NET ProcessContainer streaming: $failure" }
        $failure = Get-XunitSuiteFailure -ResultXml $resultXml -Classes 'DevEntryPointTests' `
            -RequiredMethods @('PolicyPreparationReturnsOwnedNativeRequestsWithoutLaunching',
                'PolicyPreparationStoragePreservesLargeTextWithoutHtmlExpansion',
                'PolicyPreparationStoragePreservesDuplicateCommentMembers') `
            -RequiredTestNames @(
                'Microsoft.Mxc.Sdk.Tests.DevEntryPointTests.PolicyPreparationStoragePreservesLargeTextWithoutHtmlExpansion(nativePreparation: True)',
                'Microsoft.Mxc.Sdk.Tests.DevEntryPointTests.PolicyPreparationStoragePreservesDuplicateCommentMembers(nativePreparation: True)')
        if ($failure) { throw ".NET ProcessContainer policy preparation: $failure" }

        $junit = Join-Path $env:TEMP 'process-container-node-streaming.junit.xml'
        if (Test-Path -LiteralPath $junit) { Remove-Item -LiteralPath $junit }
        $requiredNodeTests = @(
            'public run captures output and the workload exit code',
            'public spawn returns an SDK process with live standard streams',
            'public spawnWithPty supports interactive ProcessContainer I/O',
            'public tool discovery allows tool reads but denies sibling private files',
            'V1.Dev runJson captures output and exit status',
            'V1.Dev spawnJson supports bidirectional pipes',
            'V1.Dev spawnWithPtyJson supports an interactive terminal',
            'V1.Dev ProcessContainer services preserve executor-backed PTY enforcement and refusal',
            'V1.Dev prepares filesystem ceilings for caller-accepted strict creation',
            'spawnWithExtendedOptions with inherited stdio uses the calling process stdio',
            'V1.Dev spawnWithExtendedOptionsJson with inherited stdio uses the calling process stdio'
        )
        Push-Location $nodeSuiteRoot
        try {
            $run = Invoke-LoggedNative -FilePath $node -LogName 'process-container-node-streaming.log' `
                -ArgumentList @('--test', '--test-force-exit',
                    '--test-name-pattern', ($requiredNodeTests -join '|'),
                    '--test-reporter=spec', '--test-reporter-destination=stdout',
                    '--test-reporter=junit', "--test-reporter-destination=$junit",
                    'dist/windows-process-container.test.js', 'dist/dev.test.js')
        } finally {
            Pop-Location
        }
        if ($run.ExitCode -ne 0) { throw "Node ProcessContainer streaming exited $($run.ExitCode)." }
        $failure = Get-NodeSuiteFailure -JunitPath $junit -RequiredTests $requiredNodeTests
        if ($failure) { throw "Node ProcessContainer streaming: $failure" }
    } finally {
        [Environment]::SetEnvironmentVariable('MXC_E2E_PSEC_CAPABLE_HOST', $previousPsec)
        [Environment]::SetEnvironmentVariable('MXC_SKIP_OS_BUILD_DEPENDENT_TESTS', $previousSkip)
    }
}

function Invoke-NodeIntegrationSuite {
    param(
        [Parameter(Mandatory)][string]$Bundle,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$TestFile,
        [string[]]$RequiredTests = @()
    )

    $junit = Join-Path $env:TEMP "$Name-node.junit.xml"
    Push-Location (Join-Path $Bundle 'sdk-integration')
    try {
        $run = Invoke-LoggedNative -FilePath (Join-Path $Bundle 'node\node.exe') -LogName "$Name-node.log" -ArgumentList @(
            '--test', '--test-force-exit',
            '--test-reporter=spec', '--test-reporter-destination=stdout',
            '--test-reporter=junit', "--test-reporter-destination=$junit",
            "dist/$TestFile")
    }
    finally {
        Pop-Location
    }
    if ($run.ExitCode -ne 0) { "exited $($run.ExitCode)" } else { Get-NodeSuiteFailure -JunitPath $junit -RequiredTests $RequiredTests }
}

function Invoke-XunitClasses {
    param(
        [Parameter(Mandatory)][string]$Bundle,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string[]]$Classes,
        [string[]]$RequiredMethods = @()
    )

    $resultXml = Join-Path $env:TEMP "$Name-dotnet.xml"
    $run = Invoke-LoggedNative -FilePath (Join-Path $Bundle 'dotnet\Microsoft.Mxc.Sdk.Tests.exe') -LogName "$Name-dotnet.log" -ArgumentList @(
        $Classes | ForEach-Object { '-class', "*.$_" }
        '-result-xml', $resultXml)
    if ($run.ExitCode -ne 0) { "exited $($run.ExitCode)" } else { Get-XunitSuiteFailure -ResultXml $resultXml -Classes $Classes -RequiredMethods $RequiredMethods }
}

# Run each named suite, report every result, then fail if any suite did.
function Invoke-NamedSuites {
    param(
        [Parameter(Mandatory)][string]$Backend,
        [Parameter(Mandatory)][System.Collections.IDictionary]$Suites,
        [System.Collections.IDictionary]$Results = [ordered]@{},
        [scriptblock]$Finally = {}
    )

    try {
        foreach ($name in $Suites.Keys) {
            Write-Host "=== ${Backend}: $name ==="
            try {
                $Results[$name] = "$(& $Suites[$name])"
            }
            catch {
                $Results[$name] = $_.Exception.Message
            }
        }
    }
    finally {
        & $Finally $Results
    }

    foreach ($name in $Results.Keys) {
        if ($Results[$name]) {
            Write-Host "FAIL  $name`: $($Results[$name])" -ForegroundColor Red
        }
        else {
            Write-Host "PASS  $name" -ForegroundColor Green
        }
    }
    if (@($Results.Values | Where-Object { $_ }).Count -gt 0) {
        throw "$Backend validation failed; see the results above."
    }
}

# Daemon discovery reuses any running daemon, including one another suite started.
# A session that a killed daemon left behind, or an idle one failed to terminate,
# keeps wslcsession.exe running and holding its store; wsl --shutdown does not
# end it. This stops every wslcsession.exe, including sessions MXC did not start.
function Stop-WslcDaemons {
    $idleExitSecs = [int]$env:MXC_WSLC_DAEMON_IDLE_TIMEOUT_SECS + 3 * [int]$env:MXC_WSLC_DAEMON_IDLE_POLL_SECS + 15
    foreach ($daemon in @(Get-Process -Name 'wxc-wslc-daemon' -ErrorAction SilentlyContinue)) {
        Write-Host "Waiting up to $idleExitSecs s for wxc-wslc-daemon $($daemon.Id) from an earlier suite to idle out."
        if ($daemon.WaitForExit($idleExitSecs * 1000)) { continue }

        Write-Host "Stopping wxc-wslc-daemon $($daemon.Id); it did not idle out."
        Stop-Process -Id $daemon.Id -Force -ErrorAction SilentlyContinue
        if (-not $daemon.WaitForExit(30000)) {
            throw "wxc-wslc-daemon $($daemon.Id) did not exit within 30 s."
        }
    }
    foreach ($session in @(Get-Process -Name 'wslcsession' -ErrorAction SilentlyContinue)) {
        Write-Host "Stopping wslcsession $($session.Id) left by an earlier suite."
        Stop-Process -Id $session.Id -Force -ErrorAction SilentlyContinue
        if (-not $session.WaitForExit(30000)) {
            throw "wslcsession $($session.Id) did not exit within 30 s."
        }
    }
    # The store stays attached until the session's VM exits, shortly after wslcsession.
    $deadline = (Get-Date).AddSeconds(30)
    while ($vm = Get-Process -Name 'vmmemmxc-wslc-daemon-*' -ErrorAction SilentlyContinue) {
        if ((Get-Date) -gt $deadline) { throw "WSLc VM $($vm[0].Name) did not exit within 30 s." }
        Start-Sleep -Milliseconds 250
    }
}

function Invoke-WslcSuites {
    $bundle = Join-Path $binaryDirectoryPath 'windows-sdk-bundle'
    $rustTests = Join-Path $bundle 'inproc\mxc-sdk-wslc-streaming-tests.exe'
    foreach ($file in 'dotnet\Microsoft.Mxc.Sdk.Tests.exe', 'node\node.exe', 'sdk-integration\dist\wslc-state-aware.test.js', 'sdk-integration\dist\wslc-e2e.test.js', 'inproc\mxc-sdk-wslc-streaming-tests.exe') {
        Assert-File -Path (Join-Path $bundle $file)
    }
    $nodeLifecycleTests = @(
        'V1.Dev preserves WSLC lifecycle responses, captured exec, pipes, and caller ownership',
        'preserves lifecycle, streaming, stdin, timeout, and stale-id behavior',
        'captured exec preserves structured post-admission wait failures',
        'process wait preserves structured post-admission wait failures')
    $nodeCreateAndRunTests = @(
        'should forward every stdin byte to a spawned command',
        'should give a spawned command end-of-file when wait ends an untaken stdin',
        'should let output be read to the end before waiting once stdin is ended',
        'should give a command run to completion end-of-file on stdin',
        'should reject an unsupported targetOs before starting a container',
        'captured run preserves structured post-admission wait failures',
        'spawned process wait preserves structured post-admission wait failures')
    $dotnetMethods = @(
        'DevJson_WslcLifecyclePreservesResponsesExecutionAndCallerOwnership',
        'SpawnInContainer_ForwardsEveryByteAndClosingStdinEndsInput',
        'SpawnInContainer_ClosingStdinLetsOutputBeReadToTheEndBeforeWaiting',
        'SpawnInContainer_WaitGivesEndOfFileToStdinNobodyTook',
        'SpawnInContainer_WaitAsyncGivesEndOfFileToStdinNobodyTook',
        'RunInContainer_GivesACommandThatReadsStdinEndOfFile',
        'RunInContainer_PreservesStructuredPostAdmissionWaitFailure',
        'SpawnInContainer_WaitPreservesStructuredPostAdmissionWaitFailure',
        'Spawn_ForwardsEveryByteAndClosingStdinEndsInput',
        'Spawn_WaitClosesAnUntakenStdin',
        'Spawn_ClosingStdinLetsOutputBeReadToTheEndBeforeWaiting',
        'Run_GivesACommandThatReadsStdinEndOfFile',
        'Run_PreservesStructuredPostAdmissionWaitFailure',
        'Spawn_WaitPreservesStructuredPostAdmissionWaitFailure')

    # The SDK suites skip unless asked to run, and a skip is reported as a
    # failure below.
    $env:MXC_ENABLE_WSLC_TESTS = '1'

    # Daemons the suites spawn inherit these, so Stop-WslcDaemons can wait for
    # one to idle out rather than kill it.
    $env:MXC_WSLC_DAEMON_IDLE_TIMEOUT_SECS = '20'
    $env:MXC_WSLC_DAEMON_IDLE_POLL_SECS = '5'

    $suites = [ordered]@{
        'filesystem probe deadlines' = {
            $tests = Join-Path $binaryDirectoryPath 'mxc-filesystem-probe-tests.exe'
            Assert-File -Path $tests
            $listed = @(& $tests --list --ignored)
            if ($LASTEXITCODE -ne 0) { throw 'Listing filesystem probe tests failed.' }
            foreach ($case in 'wslc_launch_rejects_stalled_paths', 'wslc_provision_rejects_stalled_paths',
                'wslc_overlap_rejects_stalls', 'wslc_provision_overlap_rejects_stalls') {
                $name = "core_modules::mxc_common::filesystem_probe::launch_tests::scenarios::$case"
                if ($listed -notcontains "${name}: test") { throw "Missing regression: $name" }
            }
            & $tests --ignored filesystem_probe::launch_tests:: | Out-Host
            if ($LASTEXITCODE -ne 0) { "exited $LASTEXITCODE" }
        }
        'command line' = {
            $global:LASTEXITCODE = 0
            & (Join-Path $testScriptRoot 'run_wslc_all_tests.ps1') -WxcExecPath $wxc | Out-Host
            if ($LASTEXITCODE -ne 0) { "exited $LASTEXITCODE" }
        }
        'Node' = {
            Stop-WslcDaemons
            Invoke-NodeIntegrationSuite -Bundle $bundle -Name 'wslc' -TestFile 'wslc-state-aware.test.js' -RequiredTests $nodeLifecycleTests
        }
        'Node create-and-run' = { Invoke-NodeIntegrationSuite -Bundle $bundle -Name 'wslc-create-and-run' -TestFile 'wslc-e2e.test.js' -RequiredTests $nodeCreateAndRunTests }
        'C#' = {
            Stop-WslcDaemons
            Invoke-XunitClasses -Bundle $bundle -Name 'wslc' -Classes 'MxcLifecycleWslcE2ETests', 'MxcContainerWslcE2ETests' -RequiredMethods $dotnetMethods
        }
        'Rust' = {
            foreach ($case in 'streaming_wslc_spawn_forwards_stdin', 'streaming_wslc_run_reads_end_of_file', 'streaming_wslc_lifecycle_stdin') {
                $run = Invoke-LoggedNative -FilePath $rustTests -LogName "wslc-rust-$case.log" `
                    -ArgumentList @('--ignored', '--exact', $case, '--test-threads=1')
                $failure = Get-LibtestFailure -Run $run -RequiredTests $case
                if ($failure) { throw "${case}: $failure" }
            }
        }
    }
    if ($AllowMachineMutation) {
        Write-Warning 'The WSLC Node and C# suites stop every wslcsession.exe on this host, including WSLC sessions MXC did not start.'
    }
    else {
        Write-Warning 'Skipping the WSLC Node and C# suites: their cleanup stops every wslcsession.exe on this host. Pass -AllowMachineMutation to run them.'
        $suites.Remove('Node')
        $suites.Remove('C#')
    }
    Invoke-NamedSuites -Backend 'wslc' -Suites $suites
}

function Invoke-IsolationSessionSuites {
    param([Parameter(Mandatory)][ValidateSet('legacy', 'new')][string]$Implementation)

    $useNew = $Implementation -eq 'new'
    $bundle = Join-Path $binaryDirectoryPath 'windows-sdk-bundle'
    $inProcTests = Join-Path $bundle 'inproc\mxc-sdk-isolation-session-tests.exe'
    $consoleTests = Join-Path $bundle 'inproc\mxc-sdk-isolation-session-console-tests.exe'
    $helperTests = Join-Path $bundle 'inproc\mxc-sdk-helpers-tests.exe'
    $staProbe = Join-Path $bundle 'inproc\sta_probe.exe'
    foreach ($file in $inProcTests, $consoleTests, $helperTests, $staProbe, (Join-Path $bundle 'dotnet\Microsoft.Mxc.Sdk.Tests.exe'), (Join-Path $bundle 'node\node.exe'), (Join-Path $bundle 'sdk-integration\dist\isolation-session-state-aware.test.js')) {
        Assert-File -Path $file
    }

    $isoSessionArgs = @(if ($useNew) { '--experimental', '--use-new-isosession' })
    $executor = if ($useNew) { Join-Path $binaryDirectoryPath 'isolation-session-new\wxc-exec.exe' } else { $wxc }
    Assert-File -Path $executor
    $probe = Get-IsolationSessionProbe -IsoSessionArgs $isoSessionArgs -WxcExePath $executor
    if ($probe.Status -eq 'unavailable') {
        throw 'wxc-exec --probe reports isolationSessionAvailable=false.'
    }
    if ($probe.Status -ne 'available') {
        throw "Could not determine whether isolation sessions are available: $($probe.Detail)"
    }

    $suites = [ordered]@{
        'one-shot' = { Invoke-ScriptSuite 'run_isolation_session_tests.ps1' -WxcExePath $executor -Arguments @{ UseNewIsoSession = $useNew } }
        'state-aware' = { Invoke-ScriptSuite 'run_isolation_session_state_aware_tests.ps1' -WxcExePath $executor -Arguments @{ UseNewIsoSession = $useNew } }
        'probe implementation selection' = {
            $testExecutor = Join-Path $binaryDirectoryPath 'telemetry-test\wxc-exec.exe'
            $run = Invoke-LoggedNative -FilePath $testExecutor -ArgumentList (@('--probe') + $isoSessionArgs) -LogName 'isolation-session-probe.log'
            if ($run.ExitCode -ne 0) { throw "Probe exited $($run.ExitCode)." }
            $markers = @(Select-String -LiteralPath $run.Log -Pattern '^IsolationSession availability probe:' | ForEach-Object Line)
            if ($markers.Count -ne 1 -or $markers[0] -cne "IsolationSession availability probe: $Implementation") {
                throw "Expected only the $Implementation probe; found $($markers.Count) probe markers: $($markers -join '; ')"
            }
        }
        'create-and-run implementation selection' = {
            $testExecutor = Join-Path $binaryDirectoryPath 'telemetry-test\wxc-exec.exe'
            & $testExecutor @isoSessionArgs (Join-Path $repoRoot 'tests\configs\isolation_session_exit42.json') | Out-Host
            if ($LASTEXITCODE -ne 42) { throw "Expected workload exit 42, got $LASTEXITCODE." }
        }
        'lifecycle telemetry' = {
            $telemetryBin = Join-Path $binaryDirectoryPath 'telemetry-test'
            Assert-File -Path (Join-Path $telemetryBin 'wxc-exec.exe')
            Invoke-TestScript -Path (Join-Path $testScriptRoot 'run_telemetry_etw_smoke_test.ps1') `
                -Arguments @{ BinDir = $telemetryBin; IsolationSessionLifecycle = $true; CheckKeywords = $true; SkipClean = $true; UseNewIsoSession = $useNew } |
                Out-Host
        }
    }
    $sdkSuites = [ordered]@{
        'Node' = {
            Invoke-NodeIntegrationSuite -Bundle $bundle -Name 'isolation-session' -TestFile 'isolation-session-state-aware.test.js' `
                -RequiredTests @('V1.Dev preserves lifecycle responses, captured exec, pipes, PTY, and caller ownership',
                    'V1.Dev captured timeout returns partial output despite descendant-held pipes',
                    'spawnInContainerWithPty behaves as a terminal',
                    'spawnWithPty supports interactive input',
                    'spawnWithPty reports a timeout',
                    'V1.Dev spawnWithPtyJson supports interactive input')
        }
        'Rust' = {
            Get-LibtestFailure -Run (Invoke-LoggedNative -FilePath $inProcTests -ArgumentList @('--test-threads=1', '--show-output') -LogName 'isolation-session-rust.log') `
                -RequiredTests @('dev_json_one_shot_pty_supports_interactive_input',
                    'dev_json_lifecycle_preserves_execution_and_caller_ownership',
                    'relayed_pipe_and_file_stdin_reach_eof_with_redirected_stdout',
                    'a_workload_reading_stdin_to_eof_terminates_when_the_writer_drops',
                    'typed_pty_in_an_existing_container_behaves_as_a_terminal',
                    'typed_one_shot_pty_supports_interactive_input',
                    'typed_one_shot_pty_reports_a_timeout',
                    'typed_one_shot_pty_killed_for_timeout_reports_a_timeout')
        }
        'Rust SDK helpers' = {
            Get-LibtestFailure (Invoke-LoggedNative -FilePath $helperTests -ArgumentList '--test-threads=1' -LogName 'isolation-session-rust-helpers.log')
        }
        'console' = {
            Get-LibtestFailure -Run (Invoke-LoggedNative -FilePath $consoleTests -ArgumentList @('--test-threads=1', '--show-output') -LogName 'isolation-session-console.log') `
                -RequiredTests @('wxc_exec_create_and_run_behaves_as_a_terminal',
                    'wxc_exec_in_a_container_runs_an_interactive_shell',
                    'attached_console_ffi_runs_an_interactive_shell')
        }
        'C#' = {
            Invoke-XunitClasses -Bundle $bundle -Name 'isolation-session' -Classes 'MxcContainerIsolationSessionE2ETests', 'MxcLifecycleE2ETests' `
                -RequiredMethods @('DevJson_PtySupportsInteractiveInputAndExitStatus',
                    'DevJson_LifecyclePreservesResponsesExecutionAndCallerOwnership',
                    'SpawnInContainerWithPty_BehavesAsATerminal',
                    'SpawnWithPty_SupportsInteractiveInput',
                    'SpawnWithPty_ReportsATimeout')
        }
        'apartment probe' = {
            $modes = [ordered]@{
                'sta' = 'RESULT: COMPLETED'
                'mta' = 'RESULT: COMPLETED'
                'none' = 'RESULT: COMPLETED'
                'handle-outlives-thread' = 'RESULT: HANDLE SURVIVED'
            }
            $failures = foreach ($mode in $modes.Keys) {
                $run = Invoke-LoggedNative -FilePath $staProbe -ArgumentList $mode -LogName "isolation-session-sta-probe-$mode.log"
                $verdicts = @(Select-String -LiteralPath $run.Log -Pattern '^RESULT: ' | ForEach-Object Line)
                if ($run.ExitCode -ne 0 -or $verdicts.Count -eq 0 -or
                    @($verdicts | Where-Object { -not $_.StartsWith($modes[$mode]) }).Count -gt 0) {
                    "$mode exited $($run.ExitCode): $(if ($verdicts) { $verdicts -join ' | ' } else { 'no RESULT line' })"
                }
            }
            $failures -join '; '
        }
    }

    $suites['in-process tests'] = {
        $executorSelector = $env:MXC_TEST_USE_NEW_ISOSESSION
        try {
            $env:MXC_TEST_USE_NEW_ISOSESSION = if ($useNew) { '1' } else { $null }
            Invoke-NamedSuites -Backend "isolation-session/$Implementation SDK" -Suites $sdkSuites
        }
        finally {
            $env:MXC_TEST_USE_NEW_ISOSESSION = $executorSelector
        }
    }

    # Account names stay in memory; they must not reach the log.
    $accountsBefore = @((Get-LocalUser).Name)
    Invoke-NamedSuites -Backend "isolation-session/$Implementation" -Suites $suites -Finally {
        param($results)
        $accountsAfter = @((Get-LocalUser).Name)
        $added = @($accountsAfter | Where-Object { $accountsBefore -notcontains $_ }).Count
        $removed = @($accountsBefore | Where-Object { $accountsAfter -notcontains $_ }).Count
        $results['local accounts'] = "before $($accountsBefore.Count), after $($accountsAfter.Count) (+$added, -$removed)"
        if ($added -eq 0 -and $removed -eq 0) {
            Write-Host "Local accounts: $($results['local accounts'])"
            $results['local accounts'] = ''
        }
    }
}

function Invoke-IsolationSessionTests {
    $saved = @{}
    foreach ($key in 'TEMP', 'TMP', 'MXC_FFI_DIR', 'MXC_ISO_TESTS_REQUIRED', 'MXC_SKIP_OS_BUILD_DEPENDENT_TESTS',
                     'MXC_TEST_USE_NEW_ISOSESSION', 'MXC_TEST_EXPECT_ISOLATION_SESSION_IMPL') {
        $saved[$key] = [Environment]::GetEnvironmentVariable($key)
    }
    $root = if ($TempDirectory) { $TempDirectory } else { Join-Path $env:TEMP "mxc-isolation-session-$PID" }
    $failures = @()
    try {
        $env:MXC_ISO_TESTS_REQUIRED = '1'
        Remove-Item Env:MXC_SKIP_OS_BUILD_DEPENDENT_TESTS, Env:MXC_FFI_DIR,
            Env:MXC_TEST_USE_NEW_ISOSESSION, Env:MXC_TEST_EXPECT_ISOLATION_SESSION_IMPL -ErrorAction SilentlyContinue
        $null = New-Item -ItemType Directory -Force -Path $root
        $gateLog = Join-Path $root 'build-feature-rejection.log'
        try {
            Invoke-TestScript -Path (Join-Path $testScriptRoot 'test_isolation_session_build_gate.ps1') `
                -Arguments @{ WxcExePath = $wxc } *>&1 |
                Tee-Object -FilePath $gateLog | Out-Host
        }
        catch {
            $failure = "build feature rejection: $($_.Exception.Message)"
            $failure | Tee-Object -FilePath $gateLog -Append | Out-Host
            $failures += $failure
        }
        foreach ($implementation in 'legacy', 'new') {
            $env:MXC_TEST_EXPECT_ISOLATION_SESSION_IMPL = $implementation
            # The executor must honor the command line even when the library default disagrees.
            $env:MXC_TEST_USE_NEW_ISOSESSION = if ($implementation -eq 'legacy') { '1' } else { $null }
            $directory = (New-Item -ItemType Directory -Force -Path (Join-Path $root $implementation)).FullName
            $env:TEMP = $env:TMP = $directory
            $log = Join-Path $directory 'validation.log'
            try {
                Write-Host "Running IsolationSession $implementation validation; results: $directory"
                Invoke-IsolationSessionSuites -Implementation $implementation *>&1 | Tee-Object -FilePath $log | Out-Host
            }
            catch {
                $failure = "${implementation}: $($_.Exception.Message)"
                $failure | Tee-Object -FilePath $log -Append | Out-Host
                $failures += $failure
            }
        }
    }
    finally {
        foreach ($key in $saved.Keys) {
            if ($null -eq $saved[$key]) {
                Remove-Item -LiteralPath "Env:$key" -ErrorAction SilentlyContinue
            } else {
                [Environment]::SetEnvironmentVariable($key, $saved[$key])
            }
        }
    }
    if ($failures) { throw ($failures -join [Environment]::NewLine) }
}

function Invoke-MicroVmTests {
    if ($Architecture -ne 'x64') {
        throw 'MicroVM validation requires x64.'
    }
    $tests = Join-Path $binaryDirectoryPath 'nvx-e2e-tests.exe'
    Assert-File -Path $tests
    $bundle = Join-Path $binaryDirectoryPath 'windows-sdk-bundle'
    foreach ($file in 'dotnet\Microsoft.Mxc.Sdk.Tests.exe', 'node\node.exe', 'sdk-integration\dist\nvx-json.test.js',
        'dotnet\aci-edge-sandboxes\bundle-manifest.json', 'dotnet\aci-edge-sandboxes\bin\aci_edge_agent.dll',
        'sdk-integration\node_modules\@microsoft\mxc-sdk-nvx-runtime-win32-x64\package.json',
        'sdk-integration\node_modules\@microsoft\mxc-sdk-nvx-runtime-win32-x64\aci-edge-sandboxes\bundle-manifest.json',
        'sdk-integration\node_modules\@microsoft\mxc-sdk-nvx-runtime-win32-x64\aci-edge-sandboxes\bin\aci_edge_agent.dll') {
        Assert-File -Path (Join-Path $bundle $file)
    }
    $previousAgent = $env:ACI_EDGE_SANDBOXES_AGENT_ARTIFACTS_DIR
    try {
        $env:ACI_EDGE_SANDBOXES_AGENT_ARTIFACTS_DIR = Join-Path $binaryDirectoryPath 'aci-edge-sandboxes'
        $run = Invoke-LoggedNative -FilePath $tests -LogName 'microvm-nvx.log' -ArgumentList @(
            '--include-ignored', '--nocapture', '--test-threads=1'
        )
    } finally {
        [Environment]::SetEnvironmentVariable('ACI_EDGE_SANDBOXES_AGENT_ARTIFACTS_DIR', $previousAgent)
    }
    $failure = Get-LibtestFailure -Run $run
    if ($failure) {
        throw "MicroVM SDK tests $failure."
    }
    $output = Get-Content -LiteralPath $run.Log -Raw
    if ($output -match '\bSKIP(?:PED)?:' -or
        $output -notmatch '(?m)^test result: ok\. \d+ passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;') {
        throw 'MicroVM SDK validation skipped or filtered tests.'
    }
    $scenarios = [ordered]@{
        'facade' = 'VM_EXECUTED facade sequential '
        'SDK JSON capture' = 'VM_EXECUTED SDK JSON binary capture timeout limit and cleanup'
        'SDK JSON lifecycle' = 'VM_EXECUTED SDK JSON lifecycle clone start state reuse live-owner rejection and adoption'
        'SDK clone cleanup' = 'VM_EXECUTED SDK JSON lifecycle same-process clone cleanup lease release and reuse'
        'snapshot memory' = 'VM_EXECUTED snapshot memory explicit 256 clone and 512 resource cold boot guest sizing both modes'
        'executor lifecycle' = 'VM_EXECUTED executor lifecycle provision/dry-run clone start cross-process exec and cleanup'
        'executor platform snapshots' = 'VM_EXECUTED executor platform snapshot NIC/noNIC clones stable templates and isolated VMs'
        'SDK platform snapshots' = 'VM_EXECUTED SDK JSON platform snapshot repeated capture/streaming clones and isolation'
        'snapshot fallback warnings' = 'VM_EXECUTED SDK JSON platform snapshot cold fallback capture/streaming warnings lifecycle diagnostics and recovery'
        'JSON image and policy' = 'VM_EXECUTED JSON selected-image filesystem read/write/deny and cleanup confirmed clones'
        'executor' = 'VM_EXECUTED executor sequential '
        'executor image reuse' = 'VM_EXECUTED executor registered-image reuse offline concurrent first-capture clone isolation'
        'executor configs' = 'VM_EXECUTED executor configs '
        'executor interruption' = 'VM_EXECUTED executor console interruption capture/startup/execution/owned-vmm/cleanup'
        'network rules' = 'VM_EXECUTED reachable controls and network allow/deny/nonmatching-port enforcement confirmed clones'
        'UDP network rules' = 'VM_EXECUTED UDP datagrams replies delivery counts protocol separation and inclusive ranges confirmed clones'
        'host-loopback ingress' = 'VM_EXECUTED host-loopback ingress TCP/UDP allow deny ready listeners and reply controls confirmed clones'
        'network proxy' = 'VM_EXECUTED reachable controls, blocked direct egress and successful proxy traffic confirmed clones'
    }
    foreach ($scenario in $scenarios.Keys) {
        if (-not $output.Contains($scenarios[$scenario])) {
            throw "MicroVM SDK validation did not execute the $scenario VM scenario."
        }
    }
    $previousNvx = $env:MXC_ENABLE_NVX_TESTS
    $previousFfi = $env:MXC_FFI_DIR
    try {
        $env:ACI_EDGE_SANDBOXES_AGENT_ARTIFACTS_DIR = ''
        $env:MXC_FFI_DIR = ''
        $env:MXC_ENABLE_NVX_TESTS = '1'
        $failure = Invoke-XunitClasses -Bundle $bundle -Name 'microvm-json' -Classes 'MxcLifecycleNvxE2ETests' -RequiredMethods 'DevJson_NvxLifecycleCaptureAndLiveStreams'
        if ($failure) { throw ".NET NVX JSON: $failure" }
        # Explicit Node reporters can crash native NVX execution when the image is cached.
        Push-Location (Join-Path $bundle 'sdk-integration')
        try {
            $nodeRun = Invoke-LoggedNative -FilePath (Join-Path $bundle 'node\node.exe') -LogName 'microvm-json-node.log' -ArgumentList @('--test', '--test-force-exit', 'dist\nvx-json.test.js')
        } finally { Pop-Location }
        $nodeOutput = Get-Content -LiteralPath $nodeRun.Log -Raw
        if ($nodeRun.ExitCode -ne 0 -or
            $nodeOutput -notmatch '(?m)^\s*✔ V1\.Dev NVX JSON lifecycle capture, live streams and overflow recovery \(' -or
            $nodeOutput -notmatch '(?m)^\s*ℹ pass 1\s*$' -or
            $nodeOutput -notmatch '(?m)^\s*ℹ fail 0\s*$' -or
            $nodeOutput -notmatch '(?m)^\s*ℹ skipped 0\s*$') {
            throw 'Node NVX JSON test did not pass without skips.'
        }
    } finally {
        [Environment]::SetEnvironmentVariable('MXC_ENABLE_NVX_TESTS', $previousNvx)
        [Environment]::SetEnvironmentVariable('MXC_FFI_DIR', $previousFfi)
        [Environment]::SetEnvironmentVariable('ACI_EDGE_SANDBOXES_AGENT_ARTIFACTS_DIR', $previousAgent)
    }
}

if ($Backend -ne 'isolation-session') { Redirect-Temp }

switch ($Backend) {
    'process' { Invoke-ProcessContainerTests }
    'isolation-session' {
        Invoke-IsolationSessionTests
    }
    'windows-sandbox' {
        Invoke-TestScript -Path (Join-Path $testScriptRoot 'run_windows_sandbox_one_shot_tests.ps1') -Arguments @{
            BinDir = $binaryDirectoryPath
        }
    }
    'wslc' {
        Invoke-WslcSuites
    }
    'microvm' {
        Invoke-MicroVmTests
    }
}
