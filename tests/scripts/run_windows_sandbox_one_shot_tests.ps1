# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

# Windows Sandbox ONE-SHOT E2E test runner.
#
# Exercises the disposable / fresh-VM-per-call path: every test invocation
# launches its own brand-new Windows Sandbox VM, runs one command, then tears
# the VM down. Each test config is independent; there is no warm-VM reuse and
# no persistent host-side daemon. See `run_windows_sandbox_state_aware_tests.ps1`
# for the sibling lifecycle (one provisioned VM held across multiple execs).
#
# Requires: Windows 11 Pro/Enterprise and Windows Sandbox enabled.
# CI runners must have Hyper-V and the Sandbox feature enabled.
#
# Usage:
#   .\run_windows_sandbox_one_shot_tests.ps1              # debug build
#   .\run_windows_sandbox_one_shot_tests.ps1 -Release     # release build

param(
    [switch]$Release,
    [string]$BinDir
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$TestConfigs = Join-Path $RepoRoot "tests\configs"
. (Join-Path $PSScriptRoot 'windows_sandbox_test_helpers.ps1')

# Find binaries
if (-not $BinDir) {
    if ($Release) {
        $BinDir = Join-Path $RepoRoot "src\target\release"
    } else {
        $BinDir = Join-Path $RepoRoot "src\target\debug"
    }
}

$WxcExec = Join-Path $BinDir "wxc-exec.exe"

if (-not (Test-Path $WxcExec)) {
    Write-Host "ERROR: wxc-exec.exe not found at $WxcExec" -ForegroundColor Red
    Write-Host "Run 'cargo build$(if ($Release) { ' --release' })' first." -ForegroundColor Yellow
    exit 1
}

# Preflight: check Windows Sandbox is available
if (-not (Test-Path "$env:WINDIR\System32\WindowsSandbox.exe")) {
    Write-Host "ERROR: Windows Sandbox feature is not enabled." -ForegroundColor Red
    Write-Host "Run: dism /online /enable-feature /featurename:Containers-DisposableClientVM /all" -ForegroundColor Yellow
    exit 1
}

# Helpers
function Wait-ForSandboxIdle {
    # Observe the current session's slot without stopping another owner.
    param([int]$TimeoutSec = 60)

    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $sessionId = (Get-Process -Id $PID).SessionId
        $wsb = @(Get-Process -Name "WindowsSandbox*" -ErrorAction SilentlyContinue |
            Where-Object { $_.SessionId -eq $sessionId })
        if ($wsb.Count -eq 0) {
            return $true
        }
        Start-Sleep -Seconds 2
    }
    Write-Host "    [warn] sandbox processes still present after ${TimeoutSec}s settle wait" -ForegroundColor Yellow
    return $false
}

function Test-MemoryHeadroom {
    # If free memory is below 2 GB we cannot safely spin another sandbox VM
    # (each VM reserves ~1-1.5 GB minimum). Allow prior guest memory to release.
    $freeMb = Get-WindowsSandboxTestMemoryHeadroom
    if ($freeMb -lt 2048) {
        Write-Host "    [fail] insufficient free memory (${freeMb} MB free, need >=2048 MB)" -ForegroundColor Yellow
        return $false
    }
    return $true
}

function Run-SandboxTest {
    param(
        [string]$ConfigFile,
        [int]$ExpectedExit = 0,
        [string]$OutputContains = "",
        [switch]$ExpectNonZero,
        [string]$CommandLine,
        [string]$WorkingDirectory = '',
        [hashtable]$Filesystem
    )

    $configPath = Join-Path $TestConfigs $ConfigFile
    if (-not $CommandLine -and -not (Test-Path $configPath)) {
        return @{ Name = $ConfigFile; Pass = $false; Reason = "Config file not found" }
    }

    Write-Host "  Running $ConfigFile... " -NoNewline

    # Pre-flight: ensure prior test's VM has fully released, and we have
    # enough free memory to launch another VM.
    if (-not (Wait-ForSandboxIdle -TimeoutSec 60)) {
        return @{ Name = $ConfigFile; Pass = $false; Reason = 'Sandbox slot remains busy' }
    }
    if (-not (Test-MemoryHeadroom)) {
        return @{ Name = $ConfigFile; Pass = $false; Reason = "Insufficient memory for new VM" }
    }

    # wxc-exec outputs base64-encoded stdout/stderr when not attached to a
    # terminal (e.g. when daemon was started via Start-Process). We capture
    # everything and try to decode any base64 lines we find.
    $requestArgs = @($configPath)
    if ($CommandLine) {
        $request = @{ version = '1.1.0-alpha'; containment = 'windows_sandbox';
            process = @{ commandLine = $CommandLine; timeout = 30000; cwd = $WorkingDirectory } }
        if ($Filesystem) { $request.filesystem = $Filesystem }
        $json = $request | ConvertTo-Json -Compress -Depth 6
        $requestArgs = @('--config-base64', [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json)))
    }
    $previousPreference = $ErrorActionPreference
    try {
        # Windows PowerShell treats captured native stderr as PowerShell errors.
        $ErrorActionPreference = 'Continue'
        $global:LASTEXITCODE = $null
        $output = & $WxcExec --debug --experimental @requestArgs 2>&1 |
            ForEach-Object { $_.ToString() } | Out-String
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previousPreference
    }
    if ($null -eq $exitCode) { throw "Executor did not return an exit code: $output" }

    # Build a combined string: raw output + any decoded base64 lines.
    $decoded = $output
    $lines = $output -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" }
    foreach ($line in $lines) {
        if ($line -match "^[A-Za-z0-9+/]{4,}[A-Za-z0-9+/=]*$") {
            try {
                $text = [System.Text.Encoding]::UTF8.GetString(
                    [System.Convert]::FromBase64String($line))
                $decoded += "`n" + $text
            } catch { }
        }
    }

    # Validate
    $pass = $true
    $reason = ""

    if ($ExpectNonZero) {
        if ($exitCode -eq 0) {
            $pass = $false
            $reason = "Expected non-zero exit, got 0"
        }
    } else {
        if ($exitCode -ne $ExpectedExit) {
            $pass = $false
            $reason = "Expected exit $ExpectedExit, got $exitCode"
        }
    }

    if ($pass -and $OutputContains -and $decoded -notmatch [regex]::Escape($OutputContains)) {
        $pass = $false
        $reason = "Output missing '$OutputContains'"
    }

    if ($pass) {
        Write-Host "PASS" -ForegroundColor Green
    } else {
        Write-Host "FAIL" -ForegroundColor Red
        Write-Host "    Reason: $reason" -ForegroundColor Red
        $meaningful = $output -split "`n" | Where-Object { $_.Trim() -ne "" } | Select-Object -Last 5
        foreach ($line in $meaningful) {
            Write-Host "    > $($line.TrimEnd())" -ForegroundColor Gray
        }
    }

    return @{ Name = $ConfigFile; Pass = $pass; Reason = $reason }
}

function Test-CallerTermination {
    $name = 'caller termination kills the workload tree and shuts down the guest'
    Write-Host "  Running $name..."
    if (-not (Wait-ForSandboxIdle) -or -not (Test-MemoryHeadroom)) {
        return @{ Name = $name; Pass = $false; Reason = 'Sandbox prerequisites unavailable' }
    }
    $root = Join-Path ([IO.Path]::GetTempPath()) ('mxc-wsb-cancel-' + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $root
    $process = $null
    $passed = $false
    $reason = ''
    try {
        $request = @{
            version = '1.1.0-alpha'; containment = 'windows_sandbox'
            filesystem = @{ readwritePaths = @($root) }
            process = @{ commandLine = (Get-WindowsSandboxDescendantCommand -Directory $root -ParentWaitSeconds 60); timeout = 90000 }
        } | ConvertTo-Json -Compress -Depth 6
        $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($request))
        $process = Start-Process -FilePath $WxcExec -ArgumentList @('--experimental', '--config-base64', $encoded) `
            -RedirectStandardOutput (Join-Path $root 'stdout.txt') `
            -RedirectStandardError (Join-Path $root 'stderr.txt') -PassThru
        $null = $process.Handle
        $deadline = (Get-Date).AddSeconds(90)
        while (-not (Test-Path (Join-Path $root 'ready.txt'))) {
            if ($process.HasExited -or (Get-Date) -ge $deadline) {
                throw "Workload did not launch its descendant; artifacts: $root"
            }
            Start-Sleep -Milliseconds 100
        }
        $process.Kill()
        if (-not $process.WaitForExit(5000)) { throw 'Owned caller did not exit.' }
        Start-Sleep -Seconds 10
        if (Test-Path (Join-Path $root 'late.txt')) { throw 'Descendant survived the caller disconnect.' }
        if (-not (Wait-ForSandboxIdle -TimeoutSec 30)) { throw 'Guest did not shut down after caller disconnect.' }
        $passed = $true
        Write-Host '    PASS' -ForegroundColor Green
    } catch {
        $reason = $_.Exception.Message
        Write-Host "    FAIL: $reason" -ForegroundColor Red
    } finally {
        if ($process) {
            if (-not $process.HasExited) { $process.Kill(); $process.WaitForExit() }
            $process.Dispose()
        }
        if ($passed) { Remove-Item -LiteralPath $root -Recurse -Force }
        else { Write-Host "    Artifacts retained: $root" }
    }
    return @{ Name = $name; Pass = $passed; Reason = $reason }
}

# Existing sessions and lifecycle records belong to their owners, not this suite.
Write-Host "`nSandbox E2E Tests" -ForegroundColor Cyan
Write-Host "=================" -ForegroundColor Cyan
Assert-WindowsSandboxTestHostIdle

# The one-shot Windows Sandbox path (`containment: "windows_sandbox"` with no
# state-aware phase envelope) spawns a fresh, disposable VM per invocation
# directly from `wxc-exec.exe`. It does NOT use the persistent
# `wxc-windows-sandbox-daemon.exe` — that daemon is now exclusively for the
# state-aware lifecycle (see run_windows_sandbox_state_aware_tests.ps1).
# Earlier versions of this script pre-spawned the daemon to drive a
# warm-reuse one-shot path that no longer exists; that pre-spawn now just
# breaks (the daemon requires `--token` + stdin nonce, not positional args).
Write-Host "Using fresh-VM-per-call one-shot path (no pre-spawned daemon).`n" -ForegroundColor Yellow

# Run tests
[System.Collections.ArrayList]$results = @()

Write-Host "--- Policy Rejection ---" -ForegroundColor Cyan
$payloadParent = Split-Path -Parent (Split-Path -Parent (Resolve-Path $WxcExec).Path)
$null = $results.Add((Run-SandboxTest 'writable payload ancestor rejected' `
    -CommandLine 'echo must-not-run' -Filesystem @{ readwritePaths = @($payloadParent) } `
    -ExpectNonZero -OutputContains 'overlaps Windows Sandbox payload directory'))

Write-Host "--- Basic Tests ---" -ForegroundColor Cyan
$null = $results.Add((Run-SandboxTest "windows_sandbox_echo.json" -OutputContains "Hello from sandbox!"))
$null = $results.Add((Run-SandboxTest "basic_windows_sandbox.json" -OutputContains "executed successfully"))
$null = $results.Add((Run-SandboxTest "windows_sandbox_powershell.json" -OutputContains "PowerShell works"))
$null = $results.Add((Run-SandboxTest "windows_sandbox_powershell_env.json" -OutputContains "ComputerName="))
$null = $results.Add((Run-SandboxTest "windows_sandbox_stderr.json" -OutputContains "stdout-message"))
$null = $results.Add((Run-SandboxTest "windows_sandbox_exit_code.json" -ExpectedExit 42))
$null = $results.Add((Run-SandboxTest 'standard workload identity' `
    -CommandLine (Get-WindowsSandboxIdentityCommand) -OutputContains 'standard-workload-ok'))
$null = $results.Add((Run-SandboxTest 'empty default work directory' `
    -CommandLine (Get-WindowsSandboxPowerShellCommand -Script @'
if ([IO.Directory]::GetFileSystemEntries((Get-Location).Path).Length) {
    Write-Output 'launch-files-in-cwd'
    exit 92
}
Write-Output 'empty-work-directory-ok'
'@
    ) -OutputContains 'empty-work-directory-ok'))
$null = $results.Add((Run-SandboxTest 'invalid workload directory' `
    -CommandLine 'echo must-not-run' -WorkingDirectory 'C:\MxcWorkload\does-not-exist' `
    -ExpectNonZero -OutputContains 'start standard-user command'))
$null = $results.Add((Run-SandboxTest 'long raw command' `
    -CommandLine ('echo long-command-ok' + (' ' * 1500)) -OutputContains 'long-command-ok'))
$dataRoot = Join-Path ([IO.Path]::GetTempPath()) ('mxc-wsb-mapped-' + [guid]::NewGuid().ToString('N'))
$readRoot = Join-Path $dataRoot 'read data'
$writeRoot = Join-Path $dataRoot ('write data ' + [char]0x03bb)
$null = New-Item -ItemType Directory -Path $readRoot, $writeRoot
try {
    Set-Content -LiteralPath (Join-Path $readRoot 'input.txt') -Value 'mapped-input'
    $case = Run-SandboxTest 'mapped data and Unicode working directory' `
        -CommandLine (Get-WindowsSandboxMappedDataCommand -ReadDirectory $readRoot -WriteDirectory $writeRoot) `
        -WorkingDirectory $writeRoot -OutputContains 'mapped-data-ok' `
        -Filesystem @{ readonlyPaths = @($readRoot); readwritePaths = @($writeRoot) }
    if ($case.Pass -and (-not (Test-Path (Join-Path $writeRoot 'output.txt')) -or
        (Get-Content -LiteralPath (Join-Path $writeRoot 'output.txt') -Raw) -cne 'mapped-output')) {
        $case.Pass = $false
        $case.Reason = 'Guest write did not reach the owned host mapping'
        Write-Host "    FAIL: $($case.Reason)" -ForegroundColor Red
    }
    $null = $results.Add($case)
} finally {
    Remove-Item -LiteralPath $dataRoot -Recurse -Force
}

Write-Host "`n--- Network Isolation (with reachable guest controls) ---" -ForegroundColor Cyan
$networkFixture = Start-WindowsSandboxNetworkFixture
try {
    $null = $results.Add((Run-SandboxTest 'workload network and management exception isolation' `
        -CommandLine (Get-WindowsSandboxNetworkCommand -Fixture $networkFixture) `
        -OutputContains 'workload-network-denied management-exception-protected'))
} finally {
    Complete-WindowsSandboxNetworkFixture -Fixture $networkFixture
}

Write-Host "`n--- Timeout Test ---" -ForegroundColor Cyan
$null = $results.Add((Run-SandboxTest "windows_sandbox_timeout.json" -ExpectNonZero))
$null = $results.Add((Test-CallerTermination))

Write-Host "`n--- Multi-Exec Test (3x echo, each on its own fresh VM) ---" -ForegroundColor Cyan
for ($iter = 1; $iter -le 3; $iter++) {
    $result = Run-SandboxTest "windows_sandbox_echo.json" -OutputContains "Hello from sandbox!"
    $result.Name = "multi-exec #$iter (windows_sandbox_echo.json)"
    $null = $results.Add($result)
}

# Summary
$passed = ($results | Where-Object { $_.Pass }).Count
$failed = ($results | Where-Object { -not $_.Pass }).Count
$total = $results.Count

Write-Host "`n===================" -ForegroundColor Cyan
if ($failed -eq 0) {
    Write-Host "ALL $total TESTS PASSED" -ForegroundColor Green
} else {
    Write-Host "$passed/$total passed, $failed FAILED:" -ForegroundColor Red
    $results | Where-Object { -not $_.Pass } | ForEach-Object {
        Write-Host "  FAIL: $($_.Name) - $($_.Reason)" -ForegroundColor Red
    }
}

exit $(if ($failed -gt 0) { 1 } else { 0 })
