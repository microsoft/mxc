# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

param(
    [Parameter(Mandatory)][string]$WxcExePath
)

$ErrorActionPreference = 'Stop'
$executable = (Resolve-Path -LiteralPath $WxcExePath).Path

function Invoke-GatedCommand {
    param([string[]]$Arguments)

    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $executable
    # All arguments are fixed switches or base64, with no embedded whitespace.
    $start.Arguments = (@('--experimental', '--use-new-isosession') + $Arguments) -join ' '
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $start
    try {
        if (-not $process.Start()) { throw 'Could not start the executor.' }
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(30000)) {
            $process.Kill()
            $process.WaitForExit()
            throw 'Build-feature rejection timed out after 30 seconds.'
        }
        $result = @{
            ExitCode = $process.ExitCode
            Stdout = $stdout.GetAwaiter().GetResult()
            Stderr = $stderr.GetAwaiter().GetResult()
        }
        if ($result.ExitCode -eq 0 -or
            "$($result.Stdout) $($result.Stderr)" -notmatch 'isosession-new') {
            throw "Expected missing-build-feature rejection: $($result | ConvertTo-Json -Compress)"
        }
        $result
    }
    finally {
        $process.Dispose()
    }
}

# Check the probe first: a mistakenly supplied feature-enabled binary must not provision.
$null = Invoke-GatedCommand -Arguments @('--probe')
Write-Host '[PASS] new-implementation probe rejects the missing build feature'

$provision = @{
    version = '1.0.0'
    containment = 'isolation_session'
    network = @{
        egress = @{ default = 'allow' }
        ingress = @{ default = 'allow'; hostLoopback = 'allow' }
    }
}
$run = $provision.Clone()
$run.process = @{ commandLine = 'cmd.exe /c exit 42'; timeout = 1000 }
$encodedRun = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(
    ($run | ConvertTo-Json -Depth 5 -Compress)))
$null = Invoke-GatedCommand -Arguments @('--config-base64', $encodedRun)
Write-Host '[PASS] create-and-run rejects the missing build feature'

$encodedProvision = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(
    ($provision | ConvertTo-Json -Depth 5 -Compress)))
# Run the dry-run checks first so a selection bug fails before creating a real account.
$null = Invoke-GatedCommand -Arguments @('--dry-run', '--config-base64', $encodedRun)
Write-Host '[PASS] create-and-run dry-run rejects the missing build feature'

$identity = '{"version":1,"agentUserName":"unused-build-gate-account"}'
$sandboxId = 'iso:' + [Convert]::ToBase64String(
    [Text.Encoding]::UTF8.GetBytes($identity)).TrimEnd('=').Replace('+', '-').Replace('/', '_')
foreach ($phase in @('provision', 'start', 'exec', 'stop', 'deprovision')) {
    $arguments = @('--dry-run', '--operation', $phase)
    if ($phase -eq 'provision') {
        $encoded = $encodedProvision
    } else {
        $arguments += @('--container-id', $sandboxId)
        $request = @{ version = '1.0.0' }
        if ($phase -eq 'exec') { $request.process = $run.process }
        $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(
            ($request | ConvertTo-Json -Depth 5 -Compress)))
    }
    $result = Invoke-GatedCommand -Arguments ($arguments + @('--config-base64', $encoded))
    $errorEnvelope = ($result.Stdout | ConvertFrom-Json).error
    if ($errorEnvelope.code -ne 'backend_error' -or
        $errorEnvelope.operation -or $errorEnvelope.nativeCode -or
        $errorEnvelope.remediation -notmatch '--features isosession-new') {
        throw "Expected a dry-run build-feature refusal for ${phase}: $($result.Stdout)"
    }
    Write-Host "[PASS] $phase dry-run rejects the missing build feature"
}

$result = Invoke-GatedCommand -Arguments @('--operation', 'provision', '--config-base64', $encodedProvision)
$errorEnvelope = ($result.Stdout | ConvertFrom-Json).error
if ($errorEnvelope.code -ne 'backend_error' -or
    $errorEnvelope.operation -or $errorEnvelope.nativeCode -or
    $errorEnvelope.remediation -notmatch '--features isosession-new') {
    throw "Expected a backend_error refusal with rebuild guidance and no Windows call: $($result.Stdout)"
}
Write-Host '[PASS] provision reports the missing build feature without a Windows error'
$global:LASTEXITCODE = 0
