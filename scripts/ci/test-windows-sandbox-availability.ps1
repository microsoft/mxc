# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\WindowsSandboxAvailability.ps1')

$state = @{ QueryFails = $false; BinaryPresent = $true; Feature = $null }
Set-Item Function:Get-CimInstance -Value ({
    param($ClassName, $Filter, $ErrorAction)
    if ($state.QueryFails) { throw 'feature query failed' }
    return $state.Feature
}.GetNewClosure())

Set-Item Function:Test-Path -Value ({
    param($LiteralPath, $PathType = 'Any')
    if ($LiteralPath -eq "$env:WINDIR\System32\WindowsSandbox.exe") { return $state.BinaryPresent }
    return Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath -PathType $PathType
}.GetNewClosure())

foreach ($installState in @(1, 2, 3, $null)) {
    $state.Feature = if ($null -eq $installState) { $null } else { [pscustomobject]@{ InstallState = $installState } }
    $result = Get-WindowsSandboxAvailability
    if ($result.Enabled -ne ($installState -eq 1)) { throw "Incorrect availability for state '$installState'." }
}
foreach ($case in 'unknown', 'query-failed', 'enabled-missing-binary') {
    $state.Feature = [pscustomobject]@{ InstallState = $(if ($case -eq 'unknown') { 4 } else { 1 }) }
    $state.QueryFails = $case -eq 'query-failed'
    $state.BinaryPresent = $case -ne 'enabled-missing-binary'
    $failed = $false
    try { $null = Get-WindowsSandboxAvailability } catch { $failed = $true }
    if (-not $failed) { throw "Invalid prerequisite '$case' was silently skipped." }
}

$directory = Join-Path (Get-Location) ('.mxc-sandbox-availability-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $directory
$null = New-Item -ItemType File -Path (Join-Path $directory 'wxc-exec.exe')
$oldTemp, $oldTmp, $oldSummary = $env:TEMP, $env:TMP, $env:GITHUB_STEP_SUMMARY
try {
    $env:GITHUB_STEP_SUMMARY = Join-Path $directory 'summary.txt'
    $state.Feature = [pscustomobject]@{ InstallState = 2 }
    $state.QueryFails = $false
    $state.BinaryPresent = $true
    & (Join-Path $PSScriptRoot 'run_backend_validation_tests.ps1') `
        -Backend windows-sandbox -BinaryDirectory $directory -Architecture x64 -TempDirectory $directory
    if ($LASTEXITCODE -ne 0) { throw 'Disabled feature must skip successfully.' }
    $result = [IO.File]::ReadAllText((Join-Path $directory 'windows-sandbox-validation.json')) | ConvertFrom-Json
    if ($result.status -ne 'skipped' -or @($result.executedSuites).Count -ne 0) {
        throw 'Disabled feature was reported as executed coverage.'
    }
    if (-not ([IO.File]::ReadAllText($env:GITHUB_STEP_SUMMARY)).Contains('No Sandbox coverage was executed.')) {
        throw 'Skipped coverage was not explicit in the CI summary.'
    }
    & (Join-Path $PSScriptRoot 'prepare-windows-host.ps1') `
        -Backend windows-sandbox -BinaryDirectory $directory
    if ($LASTEXITCODE -ne 0) { throw 'Disabled feature must skip preparation successfully.' }
    foreach ($case in 'enabled-missing-artifact', 'query-failed') {
        $state.Feature = [pscustomobject]@{ InstallState = 1 }
        $state.QueryFails = $case -eq 'query-failed'
        $failed = $false
        try {
            & (Join-Path $PSScriptRoot 'run_backend_validation_tests.ps1') `
                -Backend windows-sandbox -BinaryDirectory $directory -Architecture x64 -TempDirectory $directory
        } catch { $failed = $true }
        $result = [IO.File]::ReadAllText((Join-Path $directory 'windows-sandbox-validation.json')) | ConvertFrom-Json
        if (-not $failed -or $result.status -ne 'failed' -or @($result.executedSuites).Count -ne 0) {
            throw "Dispatcher incorrectly accepted '$case'."
        }
    }
    Write-Host 'Windows Sandbox availability and explicit-skip gates passed.'
} finally {
    $env:TEMP, $env:TMP, $env:GITHUB_STEP_SUMMARY = $oldTemp, $oldTmp, $oldSummary
    Remove-Item -LiteralPath $directory -Recurse -Force
}
