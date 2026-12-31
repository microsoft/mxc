# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

function Get-WindowsSandboxAvailability {
    $feature = Get-CimInstance Win32_OptionalFeature `
        -Filter "Name='Containers-DisposableClientVM'" -ErrorAction Stop
    if ($null -eq $feature -or $feature.InstallState -in @(2, 3)) {
        return [pscustomobject]@{ Enabled = $false; Reason = 'Containers-DisposableClientVM is not enabled on this runner image.' }
    }
    if ($feature.InstallState -ne 1) {
        throw "Cannot determine Windows Sandbox feature state: $($feature.InstallState)"
    }
    if (-not (Test-Path -LiteralPath "$env:WINDIR\System32\WindowsSandbox.exe" -PathType Leaf)) {
        throw 'Windows Sandbox is enabled but WindowsSandbox.exe is missing.'
    }
    return [pscustomobject]@{ Enabled = $true; Reason = '' }
}

function Write-WindowsSandboxValidationResult {
    param(
        [Parameter(Mandatory)][string]$Directory,
        [Parameter(Mandatory)][ValidateSet('passed', 'failed', 'skipped')][string]$Status,
        [Parameter(Mandatory)][string]$Architecture,
        [string]$Reason = '',
        [string[]]$ExecutedSuites = @()
    )
    $null = New-Item -ItemType Directory -Force -Path $Directory
    @{
        status = $Status
        reason = $Reason
        architecture = $Architecture
        windowsVersion = [Environment]::OSVersion.Version.ToString()
        executedSuites = @($ExecutedSuites)
    } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $Directory 'windows-sandbox-validation.json')
    if ($Status -eq 'skipped') {
        Write-Host "::notice::Windows Sandbox validation SKIPPED: $Reason No Sandbox coverage was executed."
    }
    if ($env:GITHUB_STEP_SUMMARY) {
        $coverage = if ($Status -eq 'skipped') { ' No Sandbox coverage was executed.' } else { '' }
        $suites = if ($ExecutedSuites.Count) { $ExecutedSuites -join ', ' } else { 'none' }
        Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY `
            -Value "Windows Sandbox ($Architecture): **$Status**. $Reason$coverage Executed suites: $suites."
    }
}
