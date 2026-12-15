<#
.SYNOPSIS
    Test harness for Epic 1 confirmation scripts (Story 1.1 and Story 1.2).
.DESCRIPTION
    Exercises verify_epic1_isolation.ps1 (both SharedKernelContainer rejection for BRU-001-02
    and mocked Hyper-V Generation 2 verification) and verify_epic1_subsystems.ps1
    (ContainerBaseline BEN-05 reporting).
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$isolationScript = Join-Path $scriptDir "verify_epic1_isolation.ps1"
$subsystemsScript = Join-Path $scriptDir "verify_epic1_subsystems.ps1"

$failures = 0

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) {
        Write-Error "FAIL: $Message"
        $script:failures++
    } else {
        Write-Output "PASS: $Message"
    }
}

# 1. Story 1.1: SharedKernelContainer must be rejected with BRU-001-02 and exit code 1
$rejOut = & powershell -NoProfile -ExecutionPolicy Bypass -File $isolationScript -ProposalRuntime SharedKernelContainer
$rejExit = $LASTEXITCODE
$rejJson = $rejOut | ConvertFrom-Json
Assert-True ($rejExit -eq 1) "SharedKernelContainer exits with code 1 (got $rejExit)"
Assert-True ($rejJson.Status -eq "Rejected") "SharedKernelContainer Status is Rejected"
Assert-True ($rejJson.Rule -eq "BRU-001-02") "SharedKernelContainer Rule is BRU-001-02"
Assert-True ($rejJson.Reference -eq "ADR-001") "SharedKernelContainer Reference is ADR-001"

# 2. Story 1.1: Mocked Hyper-V Generation 2 VM passes isolation check
$mockGen2Cmd = @"
function Get-VM { param([string]`$Name) [PSCustomObject]@{ Name = `$Name; Generation = 2; State = 'Running' } }
& '$isolationScript' -VmName 'mxc-test-gen2' -ProposalRuntime HyperVGen2
"@
$gen2Out = & powershell -NoProfile -Command $mockGen2Cmd
$gen2Exit = $LASTEXITCODE
$gen2Json = $gen2Out | ConvertFrom-Json
Assert-True ($gen2Exit -eq 0) "Mocked Gen 2 VM exits with code 0 (got $gen2Exit)"
Assert-True ($gen2Json.Status -eq "Verified") "Mocked Gen 2 VM Status is Verified"
Assert-True ($gen2Json.Generation -eq 2) "Mocked Gen 2 VM Generation is 2"

# 3. Story 1.2: ContainerBaseline reports BEN-05 comparison and exits 0
$subOut = & powershell -NoProfile -ExecutionPolicy Bypass -File $subsystemsScript -TargetEnvironment ContainerBaseline
$subExit = $LASTEXITCODE
$subJsonLine = $subOut | Where-Object { $_ -match '^\{' } | Select-Object -Last 1
$subJson = $subJsonLine | ConvertFrom-Json
Assert-True ($subExit -eq 0) "ContainerBaseline exits with code 0 (got $subExit)"
Assert-True ($subJson.Story -eq "1.2") "Subsystems Story is 1.2"
Assert-True ($subJson.BenefitReference -eq "BEN-05") "Subsystems BenefitReference is BEN-05"
Assert-True ($null -ne $subJson.Subsystems.WMI -and $null -ne $subJson.Subsystems.COMPlus -and $null -ne $subJson.Subsystems.WindowsService -and $null -ne $subJson.Subsystems.GroupPolicy) "All 4 subsystems (WMI, COMPlus, WindowsService, GroupPolicy) are reported"

if ($failures -gt 0) {
    Write-Error "$failures assertion(s) failed."
    exit 1
}

Write-Output "ALL ASSERTIONS PASSED: Epic 1 confirmation scripts verified."
exit 0
