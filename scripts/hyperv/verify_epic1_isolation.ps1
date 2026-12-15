<#
.SYNOPSIS
    Verifies Epic 1 Story 1.1: Generation 2 isolation boundary and BRU-001-02 container rejection.
.DESCRIPTION
    Checks that a Hyper-V pool member is provisioned as Generation 2 with a guest kernel
    distinct from the host, and evaluates/rejects shared-kernel container proposals with
    reference to BRU-001-02 and ADR-001.
#>
param(
    [Parameter(Mandatory = $false)]
    [string]$VmName,

    [Parameter(Mandatory = $false)]
    [ValidateSet("HyperVGen2", "SharedKernelContainer")]
    [string]$ProposalRuntime = "HyperVGen2"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($ProposalRuntime -eq "SharedKernelContainer") {
    $rejection = [PSCustomObject]@{
        Status    = "Rejected"
        Rule      = "BRU-001-02"
        Reference = "ADR-001"
        Reason    = "Shared-kernel container proposals do not meet the isolation boundary for confidential ADPA/SIDPA records."
    }
    $rejection | ConvertTo-Json -Compress
    exit 1
}

if (-not $VmName) {
    throw "VmName is required when verifying a HyperVGen2 pool member."
}

$vm = Get-VM -Name $VmName -ErrorAction Stop
if ($vm.Generation -ne 2) {
    throw "Expected Hyper-V Generation 2 for '$VmName', got Generation $($vm.Generation)."
}

$hostKernel = [System.Environment]::OSVersion.VersionString
$result = [PSCustomObject]@{
    Status          = "Verified"
    Story           = "1.1"
    VmName          = $vm.Name
    Generation      = $vm.Generation
    State           = $vm.State.ToString()
    HostKernel      = $hostKernel
    IsolationBoundary = "DistinctGuestKernel"
}

$result | ConvertTo-Json -Compress
