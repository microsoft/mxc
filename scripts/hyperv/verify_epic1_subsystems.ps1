<#
.SYNOPSIS
    Verifies Epic 1 Story 1.2: Windows subsystems (WMI, COM+, Windows service, Group Policy)
    on a Generation 2 guest and records the container namespace baseline comparison for BEN-05.
#>
param(
    [Parameter(Mandatory = $false)]
    [ValidateSet("Gen2Guest", "ContainerBaseline")]
    [string]$TargetEnvironment = "Gen2Guest"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Test-Subsystems {
    $results = [ordered]@{}

    # 1. WMI
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $results["WMI"] = @{ Supported = $true; Detail = $os.Caption }
    } catch {
        $results["WMI"] = @{ Supported = $false; Detail = $_.Exception.Message }
    }

    # 2. COM+
    try {
        $catalog = New-Object -ComObject COMAdmin.COMAdminCatalog -ErrorAction Stop
        $apps = $catalog.GetCollection("Applications")
        $null = $apps.Populate()
        $results["COMPlus"] = @{ Supported = $true; Detail = "COMAdminCatalog populated ($($apps.Count) apps)" }
    } catch {
        $results["COMPlus"] = @{ Supported = $false; Detail = $_.Exception.Message }
    }

    # 3. Windows Service
    try {
        $svc = Get-Service -Name "Winmgmt" -ErrorAction Stop
        $results["WindowsService"] = @{ Supported = $true; Detail = "Winmgmt=$($svc.Status)" }
    } catch {
        $results["WindowsService"] = @{ Supported = $false; Detail = $_.Exception.Message }
    }

    # 4. Group Policy
    try {
        $gpOut = & gpresult.exe /r 2>&1
        if ($LASTEXITCODE -eq 0) {
            $results["GroupPolicy"] = @{ Supported = $true; Detail = "gpresult /r succeeded" }
        } else {
            $results["GroupPolicy"] = @{ Supported = $false; Detail = ($gpOut -join " ") }
        }
    } catch {
        $results["GroupPolicy"] = @{ Supported = $false; Detail = $_.Exception.Message }
    }

    return $results
}

$probe = Test-Subsystems
$allSupported = @($probe.Values | Where-Object { -not $_.Supported }).Count -eq 0

$report = [PSCustomObject]@{
    Story             = "1.2"
    BenefitReference  = "BEN-05"
    TargetEnvironment = $TargetEnvironment
    AllSupported      = $allSupported
    Subsystems        = $probe
}

$report | ConvertTo-Json -Depth 4 -Compress
if ($TargetEnvironment -eq "Gen2Guest" -and -not $allSupported) {
    exit 1
}
exit 0
