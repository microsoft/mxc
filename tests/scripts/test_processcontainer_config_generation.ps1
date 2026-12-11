# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
#Requires -Version 7.0

[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$WxcExec,
    [Parameter(Mandatory)][string]$WorkDirectory
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$originalLocalAppData = $env:LOCALAPPDATA
$originalTemp = $env:TEMP
$originalTmp = $env:TMP
try {
    $env:TEMP = $env:TMP = (New-Item -ItemType Directory -Path (Join-Path $WorkDirectory 'temp')).FullName
    foreach ($source in 'supplied', 'generatedUiCompatible') {
        $root = (New-Item -ItemType Directory -Path (Join-Path $WorkDirectory $source)).FullName
        $env:LOCALAPPDATA = (New-Item -ItemType Directory -Path (Join-Path $root 'localappdata')).FullName
        $seed = Join-Path $root 'prices.txt'
        Set-Content -LiteralPath $seed -Value '45' -NoNewline
        $script = Join-Path $root 'workload.ps1'
        @'
param([int]$ExitCode)
$ErrorActionPreference = 'Stop'
[Console]::WriteLine([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'prices.txt')))
[IO.File]::AppendAllText((Join-Path $PSScriptRoot 'runs.txt'), 'x')
exit $ExitCode
'@ | Set-Content -LiteralPath $script
        $code = if ($source -eq 'supplied') { 0 } else { 7 }
        $workload = @($powershell, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $script, "$code")
        if ($source -eq 'supplied') {
            $baseline = Join-Path $root 'baseline.json'
            $original = @{
                version = '1.0.0'; containment = 'processcontainer'
                process = @{ commandLine = (($workload | ForEach-Object { '"' + $_ + '"' }) -join ' '); timeout = 30000 }
                ui = @{ disable = $false }
            } | ConvertTo-Json -Compress
            [IO.File]::WriteAllText($baseline, $original)
            $options = @('--config', $baseline)
            $check = Join-Path $root 'Check Report.ps1'
            @'
$ErrorActionPreference = 'Stop'
if ([IO.File]::ReadAllText($env:MXC_WORKLOAD_STDOUT).Trim() -ne '45') { exit 21 }
if ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'runs.txt')) -ne 'xx') { exit 22 }
[Console]::WriteLine('host check output, not proposal JSON')
'@ | Set-Content -LiteralPath $check
            $mode = @('--check', $check, '--max-retries', '0')
        } else {
            $options = @('--') + $workload
            $mode = @('--proposal-only')
        }
        $errFile = Join-Path $root 'capture.stderr'
        $json = (& $WxcExec --generate-config --audit @mode @options 2> $errFile) -join "`n"
        $errText = Get-Content -LiteralPath $errFile -Raw
        if ($LASTEXITCODE -ne $code -or $errText -notmatch 'WARNING: running the workload once in permissive audit mode') {
            throw "Unexpected live generation result for ${source}: exit=$LASTEXITCODE; $errText"
        }
        $proposal = $json | ConvertFrom-Json
        if ($proposal.baselineSource -cne $source -or
            $proposal.candidate.filesystem.readonlyPaths -notcontains $seed -or
            $proposal.candidate.processContainer.captureDenials -or
            $proposal.candidate.processContainer.capabilities -contains 'permissiveLearningMode') {
            throw "Missing narrow read proposal or unexpected capture settings for $source."
        }
        if ($source -eq 'supplied' -and [IO.File]::ReadAllText($baseline) -cne $original) {
            throw 'Live generation changed the supplied baseline.'
        }
        $denials = @(Get-ChildItem (Join-Path $env:LOCALAPPDATA 'Microsoft\MXC\PLM\logs') -Recurse -Filter denials.json)
        if ($denials.Count -ne 1) { throw "Expected one capture for $source." }
        $offline = (& $WxcExec --generate-config $denials[0].FullName --proposal-only @options) -join "`n" | ConvertFrom-Json
        $expectedRuns = if ($source -eq 'supplied') { 'xx' } else { 'x' }
        if ($LASTEXITCODE -ne 0 -or $offline.verification.status -cne 'notRun' -or
            (ConvertTo-Json $offline.candidate -Depth 20) -cne (ConvertTo-Json $proposal.candidate -Depth 20) -or
            [IO.File]::ReadAllText((Join-Path $root 'runs.txt')) -cne $expectedRuns) {
            throw "Unexpected run count or different saved-evidence candidate for $source."
        }
        if ($source -eq 'supplied' -and ($proposal.verification.status -cne 'passed' -or
            $proposal.verification.attempts.Count -ne 1 -or $proposal.verification.attempts[0].checkExitCode -ne 0)) {
            throw 'Live capture did not verify the enforced workload with the host check.'
        }
        if ($source -eq 'generatedUiCompatible') {
            $saved = (& $WxcExec --generate-config $denials[0].FullName @options) -join "`n" | ConvertFrom-Json
            if ($LASTEXITCODE -ne 7 -or $saved.verification.attempts.Count -ne 1 -or
                $saved.verification.attempts[0].workloadExitCode -ne 7 -or
                [IO.File]::ReadAllText((Join-Path $root 'runs.txt')) -cne 'xx') {
                throw 'Expected one enforced attempt from saved evidence without a supplied baseline.'
            }
        }
    }

    $root = (New-Item -ItemType Directory -Path (Join-Path $WorkDirectory 'retry')).FullName
    $seed = Join-Path $root 'seed.txt'
    $script = Join-Path $root 'read.ps1'
    $base = Join-Path $root 'baseline.json'
    $denials = Join-Path $root 'saved.json'
    Set-Content -LiteralPath $seed -Value '45' -NoNewline
    @'
$path = Join-Path $PSScriptRoot 'seed.txt'
try { [Console]::WriteLine([IO.File]::ReadAllText($path)) }
catch { [Console]::Error.WriteLine("Required read: $path"); exit 13 }
'@ | Set-Content -LiteralPath $script
    $original = @{
        version = '1.0.0'; containment = 'processcontainer'
        process = @{ commandLine = "`"$powershell`" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$script`""; timeout = 30000 }
        ui = @{ disable = $false }; filesystem = @{ readonlyPaths = @($script) }
    } | ConvertTo-Json -Compress
    [IO.File]::WriteAllText($base, $original)
    @{
        denials = @(@{ resource = $seed; resourceType = 'file'; accessType = 'unknown'; pid = 123; filetime = '1' })
        summary = @{ totalDenials = 1; exitCode = 0; deniedResourcesTruncated = $false }
    } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $denials
    $check = Join-Path $root 'Check.ps1'
    Set-Content -LiteralPath $check -Value "Write-Output 'report already exists'; exit 23"
    foreach ($withCheck in $false, $true) {
        $options = if ($withCheck) { @('--check', $check) } else { @() }
        $result = (& $WxcExec --generate-config $denials --config $base @options) -join "`n" | ConvertFrom-Json
        $expected = if ($withCheck) { 23 } else { 0 }
        if ($LASTEXITCODE -ne $expected -or $result.verification.attempts.Count -ne 2 -or
            $result.verification.attempts[0].workloadExitCode -ne 13 -or
            $null -ne $result.verification.attempts[0].checkExitCode -or
            $result.verification.attempts[1].workloadExitCode -ne 0 -or
            $result.verification.attempts[1].trial.resource -cne $seed -or
            (($result.candidate.filesystem.readonlyPaths -contains $seed) -eq $withCheck) -or
            [IO.File]::ReadAllText($base) -cne $original) {
            throw "Unexpected retry result (withCheck=$withCheck): $(ConvertTo-Json $result -Depth 12)"
        }
    }

    # A zero exit can still hide a failed read. Only the explicit functional check sees it.
    @'
$path = Join-Path $PSScriptRoot 'seed.txt'
try { [Console]::WriteLine([IO.File]::ReadAllText($path)) }
catch { [Console]::WriteLine('seed unavailable') }
exit 0
'@ | Set-Content -LiteralPath $script
    @'
$value = [IO.File]::ReadAllText($env:MXC_WORKLOAD_STDOUT).Trim()
if ($value -eq '45') { exit 0 }
if ($value -eq 'seed unavailable') { Write-Output "Required read: $(Join-Path $PSScriptRoot 'seed.txt')" }
exit 24
'@ | Set-Content -LiteralPath $check
    $checked = (& $WxcExec --generate-config $denials --config $base --check $check) -join "`n" | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or $checked.verification.reason -cne 'trialAccepted' -or
        $checked.verification.attempts.Count -ne 2 -or $checked.verification.attempts[0].checkExitCode -ne 24 -or
        $checked.verification.attempts[1].checkExitCode -ne 0) {
        throw 'A named functional failure did not drive a successful enforced retry.'
    }

    # A fixture error is not a request for access to a similarly named resource.
    Set-Content -LiteralPath $script -Value '[Console]::Error.WriteLine("report already exists"); exit 17'
    $failed = (& $WxcExec --generate-config $denials --config $base --check $check) -join "`n" | ConvertFrom-Json
    if ($LASTEXITCODE -ne 17 -or $failed.verification.reason -cne 'noCorrelatedGrant' -or
        $failed.verification.attempts.Count -ne 1 -or $null -ne $failed.verification.attempts[0].checkExitCode) {
        throw 'Fixture failure ran a host check or widened the policy.'
    }

    # Each successful read reaches the next file; the exit code alone never changes until all four succeed.
    $rows = foreach ($n in 1..4) {
        $path = Join-Path $root "stage$n.txt"
        [IO.File]::WriteAllText($path, "$n")
        @{ resource = $path; resourceType = 'file'; accessType = 'unknown'; pid = 123; filetime = '1' }
    }
    @{
        denials = $rows
        summary = @{ totalDenials = $rows.Count; exitCode = 0; deniedResourcesTruncated = $false }
    } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $denials
    @'
foreach ($n in 1..4) {
    $path = Join-Path $PSScriptRoot "stage$n.txt"
    try { if ([IO.File]::ReadAllText($path) -ne "$n") { exit 19 } }
    catch { [Console]::Error.WriteLine("Required read: $path"); exit 13 }
}
exit 0
'@ | Set-Content -LiteralPath $script
    foreach ($case in @(
        @{ options = @('--max-retries', '0'); budget = 0; runs = 1; exit = 13 }
        @{ options = @(); budget = 3; runs = 4; exit = 13 }
        @{ options = @('--max-retries', '5'); budget = 5; runs = 5; exit = 0 }
    )) {
        $options = $case.options
        $result = (& $WxcExec --generate-config $denials --config $base @options) -join "`n" | ConvertFrom-Json
        $v = $result.verification
        $passed = $case.exit -eq 0
        $expectedReason = if ($passed) { 'trialAccepted' } else { 'retryLimitReached' }
        if ($LASTEXITCODE -ne $case.exit -or $v.attempts.Count -ne $case.runs -or $v.maxRetries -ne $case.budget -or
            $v.reason -cne $expectedReason -or $null -ne $v.attempts[0].trial -or
            $result.candidate.filesystem.readonlyPaths -notcontains $script -or [IO.File]::ReadAllText($base) -cne $original) {
            throw "Incorrect retry budget or outcome: $(ConvertTo-Json $v -Depth 8)"
        }
        for ($i = 1; $i -lt $case.runs; $i++) {
            if ($v.attempts[$i].trial.resource -cne $rows[$i - 1].resource) { throw "Wrong trial for retry $i" }
        }
        foreach ($row in $rows) {
            if (($result.candidate.filesystem.readonlyPaths -contains $row.resource) -ne $passed) {
                throw "Failed to commit or roll back the full trial chain: $($row.resource)"
            }
        }
    }

    @'
$first = Join-Path $PSScriptRoot 'stage1.txt'
$path = $first
try {
    [void][IO.File]::ReadAllText($path)
    $path = Join-Path $PSScriptRoot 'stage2.txt'
    [void][IO.File]::ReadAllText($path)
} catch {
    [Console]::Error.WriteLine("Required read: $first")
    [Console]::Error.WriteLine("Required read: $path")
    exit 13
}
'@ | Set-Content -LiteralPath $script
    $repeated = (& $WxcExec --generate-config $denials --config $base) -join "`n" | ConvertFrom-Json
    if ($LASTEXITCODE -ne 13 -or $repeated.verification.reason -cne 'repeatedFailure' -or
        $repeated.verification.attempts.Count -ne 2 -or $repeated.candidate.filesystem.readonlyPaths.Count -ne 1) {
        throw 'A repeated failure accumulated another permission.'
    }
} finally {
    $env:LOCALAPPDATA = $originalLocalAppData
    $env:TEMP = $originalTemp
    $env:TMP = $originalTmp
}
Write-Host 'PASSED: config generation captures once, verifies by default, and keeps only passing refinements'
