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
$bundle = Join-Path (Split-Path -Parent $WxcExec) 'windows-sdk-bundle'
if (Test-Path -LiteralPath $bundle -PathType Container) {
    $node = Join-Path $bundle 'node\node.exe'
    $pty = Join-Path $bundle 'sdk-integration\node_modules\node-pty'
} else {
    $node = (Get-Command node.exe -ErrorAction Stop).Source
    $pty = Join-Path $PSScriptRoot '..\..\sdk\node\node_modules\node-pty'
}
$terminalFixture = Join-Path $PSScriptRoot 'lib\confirm_config_generation.cjs'

function Read-GenerationReport([string[]]$Json) {
    $summary = $Json -join "`n" | ConvertFrom-Json
    $fields = ($summary.PSObject.Properties.Name | Sort-Object) -join ','
    $report = Get-Content -LiteralPath $summary.reportPath -Raw | ConvertFrom-Json
    if (-not [IO.Path]::IsPathFullyQualified($summary.reportPath) -or
        [IO.Path]::GetFileName($summary.reportPath) -cne 'report.json' -or
        $report.PSObject.Properties['candidate'] -or -not (Test-Path -LiteralPath $report.denialsPath -PathType Leaf)) {
        throw "Expected a separate report referencing the original capture: $Json"
    }
    $policy = Join-Path (Split-Path -Parent $summary.reportPath) 'policy.json'
    if ($report.verification.status -ceq 'passed') {
        if ($fields -cne 'policyPath,reportPath,status' -or $summary.status -cne 'passed' -or
            $summary.policyPath -cne $policy -or $report.candidatePath -cne $policy) {
            throw "Expected a summary pointing to the verified policy: $Json"
        }
    } else {
        $expected = if ($report.verification.reason -ceq 'proposalOnly') { 'notRun' } else { 'failed' }
        if ($fields -cne 'message,policyPath,reportPath,status' -or $summary.status -cne $expected -or
            -not $summary.message -or $null -ne $summary.policyPath -or (Test-Path -LiteralPath $policy) -or
            [IO.Path]::GetFileName($report.candidatePath) -cne 'proposal.json') {
            throw "An unverified proposal must not be published as a policy: $Json"
        }
    }
    $candidate = Get-Content -LiteralPath $report.candidatePath -Raw | ConvertFrom-Json
    $report | Add-Member -NotePropertyName candidate -NotePropertyValue $candidate -PassThru
}

try {
    $env:TEMP = $env:TMP = (New-Item -ItemType Directory -Path (Join-Path $WorkDirectory 'temp')).FullName
    foreach ($source in 'supplied', 'generatedUiCompatible') {
        $root = (New-Item -ItemType Directory -Path (Join-Path $WorkDirectory $source)).FullName
        $env:LOCALAPPDATA = (New-Item -ItemType Directory -Path (Join-Path $root 'localappdata')).FullName
        $seed = Join-Path $root 'prices.txt'
        Set-Content -LiteralPath $seed -Value '45' -NoNewline
        $script = Join-Path $root 'test workload.ps1'
        @'
param([int]$ExitCode)
$ErrorActionPreference = 'Stop'
[Console]::WriteLine([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'prices.txt')))
[IO.File]::AppendAllText((Join-Path $PSScriptRoot 'runs.txt'), 'x')
exit $ExitCode
'@ | Set-Content -LiteralPath $script
        $code = if ($source -eq 'supplied') { 0 } else { 7 }
        $workload = @('powershell.exe', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $script, "$code")
        if ($source -eq 'supplied') {
            $baseline = Join-Path $root 'baseline.json'
            $original = @{
                version = '1.0.0'; containment = 'processcontainer'
                process = @{ commandLine = 'not-the-test.exe'; timeout = 30000 }
                ui = @{ disable = $false }
            } | ConvertTo-Json -Compress
            [IO.File]::WriteAllText($baseline, $original)
            $options = @('--config', $baseline)
        } else {
            $options = @()
        }
        $liveArgs = @('--generate-config') + $options + @('--max-retries', '0', '--max-minimize-runs', '0', '--') + $workload
        $savedOptions = if ($source -eq 'supplied') { $options } else { @('--') + $workload }
        $summaryFile = Join-Path $root 'summary.json'
        $errFile = Join-Path $root 'capture.stderr'
        $driverArgs = @($terminalFixture, $pty, [Environment]::ProcessPath, $WxcExec, $summaryFile)
        if ($source -eq 'supplied') {
            & $node @driverArgs 'n' @liveArgs 2> $errFile
            if ($LASTEXITCODE -eq 0 -or (Get-Content $errFile -Raw) -notmatch 'permissive run declined' -or
                (Test-Path (Join-Path $root 'runs.txt')) -or (Test-Path (Join-Path $env:LOCALAPPDATA 'Microsoft\MXC\PLM'))) {
                throw "Declining must not start capture or run the test: $(Get-Content $errFile -Raw)"
            }
        }
        & $node @driverArgs 'y' @liveArgs 2> $errFile
        $errText = Get-Content -LiteralPath $errFile -Raw
        if ($LASTEXITCODE -ne $code -or $errText -notmatch 'WARNING: running the workload once in permissive audit mode') {
            throw "Unexpected live generation result for ${source}: exit=$LASTEXITCODE; $errText"
        }
        $proposal = Read-GenerationReport (Get-Content -LiteralPath $summaryFile -Raw)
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
        if ($denials.Count -ne 1 -or $proposal.denialsPath -cne $denials[0].FullName) {
            throw "Expected the report to reference the single live capture for $source."
        }
        $offline = Read-GenerationReport (& $WxcExec --generate-config $denials[0].FullName --proposal-only @savedOptions)
        $expectedRuns = if ($source -eq 'supplied') { 'xx' } else { 'x' }
        if ($LASTEXITCODE -ne 0 -or $offline.verification.status -cne 'notRun' -or
            (ConvertTo-Json $offline.candidate -Depth 20) -cne (ConvertTo-Json $proposal.candidate -Depth 20) -or
            [IO.File]::ReadAllText((Join-Path $root 'runs.txt')) -cne $expectedRuns) {
            throw "Unexpected run count or different saved-evidence candidate for $source."
        }
        if ($source -eq 'supplied' -and ($proposal.verification.status -cne 'passed' -or
            $proposal.candidate.process.commandLine -cne 'not-the-test.exe' -or
            $proposal.verification.attempts.Count -ne 1 -or
            $proposal.verification.minimization.status -cne 'disabled' -or
            $proposal.verification.minimization.attempts.Count -ne 0 -or
            (Get-Content (Join-Path $proposal.verification.attempts[0].outputDirectory 'stdout.log') -Raw).Trim() -cne '45')) {
            throw 'The test must run under enforcement without replacing the production command.'
        }
        if ($source -eq 'generatedUiCompatible') {
            if ($proposal.verification.reason -cne 'auditFailed' -or $proposal.verification.attempts.Count -ne 0) {
                throw 'A nonzero permissive test exit must stop before enforcement.'
            }
            $saved = Read-GenerationReport (& $WxcExec --generate-config $denials[0].FullName @savedOptions)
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
    # These incidental reads should be removed together, without losing the repaired seed read.
    $optional = (New-Item -ItemType Directory -Path (Join-Path $root 'optional')).FullName
    $rows = foreach ($n in 1..2) {
        $path = Join-Path $optional "$n.txt"
        [IO.File]::WriteAllText($path, "$n")
        @{ resource = $path; resourceType = 'file'; accessType = 'read'; pid = 123; filetime = '1' }
    }
    $rows += @{ resource = $seed; resourceType = 'file'; accessType = 'unknown'; pid = 123; filetime = '1' }
    @{
        denials = $rows
        summary = @{ totalDenials = $rows.Count; exitCode = 0; deniedResourcesTruncated = $false }
    } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $denials
    $check = Join-Path $root 'Check.ps1'
    Set-Content -LiteralPath $check -Value "Write-Output 'report already exists'; exit 23"
    foreach ($withCheck in $false, $true) {
        $options = if ($withCheck) { @('--check', $check) } else { @() }
        $summary = & $WxcExec --generate-config $denials --config $base --max-minimize-runs 1 @options
        $result = Read-GenerationReport $summary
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
        $m = $result.verification.minimization
        if ($withCheck) {
            if ($null -ne $m) { throw 'A failed policy must not start minimization.' }
        } elseif ($m.status -cne 'limitReached' -or $m.attempts.Count -ne 1 -or
            -not $m.attempts[0].accepted -or $m.removedGrants -ne 2 -or
            $result.candidate.filesystem.readonlyPaths.Count -ne 2 -or
            $result.candidate.filesystem.readonlyPaths[0] -cne $script) {
            throw 'The one-run removal budget must keep the passing reduction and all baseline grants.'
        } else {
            $policy = ($summary -join "`n" | ConvertFrom-Json).policyPath
            $output = & $WxcExec --config $policy
            if ($LASTEXITCODE -ne 0 -or ($output -join "`n").Trim() -cne '45') {
                throw 'The returned policy path must work directly with --config.'
            }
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
    $checked = Read-GenerationReport (& $WxcExec --generate-config $denials --config $base --check $check)
    if ($LASTEXITCODE -ne 0 -or $checked.verification.reason -cne 'trialAccepted' -or
        $checked.verification.attempts.Count -ne 2 -or $checked.verification.attempts[0].checkExitCode -ne 24 -or
        $checked.verification.attempts[1].checkExitCode -ne 0) {
        throw 'A named functional failure did not drive a successful enforced retry.'
    }
    $m = $checked.verification.minimization
    if ($checked.verification.status -cne 'passed' -or $m.status -cne 'complete' -or
        $m.maxRuns -ne 6 -or $m.attempts.Count -ne 2 -or $m.removedGrants -ne 2 -or
        -not $m.attempts[0].accepted -or $m.attempts[0].omitted.Count -ne 2 -or
        $m.attempts[0].checkExitCode -ne 0 -or $m.attempts[1].accepted -ne $false -or
        $m.attempts[1].omitted[0].resource -cne $seed -or
        $m.attempts[1].workloadExitCode -ne 0 -or $m.attempts[1].checkExitCode -ne 24 -or
        $checked.candidate.filesystem.readonlyPaths.Count -ne 2 -or
        $checked.candidate.filesystem.readonlyPaths[0] -cne $script -or
        $checked.candidate.filesystem.readonlyPaths[1] -cne $seed -or
        @($checked.observations | Where-Object decision -eq 'proposedReadOnly').Count -ne 2) {
        throw 'A failed host check must reject only that removal and preserve the original observations.'
    }

    # A fixture error is not a request for access to a similarly named resource.
    Set-Content -LiteralPath $script -Value '[Console]::Error.WriteLine("report already exists"); exit 17'
    $failed = Read-GenerationReport (& $WxcExec --generate-config $denials --config $base --check $check)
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
        @{ options = @('--max-retries', '5', '--max-minimize-runs', '0'); budget = 5; runs = 5; exit = 0 }
    )) {
        $options = $case.options
        $result = Read-GenerationReport (& $WxcExec --generate-config $denials --config $base @options)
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
    $repeated = Read-GenerationReport (& $WxcExec --generate-config $denials --config $base)
    if ($LASTEXITCODE -ne 13 -or $repeated.verification.reason -cne 'repeatedFailure' -or
        $repeated.verification.attempts.Count -ne 2 -or $repeated.candidate.filesystem.readonlyPaths.Count -ne 1) {
        throw 'A repeated failure accumulated another permission.'
    }

    $hostProbe = (& $WxcExec --probe) -join "`n" | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or $hostProbe.probes.baseContainerSupportsEnumeratePaths -isnot [bool]) {
        throw 'Could not determine native enumeration support.'
    }
    if ($hostProbe.probes.baseContainerSupportsEnumeratePaths) {
        # Discovery needs the listing and one file, not the other file's contents.
        $listed = (New-Item -ItemType Directory -Path (Join-Path $root 'listed')).FullName
        $inputFile = Join-Path $listed 'input.txt'
        [IO.File]::WriteAllText($inputFile, '45')
        [IO.File]::WriteAllText((Join-Path $listed 'other.txt'), 'not needed')
        $rows = foreach ($path in $listed, "$listed\", $optional) {
            @{ resource = $path; resourceType = 'file'; accessType = 'read'; pid = 123; filetime = '1' }
        }
        $rows += @{ resource = $inputFile; resourceType = 'file'; accessType = 'unknown'; pid = 123; filetime = '1' }
        @{
            denials = $rows
            summary = @{ totalDenials = $rows.Count; exitCode = 0; deniedResourcesTruncated = $false }
        } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $denials
        @'
$dir = Join-Path $PSScriptRoot 'listed'
try {
    if ([IO.Directory]::GetFiles($dir).Count -ne 2) { exit 31 }
} catch { exit 31 }
try {
    $inputFile = Join-Path $dir 'input.txt'
    if ([IO.File]::ReadAllText($inputFile) -cne '45') { exit 32 }
} catch { [Console]::Error.WriteLine("Required read: $inputFile"); exit 32 }
try {
    [void][IO.File]::ReadAllText((Join-Path $dir 'other.txt'))
    exit 33
} catch [UnauthorizedAccessException] { exit 0 }
'@ | Set-Content -LiteralPath $script
        $result = Read-GenerationReport (& $WxcExec --generate-config $denials --config $base)
        $m = $result.verification.minimization
        $listings = $result.candidate.processContainer.filesystem.enumeratePaths
        if ($LASTEXITCODE -ne 0 -or $result.verification.status -cne 'passed' -or
            $result.verification.attempts.Count -ne 2 -or
            $result.verification.attempts[1].trial.resource -cne $inputFile -or
            $listings.Count -ne 1 -or $listings[0] -cne $listed -or
            $result.candidate.filesystem.readonlyPaths.Count -ne 2 -or
            $result.candidate.filesystem.readonlyPaths -notcontains $inputFile -or
            $result.candidate.filesystem.readwritePaths -or $m.removedGrants -ne 1 -or
            $m.attempts.workloadExitCode -notcontains 31 -or $m.attempts.workloadExitCode -notcontains 32) {
            throw 'Generation must retain required listing and file reads, but remove incidental listings.'
        }
    }
} finally {
    $env:LOCALAPPDATA = $originalLocalAppData
    $env:TEMP = $originalTemp
    $env:TMP = $originalTmp
}
Write-Host 'PASSED: config generation captures once, verifies, and keeps only passing repairs and removals'
