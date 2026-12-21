# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\TestSuiteResults.ps1')
$directory = Join-Path (Get-Location) ('.mxc-preparation-results-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $directory
try {
    $name = 'dev_json_processcontainer_policy_feedback_restricts_current_request'
    $markers = @('0.9.0-alpha', '1.0.0', '1.1.0-alpha') |
        ForEach-Object { "MXC_POLICY_PREPARATION_STRICT_CREATE_OK:$_" }
    $markers += 'MXC_DRIVE_QUERY_OK:rust:prepared'
    $log = Join-Path $directory 'libtest.log'
    $passed = @("test $name ... ok", 'test result: ok. 1 passed; 0 failed; 0 ignored;')
    foreach ($case in 'complete', 'missing', 'partial', 'missing-drive-query', 'unmatched', 'zero', 'ignored') {
        $lines = switch ($case) {
            'complete' { $passed + $markers }
            'missing' { $passed }
            'partial' { $passed + $markers[0] }
            'missing-drive-query' { $passed + $markers[0..2] }
            'unmatched' { $passed + @($markers | ForEach-Object { "noise $_" }) }
            'zero' { @('test result: ok. 0 passed; 0 failed; 0 ignored;') + $markers }
            'ignored' { @("test $name ... ignored", 'test result: ok. 0 passed; 0 failed; 1 ignored;') + $markers }
        }
        Set-Content -LiteralPath $log -Value $lines
        $failure = Get-LibtestFailure -Run @{ ExitCode = 0; Log = $log } `
            -RequiredTests $name -RequiredOutputLines $markers
        if (($case -eq 'complete') -ne [string]::IsNullOrEmpty($failure)) {
            throw "Unexpected preparation result gate for ${case}: $failure"
        }
    }
    Set-Content -LiteralPath $log -Value $passed
    if (Get-LibtestFailure -Run @{ ExitCode = 0; Log = $log } -RequiredTests $name) {
        throw 'Unchanged callers must not require new output markers.'
    }
    $outputText = @('MXC_PREPARED_FILESYSTEM_BASELINE_RW_OK', 'MXC_PREPARED_FILESYSTEM_ACCEPTED:',
        'MXC_PREPARED_FILESYSTEM_STRICT_RUN_SPAWN_OK:1.1.0-alpha:seed=unchanged:permitted=written',
        'MXC_DRIVE_QUERY_OK:dotnet:capture', 'MXC_DRIVE_QUERY_OK:dotnet:pipes', 'MXC_DRIVE_QUERY_OK:dotnet:prepared')
    $xunit = Join-Path $directory 'xunit.xml'
    foreach ($case in 'complete', 'missing', 'missing-drive-query', 'skipped') {
        $result = if ($case -eq 'skipped') { 'Skip' } else { 'Pass' }
        $output = if ($case -eq 'missing') { 'noise' }
        elseif ($case -eq 'missing-drive-query') { $outputText[0..2] -join "`n" }
        else { $outputText -join "`n" }
        Set-Content -LiteralPath $xunit -Value ('<assemblies><assembly><collection>' +
            "<test type='Ns.MxcProcessTests' method='DevJson_CapturesOutputAndStreamsInput' result='$result'>" +
            "<output><![CDATA[$output]]></output></test></collection></assembly></assemblies>")
        $failure = Get-XunitSuiteFailure -ResultXml $xunit -Classes 'MxcProcessTests' -RejectSkipped `
            -RequiredMethods 'DevJson_CapturesOutputAndStreamsInput' -RequiredOutputText $outputText
        if (($case -eq 'complete') -ne [string]::IsNullOrEmpty($failure)) {
            throw "Unexpected .NET prepared-scenario gate for ${case}: $failure"
        }
    }
    $methods = @('PolicyPreparationReturnsOwnedNativeRequestsWithoutLaunching',
        'PolicyPreparationStoragePreservesLargeTextWithoutHtmlExpansion',
        'PolicyPreparationStoragePreservesDuplicateCommentMembers')
    $requiredNativeRows = @(
        'Ns.DevEntryPointTests.PolicyPreparationStoragePreservesLargeTextWithoutHtmlExpansion(nativePreparation: True)',
        'Ns.DevEntryPointTests.PolicyPreparationStoragePreservesDuplicateCommentMembers(nativePreparation: True)'
    )
    foreach ($case in 'complete', 'missing-class', 'missing-method', 'skipped-native',
        'missing-native-large', 'missing-native-duplicate', 'unrelated-skipped', 'skipped-streaming',
        'unrelated-streaming-skipped', 'missing-merged', 'skipped-merged', 'failed-merged',
        'missing-managed-merged', 'skipped-managed-merged', 'failed-managed-merged') {
        $streamingResult = if ($case -eq 'skipped-streaming') { 'Skip' } else { 'Pass' }
        $rows = @("<test type='Ns.MxcProcessTests' method='DevJson_CapturesOutputAndStreamsInput' result='$streamingResult'/>")
        foreach ($merged in @(
            @{ Method = 'NativeMergedPipes_PreservesOrderAndStdinEof'; Case = 'merged' },
            @{ Method = 'SpawnWithExtendedOptions_MergedPipesPreservesOrderAndStdinEof'; Case = 'managed-merged' }
        )) {
            if ($case -eq "missing-$($merged.Case)") { continue }
            $mergedResult = if ($case -eq "skipped-$($merged.Case)") { 'Skip' }
            elseif ($case -eq "failed-$($merged.Case)") { 'Fail' }
            else { 'Pass' }
            $rows += "<test type='Ns.MxcProcessTests' method='$($merged.Method)' result='$mergedResult'/>"
        }
        if ($case -eq 'unrelated-streaming-skipped') {
            $rows += "<test type='Ns.MxcProcessTests' method='AnotherStreamingTest' result='Skip'/>"
        }
        if ($case -ne 'missing-class') {
            if ($case -ne 'missing-method') {
                $rows += "<test type='Ns.DevEntryPointTests' method='$($methods[0])' result='Pass'/>"
            }
            for ($index = 1; $index -le 2; $index++) {
                $method = $methods[$index]
                $rowName = $requiredNativeRows[$index - 1]
                $missingNativeRow = ($index -eq 1 -and $case -eq 'missing-native-large') -or
                    ($index -eq 2 -and $case -eq 'missing-native-duplicate')
                if (-not $missingNativeRow) {
                    $result = if ($case -eq 'skipped-native') { 'Skip' } else { 'Pass' }
                    $rows += "<test type='Ns.DevEntryPointTests' method='$method' name='$rowName' result='$result'/>"
                }
                $pureStorageName = $rowName -replace 'nativePreparation: True', 'nativePreparation: False'
                $rows += "<test type='Ns.DevEntryPointTests' method='$method' name='$pureStorageName' result='Pass'/>"
            }
            if ($case -eq 'unrelated-skipped') {
                $rows += "<test type='Ns.DevEntryPointTests' method='RealNativeLifecycleAndCapturedExecRejectUnsupportedBackend' result='Skip'/>"
            }
        }
        Set-Content -LiteralPath $xunit -Value (
            '<assemblies><assembly><collection>' + ($rows -join '') + '</collection></assembly></assemblies>')
        $failure = Get-XunitSuiteFailure -ResultXml $xunit -Classes 'MxcProcessTests' -RejectSkipped `
            -RequiredMethods @('DevJson_CapturesOutputAndStreamsInput',
                'SpawnWithExtendedOptions_MergedPipesPreservesOrderAndStdinEof',
                'NativeMergedPipes_PreservesOrderAndStdinEof')
        if (-not $failure) {
            $failure = Get-XunitSuiteFailure -ResultXml $xunit -Classes 'DevEntryPointTests' `
                -RequiredMethods $methods -RequiredTestNames $requiredNativeRows
        }
        if (($case -in 'complete', 'unrelated-skipped') -ne [string]::IsNullOrEmpty($failure)) {
            throw "Unexpected .NET native preparation gate for ${case}: $failure"
        }
    }
    $node = Join-Path $directory 'node.xml'
    $driveQueryTests = @('capture', 'pipes', 'PTY', 'preparation') |
        ForEach-Object { "V1.Dev drive mappings query $_" }
    foreach ($case in 'complete', 'missing', 'skipped', 'failed') {
        $rows = foreach ($name in $driveQueryTests) {
            if ($name.EndsWith('preparation') -and $case -eq 'missing') { continue }
            $status = if ($name.EndsWith('preparation') -and $case -eq 'skipped') { '<skipped/>' }
            elseif ($name.EndsWith('preparation') -and $case -eq 'failed') { '<failure/>' }
            else { '' }
            "<testcase name='$name'>$status</testcase>"
        }
        Set-Content -LiteralPath $node -Value (
            '<testsuites><testsuite name="drive-query">' + ($rows -join '') + '</testsuite></testsuites>')
        $failure = Get-NodeSuiteFailure -JunitPath $node -RequiredTests $driveQueryTests
        if (($case -eq 'complete') -ne [string]::IsNullOrEmpty($failure)) {
            throw "Unexpected Node drive-query result gate for ${case}: $failure"
        }
    }
    Write-Host 'Policy preparation and streaming result gates passed.'
}
finally {
    Remove-Item -LiteralPath $directory -Recurse -Force
}
