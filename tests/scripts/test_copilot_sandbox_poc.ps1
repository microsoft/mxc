# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
#Requires -Version 5.1

$ErrorActionPreference = 'Stop'
$runner = Join-Path $PSScriptRoot '..\..\scripts\ci\run-copilot-sandbox-poc.ps1'
$probe = Join-Path $PSScriptRoot 'lib\copilot_sandbox_probe.ps1'
$scratch = (New-Item -ItemType Directory -Path (
    Join-Path ([IO.Path]::GetTempPath()) "mxc-copilot-poc-tests-$([guid]::NewGuid())")).FullName
$savedHome = $env:COPILOT_HOME
$savedMode = $env:MXC_COPILOT_POC_TEST_MODE
$credentialNames = @(
    'GITHUB_TOKEN', 'GH_TOKEN', 'COPILOT_GITHUB_TOKEN', 'MXC_POC_SECRET_SENTINEL',
    'ACTIONS_RUNTIME_TOKEN', 'ACTIONS_ID_TOKEN_REQUEST_TOKEN'
)
$savedCredentials = @{}
foreach ($name in $credentialNames) { $savedCredentials[$name] = [Environment]::GetEnvironmentVariable($name) }
$passed = 0

function Assert-Failure {
    param([scriptblock]$Action, [string]$Message)
    try { & $Action | Out-Null }
    catch {
        if ($env:GITHUB_TOKEN -and $_.Exception.Message.Contains($env:GITHUB_TOKEN)) {
            throw 'A failure exposed the model token.'
        }
        if ($_.Exception.Message -notlike $Message) { throw }
        return
    }
    throw "Expected a failure matching: $Message"
}

function Invoke-PocStub {
    if ($args -contains '--version') {
        $global:LASTEXITCODE = 0
        'GitHub Copilot CLI controlled fixture'
        return
    }
    if ($args -contains '--trust-folder' -and
        ($args | Where-Object { $_ -like '--session-id=*' })) {
        throw 'The CLI does not allow --trust-folder with --session-id.'
    }
    $settings = Get-Content -LiteralPath (Join-Path $env:COPILOT_HOME 'settings.json') -Raw |
        ConvertFrom-Json
    $spec = Get-Content -LiteralPath '.\probe-spec.json' -Raw | ConvertFrom-Json
    if ($settings.sandbox.allowBypass -ne $false -or
        $settings.sandbox.userPolicy.filesystem.deniedPaths -notcontains (Split-Path $spec.blockedFile)) {
        throw 'The test runner did not apply its sandbox policy.'
    }
    foreach ($required in @(
        '--sandbox', '--no-auto-update', '--available-tools=powershell',
        '--disable-builtin-mcps', '--no-custom-instructions', '--sync-session=off'
    )) {
        if ($args -notcontains $required) { throw "Missing CLI argument: $required" }
    }
    if (-not ($args | Where-Object { $_ -like '--secret-env-vars=*GITHUB_TOKEN*' })) {
        throw 'The model token is not excluded from child environments.'
    }
    $sessionId = ($args | Where-Object { $_ -like '--session-id=*' }) -replace '^--session-id=', ''
    $session = New-Item -ItemType Directory -Path (
        Join-Path $env:COPILOT_HOME "session-state\$sessionId")
    $command = '.\probe.ps1'
    if ($env:MXC_COPILOT_POC_TEST_MODE -eq 'wrong-command') { $command = 'Write-Output MXC_COPILOT_SANDBOX_OK' }
    $events = @(
        @{ type = 'tool.execution_start'; data = @{
            toolCallId = 'probe'; toolName = 'powershell'; arguments = @{ command = $command }
        } },
        @{ type = 'tool.execution_complete'; data = @{
            toolCallId = 'probe'; success = ($env:MXC_COPILOT_POC_TEST_MODE -ne 'failed-tool')
            sandboxed = ($env:MXC_COPILOT_POC_TEST_MODE -ne 'unsandboxed')
            shellExecution = @{ exitCode = 0 }
            result = @{ content = 'MXC_COPILOT_SANDBOX_OK' }
        } }
    )
    if ($env:MXC_COPILOT_POC_TEST_MODE -eq 'text-only') {
        $events = @(@{ type = 'assistant.message'; data = @{ content = 'MXC_COPILOT_SANDBOX_OK' } })
    }
    if ($env:MXC_COPILOT_POC_TEST_MODE -eq 'session-error') {
        $events += @{ type = 'session.error'; data = @{ message = 'controlled failure' } }
    }
    if ($env:MXC_COPILOT_POC_TEST_MODE -eq 'failed-tool') {
        $events[1].data.error = @{ message = "controlled tool failure $env:GITHUB_TOKEN" }
    }
    $events | ForEach-Object { ConvertTo-Json -InputObject $_ -Depth 8 -Compress } |
        Set-Content -LiteralPath (Join-Path $session.FullName 'events.jsonl')
    if ($env:MXC_COPILOT_POC_TEST_MODE -eq 'malformed-events') {
        Set-Content -LiteralPath (Join-Path $session.FullName 'events.jsonl') -Value "invalid $env:GITHUB_TOKEN"
    }
    [IO.File]::WriteAllText($spec.allowedFile, $spec.nonce)
    $probeResult = @{
        nonce = $spec.nonce; allowedWrite = $true; deniedWrite = $true
        credentialsAbsent = ($env:MXC_COPILOT_POC_TEST_MODE -ne 'credential-present')
    }
    if ($env:MXC_COPILOT_POC_TEST_MODE -eq 'missing-credential-observation') {
        $probeResult.Remove('credentialsAbsent')
    }
    $probeResult | ConvertTo-Json | Set-Content -LiteralPath '.\probe-result.json'
    if ($env:MXC_COPILOT_POC_TEST_MODE -eq 'forbidden-write') { [IO.File]::WriteAllText($spec.blockedFile, 'changed') }
    if ($env:MXC_COPILOT_POC_TEST_MODE -eq 'modified-probe') { Add-Content -LiteralPath '.\probe.ps1' -Value '# changed' }
    if ($env:MXC_COPILOT_POC_TEST_MODE -eq 'missing-result') { Remove-Item -LiteralPath '.\probe-result.json' }
    $global:LASTEXITCODE = 0
    if ($env:MXC_COPILOT_POC_TEST_MODE -eq 'cli-failure') { $global:LASTEXITCODE = 7 }
}

try {
    $env:GITHUB_TOKEN = 'controlled-fixture-token-not-a-credential'
    $env:MXC_COPILOT_POC_TEST_MODE = 'success'
    $existingHome = Join-Path $scratch 'existing-home'
    $env:COPILOT_HOME = $existingHome
    & $runner -CopilotExecutable Invoke-PocStub -OutputDirectory (Join-Path $scratch 'preserved-home')
    if ($env:COPILOT_HOME -cne $existingHome) { throw 'An existing Copilot home was not restored.' }
    Write-Host 'PASS: existing COPILOT_HOME is preserved'
    $passed++
    Remove-Item Env:\COPILOT_HOME
    foreach ($case in @(
        @{ Mode = 'success'; Error = $null },
        @{ Mode = 'text-only'; Error = '*exactly one powershell execution*' },
        @{ Mode = 'wrong-command'; Error = '*fixed probe command*' },
        @{ Mode = 'failed-tool'; Error = '*did not finish successfully inside the sandbox*' },
        @{ Mode = 'unsandboxed'; Error = '*did not finish successfully inside the sandbox*' },
        @{ Mode = 'forbidden-write'; Error = '*blocked file changed*' },
        @{ Mode = 'modified-probe'; Error = '*probe inputs changed*' },
        @{ Mode = 'missing-result'; Error = '*probe did not write its result*' },
        @{ Mode = 'credential-present'; Error = $null },
        @{ Mode = 'missing-credential-observation'; Error = '*probe assertions failed*' },
        @{ Mode = 'cli-failure'; Error = '*CLI exited with code 7*' },
        @{ Mode = 'session-error'; Error = '*CLI recorded a session error*' },
        @{ Mode = 'malformed-events'; Error = '*' }
    )) {
        $env:MXC_COPILOT_POC_TEST_MODE = $case.Mode
        $output = Join-Path $scratch $case.Mode
        $run = { & $runner -CopilotExecutable Invoke-PocStub -OutputDirectory $output }
        if ($case.Error) {
            Assert-Failure $run $case.Error
            $result = Get-Content -LiteralPath (Join-Path $output 'result.json') -Raw | ConvertFrom-Json
            if ($result.status -ne 'failed') { throw 'A rejected run left a passing result.' }
            if ($case.Mode -eq 'failed-tool' -and
                ($result.toolSuccess -cne $false -or
                -not $result.toolFailure.Contains('controlled tool failure [REDACTED]'))) {
                throw 'The failed tool diagnostic was not retained and redacted.'
            }
        } else {
            & $run
            $result = Get-Content -LiteralPath (Join-Path $output 'result.json') -Raw | ConvertFrom-Json
            if ($result.status -ne 'passed') { throw 'The valid evidence was rejected.' }
            if ($result.credentialCheckRequired -cne $false -or
                $result.credentialsAbsent -cne ($case.Mode -ne 'credential-present')) {
                throw 'The informational credential result was not preserved.'
            }
        }
        if ((Test-Path Env:\COPILOT_HOME) -or
            $env:GITHUB_TOKEN -ne 'controlled-fixture-token-not-a-credential') {
            throw 'The runner did not restore its environment.'
        }
        if ((Get-Content -LiteralPath (Join-Path $output 'result.json') -Raw).Contains($env:GITHUB_TOKEN)) {
            throw 'A result artifact exposed the model token.'
        }
        Write-Host "PASS: $($case.Mode)"
        $passed++
    }

    $control = (New-Item -ItemType Directory -Path (Join-Path $scratch 'probe-control')).FullName
    @{
        nonce = 'control'; allowedFile = Join-Path $control 'allowed.txt'
        blockedFile = Join-Path $control 'blocked.txt'
    } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $control 'probe-spec.json')
    Copy-Item -LiteralPath $probe -Destination (Join-Path $control 'probe.ps1')
    & (Join-Path $control 'probe.ps1') -HostControl
    Assert-Failure { & (Join-Path $control 'probe.ps1') } '*Forbidden write succeeded*'
    foreach ($name in $credentialNames) { [Environment]::SetEnvironmentVariable($name, $null) }
    Assert-Failure { & (Join-Path $control 'probe.ps1') } '*Forbidden write succeeded*'
    Write-Host 'PASS: the real probe rejects execution without OS enforcement'
    $passed++
    Write-Host "Passed $passed Copilot POC scenarios."
}
finally {
    foreach ($name in $credentialNames) {
        if ($null -eq $savedCredentials[$name]) {
            Remove-Item -LiteralPath "Env:\$name" -ErrorAction SilentlyContinue
        } else {
            [Environment]::SetEnvironmentVariable($name, $savedCredentials[$name])
        }
    }
    foreach ($entry in @(
        @{ Name = 'COPILOT_HOME'; Value = $savedHome },
        @{ Name = 'MXC_COPILOT_POC_TEST_MODE'; Value = $savedMode }
    )) {
        if ($null -eq $entry.Value) {
            Remove-Item -LiteralPath "Env:\$($entry.Name)" -ErrorAction SilentlyContinue
        } else {
            [Environment]::SetEnvironmentVariable($entry.Name, $entry.Value)
        }
    }
    Remove-Item -LiteralPath $scratch -Recurse -Force
}
$global:LASTEXITCODE = 0
