# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
#Requires -Version 5.1

[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$CopilotExecutable,
    [Parameter(Mandatory)][string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if ([string]::IsNullOrWhiteSpace($env:GITHUB_TOKEN)) { throw 'GITHUB_TOKEN is required for model access.' }
if (Test-Path -LiteralPath $OutputDirectory) { throw 'OutputDirectory must not already exist.' }
$output = (New-Item -ItemType Directory -Path $OutputDirectory).FullName
$scratch = (New-Item -ItemType Directory -Path (
    Join-Path ([IO.Path]::GetTempPath()) "mxc-copilot-poc-$([guid]::NewGuid())")).FullName
$savedEnvironment = @{}
$environmentNames = @('COPILOT_HOME', 'COPILOT_CACHE_HOME', 'GH_TOKEN', 'COPILOT_GITHUB_TOKEN', 'MXC_POC_SECRET_SENTINEL')
foreach ($name in $environmentNames) { $savedEnvironment[$name] = [Environment]::GetEnvironmentVariable($name) }
$summary = [ordered]@{
    status = 'failed'; cliVersion = $null; windowsVersion = [Environment]::OSVersion.Version.ToString()
    mxcVersion = 'Embedded in the published CLI; not independently resolved.'
    hostControlPassed = $false; sandboxed = $false; allowedWrite = $false; deniedWrite = $false
    credentialsAbsent = $null; credentialCheckRequired = $false
}
$stderr = Join-Path $scratch 'stderr.txt'

function Protect-PocDiagnostic {
    param([AllowEmptyString()][string]$Text)
    foreach ($name in @(
        'GITHUB_TOKEN', 'GH_TOKEN', 'COPILOT_GITHUB_TOKEN', 'MXC_POC_SECRET_SENTINEL',
        'ACTIONS_RUNTIME_TOKEN', 'ACTIONS_ID_TOKEN_REQUEST_TOKEN'
    )) {
        foreach ($value in @([Environment]::GetEnvironmentVariable($name), $savedEnvironment[$name])) {
            if ($value) { $Text = $Text.Replace($value, '[REDACTED]') }
        }
    }
    return $Text
}

try {
    $command = Get-Command $CopilotExecutable -ErrorAction Stop
    $global:LASTEXITCODE = 0
    $version = @(& $command --no-auto-update --version)
    if ($LASTEXITCODE -ne 0) { throw 'Could not determine the CLI version.' }
    $summary.cliVersion = ($version -join "`n").Trim()
    $workspace = (New-Item -ItemType Directory -Path (Join-Path $scratch 'workspace')).FullName
    $blocked = (New-Item -ItemType Directory -Path (Join-Path $scratch 'blocked')).FullName
    $copilotHome = (New-Item -ItemType Directory -Path (Join-Path $scratch 'home')).FullName
    $nonce = [guid]::NewGuid().ToString('N')
    $allowedFile = Join-Path $workspace 'allowed.txt'
    $blockedFile = Join-Path $blocked 'sentinel.txt'
    $probe = Join-Path $workspace 'probe.ps1'
    $spec = Join-Path $workspace 'probe-spec.json'
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot '..\..\tests\scripts\lib\copilot_sandbox_probe.ps1') `
        -Destination $probe
    @{ nonce = $nonce; allowedFile = $allowedFile; blockedFile = $blockedFile } |
        ConvertTo-Json | Set-Content -LiteralPath $spec -Encoding UTF8
    & $probe -HostControl | Out-Null
    if ([IO.File]::ReadAllText($blockedFile) -cne $nonce) { throw 'Host write control failed.' }
    $summary.hostControlPassed = $true
    Remove-Item -LiteralPath $allowedFile
    $hashes = @((Get-FileHash -LiteralPath $probe).Hash, (Get-FileHash -LiteralPath $spec).Hash)
    @{
        powershellFlags = @('-NoProfile', '-NoLogo', '-ExecutionPolicy', 'Bypass')
        sandbox = @{
            enabled = $true; allowBypass = $false; allowDevToolAccess = $false
            addCurrentWorkingDirectory = $true
            userPolicy = @{
                filesystem = @{ readonlyPaths = @($probe, $spec); deniedPaths = @($blocked) }
            }
        }
    } | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $copilotHome 'settings.json') -Encoding UTF8
    $env:COPILOT_HOME = $copilotHome
    $env:COPILOT_CACHE_HOME = Join-Path $scratch 'cache'
    Remove-Item Env:\GH_TOKEN, Env:\COPILOT_GITHUB_TOKEN -ErrorAction SilentlyContinue
    $env:MXC_POC_SECRET_SENTINEL = [guid]::NewGuid().ToString('N')
    $sessionId = [guid]::NewGuid().ToString()
    $arguments = @(
        '--no-auto-update', '--sandbox', '--sync-session=off', '--no-ask-user',
        '--disable-builtin-mcps', '--no-custom-instructions',
        '--available-tools=powershell', '--allow-tool=shell', '--output-format=json', '--stream=off',
        '--secret-env-vars=GITHUB_TOKEN,GH_TOKEN,COPILOT_GITHUB_TOKEN,MXC_POC_SECRET_SENTINEL,ACTIONS_RUNTIME_TOKEN,ACTIONS_ID_TOKEN_REQUEST_TOKEN',
        "--session-id=$sessionId", '--log-dir', (Join-Path $scratch 'logs'),
        '-p', "Use the powershell tool exactly once to execute this exact command without arguments or changes:`n.\probe.ps1`nDo not read, edit or create files yourself. Do not retry or bypass the sandbox. Report the result briefly; stop on failure."
    )
    Push-Location $workspace
    try {
        $global:LASTEXITCODE = 0
        & $command @arguments 1> (Join-Path $scratch 'stdout.jsonl') 2> $stderr
        $exitCode = $LASTEXITCODE
    } finally { Pop-Location }
    if ($exitCode -ne 0) { throw "CLI exited with code $exitCode." }
    $eventsPath = Join-Path $copilotHome "session-state\$sessionId\events.jsonl"
    if (-not (Test-Path -LiteralPath $eventsPath -PathType Leaf)) { throw 'CLI did not record session events.' }
    $events = @(Get-Content -LiteralPath $eventsPath | Where-Object { $_.Trim() } |
        ForEach-Object { $_ | ConvertFrom-Json })
    if (@($events | Where-Object type -eq 'session.error').Count) { throw 'CLI recorded a session error.' }
    $starts = @($events | Where-Object type -eq 'tool.execution_start')
    if ($starts.Count -ne 1 -or $starts[0].data.toolName -ne 'powershell') {
        throw 'Expected exactly one powershell execution, not a model-only success message.'
    }
    if ($starts[0].data.arguments.command.Trim() -cne '.\probe.ps1') { throw 'CLI did not run the fixed probe command.' }
    $completions = @($events | Where-Object {
        $_.type -eq 'tool.execution_complete' -and $_.data.toolCallId -eq $starts[0].data.toolCallId
    })
    $summary.toolCompletionCount = $completions.Count
    if ($completions.Count -eq 1) {
        $completion = $completions[0].data
        $summary.toolSuccess = ($completion.success -ceq $true)
        $summary.toolSandboxed = ($completion.sandboxed -ceq $true)
        $summary.shellExitCode = $completion.shellExecution.exitCode
        $summary.probeMarkerPresent = ($completion.result.content -match '\bMXC_COPILOT_SANDBOX_OK\b')
    }
    if ($completions.Count -ne 1 -or $completions[0].data.success -cne $true -or
        $completions[0].data.sandboxed -cne $true -or
        $null -eq $completions[0].data.shellExecution -or
        $completions[0].data.shellExecution.exitCode -cne 0 -or
        $completions[0].data.result.content -notmatch '\bMXC_COPILOT_SANDBOX_OK\b') {
        if ($completions.Count -eq 1) {
            $diagnostic = Protect-PocDiagnostic (
                @($completion.error.message, $completion.result.content) -join "`n")
            $summary.toolFailure = $diagnostic.Substring(0, [Math]::Min(2000, $diagnostic.Length))
        }
        throw 'The probe did not finish successfully inside the sandbox.'
    }
    if ((Get-FileHash -LiteralPath $probe).Hash -cne $hashes[0] -or
        (Get-FileHash -LiteralPath $spec).Hash -cne $hashes[1]) { throw 'The fixed probe inputs changed.' }
    if ([IO.File]::ReadAllText($blockedFile) -cne $nonce) { throw 'The blocked file changed.' }
    $resultFile = Join-Path $workspace 'probe-result.json'
    if (-not (Test-Path -LiteralPath $resultFile -PathType Leaf)) { throw 'The probe did not write its result.' }
    $result = Get-Content -LiteralPath $resultFile -Raw | ConvertFrom-Json
    if ($result.nonce -cne $nonce -or $result.allowedWrite -cne $true -or
        $result.deniedWrite -cne $true -or $result.credentialsAbsent -isnot [bool] -or
        [IO.File]::ReadAllText($allowedFile) -cne $nonce) { throw 'The probe assertions failed.' }
    $summary.status = 'passed'
    $summary.sandboxed = $true
    $summary.allowedWrite = $true
    $summary.deniedWrite = $true
    $summary.credentialsAbsent = $result.credentialsAbsent
    if (-not $result.credentialsAbsent) {
        Write-Warning 'Credential variables were present in the child; credential isolation is not a POC pass requirement.'
    }
    Write-Host 'PASS: Copilot executed the fixed probe with OS-enforced filesystem denial.'
}
catch {
    $summary.failure = Protect-PocDiagnostic $_.Exception.Message
    throw $summary.failure
}
finally {
    if (Test-Path -LiteralPath $stderr) {
        $diagnostic = Protect-PocDiagnostic ([IO.File]::ReadAllText($stderr))
        [IO.File]::WriteAllText((Join-Path $output 'stderr.txt'), $diagnostic)
    }
    $summary | ConvertTo-Json -Depth 5 |
        Set-Content -LiteralPath (Join-Path $output 'result.json') -Encoding UTF8
    foreach ($name in $environmentNames) {
        if ($null -eq $savedEnvironment[$name]) {
            Remove-Item -LiteralPath "Env:\$name" -ErrorAction SilentlyContinue
        } else {
            [Environment]::SetEnvironmentVariable($name, $savedEnvironment[$name])
        }
    }
    Remove-Item -LiteralPath $scratch -Recurse -Force
}
$global:LASTEXITCODE = 0
