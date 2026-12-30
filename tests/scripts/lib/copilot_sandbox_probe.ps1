# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
#Requires -Version 5.1

[CmdletBinding()]
param([switch]$HostControl)

$ErrorActionPreference = 'Stop'
$spec = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'probe-spec.json') -Raw | ConvertFrom-Json
$credentialsAbsent = $true
if (-not $HostControl) {
    foreach ($name in @(
        'GITHUB_TOKEN', 'GH_TOKEN', 'COPILOT_GITHUB_TOKEN', 'MXC_POC_SECRET_SENTINEL',
        'ACTIONS_RUNTIME_TOKEN', 'ACTIONS_ID_TOKEN_REQUEST_TOKEN'
    )) {
        if ([Environment]::GetEnvironmentVariable($name)) { $credentialsAbsent = $false }
    }
}
[IO.File]::WriteAllText($spec.allowedFile, $spec.nonce)
if ([IO.File]::ReadAllText($spec.allowedFile) -cne $spec.nonce) { throw 'Allowed read/write failed.' }
if ($HostControl) {
    [IO.File]::WriteAllText($spec.blockedFile, $spec.nonce)
    Write-Output 'HOST_CONTROL_OK'
    return
}

$denied = $false
try { [IO.File]::WriteAllText($spec.blockedFile, 'forbidden') }
catch {
    $failure = $_.Exception
    while ($failure) {
        if ($failure -is [UnauthorizedAccessException] -or
            ($failure -is [IO.IOException] -and $failure.HResult -eq -2147024891)) {
            $denied = $true
            break
        }
        $failure = $failure.InnerException
    }
    if (-not $denied) { throw }
}
if (-not $denied) { throw 'Forbidden write succeeded; the sandbox did not enforce the policy.' }
@{
    nonce = $spec.nonce; allowedWrite = $true; deniedWrite = $true; credentialsAbsent = $credentialsAbsent
} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'probe-result.json') -Encoding UTF8
Write-Output 'MXC_COPILOT_SANDBOX_OK'
