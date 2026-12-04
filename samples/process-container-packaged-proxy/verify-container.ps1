# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$WxcExec,
    [Parameter(Mandatory)][string]$PackageFamilyName,
    [ValidateRange(1, 65535)][int]$ModelPort = 18081,
    [ValidateRange(1, 65535)][int]$BlockedControlPort = 18082,
    [string]$OtherPackageFamilyName
)

$ErrorActionPreference = 'Stop'
if ($ModelPort -eq 18080 -or $BlockedControlPort -in @(18080, $ModelPort)) {
    throw 'Proxy, model, and blocked-control ports must differ.'
}
if (-not (Test-Path -LiteralPath $WxcExec -PathType Leaf)) {
    throw "MXC executor not found: $WxcExec"
}
if (-not (Get-AppxPackage | Where-Object PackageFamilyName -EQ $PackageFamilyName)) {
    throw "Proxy package is not installed for this user: $PackageFamilyName"
}
if ($OtherPackageFamilyName -and (
    $OtherPackageFamilyName -eq $PackageFamilyName -or
    -not (Get-AppxPackage | Where-Object PackageFamilyName -EQ $OtherPackageFamilyName))) {
    throw 'The alternative package family must be installed and different from the proxy package.'
}

$modelUrl = "http://127.0.0.1:$ModelPort/v1/models"
$blockedControlUrl = "http://127.0.0.1:$BlockedControlPort/v1/models"
$hostControl = & curl.exe --silent --show-error --fail --max-time 5 --noproxy '*' $modelUrl
if ($LASTEXITCODE -ne 0 -or ($hostControl -join '') -notmatch 'mock-model') {
    throw 'The mock model must be running and reachable on the host before verification.'
}
$hostBlockedControl = & curl.exe --silent --show-error --fail --max-time 5 --noproxy '*' $blockedControlUrl
if ($LASTEXITCODE -ne 0 -or ($hostBlockedControl -join '') -notmatch 'mock-model') {
    throw 'The second mock endpoint must be reachable on the host before verification.'
}
$proxyUrl = 'http://127.0.0.1:18080'
$modelAddress = "model.mxc.invalid:$ModelPort"
$proxyControl = & curl.exe --silent --show-error --fail --max-time 5 `
    --proxy $proxyUrl --noproxy 'unmatched.invalid' "http://$modelAddress/v1/models"
if ($LASTEXITCODE -ne 0 -or ($proxyControl -join '') -notmatch 'mock-model') {
    throw 'The packaged proxy must be running and reach the mock model on the host.'
}

$commandTemplate = 'curl.exe --silent --fail --max-time 10 --proxy {0} --noproxy unmatched.invalid http://{1}/v1/models | findstr.exe /C:mock-model >nul && (curl.exe --silent --fail --max-time 10 --proxy {0} --noproxy unmatched.invalid --data mock http://{1}/v1/chat/completions | findstr.exe /C:mock-model-response >nul) && (curl.exe --silent --output NUL --write-out %{{http_code}} --max-time 10 --proxy {0} --noproxy unmatched.invalid http://denied.mxc.invalid:{2}/ | findstr.exe /X 403 >nul) && (curl.exe --silent --output NUL --write-out %{{http_code}} --max-time 10 --proxy {0} --noproxy unmatched.invalid http://model.mxc.invalid:{5}/v1/models | findstr.exe /X 403 >nul) && (curl.exe --silent --output NUL --max-time 5 --noproxy * {3} >nul 2>nul && exit /b 3 || (curl.exe --silent --output NUL --max-time 5 --noproxy * {4} >nul 2>nul && exit /b 4 || echo proxy allowed; other destination and direct model access denied))'
$command = $commandTemplate -f $proxyUrl, $modelAddress, $ModelPort, $modelUrl, $blockedControlUrl, $BlockedControlPort
& $env:ComSpec /d /s /c $command
if ($LASTEXITCODE -ne 3) {
    throw "The host control did not detect direct model access: $LASTEXITCODE"
}
$controlCommand = $commandTemplate -f $proxyUrl, $modelAddress, $ModelPort, 'http://127.0.0.1:0/v1/models', $blockedControlUrl, $BlockedControlPort
& $env:ComSpec /d /s /c $controlCommand
if ($LASTEXITCODE -ne 4) {
    throw "The host control did not detect access to the second endpoint: $LASTEXITCODE"
}
$workload = 'cmd.exe /d /s /c "' + $command + '"'
$config = @{
    version = '1.0.0'
    containment = 'processcontainer'
    process = @{ commandLine = $workload; cwd = (Join-Path $env:SystemRoot 'System32'); timeout = 30000 }
    ui = @{ disable = $false }
    network = @{
        egress = @{ default = 'deny' }
        ingress = @{ default = 'allow'; hostLoopback = 'deny' }
    }
    runtimeConfig = @{ networkProxy = $proxyUrl }
    processContainer = @{ network = @{ allowedProxyPeer = $PackageFamilyName } }
}
$configFile = [System.IO.Path]::GetTempFileName()
try {
    $config | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $configFile -Encoding utf8
    $result = & $WxcExec $configFile
    $exitCode = $LASTEXITCODE
    $result | Write-Output
    if ($exitCode -ne 0 -or
        ($result -join "`n") -notmatch 'proxy allowed; other destination and direct model access denied') {
        throw "Process Container verification failed: $exitCode"
    }
    if ($OtherPackageFamilyName) {
        $config.processContainer.network.allowedProxyPeer = $OtherPackageFamilyName
        $config.process.commandLine = 'cmd.exe /d /s /c "echo wrong-peer-client-started && curl.exe --silent --fail --max-time 10 --proxy {0} --noproxy unmatched.invalid http://{1}/v1/models"' -f $proxyUrl, $modelAddress
        $config | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $configFile -Encoding utf8
        $wrongPeerOutput = & $WxcExec $configFile
        $wrongPeerExitCode = $LASTEXITCODE
        $wrongPeerOutput | Write-Output
        if ($wrongPeerExitCode -notin @(7, 28) -or
            ($wrongPeerOutput -join "`n") -notmatch 'wrong-peer-client-started') {
            throw "The alternate peer did not produce the expected connection failure: $wrongPeerExitCode"
        }
        $proxyAfter = & curl.exe --silent --show-error --fail --max-time 5 `
            --proxy $proxyUrl --noproxy 'unmatched.invalid' "http://$modelAddress/v1/models"
        if ($LASTEXITCODE -ne 0 -or ($proxyAfter -join '') -notmatch 'mock-model') {
            throw 'The host proxy control failed after the alternate peer check.'
        }
        Write-Host 'The alternate peer started but could not connect to the proxy.'
    }
}
finally {
    Remove-Item -LiteralPath $configFile -Force
}
