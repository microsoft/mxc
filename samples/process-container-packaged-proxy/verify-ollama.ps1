# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$WxcExec,
    [Parameter(Mandatory)][string]$PackageFamilyName,
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$')][string]$Model,
    [ValidateRange(1, 65535)][int]$ModelPort = 11434,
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

$proxyUrl = 'http://127.0.0.1:18080'
$modelAddress = "model.mxc.invalid:$ModelPort"
$hostTags = & curl.exe --silent --show-error --fail --max-time 5 --noproxy '*' `
    "http://127.0.0.1:$ModelPort/api/tags"
if ($LASTEXITCODE -ne 0) { throw 'Ollama is not reachable on the host.' }
$hostModels = (($hostTags -join "`n") | ConvertFrom-Json).models
if (-not ($hostModels | Where-Object name -CEQ $Model)) {
    throw "Ollama does not list the requested model: $Model"
}
$hostControl = & curl.exe --silent --show-error --fail --max-time 5 --noproxy '*' `
    "http://127.0.0.1:$BlockedControlPort/v1/models"
if ($LASTEXITCODE -ne 0 -or ($hostControl -join '') -notmatch 'mock-model') {
    throw 'The blocked-control mock must be reachable on the host.'
}
$proxyTags = & curl.exe --silent --show-error --fail --max-time 5 --proxy $proxyUrl `
    --noproxy 'unmatched.invalid' "http://$modelAddress/api/tags"
if ($LASTEXITCODE -ne 0 -or -not ((($proxyTags -join "`n") | ConvertFrom-Json).models | Where-Object name -CEQ $Model)) {
    throw 'The host proxy did not reach the requested Ollama model.'
}

$config = @{
    version = '1.0.0'
    containment = 'processcontainer'
    process = @{ commandLine = ''; cwd = (Join-Path $env:SystemRoot 'System32'); timeout = 300000 }
    ui = @{ disable = $false }
    network = @{
        egress = @{ default = 'deny' }
        ingress = @{ default = 'allow'; hostLoopback = 'deny' }
    }
    runtimeConfig = @{ networkProxy = $proxyUrl }
    processContainer = @{ network = @{ allowedProxyPeer = $PackageFamilyName } }
}
$configFile = [IO.Path]::GetTempFileName()
function Invoke-Contained {
    param([Parameter(Mandatory)][string]$Command)
    $config.process.commandLine = $Command
    $config | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $configFile -Encoding utf8
    $output = & $WxcExec $configFile
    [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = ($output -join "`n") }
}
function Assert-Blocked {
    param([string]$Command, [string]$Label)
    $result = Invoke-Contained -Command $Command
    if ($result.ExitCode -notin @(7, 28) -or $result.Output -notmatch 'client-started') {
        throw "$Label did not fail as an attempted connection: $($result.ExitCode)"
    }
}

try {
    $tags = Invoke-Contained -Command "cmd.exe /d /s /c `"curl.exe --silent --fail --max-time 10 --proxy $proxyUrl --noproxy unmatched.invalid http://$modelAddress/api/tags`""
    if ($tags.ExitCode -ne 0 -or -not (($tags.Output | ConvertFrom-Json).models | Where-Object name -CEQ $Model)) {
        throw 'The contained client could not list the requested Ollama model through the proxy.'
    }
    foreach ($stream in @($false, $true)) {
        $body = @{
            model = $Model
            prompt = 'Hi'
            stream = $stream
            options = @{ num_predict = 16; num_ctx = 512 }
        } | ConvertTo-Json -Depth 5 -Compress
        $escapedBody = $body.Replace('"', '^"')
        $command = "cmd.exe /d /s /c `"echo $escapedBody | curl.exe --silent --show-error --fail --no-buffer --max-time 240 --proxy $proxyUrl --noproxy unmatched.invalid -H Content-Type:application/json --data-binary @- http://$modelAddress/api/generate`""
        $result = Invoke-Contained -Command $command
        if ($result.ExitCode -ne 0) {
            throw "Contained Ollama generation failed: $($result.ExitCode)"
        }
        $events = @($result.Output -split "`r?`n" | Where-Object { $_ } | ForEach-Object { $_ | ConvertFrom-Json })
        if (-not $events.Count -or -not $events[-1].done -or
            -not ($events | Where-Object { $_.response })) {
            throw "Ollama did not return a completed response for stream=$stream."
        }
        Write-Host "Ollama generation completed through the proxy (stream=$stream)."
    }

    $wrongDestination = Invoke-Contained -Command "cmd.exe /d /s /c `"curl.exe --silent --output NUL --write-out %{http_code} --max-time 10 --proxy $proxyUrl --noproxy unmatched.invalid http://model.mxc.invalid:$BlockedControlPort/v1/models`""
    if ($wrongDestination.ExitCode -ne 0 -or $wrongDestination.Output.Trim() -ne '403') {
        throw 'The proxy did not reject the alternate model port.'
    }
    Assert-Blocked -Label 'Direct Ollama access' -Command "cmd.exe /d /s /c `"echo client-started && curl.exe --silent --fail --max-time 5 --noproxy * http://127.0.0.1:$ModelPort/api/tags`""
    Assert-Blocked -Label 'Direct control endpoint access' -Command "cmd.exe /d /s /c `"echo client-started && curl.exe --silent --fail --max-time 5 --noproxy * http://127.0.0.1:$BlockedControlPort/v1/models`""
    if ($OtherPackageFamilyName) {
        $config.processContainer.network.allowedProxyPeer = $OtherPackageFamilyName
        Assert-Blocked -Label 'Alternate proxy peer access' -Command "cmd.exe /d /s /c `"echo client-started && curl.exe --silent --fail --max-time 10 --proxy $proxyUrl --noproxy unmatched.invalid http://$modelAddress/api/tags`""
    }
    $proxyAfter = & curl.exe --silent --show-error --fail --max-time 5 --proxy $proxyUrl `
        --noproxy 'unmatched.invalid' "http://$modelAddress/api/tags"
    if ($LASTEXITCODE -ne 0 -or -not ((($proxyAfter -join "`n") | ConvertFrom-Json).models | Where-Object name -CEQ $Model)) {
        throw 'The host proxy control failed after the denied connection checks.'
    }
    Write-Host 'Ollama direct access, the other port, and the alternate proxy destination were blocked.'
}
finally {
    Remove-Item -LiteralPath $configFile -Force
}
