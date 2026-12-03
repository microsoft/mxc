# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$BinDir,
    [Parameter(Mandatory)][string]$FixtureDirectory
)

$ErrorActionPreference = 'Stop'
$executor = Join-Path $BinDir 'wxc-exec.exe'
$packageFile = Join-Path $FixtureDirectory 'MxcModelProxy.msix'
$certificateFile = Join-Path $FixtureDirectory 'public.cer'
$mockScript = Join-Path $FixtureDirectory 'mock-model.ps1'
$startScript = Join-Path $FixtureDirectory 'start-proxy.ps1'
$verifyScript = Join-Path $FixtureDirectory 'verify-container.ps1'
foreach ($file in @($executor, $packageFile, $certificateFile, $mockScript, $startScript, $verifyScript)) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
        throw "Required proxy test file not found: $file"
    }
}
foreach ($port in @(18080, 18081, 18082)) {
    if (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) {
        throw "Proxy test port $port is already in use."
    }
}
if (@(Get-AppxPackage -Name 'Mxc.Sample.ModelProxy').Count -ne 0) {
    throw 'The sample package is already installed; refusing to replace it.'
}
$certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($certificateFile)
$trustPath = "Cert:\LocalMachine\TrustedPeople\$($certificate.Thumbprint)"
if (Test-Path -LiteralPath $trustPath) {
    throw 'The proxy test certificate is already trusted; refusing to remove an existing certificate.'
}
$otherPackage = Get-AppxPackage | Select-Object -First 1 -ExpandProperty PackageFamilyName
if (-not $otherPackage) {
    throw 'The proxy test requires a different installed package for the peer identity check.'
}

$mock = $null
$control = $null
$proxy = $null
$package = $null
$mockStart = $null
$controlStart = $null
$proxyStart = $null
$proxyPath = $null
$errorRecord = $null
$cleanupErrors = [Collections.Generic.List[string]]::new()
try {
    Import-Certificate -FilePath $certificateFile -CertStoreLocation 'Cert:\LocalMachine\TrustedPeople' | Out-Null
    Add-AppxPackage -Path $packageFile -ErrorAction Stop
    $matches = @(Get-AppxPackage -Name 'Mxc.Sample.ModelProxy' | Where-Object Publisher -EQ $certificate.Subject)
    if ($matches.Count -ne 1) {
        throw 'Expected exactly one installed proxy package for the test certificate.'
    }
    $package = $matches[0]
    $mock = Start-Process -FilePath (Get-Process -Id $PID).Path `
        -ArgumentList @('-NoProfile', '-File', ('"' + $mockScript + '"')) -PassThru -WindowStyle Hidden
    $mockStart = $mock.StartTime
    $control = Start-Process -FilePath (Get-Process -Id $PID).Path `
        -ArgumentList @('-NoProfile', '-File', ('"' + $mockScript + '"'), '-Port', '18082') `
        -PassThru -WindowStyle Hidden
    $controlStart = $control.StartTime
    $proxyId = & $startScript -PackageFamilyName $package.PackageFamilyName
    $proxy = Get-Process -Id $proxyId -ErrorAction Stop
    $proxyStart = $proxy.StartTime
    $proxyPath = $proxy.Path

    $ready = $false
    for ($attempt = 0; $attempt -lt 50; $attempt++) {
        $body = & curl.exe --silent --fail --max-time 1 --proxy 'http://127.0.0.1:18080' `
            --noproxy 'unmatched.invalid' 'http://model.mxc.invalid:18081/v1/models' 2>$null
        $proxyExit = $LASTEXITCODE
        $controlBody = & curl.exe --silent --fail --max-time 1 --noproxy '*' `
            'http://127.0.0.1:18082/v1/models' 2>$null
        if ($proxyExit -eq 0 -and ($body -join '') -match 'mock-model' -and
            $LASTEXITCODE -eq 0 -and ($controlBody -join '') -match 'mock-model') {
            $ready = $true
            break
        }
        Start-Sleep -Milliseconds 200
    }
    if (-not $ready) {
        throw 'The packaged proxy and mock model did not become ready.'
    }
    & $verifyScript -WxcExec $executor -PackageFamilyName $package.PackageFamilyName `
        -OtherPackageFamilyName $otherPackage
    Write-Host 'PASSED: packaged ProcessContainer proxy and peer identity'
}
catch {
    $errorRecord = $_
}
finally {
    foreach ($owned in @(
        @{ Process = $proxy; Start = $proxyStart; Path = $proxyPath },
        @{ Process = $mock; Start = $mockStart; Path = $null },
        @{ Process = $control; Start = $controlStart; Path = $null }
    )) {
        if (-not $owned.Process) { continue }
        try {
            $current = Get-Process -Id $owned.Process.Id -ErrorAction SilentlyContinue
            if ($current) {
                if ($current.StartTime -ne $owned.Start -or ($owned.Path -and $current.Path -ne $owned.Path)) {
                    throw "Refusing to stop replaced PID $($owned.Process.Id)."
                }
                Stop-Process -Id $current.Id -Force
                if (-not $current.WaitForExit(10000)) {
                    throw "Owned proxy test PID $($current.Id) did not stop."
                }
            }
        }
        catch { $cleanupErrors.Add($_.Exception.Message) }
    }
    try {
        $installed = @(Get-AppxPackage -Name 'Mxc.Sample.ModelProxy' | Where-Object Publisher -EQ $certificate.Subject)
        foreach ($item in $installed) {
            Remove-AppxPackage -Package $item.PackageFullName -ErrorAction Stop
        }
        if (@(Get-AppxPackage -Name 'Mxc.Sample.ModelProxy' | Where-Object Publisher -EQ $certificate.Subject).Count) {
            throw 'The test package remains installed.'
        }
    }
    catch { $cleanupErrors.Add($_.Exception.Message) }
    try {
        if (Test-Path -LiteralPath $trustPath) {
            Remove-Item -LiteralPath $trustPath -Force -ErrorAction Stop
        }
        if (Test-Path -LiteralPath $trustPath) {
            throw 'The test certificate remains trusted.'
        }
    }
    catch { $cleanupErrors.Add($_.Exception.Message) }
}
if ($errorRecord -or $cleanupErrors.Count) {
    throw "Packaged proxy test failed. Test: $errorRecord; cleanup: $($cleanupErrors -join '; ')"
}
