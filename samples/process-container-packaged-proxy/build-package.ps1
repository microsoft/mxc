# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$CertificateThumbprint,
    [Parameter(Mandatory)][string]$MakeAppx,
    [Parameter(Mandatory)][string]$SignTool,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [ValidateRange(1, 65535)][int]$ModelPort = 18081,
    [switch]$SelfContained
)

$ErrorActionPreference = 'Stop'
if ($ModelPort -eq 18080) {
    throw 'The model port must differ from the proxy port 18080.'
}
$certificate = Get-Item -LiteralPath "Cert:\CurrentUser\My\$CertificateThumbprint"
if (-not $certificate.HasPrivateKey) {
    throw 'The signing certificate must have a private key in CurrentUser\My.'
}
foreach ($tool in @($MakeAppx, $SignTool)) {
    if (-not (Test-Path -LiteralPath $tool -PathType Leaf)) {
        throw "Windows SDK tool not found: $tool"
    }
}
if (Test-Path -LiteralPath $OutputDirectory) {
    throw "Output directory already exists: $OutputDirectory"
}

$output = (New-Item -ItemType Directory -Path $OutputDirectory).FullName
$payload = Join-Path $output 'payload'
$selfContainedValue = if ($SelfContained) { 'true' } else { 'false' }
& dotnet publish (Join-Path $PSScriptRoot 'Proxy\Proxy.csproj') --configuration Release `
    --runtime win-x64 --self-contained $selfContainedValue --output $payload
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed: $LASTEXITCODE" }

$assets = New-Item -ItemType Directory -Path (Join-Path $payload 'Assets')
Add-Type -AssemblyName System.Drawing
foreach ($asset in @(
    @{ Name = 'StoreLogo.png'; Size = 50 },
    @{ Name = 'Square44x44Logo.png'; Size = 44 },
    @{ Name = 'Square150x150Logo.png'; Size = 150 }
)) {
    $image = [System.Drawing.Bitmap]::new($asset.Size, $asset.Size)
    $graphics = [System.Drawing.Graphics]::FromImage($image)
    try {
        $graphics.Clear([System.Drawing.Color]::FromArgb(0, 100, 160))
        $image.Save((Join-Path $assets.FullName $asset.Name), [System.Drawing.Imaging.ImageFormat]::Png)
    }
    finally {
        $graphics.Dispose()
        $image.Dispose()
    }
}

$manifest = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'AppxManifest.xml') -Raw
$manifest = $manifest.Replace('__PUBLISHER__', [System.Security.SecurityElement]::Escape($certificate.Subject))
$manifest = $manifest.Replace('__MODEL_PORT__', [string]$ModelPort)
[System.IO.File]::WriteAllText((Join-Path $payload 'AppxManifest.xml'), $manifest, [System.Text.UTF8Encoding]::new($false))

$package = Join-Path $output 'MxcModelProxy.msix'
& $MakeAppx pack /d $payload /p $package
if ($LASTEXITCODE -ne 0) { throw "MakeAppx failed: $LASTEXITCODE" }
& $SignTool sign /fd SHA256 /s My /sha1 $certificate.Thumbprint $package
if ($LASTEXITCODE -ne 0) { throw "SignTool failed: $LASTEXITCODE" }
Write-Host "Signed package: $package"
