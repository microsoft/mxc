# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

#Requires -Version 7.0
param([Parameter(Mandatory)][string]$OutputDirectory)

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$sample = Join-Path $repoRoot 'samples\process-container-packaged-proxy'
$kits = Get-ItemProperty 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows Kits\Installed Roots'
$binRoot = Join-Path $kits.KitsRoot10 'bin'
$tools = Get-ChildItem -LiteralPath $binRoot -Directory |
    Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } |
    Sort-Object { [version]$_.Name } -Descending |
    Where-Object {
        (Test-Path -LiteralPath (Join-Path $_.FullName 'x64\makeappx.exe') -PathType Leaf) -and
        (Test-Path -LiteralPath (Join-Path $_.FullName 'x64\signtool.exe') -PathType Leaf)
    } | Select-Object -First 1
if (-not $tools) {
    throw 'The Windows SDK MakeAppx and SignTool tools are required for the proxy fixture.'
}
if (Test-Path -LiteralPath $OutputDirectory) {
    throw "Proxy fixture output already exists: $OutputDirectory"
}

$buildRoot = Join-Path ([IO.Path]::GetTempPath()) ('mxc-proxy-fixture-' + [guid]::NewGuid().ToString('N'))
$certificate = New-SelfSignedCertificate -Type Custom -KeyUsage DigitalSignature `
    -CertStoreLocation 'Cert:\CurrentUser\My' `
    -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3', '2.5.29.19={text}') `
    -Subject ('CN=MxcProxyFixture-' + [guid]::NewGuid().ToString('N'))
try {
    & (Join-Path $sample 'build-package.ps1') -CertificateThumbprint $certificate.Thumbprint `
        -MakeAppx (Join-Path $tools.FullName 'x64\makeappx.exe') `
        -SignTool (Join-Path $tools.FullName 'x64\signtool.exe') `
        -OutputDirectory $buildRoot -SelfContained
    New-Item -ItemType Directory -Path $OutputDirectory | Out-Null
    Copy-Item -LiteralPath (Join-Path $buildRoot 'MxcModelProxy.msix') -Destination $OutputDirectory
    Export-Certificate -Cert $certificate -FilePath (Join-Path $OutputDirectory 'public.cer') | Out-Null
    foreach ($name in @('mock-model.ps1', 'start-proxy.ps1', 'verify-container.ps1')) {
        Copy-Item -LiteralPath (Join-Path $sample $name) -Destination $OutputDirectory
    }
}
finally {
    try {
        Remove-Item -LiteralPath "Cert:\CurrentUser\My\$($certificate.Thumbprint)" -DeleteKey -Force
    }
    finally {
        if (Test-Path -LiteralPath $buildRoot) {
            Remove-Item -LiteralPath $buildRoot -Recurse -Force
        }
    }
}
