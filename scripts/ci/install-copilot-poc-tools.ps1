# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
#Requires -Version 5.1

[CmdletBinding()]
param([Parameter(Mandatory)][string]$ToolDirectory)

$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitProcess -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64') {
    throw 'The Copilot POC requires a native Windows x64 process.'
}
if (Test-Path -LiteralPath $ToolDirectory) { throw 'ToolDirectory must not already exist.' }
$root = (New-Item -ItemType Directory -Path $ToolDirectory).FullName
$headers = @{ Accept = 'application/vnd.github+json'; 'User-Agent' = 'mxc-copilot-sandbox-poc' }

function Install-PublicArchive {
    param([string]$Repository, [string]$AssetPattern, [string]$Name)
    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repository/releases/latest" `
        -Headers $headers -TimeoutSec 60
    $assets = @($release.assets | Where-Object name -Like $AssetPattern)
    if ($assets.Count -ne 1 -or $release.prerelease -or $release.draft -or
        $assets[0].digest -notmatch '^sha256:([a-fA-F0-9]{64})$') {
        throw "Expected one stable $Name archive with a published SHA-256 digest."
    }
    $asset = $assets[0]
    $digest = $asset.digest.Substring(7)
    $archive = Join-Path $root "$Name.zip"
    Invoke-WebRequest -UseBasicParsing -Uri $asset.browser_download_url -OutFile $archive -TimeoutSec 300
    if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ine $digest) {
        throw "$Name archive checksum mismatch."
    }
    $destination = Join-Path $root $Name
    Expand-Archive -LiteralPath $archive -DestinationPath $destination
    Remove-Item -LiteralPath $archive
    Write-Host "Installed $Repository $($release.tag_name); SHA-256 $digest"
    [pscustomobject]@{
        directory = $destination; repository = $Repository; tag = $release.tag_name; sha256 = $digest
    }
}

$cli = Install-PublicArchive -Repository 'github/copilot-cli' -AssetPattern 'copilot-win32-x64.zip' -Name 'copilot'
$executable = Join-Path $cli.directory 'copilot.exe'
if (-not (Test-Path -LiteralPath $executable -PathType Leaf)) { throw 'The CLI archive did not contain copilot.exe.' }
$powershell = Get-Command pwsh.exe -ErrorAction SilentlyContinue
if (-not $powershell -or $powershell.Source -match '\\WindowsApps\\') {
    $shell = Install-PublicArchive -Repository 'PowerShell/PowerShell' -AssetPattern 'PowerShell-*-win-x64.zip' -Name 'powershell'
    $powershellPath = Join-Path $shell.directory 'pwsh.exe'
} else {
    $powershellPath = $powershell.Source
}
$major = & $powershellPath -NoProfile -Command '$PSVersionTable.PSVersion.Major'
if ($LASTEXITCODE -ne 0 -or [int]$major -lt 7) { throw 'PowerShell 7 or later is required.' }
$encoding = New-Object Text.UTF8Encoding($false)
[IO.File]::AppendAllText($env:GITHUB_PATH, "$(Split-Path $powershellPath)`n", $encoding)
[IO.File]::AppendAllText($env:GITHUB_OUTPUT, "executable=$executable`n", $encoding)
$cli | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $root 'release.json') -Encoding UTF8
