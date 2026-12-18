# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
#
# PR-only diagnostic. The caller must independently verify runtime signatures
# before using the restored outputs.

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $Archive,

    [Parameter(Mandatory)]
    [string] $Target,

    [string] $RepositoryRoot = (Join-Path $PSScriptRoot '..\..')
)

$ErrorActionPreference = 'Stop'
if ($Target -notmatch '^[a-zA-Z0-9_-]+$') {
    throw "Invalid Cargo target: $Target"
}
$root = (Resolve-Path -LiteralPath $RepositoryRoot).Path
$release = Join-Path $root "src\target\$Target\release"
$profileBundle = Join-Path $release 'aci-edge-sandboxes'

function Assert-PlainDirectoryIfPresent([string] $Path) {
    if (Test-Path -LiteralPath $Path) {
        $entry = Get-Item -LiteralPath $Path -Force
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Runtime bundle path contains a reparse point: $Path"
        }
    }
}

function Get-BundlePaths {
    $paths = [Collections.Generic.List[string]]::new()
    foreach ($directory in @(
        (Join-Path $root 'src'),
        (Join-Path $root 'src\target'),
        (Join-Path $root "src\target\$Target"),
        $release,
        (Join-Path $release 'build')
    )) {
        Assert-PlainDirectoryIfPresent $directory
    }
    if (Test-Path -LiteralPath $profileBundle -PathType Container) {
        $paths.Add($profileBundle)
    }
    $build = Join-Path $release 'build'
    if (Test-Path -LiteralPath $build -PathType Container) {
        foreach ($directory in Get-ChildItem -LiteralPath $build -Directory -Filter 'aci_edge_sandboxes-*') {
            Assert-PlainDirectoryIfPresent $directory.FullName
            Assert-PlainDirectoryIfPresent (Join-Path $directory.FullName 'out')
            $bundle = Join-Path $directory.FullName 'out\aci-edge-sandboxes'
            if (Test-Path -LiteralPath $bundle -PathType Container) {
                $paths.Add($bundle)
            }
        }
    }
    return $paths.ToArray()
}

function Get-BundleState([string] $Path) {
    $entries = @((Get-Item -LiteralPath $Path)) + @(Get-ChildItem -LiteralPath $Path -Recurse -Force)
    if (@($entries | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count) {
        throw "Runtime bundle contains a reparse point: $Path"
    }
    $items = @(
        foreach ($entry in $entries) {
            $relative = [IO.Path]::GetRelativePath($Path, $entry.FullName)
            $hash = if ($entry.PSIsContainer) { '' } else {
                (Get-FileHash -LiteralPath $entry.FullName -Algorithm SHA256).Hash
            }
            [pscustomobject]@{
                Relative = $relative
                IsDirectory = $entry.PSIsContainer
                Length = if ($entry.PSIsContainer) { 0 } else { $entry.Length }
                Hash = $hash
                Attributes = [int] $entry.Attributes
                MtimeTicks = $entry.LastWriteTimeUtc.Ticks
            }
        }
    )
    $records = @(
        $items | Sort-Object Relative | ForEach-Object {
            "$($_.Relative)|$($_.IsDirectory)|$($_.Length)|$($_.Hash)|$($_.Attributes)"
        }
    )
    $bytes = [Text.Encoding]::UTF8.GetBytes(($records -join "`n"))
    [pscustomobject]@{
        Entries = $items
        Digest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes))
    }
}

$before = @{}
foreach ($path in @(Get-BundlePaths)) {
    $before[$path] = Get-BundleState $path
}

& (Join-Path $PSScriptRoot 'cargo-build-snapshot.ps1') `
    -Mode Restore -Archive $Archive -Target $Target -RepositoryRoot $root

if (-not (Test-Path -LiteralPath $profileBundle -PathType Container)) {
    throw 'The restored snapshot is missing the staged runtime bundle.'
}
$paths = @(Get-BundlePaths)
if ($paths.Count -lt 2) {
    throw 'The restored snapshot is missing the crate-staged runtime bundle.'
}
$after = @{}
foreach ($path in $paths) {
    $after[$path] = Get-BundleState $path
}
$digest = $after[$profileBundle].Digest
foreach ($path in $paths) {
    if ($after[$path].Digest -cne $digest) {
        throw 'Restored runtime bundle trees do not match.'
    }
}

$preserved = 0
foreach ($path in $paths) {
    if (-not $before.ContainsKey($path) -or $before[$path].Digest -cne $after[$path].Digest) {
        continue
    }
    $entries = $before[$path].Entries
    foreach ($entry in $entries | Where-Object { -not $_.IsDirectory }) {
        [IO.File]::SetLastWriteTimeUtc(
            (Join-Path $path $entry.Relative),
            [DateTime]::new($entry.MtimeTicks, [DateTimeKind]::Utc)
        )
    }
    foreach ($entry in $entries | Where-Object IsDirectory | Sort-Object { $_.Relative.Length } -Descending) {
        $directory = if ($entry.Relative -eq '.') { $path } else { Join-Path $path $entry.Relative }
        [IO.Directory]::SetLastWriteTimeUtc(
            $directory,
            [DateTime]::new($entry.MtimeTicks, [DateTimeKind]::Utc)
        )
    }
    $preserved++
}
Write-Host "Experiment preserved timestamps for $preserved unchanged runtime bundle(s)."
