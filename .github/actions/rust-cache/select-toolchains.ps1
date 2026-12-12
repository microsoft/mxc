# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

$ErrorActionPreference = 'Stop'
if (-not $env:GITHUB_WORKSPACE -or -not $env:GITHUB_OUTPUT) {
    throw 'Rust cache toolchain selection requires GITHUB_WORKSPACE and GITHUB_OUTPUT.'
}

$workspaces = $env:MXC_RUST_CACHE_WORKSPACES
if ([string]::IsNullOrWhiteSpace($workspaces)) { $workspaces = '.' }

$toolchains = foreach ($definition in ($workspaces.Trim() -split '\r?\n')) {
    if ([string]::IsNullOrWhiteSpace($definition)) { continue }
    $root = ($definition -split '->', 2)[0].Trim()
    if (-not [IO.Path]::IsPathRooted($root)) {
        $root = Join-Path $env:GITHUB_WORKSPACE $root
    }

    Push-Location -LiteralPath $root
    try {
        $active = @(& rustup show active-toolchain)
        if ($LASTEXITCODE -ne 0) {
            throw "Cannot select the Rust cache toolchain for '$root': rustup exited $LASTEXITCODE."
        }
        if ($active.Count -ne 1 -or $active[0] -notmatch '^(\S+)(?:\s+\(.+\))?$') {
            throw "Unexpected active Rust toolchain for '$root': $($active -join ' ')."
        }
        $Matches[1]
    } finally {
        Pop-Location
    }
}
$toolchains = @($toolchains | Sort-Object -Unique)
if (-not $toolchains.Count) { throw 'No Rust cache toolchains were selected.' }

$json = ConvertTo-Json -Compress -InputObject $toolchains
$script = Join-Path $PSScriptRoot 'invoke-command.ps1'
$format = 'pwsh -NoLogo -NoProfile -File "' + $script + '" {0}'
Add-Content -LiteralPath $env:GITHUB_OUTPUT -Value "toolchains=$json" -Encoding utf8
Add-Content -LiteralPath $env:GITHUB_OUTPUT -Value "cmd-format=$format" -Encoding utf8
Write-Host "Rust cache toolchains: $($toolchains -join ', ')"
