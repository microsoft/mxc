# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if (-not $env:MXC_RUST_CACHE_TOOLCHAINS) {
    throw 'The Rust cache command adapter requires selected workspace toolchains.'
}
$toolchains = ConvertFrom-Json -InputObject $env:MXC_RUST_CACHE_TOOLCHAINS -NoEnumerate
if ($toolchains -isnot [Array] -or -not $toolchains.Count -or
    @($toolchains | Where-Object { $_ -isnot [string] -or $_ -notmatch '^\S+$' }).Count) {
    throw 'The Rust cache toolchain inventory must be a nonempty JSON array of toolchain names.'
}

[string[]]$command = @($args)
if (-not $command.Count) { throw 'A Rust cache metadata command is required.' }

# Scope only the cache action's compiler probes; do not change installed toolchains.
if ($command.Count -eq 2 -and $command[0] -ceq 'rustc' -and $command[1] -ceq '-vV') {
    & rustup run $toolchains[0] rustc -vV
    exit $LASTEXITCODE
}
if ($command.Count -eq 4 -and ($command -join ' ') -ceq 'rustup toolchain list --quiet') {
    $toolchains | Write-Output
    exit 0
}

$arguments = @($command | Select-Object -Skip 1)
& $command[0] @arguments
exit $LASTEXITCODE
