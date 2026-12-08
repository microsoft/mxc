# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

# Native ProcessContainer filesystem combinations: file and directory grants,
# nested and duplicate grants, path forms, absent targets, reparse points,
# moves, volume roots, and read-only working directories.

#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$BinDir,
    # Fail instead of skipping the file-symlink check when the host cannot create symbolic links.
    [switch]$RequireSymlink,
    # Fail instead of skipping cases the host PSEC cannot run.
    [switch]$RequireDeniedPaths,
    [switch]$RequireEnumeratePaths
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'lib\NativeProcessContainer.ps1')
$wxc = Join-Path (Resolve-Path -LiteralPath $BinDir).Path 'wxc-exec.exe'
$powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$probeScript = Join-Path $PSScriptRoot 'lib\processcontainer_policy_probe.ps1'
foreach ($file in $wxc, $powershell, $probeScript) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Required filesystem matrix prerequisite not found: $file" }
}
$S = Join-Path $env:TEMP ("mxc-native-fs-matrix-" + [guid]::NewGuid().ToString('N'))
foreach ($root in Get-NativeProbeReadOnlyPaths -ProbeScript $probeScript) {
    # A baseline grant on an ancestor would make every unlisted fixture readable.
    if ($S.StartsWith($root.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw "Filesystem matrix scratch $S is under baseline read-only path $root; set TEMP elsewhere."
    }
}
Write-Host "Filesystem matrix artifacts: $S"

function P { param([string]$Relative) Join-Path $S $Relative }
# Built from code points so the name includes characters outside Windows-1252.
$unicode = 'forms\with space\' + [string]::new([char[]](0xFC, 0x6E, 0xEF, 0x20, 0x6587, 0x5B57))
$long = 'forms\long\' + ((1..6 | ForEach-Object { "segment$_-" + ('x' * 40) }) -join '\')
$directories = @(
    'work', 'unlisted', 'files', 'nest-ro\rw', 'nest-rw\ro', 'rw-deny\denied\ro', 'ro-deny\blocked',
    'dup-rw-ro', 'rw-dup\ro-deny', 'enum-ro\ro', $unicode, 'forms\trailing', 'forms\sibling',
    'forms\MixedCase', $long, 'absent', 'links\rw', 'moves\rw', 'moves\ro', 'moves\denied', 'cwd-ro'
)
foreach ($directory in $directories) { New-Item -ItemType Directory -Path (P $directory) -Force | Out-Null }
$seeds = @(
    'unlisted', 'nest-ro', 'nest-ro\rw', 'nest-rw', 'nest-rw\ro', 'rw-deny', 'rw-deny\denied', 'rw-deny\denied\ro',
    'ro-deny', 'ro-deny\blocked', 'dup-rw-ro', 'rw-dup', 'rw-dup\ro-deny', 'enum-ro', 'enum-ro\ro', $unicode,
    'forms\trailing', 'forms\sibling', 'forms\MixedCase', $long, 'moves\ro', 'moves\denied', 'cwd-ro'
)
foreach ($directory in $seeds) { Set-Content -LiteralPath (Join-Path (P $directory) 'seed.txt') -Value 'seed' -NoNewline }
foreach ($file in 'files\ro.txt', 'files\rw.txt', 'files\other.txt', 'ro-deny\secret.txt',
    'moves\rw\rename.txt', 'moves\rw\to-ro.txt', 'moves\rw\to-denied.txt', 'moves\rw\control.txt',
    'moves\rw\delete.txt') {
    Set-Content -LiteralPath (P $file) -Value 'seed' -NoNewline
}
New-Item -ItemType Junction -Path (P 'links\rw\junction') -Target (P 'unlisted') | Out-Null
$hasSymlink = $true
try { [void][IO.File]::CreateSymbolicLink((P 'links\rw\file-link'), (P 'unlisted\seed.txt')) }
catch {
    # ERROR_PRIVILEGE_NOT_HELD: no symlink privilege and Developer Mode is off.
    if ($_.Exception.GetBaseException().HResult -ne -2147023582 -or $RequireSymlink) { throw }
    $hasSymlink = $false
    Write-Host "Host cannot create symbolic links: $($_.Exception.Message)"
}
if ([IO.File]::ReadAllText((P 'unlisted\seed.txt')) -cne 'seed' -or
    [IO.File]::ReadAllText((Join-Path (P 'links\rw\junction') 'seed.txt')) -cne 'seed' -or
    [IO.File]::ReadAllText("\\?\$(P $long)\seed.txt") -cne 'seed') {
    throw 'The host fixture controls are not usable.'
}
# The moves cases rename, move, or delete these files.
$removed = (P 'moves\rw\rename.txt'), (P 'moves\rw\delete.txt'), (P 'moves\rw\control.txt')
$securityPaths = @($S) + @(Get-ChildItem -LiteralPath $S -Recurse -Force |
    Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $_.FullName -notin $removed } |
    ForEach-Object FullName)
$security = Get-NativeFixtureSecuritySnapshot -Paths $securityPaths

$hostResult = Invoke-NativeProcessContainer -WxcExec $wxc -ScratchRoot $S -Name 'host-probe' -Arguments @('--probe')
if ($hostResult.ExitCode -ne 0) { throw "Host probe failed: $($hostResult.Stderr)" }
$facts = ($hostResult.Stdout | ConvertFrom-Json).probes
if (-not $facts.baseContainerApiPresent) { throw 'Filesystem matrix validation requires native PSEC.' }

function Allow { param([string]$Op, [string]$Path, [string]$Target, [string[]]$Entries) New-Check $Op $Path 'allow' $Target $Entries }
function Deny { param([string]$Op, [string]$Path, [string]$Target) New-Check $Op $Path 'deny' $Target }
function New-Check {
    param([string]$Op, [string]$Path, [string]$Expect, [string]$Target, [string[]]$Entries)
    $check = [ordered]@{ op = $Op; path = $Path; expect = $Expect }
    if ($Target) { $check.target = $Target }
    if ($Entries) { $check.entries = $Entries }
    $check
}

$results = [Collections.Generic.List[object]]::new()
function Invoke-MatrixCase {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][object[]]$Checks,
        [string[]]$ReadWrite = @(),
        [string[]]$ReadOnly = @(),
        [string[]]$Denied = @(),
        [string[]]$Enumerate = @(),
        [string]$Cwd = (P 'work')
    )
    $missing = if ($Denied.Count -and -not $facts.baseContainerSupportsDenyPaths) {
        'denied-path', $RequireDeniedPaths
    } elseif ($Enumerate.Count -and -not $facts.baseContainerSupportsEnumeratePaths) {
        'enumeration-only', $RequireEnumeratePaths
    }
    if ($missing) {
        $feature, $required = $missing
        $state = if ($required) { 'Failed' } else { 'Skipped' }
        Write-Host "$($state.ToUpperInvariant()): $Name (host PSEC lacks $feature support)"
        $results.Add([pscustomobject]@{ Name = $Name; State = $state })
        return
    }
    $request = New-NativeProbeRequest -PowerShell $powershell -ProbeScript $probeScript -Mode 'matrix' `
        -ScratchRoot $S -Cwd $Cwd -ProbeArguments (ConvertTo-NativeProbeArgument @{ checks = $Checks }) `
        -ReadWrite (@((P 'work')) + $ReadWrite) -ReadOnly $ReadOnly
    if ($Denied.Count) { $request.filesystem.deniedPaths = $Denied }
    if ($Enumerate.Count) { $request.processContainer.filesystem = @{ enumeratePaths = $Enumerate } }
    $path = P "$Name.json"
    $request | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $path -Encoding utf8NoBOM
    $failure = $null
    try {
        $result = Invoke-NativeProcessContainer -WxcExec $wxc -ScratchRoot $S -Name $Name -Arguments @($path)
        if (-not (Test-NativeProcessContainerSuccess -Result $result)) {
            $failure = "exit=$($result.ExitCode)`n$($result.Stderr.Trim())"
        }
    } catch {
        $failure = $_.Exception.Message
    }
    if ($failure) { Write-Host "FAILED: $Name`n$failure" } else { Write-Host "PASSED: $Name" }
    $results.Add([pscustomobject]@{ Name = $Name; State = if ($failure) { 'Failed' } else { 'Passed' } })
}

try {
    Invoke-MatrixCase -Name 'single-file-grants' -ReadOnly (P 'files\ro.txt') -ReadWrite (P 'files\rw.txt') -Checks @(
        (Allow read (P 'files\ro.txt'))
        (Deny write (P 'files\ro.txt'))
        (Allow read (P 'files\rw.txt'))
        (Allow write (P 'files\rw.txt'))
        (Deny read (P 'files\other.txt'))
        (Deny create (P 'files\new.txt'))
    )
    Invoke-MatrixCase -Name 'readonly-parent-readwrite-child' -ReadOnly (P 'nest-ro') -ReadWrite (P 'nest-ro\rw') -Checks @(
        (Allow read (P 'nest-ro\seed.txt'))
        (Deny write (P 'nest-ro\written.txt'))
        (Allow read (P 'nest-ro\rw\seed.txt'))
        (Allow write (P 'nest-ro\rw\written.txt'))
    )
    Invoke-MatrixCase -Name 'readwrite-parent-readonly-child' -ReadWrite (P 'nest-rw') -ReadOnly (P 'nest-rw\ro') -Checks @(
        (Allow write (P 'nest-rw\written.txt'))
        (Allow read (P 'nest-rw\ro\seed.txt'))
        (Deny write (P 'nest-rw\ro\written.txt'))
        (Deny write (P 'nest-rw\ro\seed.txt'))
        (Deny delete (P 'nest-rw\ro\seed.txt'))
    )
    Invoke-MatrixCase -Name 'denied-parent-readonly-child' -ReadWrite (P 'rw-deny') -Denied (P 'rw-deny\denied') `
        -ReadOnly (P 'rw-deny\denied\ro') -Checks @(
        (Allow read (P 'rw-deny\seed.txt'))
        (Deny read (P 'rw-deny\denied\seed.txt'))
        (Deny write (P 'rw-deny\denied\written.txt'))
        (Allow read (P 'rw-deny\denied\ro\seed.txt'))
        (Deny write (P 'rw-deny\denied\ro\written.txt'))
    )
    Invoke-MatrixCase -Name 'readonly-parent-denied-file-and-directory' -ReadOnly (P 'ro-deny') `
        -Denied (P 'ro-deny\secret.txt'), (P 'ro-deny\blocked') -Checks @(
        (Allow read (P 'ro-deny\seed.txt'))
        (Deny read (P 'ro-deny\secret.txt'))
        (Deny read (P 'ro-deny\blocked\seed.txt'))
        (Deny list (P 'ro-deny\blocked'))
    )
    Invoke-MatrixCase -Name 'same-path-readwrite-and-readonly-is-readonly' -ReadWrite (P 'dup-rw-ro') -ReadOnly (P 'dup-rw-ro') -Checks @(
        (Allow read (P 'dup-rw-ro\seed.txt'))
        (Deny write (P 'dup-rw-ro\written.txt'))
        (Deny write (P 'dup-rw-ro\seed.txt'))
    )
    Invoke-MatrixCase -Name 'same-path-readonly-and-denied-is-denied' -ReadWrite (P 'rw-dup') `
        -ReadOnly (P 'rw-dup\ro-deny') -Denied (P 'rw-dup\ro-deny') -Checks @(
        (Allow read (P 'rw-dup\seed.txt'))
        (Deny read (P 'rw-dup\ro-deny\seed.txt'))
        (Deny list (P 'rw-dup\ro-deny'))
        (Deny write (P 'rw-dup\ro-deny\written.txt'))
    )
    Invoke-MatrixCase -Name 'enumerate-parent-readonly-child' -Enumerate (P 'enum-ro') -ReadOnly (P 'enum-ro\ro') -Checks @(
        (Allow list (P 'enum-ro') -Entries 'seed.txt', 'ro')
        (Deny read (P 'enum-ro\seed.txt'))
        (Deny write (P 'enum-ro\written.txt'))
        (Allow read (P 'enum-ro\ro\seed.txt'))
        (Deny write (P 'enum-ro\ro\written.txt'))
    )
    Invoke-MatrixCase -Name 'path-forms' -ReadWrite (P $unicode), "$(P 'forms\trailing')\", (P 'forms\mixedcase') -Checks @(
        (Allow read (Join-Path (P $unicode) 'seed.txt'))
        (Allow write (Join-Path (P $unicode) 'written.txt'))
        (Allow write (P 'forms\trailing\written.txt'))
        (Deny read (P 'forms\sibling\seed.txt'))
        (Allow read (P 'forms\MixedCase\seed.txt'))
        (Allow write (P 'forms\MixedCase\written.txt'))
    )
    Invoke-MatrixCase -Name 'grant-longer-than-max-path' -ReadWrite (P $long) -Checks @(
        (Allow read "\\?\$(P $long)\seed.txt")
        (Allow write "\\?\$(P $long)\written.txt")
        (Deny read (P 'forms\sibling\seed.txt'))
    )
    Invoke-MatrixCase -Name 'absent-targets-under-readonly-parent' -ReadOnly (P 'absent') `
        -ReadWrite (P 'absent\new.txt'), (P 'absent\newdir') -Checks @(
        (Allow create (P 'absent\new.txt'))
        (Deny create (P 'absent\ungranted.txt'))
        (Allow mkdir (P 'absent\newdir'))
        (Allow create (P 'absent\newdir\inner.txt'))
    )
    $linkChecks = @(
        (Deny read (P 'links\rw\junction\seed.txt'))
        (Deny list (P 'links\rw\junction'))
        (Allow write (P 'links\rw\written.txt'))
    )
    if ($hasSymlink) { $linkChecks += Deny read (P 'links\rw\file-link') }
    else { Write-Host 'NOT EXERCISED: symbolic link to an unlisted file (host cannot create symbolic links)' }
    Invoke-MatrixCase -Name 'reparse-points-to-unlisted-targets' -ReadWrite (P 'links\rw') -Checks $linkChecks
    Invoke-MatrixCase -Name 'moves-and-deletes-across-grants' -ReadWrite (P 'moves\rw') -ReadOnly (P 'moves\ro') -Checks @(
        (Allow move (P 'moves\rw\rename.txt') (P 'moves\rw\renamed.txt'))
        (Deny move (P 'moves\rw\to-ro.txt') (P 'moves\ro\to-ro.txt'))
        (Deny move (P 'moves\ro\seed.txt') (P 'moves\rw\from-ro.txt'))
        (Allow delete (P 'moves\rw\delete.txt'))
        (Deny delete (P 'moves\ro\seed.txt'))
        (Allow mkdir (P 'moves\rw\newdir'))
        (Deny mkdir (P 'moves\ro\newdir'))
    )
    Invoke-MatrixCase -Name 'move-into-directory-without-deny' -ReadWrite (P 'moves') -Checks @(
        (Allow move (P 'moves\rw\control.txt') (P 'moves\denied\control.txt'))
    )
    Invoke-MatrixCase -Name 'move-into-denied-directory' -ReadWrite (P 'moves') -Denied (P 'moves\denied') -Checks @(
        (Deny move (P 'moves\rw\to-denied.txt') (P 'moves\denied\to-denied.txt'))
        (Allow read (P 'moves\rw\to-denied.txt'))
        (Deny read (P 'moves\denied\seed.txt'))
    )
    $volumeRoot = [IO.Path]::GetPathRoot($S)
    Invoke-MatrixCase -Name 'volume-root-metadata-of-granted-path' -Checks @(
        (Allow attributes $volumeRoot)
        (Allow volume $volumeRoot)
        (Deny read (P 'unlisted\seed.txt'))
    )
    Invoke-MatrixCase -Name 'readwrite-volume-root-does-not-cascade' -ReadWrite $volumeRoot -Checks @(
        (Deny read (P 'unlisted\seed.txt'))
        (Deny write (P 'unlisted\written.txt'))
    )
    Invoke-MatrixCase -Name 'readonly-working-directory' -ReadOnly (P 'cwd-ro') -Cwd (P 'cwd-ro') -Checks @(
        (Allow cwd (P 'cwd-ro'))
        (Allow cd (P 'cwd-ro'))
        (Allow list (P 'cwd-ro') -Entries 'seed.txt')
        (Allow read (P 'cwd-ro\seed.txt'))
        (Deny write (P 'cwd-ro\written.txt'))
    )
} finally {
    try { Assert-NativeFixtureSecurity -Name 'filesystem matrix' -Snapshot $security }
    catch {
        Write-Host "FAILED: fixture-security`n$($_.Exception.Message)"
        $results.Add([pscustomobject]@{ Name = 'fixture-security'; State = 'Failed' })
    }
}

$failed = @($results | Where-Object State -eq 'Failed')
$skipped = @($results | Where-Object State -eq 'Skipped')
Write-Host ("Filesystem matrix: $(@($results | Where-Object State -eq 'Passed').Count) passed, " +
    "$($failed.Count) failed, $($skipped.Count) skipped.")
$skipped | ForEach-Object { Write-Host "  SKIPPED: $($_.Name)" }
if ($failed.Count) {
    $failed | ForEach-Object { Write-Host "  FAILED: $($_.Name)" }
    exit 1
}
exit 0
