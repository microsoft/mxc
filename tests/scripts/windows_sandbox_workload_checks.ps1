# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    if (-not $identity.Name.EndsWith('\MxcWorkload', [StringComparison]::OrdinalIgnoreCase)) {
        throw "Unexpected workload identity: $($identity.Name)"
    }
    if (([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Workload has administrator authority'
    }
    if (@($identity.Groups.Value) -contains 'S-1-5-32-544') { throw 'Administrators SID present' }
    if ($env:USERPROFILE -match 'WDAGUtilityAccount') { throw 'Controller profile inherited' }
    if ((Get-Location).Path -ne 'C:\MxcWorkload') { throw 'Unexpected default work directory' }
    if (@([IO.Directory]::GetFileSystemEntries('C:\MxcWorkload', '.mxc-*')).Count) {
        throw 'Controller launch files leaked into the workload directory'
    }
    $launchFiles = @(Get-CimInstance Win32_Process -Filter "Name='wxc-windows-sandbox-guest.exe'" |
        ForEach-Object {
            if ($_.CommandLine -match '--workload "([^"]+)"') { $Matches[1] }
        })
    if ($launchFiles.Count -ne 1 -or
        [IO.Path]::GetDirectoryName($launchFiles[0]) -ne 'C:\MxcController') {
        throw 'Expected one workload launcher using protected controller staging'
    }
    $commandPath = $launchFiles[0]
    $commandFile = [IO.File]::Open($commandPath, [IO.FileMode]::Open,
        [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)
    $commandFile.Dispose()
    foreach ($operation in 'write', 'delete', 'rename') {
        $denied = $false
        try {
            switch ($operation) {
                'write' {
                    $file = [IO.File]::Open($commandPath, [IO.FileMode]::Open,
                        [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)
                    $file.Dispose()
                }
                'delete' { [IO.File]::Delete($commandPath) }
                'rename' { [IO.File]::Move($commandPath, $commandPath + '.moved') }
            }
        } catch [UnauthorizedAccessException] { $denied = $true }
        if (-not $denied) { throw "Workload command-file $operation was not denied" }
    }
    $temporary = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
    try { [IO.File]::WriteAllText($temporary, 'writable-user-temp') }
    finally { if (Test-Path $temporary) { Remove-Item -LiteralPath $temporary } }
    $denied = $false
    try { [void][IO.Directory]::GetFileSystemEntries('C:\MxcController') }
    catch [UnauthorizedAccessException] { $denied = $true }
    if (-not $denied) { throw 'Controller private directory is accessible' }
    if (Test-Path 'C:\Sandbox-Rendezvous\nonce.bin') { throw 'Launch nonce remains readable' }
    $denied = $false
    try {
        $probe = 'C:\Sandbox-Guest\.mxc-write-' + [guid]::NewGuid().ToString('N')
        [IO.File]::WriteAllText($probe, 'must-not-write')
        Remove-Item -LiteralPath $probe
    } catch [UnauthorizedAccessException] { $denied = $true }
    if (-not $denied) { throw 'Controller payload is writable' }
    Write-Output "standard-workload-ok sid=$($identity.User.Value) profile=$env:USERPROFILE"
} finally {
    $identity.Dispose()
}
