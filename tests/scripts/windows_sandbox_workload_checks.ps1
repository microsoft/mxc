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
