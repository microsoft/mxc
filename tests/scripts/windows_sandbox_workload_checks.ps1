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
    Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class MxcControllerProbe {
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")]
    public static extern bool CloseHandle(IntPtr handle);
}
'@
    $protected = 0
    foreach ($controller in @(Get-CimInstance Win32_Process -Filter "Name='wxc-windows-sandbox-guest.exe'")) {
        $handle = [MxcControllerProbe]::OpenProcess(0x006B, $false, $controller.ProcessId)
        if ($handle -eq [IntPtr]::Zero) {
            if ([Runtime.InteropServices.Marshal]::GetLastWin32Error() -ne 5) { throw 'Unexpected controller handle probe failure' }
            $protected++
            foreach ($access in @(0x0002, 0x0008, 0x0010, 0x0020, 0x0040, 0x1000)) {
                $probeHandle = [MxcControllerProbe]::OpenProcess($access, $false, $controller.ProcessId)
                if ($probeHandle -ne [IntPtr]::Zero) {
                    [void][MxcControllerProbe]::CloseHandle($probeHandle)
                    throw "Controller process access $access was granted"
                }
                if ([Runtime.InteropServices.Marshal]::GetLastWin32Error() -ne 5) { throw 'Unexpected controller access-check failure' }
            }
        } else { [void][MxcControllerProbe]::CloseHandle($handle) }
    }
    if ($protected -ne 2) { throw "Expected two protected elevated processes; found $protected" }
    Write-Output "standard-workload-ok sid=$($identity.User.Value) profile=$env:USERPROFILE"
} finally {
    $identity.Dispose()
}
