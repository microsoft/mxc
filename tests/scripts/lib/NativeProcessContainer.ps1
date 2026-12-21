# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

function Get-NativeFixtureSecuritySnapshot {
    param([Parameter(Mandatory)][string[]]$Paths)

    $snapshot = @{}
    foreach ($path in $Paths) {
        $acl = Get-Acl -LiteralPath $path
        $snapshot[$path] = @{ Acl = $acl; Sddl = $acl.Sddl }
    }
    $snapshot
}

function Assert-NativeFixtureSecurity {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][hashtable]$Snapshot
    )

    $changed = @()
    $missing = @()
    foreach ($entry in $Snapshot.GetEnumerator()) {
        if (-not (Test-Path -LiteralPath $entry.Key)) {
            $missing += $entry.Key
            continue
        }
        if ((Get-Acl -LiteralPath $entry.Key).Sddl -cne $entry.Value.Sddl) {
            $changed += $entry.Key
            # Restore only the owned fixture before reporting the violation.
            $item = if ([IO.Directory]::Exists($entry.Key)) {
                [IO.DirectoryInfo]::new($entry.Key)
            } else {
                [IO.FileInfo]::new($entry.Key)
            }
            $restore = [IO.FileSystemAclExtensions]::GetAccessControl($item)
            $sections = [Security.AccessControl.AccessControlSections]::Access
            $sid = [Security.Principal.SecurityIdentifier]
            if ($restore.GetOwner($sid) -ne $entry.Value.Acl.GetOwner($sid)) {
                $sections = $sections -bor [Security.AccessControl.AccessControlSections]::Owner
            }
            if ($restore.GetGroup($sid) -ne $entry.Value.Acl.GetGroup($sid)) {
                $sections = $sections -bor [Security.AccessControl.AccessControlSections]::Group
            }
            $restore.SetSecurityDescriptorSddlForm($entry.Value.Sddl, $sections)
            [IO.FileSystemAclExtensions]::SetAccessControl($item, $restore)
            # Writing a DACL sets the auto-inherited (AI) flag, which does not change access.
            $restored = (Get-Acl -LiteralPath $entry.Key).Sddl -creplace '(?<=D:P?(?:AR)?)AI', ''
            if ($restored -cne ($entry.Value.Sddl -creplace '(?<=D:P?(?:AR)?)AI', '')) {
                throw "$Name could not restore owned fixture security: $($entry.Key)"
            }
        }
    }
    $problems = @()
    if ($changed.Count) { $problems += "$Name changed fixture security descriptors: $($changed -join ', ')" }
    if ($missing.Count) { $problems += "$Name removed fixtures: $($missing -join ', ')" }
    if ($problems.Count) { throw ($problems -join "`n") }
}

function Get-NativeProbeReadOnlyPaths {
    param([Parameter(Mandatory)][string]$ProbeScript)
    @($env:SystemRoot, (Split-Path $ProbeScript -Parent))
}

function ConvertTo-NativeProbeArgument {
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Value)
    [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($Value | ConvertTo-Json -Depth 8 -Compress)))
}

# Runs processcontainer_policy_probe.ps1 under Windows PowerShell 5.1 in native PSEC.
function New-NativeProbeRequest {
    param(
        [Parameter(Mandatory)][string]$PowerShell,
        [Parameter(Mandatory)][string]$ProbeScript,
        [Parameter(Mandatory)][string]$Mode,
        [Parameter(Mandatory)][string]$ScratchRoot,
        [Parameter(Mandatory)][string]$Cwd,
        [string[]]$ProbeArguments = @(),
        [string[]]$ReadWrite = @(),
        [string[]]$ReadOnly = @()
    )
    $command = @($PowerShell, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
        '-File', $ProbeScript, $Mode, $ScratchRoot) + $ProbeArguments
    @{
        version = '1.0.0'
        containment = 'processcontainer'
        process = @{
            commandLine = (($command | ForEach-Object { '"' + $_ + '"' }) -join ' ')
            cwd = $Cwd
            timeout = 30000
        }
        filesystem = @{
            readwritePaths = @() + $ReadWrite
            readonlyPaths = (Get-NativeProbeReadOnlyPaths -ProbeScript $ProbeScript) + $ReadOnly
        }
        # Without container UI isolation, Windows PowerShell fails DLL initialization in PSEC.
        ui = @{ disable = $false }
        processContainer = @{ ui = @{ isolation = 'container' } }
    }
}

function New-NativeDriveQueryFixture {
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string]$ProbeScript
    )
    $fixture = @{ Root = $Root; Requests = @{}; Share = $null; Subst = $null; NetworkDrive = $null; Listener = $null }
    try {
        New-Item -ItemType Directory -Path $Root -ErrorAction Stop | Out-Null
        $access = [Security.AccessControl.DirectorySecurity]::new()
        $access.SetAccessRuleProtection($true, $false)
        $owner = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $access.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $owner, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
        [IO.FileSystemAclExtensions]::SetAccessControl([IO.DirectoryInfo]::new($Root), $access)
        foreach ($child in 'rw', 'unlisted', 'share') {
            New-Item -ItemType Directory -Path (Join-Path $Root $child) | Out-Null
        }
        Set-Content -LiteralPath (Join-Path $Root 'unlisted\seed.txt') -Value 'private' -NoNewline
        Set-Content -LiteralPath (Join-Path $Root 'share\seed.txt') -Value 'network-control' -NoNewline
        if (-not ('MxcDriveQueryControl' -as [type])) {
            Add-Type @'
using System.Runtime.InteropServices;
using System.Text;
public static class MxcDriveQueryControl {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern uint QueryDosDeviceW(string name, StringBuilder target, uint length);
}
'@
        }
        $free = @(90..70 | ForEach-Object {
            $drive = "$([char]$_):"
            $target = [Text.StringBuilder]::new(32768)
            if (-not [MxcDriveQueryControl]::QueryDosDeviceW($drive, $target, $target.Capacity)) {
                $code = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
                if ($code -eq 2) { $drive } else { throw "Drive availability control failed: $drive ($code)" }
            }
        })
        if ($free.Count -lt 2) { throw 'Drive query coverage requires two unused drive letters.' }
        & (Join-Path $env:SystemRoot 'System32\subst.exe') $free[0] (Join-Path $Root 'rw')
        if ($LASTEXITCODE -ne 0) { throw 'Could not create the private subst fixture.' }
        $fixture.Subst = $free[0]
        $shareName = 'mxc_drive_' + [guid]::NewGuid().ToString('N')
        $caller = [Security.Principal.WindowsIdentity]::GetCurrent().Name
        New-SmbShare -Name $shareName -Path (Join-Path $Root 'share') -FullAccess $caller -ErrorAction Stop | Out-Null
        $fixture.Share = $shareName
        $remote = "\\localhost\$shareName"
        New-SmbMapping -LocalPath $free[1] -RemotePath $remote -Persistent $false -ErrorAction Stop | Out-Null
        $fixture.NetworkDrive = $free[1]
        if ((Get-Content -LiteralPath "$($fixture.NetworkDrive)\seed.txt" -Raw) -cne 'network-control') {
            throw 'The unrestricted mapped-network-drive read control failed.'
        }
        $fixture.Listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
        $fixture.Listener.Start()
        $port = $fixture.Listener.LocalEndpoint.Port
        $control = [Net.Sockets.TcpClient]::new()
        try { $control.Connect('127.0.0.1', $port) } finally { $control.Dispose() }
        $mappings = @(
            foreach ($drive in @($env:SystemDrive, $fixture.Subst, $fixture.NetworkDrive)) {
                $target = [Text.StringBuilder]::new(32768)
                if (-not [MxcDriveQueryControl]::QueryDosDeviceW($drive, $target, $target.Capacity)) {
                    throw "Unrestricted QueryDosDeviceW control failed: $drive"
                }
                @{ drive = $drive; target = $target.ToString() }
            }
        )
        foreach ($setting in 'omitted', 'empty', 'false', 'true') {
            $spec = ConvertTo-NativeProbeArgument @{
                capability = ($setting -eq 'true'); query = $true; mappings = $mappings
                networkPort = $port; shareFile = "$remote\seed.txt"
            }
            $request = New-NativeProbeRequest `
                -PowerShell (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') `
                -ProbeScript $ProbeScript -Mode 'drive-mappings' -ScratchRoot $Root `
                -Cwd (Join-Path $Root 'rw') -ReadWrite (Join-Path $Root 'rw') -ProbeArguments @($spec)
            $request.version = '1.1.0-alpha'
            $request.network = @{ egress = @{ default = 'deny' }; ingress = @{ default = 'deny'; hostLoopback = 'deny' } }
            if ($setting -ne 'omitted') {
                $request.processContainer.driveMappings = @{}
                if ($setting -ne 'empty') {
                    $request.processContainer.driveMappings.allowQuery = ($setting -eq 'true')
                }
            }
            $fixture.Requests[$setting] = $request
        }
        $fixture.Security = Get-NativeFixtureSecuritySnapshot -Paths @(
            $Root, (Join-Path $Root 'rw'), (Join-Path $Root 'unlisted'),
            (Join-Path $Root 'unlisted\seed.txt'), (Join-Path $Root 'share'))
        $fixture.Manifest = Join-Path $Root 'drive-query-requests.json'
        $fixture.Requests | ConvertTo-Json -Depth 15 | Set-Content -LiteralPath $fixture.Manifest
        return $fixture
    } catch {
        Remove-NativeDriveQueryFixture -Fixture $fixture
        throw
    }
}

function Remove-NativeDriveQueryFixture {
    param([Parameter(Mandatory)][hashtable]$Fixture)
    try {
        if ($Fixture.NetworkDrive) {
            Remove-SmbMapping -LocalPath $Fixture.NetworkDrive -Force -ErrorAction Stop
        }
    } finally {
        try {
            if ($Fixture.Share) { Remove-SmbShare -Name $Fixture.Share -Force -ErrorAction Stop }
        } finally {
            if ($Fixture.Listener) { $Fixture.Listener.Stop() }
            if ($Fixture.Subst) {
                & (Join-Path $env:SystemRoot 'System32\subst.exe') $Fixture.Subst /D
                if ($LASTEXITCODE -ne 0) { throw "Could not remove owned subst fixture $($Fixture.Subst)." }
            }
            if ($Fixture.Security) { Assert-NativeFixtureSecurity -Name 'drive query fixture' -Snapshot $Fixture.Security }
        }
    }
}

function Test-NativeProcessContainerSuccess {
    param(
        [Parameter(Mandatory)][object]$Result,
        [string]$ExpectedOutput = 'NATIVE_POLICY_OK'
    )
    $Result.ExitCode -eq 0 -and $Result.Stdout.Trim() -ceq $ExpectedOutput -and
        $Result.Log -match '"tier":"base-container"'
}

function Invoke-NativeProcessContainer {
    param(
        [Parameter(Mandatory)][string]$WxcExec,
        [Parameter(Mandatory)][string]$ScratchRoot,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string[]]$Arguments,
        [scriptblock]$Observe,
        [hashtable]$Environment = @{},
        [string]$WorkingDirectory
    )
    $logPath = Join-Path $ScratchRoot "$Name.log"
    $info = [System.Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $WxcExec
    foreach ($argument in (@('--log-file', $logPath) + $Arguments)) {
        $info.ArgumentList.Add($argument)
    }

    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    foreach ($entry in $Environment.GetEnumerator()) { $info.Environment[$entry.Key] = $entry.Value }
    if ($WorkingDirectory) { $info.WorkingDirectory = $WorkingDirectory }
    $process = [System.Diagnostics.Process]::Start($info)
    try {
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        if ($Observe) { & $Observe $process }
        $timedOut = -not $process.WaitForExit(45000)
        if ($timedOut) {
            $process.Kill($true)
            if (-not $process.WaitForExit(5000)) {
                throw "$Name timed out and executor PID $($process.Id) did not stop."
            }
        }
        $drain = [Threading.Tasks.Task]::WhenAll([Threading.Tasks.Task[]]@($stdoutTask, $stderrTask))
        if (-not $drain.Wait(5000)) {
            throw [TimeoutException]::new("$Name redirected output did not close within 5 seconds after executor exit. See $ScratchRoot.")
        }
        $stdout = $stdoutTask.GetAwaiter().GetResult()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        Set-Content -LiteralPath (Join-Path $ScratchRoot "$Name.stdout.txt") -Value $stdout
        Set-Content -LiteralPath (Join-Path $ScratchRoot "$Name.stderr.txt") -Value $stderr
        if ($timedOut) { throw "$Name timed out. See $ScratchRoot." }
        [pscustomobject]@{
            ExitCode = $process.ExitCode
            Stdout = $stdout
            Stderr = $stderr
            # The probe exits before the executor initializes its diagnostic file sink.
            Log = if ($Arguments -contains '--probe') { '' } else {
                Get-Content -LiteralPath $logPath -Raw
            }
        }
    } finally {
        try {
            if (-not $process.HasExited) {
                $process.Kill($true)
                if (-not $process.WaitForExit(5000)) {
                    throw "$Name executor PID $($process.Id) did not stop during cleanup."
                }
            }
        } finally {
            $process.Dispose()
        }
    }
}
