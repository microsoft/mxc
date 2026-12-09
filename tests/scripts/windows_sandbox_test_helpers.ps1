# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

. (Join-Path $PSScriptRoot 'windows_sandbox_network_fixture.ps1')

function Assert-WindowsSandboxTestHostIdle {
    $sessionId = (Get-Process -Id $PID).SessionId
    $live = @(Get-Process -Name 'WindowsSandbox*', 'wxc-windows-sandbox-daemon' -ErrorAction SilentlyContinue |
        Where-Object { $_.SessionId -eq $sessionId })
    if ($live.Count) {
        throw "Windows Sandbox slot is busy (PIDs: $($live.Id -join ', ')); existing owners will not be stopped."
    }
}

function Get-WindowsSandboxIdentityCommand {
    $script = Get-Content (Join-Path $PSScriptRoot 'windows_sandbox_workload_checks.ps1') -Raw
    return Get-WindowsSandboxPowerShellCommand -Script $script
}

function Get-WindowsSandboxTestMemoryHeadroom {
    $deadline = (Get-Date).AddSeconds(60)
    do {
        $free = [int]((Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).FreePhysicalMemory / 1024)
        if ($free -ge 2048 -or (Get-Date) -ge $deadline) { return $free }
        Start-Sleep -Seconds 1
    } while ($true)
}

function Get-WindowsSandboxMappedDataCommand {
    param([Parameter(Mandatory)][string]$ReadDirectory, [Parameter(Mandatory)][string]$WriteDirectory)
    $read = $ReadDirectory.Replace("'", "''")
    $write = $WriteDirectory.Replace("'", "''")
    return Get-WindowsSandboxPowerShellCommand -Script @"
`$ErrorActionPreference = 'Stop'
if ((Get-Location).Path -ne '$write') { throw 'Incorrect working directory' }
if ((Get-Content -LiteralPath '$read\input.txt') -ne 'mapped-input') { throw 'Read-only data unavailable' }
try {
    [IO.File]::WriteAllText('$read\unexpected.txt', 'changed')
    throw 'Read-only mapping accepted a write'
} catch [UnauthorizedAccessException] {}
[IO.File]::WriteAllText('output.txt', 'mapped-output')
Write-Output 'mapped-data-ok'
"@
}

function Get-WindowsSandboxPowerShellCommand {
    param([Parameter(Mandatory)][string]$Script)
    $stream = [IO.MemoryStream]::new()
    try {
        $gzip = [IO.Compression.GZipStream]::new($stream, [IO.Compression.CompressionLevel]::Optimal, $true)
        try {
            $bytes = [Text.Encoding]::UTF8.GetBytes($Script)
            $gzip.Write($bytes, 0, $bytes.Length)
        } finally { $gzip.Dispose() }
        $compressed = [Convert]::ToBase64String($stream.ToArray())
    } finally { $stream.Dispose() }
    $loader = @'
$s=[IO.MemoryStream]::new([Convert]::FromBase64String('__DATA__'));$g=[IO.Compression.GZipStream]::new($s,[IO.Compression.CompressionMode]::Decompress);$r=[IO.StreamReader]::new($g,[Text.Encoding]::UTF8);try{&([ScriptBlock]::Create($r.ReadToEnd()))}finally{$r.Dispose()}
'@
    $loader = $loader.Replace('__DATA__', $compressed)
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($loader))
    if ($encoded.Length -gt 7900) { throw 'Compressed PowerShell fixture exceeds the cmd.exe command limit.' }
    return "powershell.exe -NoProfile -NonInteractive -EncodedCommand $encoded"
}

function Get-WindowsSandboxDescendantCommand {
    param([Parameter(Mandatory)][string]$Directory, [int]$ParentWaitSeconds = 0)
    $literal = $Directory.Replace("'", "''")
    $childScript = "Start-Sleep -Seconds 8; [IO.File]::WriteAllText('$literal\late.txt', 'survived')"
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($childScript))
    $script = @"
`$ErrorActionPreference = 'Stop'
`$info = [Diagnostics.ProcessStartInfo]::new('C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe')
`$info.UseShellExecute = `$false
`$info.CreateNoWindow = `$true
`$info.Arguments = '-NoProfile -NonInteractive -EncodedCommand $encoded'
`$child = [Diagnostics.Process]::Start(`$info)
[IO.File]::WriteAllText('$literal\ready.txt', `$child.Id.ToString())
`$child.Dispose()
if ($ParentWaitSeconds -gt 0) { Start-Sleep -Seconds $ParentWaitSeconds }
"@
    return Get-WindowsSandboxPowerShellCommand -Script $script
}
