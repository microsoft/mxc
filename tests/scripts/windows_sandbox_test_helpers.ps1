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
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($script))
    return "powershell.exe -NoProfile -NonInteractive -EncodedCommand $encoded"
}
