$probe = Join-Path $PSScriptRoot '..\scratch-microvm-host-profile.ps1'
. $probe

Describe 'MicroVM host-profile probe' {
    BeforeAll {
        $child = Join-Path $TestDrive 'fake-openvmm.ps1'
        @'
param([string] $Mode)
[Console]::Error.WriteLine('--cpu-profile host selected intel.host.v1')
if ($Mode -eq 'baseline') {
    [Console]::Error.WriteLine('[E_CPU_UNLISTED] CPUID 0xd.17; CPUID 0xd.18; CPUID 0x1d.1')
    exit 1
}
if ($Mode -eq 'wrong-failure') {
    [Console]::Error.WriteLine('other failure')
    exit 1
}
if ($Mode -eq 'timeout') {
    Start-Sleep -Seconds 10
    exit 0
}
[Console]::Out.WriteLine('NVX-GUEST-BOOT-OK: alpine')
$command = [Console]::ReadLine()
if ($command -notmatch 'nvx-exit 0') { exit 2 }
if ($Mode -eq 'fixed') {
    [Console]::Out.WriteLine('MXC_PROBE_PASS')
}
exit 0
'@ | Set-Content -LiteralPath $child
        $shell = (Get-Process -Id $PID).Path
    }

    It 'recognises the specific baseline AMX failure' {
        Invoke-ProfileBoot -Executable $shell `
            -ArgumentList @('-NoProfile', '-File', $child, 'baseline') `
            -LogPath (Join-Path $TestDrive 'baseline.log') -Expected baseline
    }

    It 'requires the fixed guest to execute the command' {
        Invoke-ProfileBoot -Executable $shell `
            -ArgumentList @('-NoProfile', '-File', $child, 'fixed') `
            -LogPath (Join-Path $TestDrive 'fixed.log') -Expected fixed
    }

    It 'rejects an unrelated baseline failure' {
        $errorMessage = ''
        try {
            Invoke-ProfileBoot -Executable $shell `
                -ArgumentList @('-NoProfile', '-File', $child, 'wrong-failure') `
                -LogPath (Join-Path $TestDrive 'wrong.log') -Expected baseline
        } catch { $errorMessage = $_.Exception.Message }
        $errorMessage | Should Match 'Baseline did not reproduce'
    }

    It 'rejects a boot without guest command output' {
        $errorMessage = ''
        try {
            Invoke-ProfileBoot -Executable $shell `
                -ArgumentList @('-NoProfile', '-File', $child, 'no-marker') `
                -LogPath (Join-Path $TestDrive 'no-marker.log') -Expected fixed
        } catch { $errorMessage = $_.Exception.Message }
        $errorMessage | Should Match 'did not boot and run'
    }

    It 'stops a process that exceeds the timeout' {
        $errorMessage = ''
        try {
            Invoke-ProfileBoot -Executable $shell `
                -ArgumentList @('-NoProfile', '-File', $child, 'timeout') `
                -LogPath (Join-Path $TestDrive 'timeout.log') -Expected fixed -TimeoutSeconds 1
        } catch { $errorMessage = $_.Exception.Message }
        $errorMessage | Should Match 'timed out'
    }
}

Describe 'MicroVM host-profile workflow' {
    It 'bootstraps PowerShell 7 before running the probe' {
        $workflow = Get-Content -Raw (Join-Path $PSScriptRoot '..\..\..\.github\workflows\scratch-microvm-host-profile.yml')
        $bootstrap = $workflow.IndexOf('- name: Prepare PowerShell 7')
        $probeStep = $workflow.IndexOf('- name: Compare host CPU profiles')
        ($bootstrap -ge 0 -and $bootstrap -lt $probeStep) | Should Be $true
        $bootstrapStep = $workflow.Substring($bootstrap, $probeStep - $bootstrap)
        $bootstrapStep | Should Match 'shell:\s*powershell'
        $bootstrapStep | Should Match 'prepare-windows-host\.ps1'
        $bootstrapStep | Should Match '-Backend\s+process'
        $bootstrapStep | Should Match '\$LASTEXITCODE'
    }
}
