[CmdletBinding()]
param(
    [string] $OutputDirectory
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Invoke-ProfileBoot {
    param(
        [Parameter(Mandatory)] [string] $Executable,
        [Parameter(Mandatory)] [string[]] $ArgumentList,
        [Parameter(Mandatory)] [string] $LogPath,
        [Parameter(Mandatory)] [ValidateSet('baseline', 'fixed')] [string] $Expected,
        [int] $TimeoutSeconds = 120
    )

    $start = [System.Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $Executable
    $start.UseShellExecute = $false
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.Environment['OPENVMM_LOG'] = 'info'
    foreach ($argument in $ArgumentList) {
        [void] $start.ArgumentList.Add($argument)
    }

    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $start
    $log = [System.IO.StreamWriter]::new($LogPath, $false, [System.Text.UTF8Encoding]::new($false))
    $log.AutoFlush = $true
    $lines = [System.Collections.Generic.List[string]]::new()
    $booted = $false
    $commandSent = $false
    $timedOut = $false
    $started = $false
    try {
        if (-not $process.Start()) {
            throw "Could not start $Executable"
        }
        $started = $true

        $stdout = $process.StandardOutput.ReadLineAsync()
        $stderr = $process.StandardError.ReadLineAsync()
        $timer = [System.Diagnostics.Stopwatch]::StartNew()
        while ($null -ne $stdout -or $null -ne $stderr) {
            if ($timer.Elapsed.TotalSeconds -ge $TimeoutSeconds) {
                $timedOut = $true
                $process.Kill($true)
                $process.WaitForExit()
                break
            }

            foreach ($stream in @('stdout', 'stderr')) {
                $read = if ($stream -eq 'stdout') { $stdout } else { $stderr }
                if ($null -eq $read -or -not $read.IsCompleted) {
                    continue
                }

                $line = $read.GetAwaiter().GetResult()
                if ($null -eq $line) {
                    if ($stream -eq 'stdout') { $stdout = $null } else { $stderr = $null }
                    continue
                }

                $lines.Add($line)
                $log.WriteLine("[$stream] $line")
                if ($line.Contains('NVX-GUEST-BOOT-OK: alpine')) {
                    $booted = $true
                }
                if ($booted -and -not $commandSent -and $Expected -eq 'fixed') {
                    # The expected marker is not contiguous in the echoed command.
                    $process.StandardInput.WriteLine("printf 'MXC_%s\n' 'PROBE_PASS'; /sbin/nvx-exit 0")
                    $process.StandardInput.Flush()
                    $commandSent = $true
                }
                if ($stream -eq 'stdout') {
                    $stdout = $process.StandardOutput.ReadLineAsync()
                } else {
                    $stderr = $process.StandardError.ReadLineAsync()
                }
            }
            Start-Sleep -Milliseconds 25
        }

        if ($timedOut) {
            throw "OpenVMM timed out after $TimeoutSeconds seconds; see $LogPath"
        }
        $remaining = [Math]::Max(0, ($TimeoutSeconds * 1000) - [int] $timer.ElapsedMilliseconds)
        if (-not $process.WaitForExit($remaining)) {
            throw "OpenVMM did not exit within $TimeoutSeconds seconds; see $LogPath"
        }
        $output = $lines -join "`n"
        if ($output -notmatch '--cpu-profile host selected intel\.host\.v1') {
            throw "OpenVMM did not report selecting the host profile; see $LogPath"
        }

        if ($Expected -eq 'baseline') {
            if ($process.ExitCode -eq 0 -or $booted -or
                $output -notmatch 'E_CPU_UNLISTED' -or
                $output -notmatch 'CPUID 0xd\.17' -or
                $output -notmatch 'CPUID 0xd\.18' -or
                $output -notmatch 'CPUID 0x1d\.1') {
                throw "Baseline did not reproduce the reported AMX failure; see $LogPath"
            }
        } elseif ($process.ExitCode -ne 0 -or -not $booted -or -not $commandSent -or
                  $output -notmatch '(?m)^MXC_PROBE_PASS\r?$' -or
                  $output -match 'E_CPU_UNLISTED') {
            throw "Fixed runtime did not boot and run the guest command cleanly; see $LogPath"
        }
    } finally {
        if ($started -and -not $process.HasExited) {
            $process.Kill($true)
            $process.WaitForExit()
        }
        $log.Dispose()
        $process.Dispose()
    }
}

if ($MyInvocation.InvocationName -eq '.') {
    return
}

if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    throw 'OutputDirectory is required.'
}

$logDirectory = Join-Path $OutputDirectory 'logs'
New-Item -ItemType Directory -Force -Path $logDirectory | Out-Null
$cpu = Get-CimInstance Win32_Processor
$os = Get-CimInstance Win32_OperatingSystem
$identifier = Get-ItemPropertyValue 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0' -Name 'Identifier'
Write-Host "CPU: $($cpu.Name); $identifier; OS build: $($os.BuildNumber)"
if ($cpu.Name -notmatch '6973P-C' -or
    $identifier -notmatch 'Family 6 Model 173 Stepping 1' -or
    $os.BuildNumber -ne '26200') {
    throw 'Inconclusive: the runner is not the reported Xeon 6973P-C / Windows 25H2 host.'
}
$feature = Get-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform
$computerSystem = Get-CimInstance Win32_ComputerSystem
if ($feature.State -ne 'Enabled' -or -not $computerSystem.HypervisorPresent) {
    throw 'Inconclusive: Windows Hypervisor Platform or the hypervisor is unavailable.'
}
Write-Host 'Windows Hypervisor Platform is enabled and the hypervisor is running.'

$releases = @(
    @{
        Name = 'baseline'
        Tag = 'v0.1.0-dev.0430ce79d125'
        Sha256 = '219a669cd5746004c2a4bfa7044c377ee2b6a640fe755f5723da18ae14dea3dc'
        Revision = 'c6d97c529986c0b3b1bf1fd7f00406654cdeee67'
    },
    @{
        Name = 'fixed'
        Tag = 'v0.1.0-dev.733a7031e655'
        Sha256 = 'd80ccf0e799070ce50278700abc721925b564c171a0ee687000707059b9b8679'
        Revision = '90f9e61807744548cb2d0d1424d01959cae06950'
    }
)

foreach ($release in $releases) {
    $directory = Join-Path $OutputDirectory $release.Name
    New-Item -ItemType Directory -Force -Path $directory | Out-Null
    $archive = Join-Path $directory 'nvx-windows-whp.zip'
    $url = "https://github.com/microsoft/nvx/releases/download/$($release.Tag)/nvx-0.1.0-windows-whp.zip"
    Invoke-WebRequest -Uri $url -OutFile $archive
    $digest = (Get-FileHash -Algorithm SHA256 -LiteralPath $archive).Hash
    if ($digest -ne $release.Sha256) {
        throw "Unexpected SHA-256 for $($release.Tag): $digest"
    }
    Expand-Archive -LiteralPath $archive -DestinationPath $directory
    $root = Join-Path $directory 'nvx-0.1.0-windows-whp'
    $provenance = Get-Content -Raw (Join-Path $root 'provenance\openvmm.provenance.json') | ConvertFrom-Json
    $openvmm = Join-Path $root 'bin\openvmm.exe'
    if ($provenance.source_revision -ne $release.Revision -or
        (Get-FileHash -Algorithm SHA256 -LiteralPath $openvmm).Hash -ne $provenance.executable_sha256) {
        throw "OpenVMM provenance does not match $($release.Tag)."
    }
    $release.Root = $root
    $release.Executable = $openvmm
    Write-Host "$($release.Name): $($release.Tag), OpenVMM $($release.Revision), archive SHA-256 $digest"
}

foreach ($release in $releases) {
    $arguments = @(
        '--single-process', '--machine', 'microvm', '--processors', '1',
        '--hypervisor', 'whp', '--memory', '128M',
        '--kernel', (Join-Path $release.Root 'guest\vmlinux'),
        '--initrd', (Join-Path $release.Root 'guest\initramfs.cpio.gz'),
        '--virtio-console', 'console', '--cpu-profile', 'host'
    )
    $count = if ($release.Name -eq 'fixed') { 5 } else { 1 }
    for ($iteration = 1; $iteration -le $count; $iteration++) {
        $logPath = Join-Path $logDirectory "$($release.Name)-$iteration.log"
        Write-Host "Running $($release.Name) cold boot $iteration of $count"
        Invoke-ProfileBoot -Executable $release.Executable -ArgumentList $arguments `
            -LogPath $logPath -Expected $release.Name
    }
}

Write-Host 'PASS: baseline reproduced the AMX failure and five fixed host-profile boots executed a guest command.'
Write-Host 'This standalone OpenVMM probe does not test the MXC signed bundle or snapshot lifecycle.'
