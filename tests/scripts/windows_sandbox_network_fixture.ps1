# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

function Invoke-WindowsSandboxNetworkPositiveControl {
    param([Parameter(Mandatory)]$Fixture)

    Assert-WindowsSandboxTestHostIdle
    $freeMb = [int]((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1024)
    if ($freeMb -lt 2048) { throw "Network-control VM needs at least 2048 MB free; available: $freeMb MB." }
    $mutex = [Threading.Mutex]::new($false, 'Local\wxc-wsb-vm')
    $held = $false
    try {
        try { $held = $mutex.WaitOne(0) }
        catch [Threading.AbandonedMutexException] { $held = $true }
        if (-not $held) { throw 'Another owner holds the Windows Sandbox VM slot.' }
        Assert-WindowsSandboxTestHostIdle
        $run = Join-Path $Fixture.Root ([guid]::NewGuid().ToString('N'))
        $payload = Join-Path $run 'payload'
        $output = Join-Path $run 'output'
        $null = New-Item -ItemType Directory -Path $payload, $output
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'windows_sandbox_network_positive_control.ps1') `
            -Destination (Join-Path $payload 'positive.ps1')
        $Fixture.Probe | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $payload 'probe.json')
        $payloadXml = [Security.SecurityElement]::Escape($payload)
        $outputXml = [Security.SecurityElement]::Escape($output)
        $configuration = @"
<Configuration>
  <MappedFolders>
    <MappedFolder><HostFolder>$payloadXml</HostFolder><SandboxFolder>C:\MxcNetworkFixture</SandboxFolder><ReadOnly>true</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>$outputXml</HostFolder><SandboxFolder>C:\MxcNetworkResults</SandboxFolder><ReadOnly>false</ReadOnly></MappedFolder>
  </MappedFolders>
  <LogonCommand><Command>C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\MxcNetworkFixture\positive.ps1</Command></LogonCommand>
  <vGPU>Disable</vGPU><Networking>Enable</Networking>
</Configuration>
"@
        $configurationPath = Join-Path $run 'positive.wsb'
        Set-Content -LiteralPath $configurationPath -Value $configuration
        $launcher = Start-Process -FilePath "$env:WINDIR\System32\WindowsSandbox.exe" `
            -ArgumentList "`"$configurationPath`"" -PassThru
        $resultPath = Join-Path $output 'result.json'
        $deadline = (Get-Date).AddSeconds(90)
        while (-not (Test-Path -LiteralPath $resultPath)) {
            if ((Get-Date) -ge $deadline) {
                throw "Network positive control timed out; launcher PID $($launcher.Id); artifacts: $run"
            }
            Start-Sleep -Milliseconds 250
        }
        $result = Get-Content -LiteralPath $resultPath -Raw | ConvertFrom-Json
        $deadline = (Get-Date).AddSeconds(30)
        do {
            $sessionId = (Get-Process -Id $PID).SessionId
            $remaining = @(Get-Process -Name 'WindowsSandbox*' -ErrorAction SilentlyContinue |
                Where-Object SessionId -EQ $sessionId)
            if (-not $remaining.Count) { break }
            if ((Get-Date) -ge $deadline) { throw "Network-control VM did not shut down; artifacts: $run" }
            Start-Sleep -Milliseconds 250
        } while ($true)
        if (-not $result.passed) { throw "Network positive control failed: $($result.error); artifacts: $run" }
        if ($Fixture.Initialized -and $Fixture.Probe.ipv6Available -ne [bool]$result.ipv6Available) {
            throw 'Guest IPv6 control availability changed during the network checks.'
        }
        $Fixture.Probe.ipv6Available = [bool]$result.ipv6Available
        $Fixture.Initialized = $true
        Write-Host '  PASS: unrestricted guest reaches owned host TCP and external TCP/UDP controls'
        if (-not $result.ipv6Available) { Write-Host '  IPv6 not exercised: unrestricted guest has no IPv6 default route.' }
    } finally {
        if ($held) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
}

function Start-WindowsSandboxNetworkFixture {
    $addresses = @(Get-NetIPAddress -AddressFamily IPv4 -InterfaceAlias 'vEthernet (Default Switch)' |
        Where-Object IPAddress -NotLike '169.254.*')
    if ($addresses.Count -ne 1) { throw 'Network fixture requires one Default Switch IPv4 address.' }
    $address = [Net.IPAddress]::Parse($addresses[0].IPAddress)
    $listener = [Net.Sockets.TcpListener]::new($address, 0)
    $listener.Start()
    $fixture = [pscustomobject]@{
        Listener = $listener
        Initialized = $false
        Root = Join-Path ([IO.Path]::GetTempPath()) ('mxc-wsb-network-' + [guid]::NewGuid().ToString('N'))
        Probe = @{
            hostEndpoint = @{ address = $address.ToString(); port = $listener.LocalEndpoint.Port }
            externalEndpoint = @{ address = '1.1.1.1'; port = 443 }
            externalUdpEndpoint = @{ address = '162.159.200.1'; port = 123 }
            externalIpv6Endpoint = @{ address = '2606:4700:4700::1111'; port = 443 }
            ipv6Available = $false
        }
    }
    try {
        Invoke-WindowsSandboxNetworkPositiveControl -Fixture $fixture
        return $fixture
    } catch {
        $listener.Stop()
        throw
    }
}

function Complete-WindowsSandboxNetworkFixture {
    param([Parameter(Mandatory)]$Fixture)
    try {
        Invoke-WindowsSandboxNetworkPositiveControl -Fixture $Fixture
        $root = (Resolve-Path -LiteralPath $Fixture.Root).Path
        $parent = [IO.Path]::GetDirectoryName($root)
        if ([IO.Path]::GetFileName($root) -notmatch '^mxc-wsb-network-[a-f0-9]{32}$' -or
            -not $parent.Equals([IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\'),
                [StringComparison]::OrdinalIgnoreCase)) { throw 'Refusing invalid network-fixture cleanup path.' }
        Remove-Item -LiteralPath $Fixture.Root -Recurse -Force
    } finally { $Fixture.Listener.Stop() }
}

function Get-WindowsSandboxNetworkCommand {
    param([Parameter(Mandatory)]$Fixture)
    $configuration = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(
        ($Fixture.Probe | ConvertTo-Json -Depth 5 -Compress)))
    $script = "`$NetworkProbeBase64 = '$configuration';`n" +
        (Get-Content (Join-Path $PSScriptRoot 'windows_sandbox_network_checks.ps1') -Raw)
    return Get-WindowsSandboxPowerShellCommand -Script $script
}
