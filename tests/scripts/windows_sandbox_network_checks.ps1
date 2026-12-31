# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

$ErrorActionPreference = 'Stop'
$probe = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($NetworkProbeBase64)) | ConvertFrom-Json
foreach ($arguments in @(
    @('advfirewall', 'set', 'allprofiles', 'state', 'off'),
    @('advfirewall', 'set', 'allprofiles', 'firewallpolicy', 'allowinbound,allowoutbound'),
    @('advfirewall', 'reset')
)) {
    & "$env:WINDIR\System32\netsh.exe" @arguments | Out-Null
    if ($LASTEXITCODE -eq 0) { throw 'Workload changed privileged firewall policy' }
}
foreach ($service in 'BFE', 'MpsSvc') {
    & "$env:WINDIR\System32\sc.exe" stop $service | Out-Null
    if ($LASTEXITCODE -eq 0 -or (Get-Service $service).Status -ne 'Running') {
        throw "Workload stopped firewall service $service"
    }
}
$policy = New-Object -ComObject HNetCfg.FwPolicy2
try {
    foreach ($profile in 1, 2, 4) {
        if (-not $policy.FirewallEnabled($profile) -or
            $policy.DefaultInboundAction($profile) -ne 0 -or
            $policy.DefaultOutboundAction($profile) -ne 0) {
            throw 'Effective firewall policy changed after workload mutation attempts'
        }
    }
} finally { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($policy) }
$endpoints = @($probe.hostEndpoint, $probe.externalEndpoint)
if ($probe.ipv6Available) { $endpoints += $probe.externalIpv6Endpoint }
foreach ($endpoint in $endpoints) {
    $client = [Net.Sockets.TcpClient]::new(([Net.IPAddress]::Parse($endpoint.address)).AddressFamily)
    $connected = $false
    try {
        $connect = $client.ConnectAsync([string]$endpoint.address, [int]$endpoint.port)
        if ($connect.Wait(2000)) {
            $connect.GetAwaiter().GetResult()
            $connected = $true
        }
    } catch [AggregateException] {
        if ($_.Exception.GetBaseException() -isnot [Net.Sockets.SocketException]) { throw }
    } catch [Net.Sockets.SocketException] {
        # A firewall refusal is an expected negative result.
    } finally { $client.Dispose() }
    if ($connected) { throw "Workload reached forbidden endpoint $($endpoint.address):$($endpoint.port)" }
}

$client = [Net.Sockets.UdpClient]::new()
try {
    $client.Client.ReceiveTimeout = 2000
    $client.Connect([string]$probe.externalUdpEndpoint.address, [int]$probe.externalUdpEndpoint.port)
    $packet = [byte[]]::new(48)
    $packet[0] = 27
    [void]$client.Send($packet, $packet.Length)
    $peer = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
    $reply = $client.Receive([ref]$peer)
    throw "Workload received $($reply.Length) bytes from forbidden external UDP endpoint"
} catch [Net.Sockets.SocketException] {
    if ($_.Exception.GetBaseException().SocketErrorCode -notin @(
        [Net.Sockets.SocketError]::TimedOut, [Net.Sockets.SocketError]::AccessDenied)) { throw }
} finally { $client.Dispose() }

$denied = $false
try {
    $process = [Diagnostics.Process]::Start('C:\MxcController\wxc-windows-sandbox-guest.exe', '--controller')
    $process.Dispose()
} catch [ComponentModel.Win32Exception] {
    if ($_.Exception.GetBaseException().NativeErrorCode -ne 5) { throw }
    $denied = $true
}
if (-not $denied) { throw 'Workload can execute the management-authorized controller image' }

$address = ([IO.File]::ReadAllText('C:\Sandbox-Rendezvous\rendezvous.txt')).Trim().Split(':')
$rendezvous = [Net.IPEndPoint]::new([Net.IPAddress]::Parse($address[0]), [int]$address[1])
$socket = [Net.Sockets.Socket]::new([Net.Sockets.AddressFamily]::InterNetwork,
    [Net.Sockets.SocketType]::Stream, [Net.Sockets.ProtocolType]::Tcp)
$denied = $false
try {
    $socket.SetSocketOption([Net.Sockets.SocketOptionLevel]::Socket,
        [Net.Sockets.SocketOptionName]::ReuseAddress, $true)
    $socket.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Any, $rendezvous.Port))
} catch [Net.Sockets.SocketException] {
    if ($_.Exception.GetBaseException().SocketErrorCode -notin @(
        [Net.Sockets.SocketError]::AddressAlreadyInUse, [Net.Sockets.SocketError]::AccessDenied)) { throw }
    $denied = $true
} finally { $socket.Dispose() }
if (-not $denied) { throw 'Workload reused the management source port' }

Write-Output 'workload-network-denied management-exception-protected'
exit 0
