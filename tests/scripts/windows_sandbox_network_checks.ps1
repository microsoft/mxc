# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

$ErrorActionPreference = 'Stop'
$probe = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($NetworkProbeBase64)) | ConvertFrom-Json
foreach ($endpoint in @($probe.hostEndpoint, $probe.externalEndpoint)) {
    $client = [Net.Sockets.TcpClient]::new()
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

& "$env:WINDIR\System32\netsh.exe" advfirewall set allprofiles state off | Out-Null
if ($LASTEXITCODE -eq 0) { throw 'Workload changed privileged firewall state' }
Write-Output 'workload-network-denied management-exception-protected'
exit 0
