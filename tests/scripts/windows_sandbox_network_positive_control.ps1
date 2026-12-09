# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

# Runs only in the disposable, unrestricted network-control VM.
$ErrorActionPreference = 'Stop'
try {
    $probe = Get-Content 'C:\MxcNetworkFixture\probe.json' -Raw | ConvertFrom-Json
    $ipv6Available = @(Get-NetRoute -AddressFamily IPv6 -ErrorAction Stop |
        Where-Object DestinationPrefix -EQ '::/0').Count -ne 0
    $endpoints = @($probe.hostEndpoint, $probe.externalEndpoint)
    if ($ipv6Available) { $endpoints += $probe.externalIpv6Endpoint }
    foreach ($endpoint in $endpoints) {
        $client = [Net.Sockets.TcpClient]::new(([Net.IPAddress]::Parse($endpoint.address)).AddressFamily)
        try {
            $connect = $client.ConnectAsync([string]$endpoint.address, [int]$endpoint.port)
            if (-not $connect.Wait(5000)) { throw "TCP control timed out: $($endpoint.address):$($endpoint.port)" }
            $connect.GetAwaiter().GetResult()
        } finally { $client.Dispose() }
    }
    $client = [Net.Sockets.UdpClient]::new()
    try {
        $client.Client.ReceiveTimeout = 5000
        $client.Connect([string]$probe.externalUdpEndpoint.address, [int]$probe.externalUdpEndpoint.port)
        $packet = [byte[]]::new(48)
        $packet[0] = 27
        [void]$client.Send($packet, $packet.Length)
        $peer = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
        $reply = $client.Receive([ref]$peer)
        if ($reply.Length -lt 48 -or ($reply[0] -band 7) -ne 4) {
            throw 'External UDP control returned no valid NTP server response.'
        }
    } finally { $client.Dispose() }
    $result = @{ passed = $true; ipv6Available = $ipv6Available }
} catch {
    $result = @{ passed = $false; error = $_.Exception.Message }
} finally {
    try {
        $json = $result | ConvertTo-Json -Compress
        [IO.File]::WriteAllText('C:\MxcNetworkResults\result.tmp', $json)
        [IO.File]::Move('C:\MxcNetworkResults\result.tmp', 'C:\MxcNetworkResults\result.json')
    } finally { & "$env:WINDIR\System32\shutdown.exe" /s /t 0 /f }
}
