# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

# Runs only in the disposable, unrestricted network-control VM.
$ErrorActionPreference = 'Stop'
try {
    $probe = Get-Content 'C:\MxcNetworkFixture\probe.json' -Raw | ConvertFrom-Json
    foreach ($endpoint in @($probe.hostEndpoint, $probe.externalEndpoint)) {
        $client = [Net.Sockets.TcpClient]::new()
        try {
            $connect = $client.ConnectAsync([string]$endpoint.address, [int]$endpoint.port)
            if (-not $connect.Wait(5000)) { throw "TCP control timed out: $($endpoint.address):$($endpoint.port)" }
            $connect.GetAwaiter().GetResult()
        } finally { $client.Dispose() }
    }
    $result = @{ passed = $true }
} catch {
    $result = @{ passed = $false; error = $_.Exception.Message }
} finally {
    try {
        $json = $result | ConvertTo-Json -Compress
        [IO.File]::WriteAllText('C:\MxcNetworkResults\result.tmp', $json)
        [IO.File]::Move('C:\MxcNetworkResults\result.tmp', 'C:\MxcNetworkResults\result.json')
    } finally { & "$env:WINDIR\System32\shutdown.exe" /s /t 0 /f }
}
