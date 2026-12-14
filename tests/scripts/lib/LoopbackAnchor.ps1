# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
#
# LoopbackAnchor.ps1 — host-side loopback HTTP anchor for Windows network tests.
#
# An isolated session is a separate OS logon session on the same machine, so a
# host loopback listener is reachable from inside it. Anchoring the positive
# network oracle here keeps it hermetic: it asserts the session's network
# posture rather than the runner's outbound internet access.

# Binds an ephemeral loopback port and serves a fixed body from a background
# runspace, so the caller can stay blocked on a sandbox exec while the
# contained process connects back. Returns $null if the port cannot be bound.
function Start-LoopbackAnchor {
    param(
        [System.Net.IPAddress]$BindAddress = [System.Net.IPAddress]::Loopback,
        [string]$Body = 'MXC-ISO-LOOPBACK-ANCHOR'
    )

    # Bind port 0 and read back what the OS assigned, rather than reserving a
    # port up front and re-binding it: another process can take the port in
    # between, and the anchor then answers on a socket nobody can reach.
    $listener = [System.Net.Sockets.TcpListener]::new($BindAddress, 0)
    if ($BindAddress.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        $listener.Server.DualMode = $false
    }
    try {
        $listener.Start()
    } catch {
        return $null
    }
    $port = $listener.LocalEndpoint.Port
    $ps = [PowerShell]::Create()
    [void]$ps.AddScript({
        param($l, $body)
        $response = [Text.Encoding]::ASCII.GetBytes(
            "HTTP/1.1 200 OK`r`nContent-Type: text/plain`r`nContent-Length: $($body.Length)`r`nConnection: close`r`n`r`n$body")
        while ($true) {
            try {
                $client = $l.AcceptTcpClient()
                $stream = $client.GetStream()
                # Read whatever request line the client sent before replying;
                # curl will not report success if the peer resets first.
                $stream.ReadTimeout = 2000
                $buf = New-Object byte[] 1024
                try { [void]$stream.Read($buf, 0, $buf.Length) } catch {}
                $stream.Write($response, 0, $response.Length)
                $stream.Flush()
                $client.Close()
            } catch { break }
        }
    }).AddArgument($listener).AddArgument($Body)
    $handle = $ps.BeginInvoke()
    return [pscustomobject]@{
        Port = $port
        Url  = ([UriBuilder]::new('http', $BindAddress.ToString(), $port)).Uri.AbsoluteUri
        Body = $Body
        Stop = {
            try { $listener.Stop() } catch {}
            try { [void]$ps.EndInvoke($handle) } catch {}
            try { $ps.Dispose() } catch {}
        }.GetNewClosure()
    }
}

function Stop-LoopbackAnchor {
    param($Anchor)
    if ($null -eq $Anchor) { return }
    & $Anchor.Stop
}

# The anchor's response body confirms that the sandbox reached it.
function Get-LoopbackAnchorCommand {
    param(
        [Parameter(Mandatory)][string]$Url,
        [int]$TimeoutSec = 15,
        [switch]$UseProxyEnvironment,
        [string[]]$AdditionalArguments = @()
    )
    $curl = Join-Path $env:SystemRoot 'System32\curl.exe'
    $noProxy = if ($UseProxyEnvironment) { '' } else { ' --noproxy "*"' }
    $extra = foreach ($argument in $AdditionalArguments) {
        if ($argument.Contains('"')) { throw 'Additional curl arguments must not contain double quotes.' }
        '"' + $argument + '"'
    }
    $command = "`"$curl`" --silent --show-error --fail$noProxy --max-time $TimeoutSec `"$Url`""
    if ($extra) { $command += ' ' + ($extra -join ' ') }
    # Preserve curl's quotes for both direct creation and an outer cmd.exe /c.
    "cmd.exe /d /s /c `"$command`""
}
