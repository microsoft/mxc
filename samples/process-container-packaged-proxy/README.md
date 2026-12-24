# Packaged proxy for a Process Container

> **Audience:** MXC consumers

This Windows x64 sample packages a desktop HTTP proxy and uses its package
family name as `processContainer.network.allowedProxyPeer`. The proxy accepts
requests for `http://model.mxc.invalid:<model-port>` and forwards them to
`http://127.0.0.1:<model-port>` on the host. It rejects other destinations,
HTTPS, and `CONNECT`. The sample includes a mock model endpoint; an existing
HTTP model server can replace it.

The proxy runs as a **packaged desktop process, not in an AppContainer**.
Package identity scopes the Process Container's proxy peer, but does not
isolate the proxy itself. The sample is educational, not a hardened proxy:
it has no authentication, request-size controls beyond server defaults,
rate limiting, or production deployment support. Other host processes may
connect to its loopback listener. Use a reviewed proxy and deployment process
for production.

The un-packaged proxy checks do not verify Windows package identity or network
enforcement; use the Process Container verification below on a supported host.

## Requirements

- A supported Process Container host and `wxc-exec.exe`; see
  [Process Container networking](../../docs/backends/process-container/networking.md).
- .NET 10 SDK, PowerShell 7, and the Windows SDK tools `MakeAppx.exe` and
  `SignTool.exe`. Python 3 is needed for the proxy-only checks. The default
  framework-dependent package also needs the ASP.NET Core 10 runtime on the
  target host.
- Permission to install a package and, for the self-signed example below, an
  administrator who can trust and later remove the test certificate in the
  local-machine certificate store. Installing that certificate changes trust
  for all users on the machine. Use a disposable test machine where possible.

The proxy binds `127.0.0.1:18080`; its manifest's firewall rule covers that
port. The mock model listens on `127.0.0.1:18081`; a second mock on port
`18082` serves as a blocked-access control. All three ports must be free.
The proxy is configured with a model port when it is packaged. Clients must
use an HTTP proxy and request the virtual host `model.mxc.invalid`; they must
not bypass the proxy for that host. The proxy maps it to host loopback without
resolving the virtual host.

## Build and install

The following is a **test-signing** workflow, not a production signing
recommendation. Substitute the absolute paths to the Windows SDK tools. Run
from this directory in PowerShell 7:

```powershell
$cert = New-SelfSignedCertificate -Type Custom -KeyUsage DigitalSignature `
    -CertStoreLocation 'Cert:\CurrentUser\My' `
    -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3', '2.5.29.19={text}') `
    -Subject ("CN=MxcProxySample-" + [guid]::NewGuid().ToString('N'))
$thumb = $cert.Thumbprint
$output = Join-Path $env:TEMP ("mxc-model-proxy-" + [guid]::NewGuid().ToString('N'))
$cerPath = Join-Path $env:TEMP ("mxc-model-proxy-" + [guid]::NewGuid().ToString('N') + '.cer')
Export-Certificate -Cert $cert -FilePath $cerPath

.\build-package.ps1 -CertificateThumbprint $thumb `
    -MakeAppx 'C:\path\to\MakeAppx.exe' -SignTool 'C:\path\to\SignTool.exe' `
    -OutputDirectory $output
```

Pass `-SelfContained` to `build-package.ps1` to include the .NET runtime in
the package instead of requiring the ASP.NET Core runtime on the target host.

In an **elevated** PowerShell session, import the public certificate, using
the exact path printed or saved in `$cerPath`:

```powershell
Import-Certificate -FilePath '<cerPath>' -CertStoreLocation 'Cert:\LocalMachine\TrustedPeople'
```

Back in the original session, install and activate the package:

```powershell
Add-AppxPackage -Path (Join-Path $output 'MxcModelProxy.msix')
$packages = @(Get-AppxPackage -Name 'Mxc.Sample.ModelProxy' | Where-Object Publisher -EQ $cert.Subject)
if ($packages.Count -ne 1) { throw 'Expected exactly one package for the test certificate.' }
$family = $packages[0].PackageFamilyName
$proxyPid = .\start-proxy.ps1 -PackageFamilyName $family
Write-Host "Proxy process ID: $proxyPid; package family: $family"
```

The package must be activated through Windows as shown; starting the
unpackaged build is not a test of package identity. The package-owned
firewall declaration is included in the manifest. Windows or organisational
policy can still prevent installation, activation, or connections.

## Verify with the mock model

In two separate terminals:

```powershell
.\mock-model.ps1
.\mock-model.ps1 -Port 18082
```

With the mock and packaged proxy running, in the original PowerShell session:

```powershell
.\verify-container.ps1 -WxcExec 'C:\path\to\wxc-exec.exe' -PackageFamilyName $family
```

The script first checks the mock and proxy from the host, then checks the
contained client can make GET and mock chat-completion POST requests through
the proxy, that another proxy
destination is rejected, and that direct access to both mock endpoints fails. Optionally
pass `-OtherPackageFamilyName` with a different installed package family to
check a started workload cannot connect to the proxy with that identity.
The verification workload sets `ui.disable: false`; it demonstrates network
restrictions, not UI isolation.

For a real model server, rebuild the package with `-ModelPort <port>`, start
the server on host IPv4 loopback, and configure a proxy-aware client to send
HTTP requests to `http://model.mxc.invalid:<port>` via
`http://127.0.0.1:18080`. The bundled verification script checks the mock
model's response and is not a generic model-server test. TLS and HTTP CONNECT
are not supported by this sample.

### Verify with Ollama

Build the package with `-ModelPort 11434` for Ollama's default host port.
Start Ollama with a locally stored model and start the blocked-control mock:

```powershell
.\mock-model.ps1 -Port 18082
```

In the original session, use the installed proxy package family and the exact
model name shown by Ollama:

```powershell
.\verify-ollama.ps1 -WxcExec 'C:\path\to\wxc-exec.exe' `
    -PackageFamilyName $family -Model 'smollm2:135m'
```

The verifier sends the fixed prompt `Hi` twice, once with streaming disabled
and once enabled. It checks both completed responses and verifies that direct
access and the other host port are blocked. Pass `-OtherPackageFamilyName`
to check a different installed package identity as well. The verifier checks
that Ollama lists the model; it does not determine whether a model uses a
remote service. Choose a local model when data must remain local.

## Cleanup

Stop the mock process and the proxy process returned by `start-proxy.ps1`.
Use the exact process ID and confirm it is still the sample process before
stopping it; process IDs can be reused. Remove the exact package:

```powershell
Remove-AppxPackage -Package $packages[0].PackageFullName
Remove-Item -LiteralPath "Cert:\CurrentUser\My\$thumb" -DeleteKey
Remove-Item -LiteralPath $cerPath
```

In an elevated session, remove **only the test certificate** using the saved
thumbprint:

```powershell
Remove-Item -LiteralPath 'Cert:\LocalMachine\TrustedPeople\<thumbprint>'
```

The package output directory is left at `$output` so it can be inspected or
removed separately.

## Proxy-only checks

These checks do not install a package or exercise Process Container:

```powershell
dotnet build .\Proxy\Proxy.csproj
python .\test_proxy.py
```
