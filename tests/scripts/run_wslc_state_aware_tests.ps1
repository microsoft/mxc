# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

<#
.SYNOPSIS
    Runs WSLc state-aware lifecycle E2E tests. Companion to
    run_wslc_all_tests.ps1 -- that script asserts the one-shot path; this
    script asserts the CLI-routed state-aware path (multi-invocation provision
    -> start -> exec* -> stop -> deprovision driven through the long-lived
    `wxc-wslc-daemon`).

.DESCRIPTION
    Each test invokes wxc-exec.exe with lifecycle routing in --operation /
    --container-id / --session-id and a base64-encoded phase-specific request
    payload.
    Provision / start / stop / deprovision return a JSON envelope on stdout
    (asserted on `result` / `error`); a successful exec streams the script's
    own stdout (relayed from the daemon) and exits with the script's exit code.
    Because the daemon owns the live WslcSession / WslcContainer handles, exec
    against a provisioned+started sandbox hits a WARM container:
    the tests prove this two ways -- (1) in-container state (a /tmp marker)
    written by one exec is visible to a later, separate wxc-exec invocation,
    and (2) after the last sandbox is deprovisioned the daemon idles out and
    exits on its own.

    Explicit-session tests cover shared sandboxes and independent lifetimes
    for identically sized VMs, plus guest CPU and memory for different sizing.
    GPU passthrough enforcement is not verified by this suite.
    The cold-store regression warms one private store and requires registry access.

    Requires: Windows 11, WSL2, the WSLC SDK runtime (wslcsdk.dll staged next
    to the binaries), registry access or an already-cached alpine:latest, and a
    wxc-exec.exe + wxc-wslc-daemon.exe
    built with `--features wslc`. Cannot run in GitHub Actions CI.

    Prerequisite probes (skip, not fail, if missing):
      - wxc-wslc-daemon.exe present next to wxc-exec.exe
      - a state-aware provision does not return `backend_unavailable`
        (catches feature-flag-off builds and a missing WSLC runtime). A
        running daemon that speaks another control protocol version fails
        the run instead.

    To make the idle-teardown assertion observable in a test run this script
    shortens the daemon's idle watchdog via the
    MXC_WSLC_DAEMON_IDLE_TIMEOUT_SECS / MXC_WSLC_DAEMON_IDLE_POLL_SECS env
    overrides. They are set in this process's environment BEFORE the first
    provision so the spawned daemon inherits them.

.PARAMETER WxcExecPath
    Path to wxc-exec.exe. Default probes the host-arch target release/debug dirs.

.PARAMETER ConfigDir
    Directory holding the state-aware request fixtures. Defaults to
    <repo>/tests/configs.

.PARAMETER Debug
    Probe the debug target dir and pass --debug to wxc-exec.

.PARAMETER SkipSetup
    Skip the image-cache warming preflight. The provision fixtures declare deny
    egress, so daemon store slots 0 through 2 must already contain the images.
    The cold-store regression still warms its own isolated store.

.EXAMPLE
    .\run_wslc_state_aware_tests.ps1
    .\run_wslc_state_aware_tests.ps1 -WxcExecPath C:\test\wxc-exec.exe -SkipSetup
#>

param(
    [string]$WxcExecPath,
    [string]$ConfigDir,
    [switch]$Debug,
    [switch]$SkipSetup
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)

# ---------------- Locate wxc-exec.exe + daemon ----------------

# Find binary -- prefer explicit path, then probe target-specific and default
# dirs. Use the host arch to determine which target to use. 
$Target = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') {
    'aarch64-pc-windows-msvc'
} else {
    'x86_64-pc-windows-msvc'
}
$Prof = if ($Debug) { "debug" } else { "release" }

if ($WxcExecPath) {
    $WxcExec = $WxcExecPath
} else {
    $CandidatePaths = @(
        (Join-Path $RepoRoot "src\target\$Target\$Prof\wxc-exec.exe"),
        (Join-Path $RepoRoot "src\target\$Prof\wxc-exec.exe")
    )
    $WxcExec = $CandidatePaths | Where-Object { Test-Path $_ } | Select-Object -First 1
}

if (-not $WxcExec -or -not (Test-Path $WxcExec)) {
    Write-Host "ERROR: wxc-exec.exe not found." -ForegroundColor Red
    Write-Host "Build with: cargo build --features wslc $(if (-not $Debug) { '--release ' })--target $Target" -ForegroundColor Yellow
    Write-Host "Or pass -WxcExecPath explicitly." -ForegroundColor Yellow
    exit 1
}

Write-Host "`nWSLc State-Aware E2E Tests" -ForegroundColor Cyan
Write-Host "==========================" -ForegroundColor Cyan
Write-Host "Binary: $WxcExec`n" -ForegroundColor Gray

# ---------------- Prerequisite probes ----------------

$DaemonExe = Join-Path (Split-Path -Parent $WxcExec) "wxc-wslc-daemon.exe"
if (-not (Test-Path $DaemonExe)) {
    Write-Host "SKIPPED: wxc-wslc-daemon.exe not found next to wxc-exec.exe ($DaemonExe)" -ForegroundColor Yellow
    Write-Host "  Build it with: cargo build -p mxc-sdk --bin wxc-wslc-daemon --features wslc $(if (-not $Debug) { '--release ' })--target $Target" -ForegroundColor Yellow
    exit 0
}
$DaemonProcName = "wxc-wslc-daemon"

# Shorten the daemon idle watchdog so the idle-teardown test observes a
# self-exit in seconds rather than the 5-minute production default. Set in
# THIS process's env so the daemon (spawned by the first phase's wxc-exec,
# which inherits our environment) picks them up.
$script:IdleTimeoutSecs = 20
$script:IdlePollSecs = 5
$env:MXC_WSLC_DAEMON_IDLE_TIMEOUT_SECS = "$script:IdleTimeoutSecs"
$env:MXC_WSLC_DAEMON_IDLE_POLL_SECS = "$script:IdlePollSecs"

if (-not $ConfigDir) {
    $ConfigDir = Join-Path $RepoRoot "tests\configs"
}

# ---------------- Image pre-pull preflight ----------------

# Warm stores for the implicit session and two explicit sessions; isolated
# provisions cannot pull images into a cold store.
if (-not $SkipSetup) {
    $SetupScript = Join-Path $RepoRoot "scripts\setup-wslc.ps1"
    if (Test-Path $SetupScript) {
        Write-Host "Pre-pulling WSLc images (pass -SkipSetup to skip)..." -ForegroundColor Cyan
        & $SetupScript -WxcExecPath $WxcExec -Image @("alpine:latest", "python:3.12-alpine") -DaemonSlots 3 -Force
        if ($LASTEXITCODE -ne 0) {
            Write-Host "ERROR: setup-wslc.ps1 failed to warm daemon store slots 0 through 2." -ForegroundColor Red
            Write-Host "  The lifecycle fixtures provision with the isolated posture, which refuses a" -ForegroundColor Yellow
            Write-Host "  registry pull, so a cold slot fails every provision rather than pulling." -ForegroundColor Yellow
            Write-Host "  Resolve the setup failure above, or pass -SkipSetup if all three slots are warm." -ForegroundColor Yellow
            exit 1
        }
        Write-Host ""
    } else {
        Write-Host "WARN: $SetupScript not found; assuming images are pre-pulled." -ForegroundColor Yellow
    }
}

# ---------------- Helpers ----------------

function ConvertTo-StateAwareInvocation {
    param(
        [hashtable]$Request,
        [string]$ConfigFile,
        [string]$SandboxId,
        [string]$SessionId,
        [int]$WindowsPort
    )

    if ($ConfigFile) {
        $path = Join-Path $ConfigDir $ConfigFile
        if (-not (Test-Path $path)) { throw "Config fixture not found: $path" }
        $json = Get-Content $path -Raw
        if ($json -match '\{\{SANDBOX_ID\}\}') {
            if (-not $SandboxId) {
                throw "Fixture $ConfigFile contains {{SANDBOX_ID}} but -SandboxId was not supplied"
            }
            if ($json -match 'wslc:\{\{SANDBOX_ID\}\}' -and -not $SandboxId.StartsWith('wslc:')) {
                throw "Fixture $ConfigFile requires a wslc: sandbox ID"
            }
            $json = $json -replace 'wslc:\{\{SANDBOX_ID\}\}', $SandboxId
            $json = $json -replace '\{\{SANDBOX_ID\}\}', $SandboxId
        }

        if ($json -match '\{\{SESSION_ID\}\}') {
            if (-not $SessionId) {
                throw "Fixture $ConfigFile contains {{SESSION_ID}} but -SessionId was not supplied"
            }
            if (-not $SessionId.StartsWith('wslcsess:')) {
                throw "Fixture $ConfigFile requires a wslcsess: session ID, got '$SessionId'"
            }
            $json = $json -replace '\{\{SESSION_ID\}\}', $SessionId
        }
        try {
            $requestObject = $json | ConvertFrom-Json
        } catch {
            throw "Config fixture is not valid JSON: $path ($($_.Exception.Message))"
        }

        # The fixture carries a schema-valid default so the static config corpus
        # still validates; a caller that needs a port nothing else owns
        # overrides it here.
        if ($WindowsPort) {
            $mappings = $requestObject.wslc.provision.portMappings
            if (-not $mappings) {
                throw "Fixture $ConfigFile has no wslc.provision.portMappings to override"
            }
            foreach ($mapping in $mappings) { $mapping.windowsPort = $WindowsPort }
        }
    } elseif ($Request) {
        $requestObject = $Request.Clone()
        if (-not $Request.ContainsKey('version')) {
            $requestObject['version'] = '1.0.0'
        }
    } else {
        throw "State-aware invocation requires either -Request or -ConfigFile"
    }

    if ($requestObject -is [System.Collections.IDictionary]) {
        $phaseKey = $requestObject.Keys | Where-Object { $_ -ceq 'phase' } | Select-Object -First 1
        if ($null -eq $phaseKey) { throw "State-aware request must contain a string 'phase'" }
        $phase = $requestObject[$phaseKey]
        $null = $requestObject.Remove($phaseKey)
    } else {
        $phaseProperty = $requestObject.PSObject.Properties |
            Where-Object { $_.Name -ceq 'phase' } |
            Select-Object -First 1
        if ($null -eq $phaseProperty) { throw "State-aware request must contain a string 'phase'" }
        $phase = $phaseProperty.Value
        $requestObject.PSObject.Properties.Remove($phaseProperty.Name)
    }
    if ($phase -isnot [string]) { throw "State-aware request must contain a string 'phase'" }

    $targetMember = switch ($phase) {
        'provision-session' { $null }
        'provision' { $null }
        'deprovision-session' { 'sessionId' }
        default { 'sandboxId' }
    }
    $targetFlag = switch ($targetMember) {
        'sessionId' { '--session-id' }
        'sandboxId' { '--container-id' }
        default { $null }
    }

    $routingId = $null
    if ($targetMember) {
        if ($requestObject -is [System.Collections.IDictionary]) {
            $targetKey = $requestObject.Keys |
                Where-Object { $_ -ceq $targetMember } |
                Select-Object -First 1
            if ($null -eq $targetKey) {
                throw "State-aware '$phase' request must contain a string '$targetMember'"
            }
            $routingId = $requestObject[$targetKey]
            $null = $requestObject.Remove($targetKey)
        } else {
            $targetProperty = $requestObject.PSObject.Properties |
                Where-Object { $_.Name -ceq $targetMember } |
                Select-Object -First 1
            if ($null -eq $targetProperty) {
                throw "State-aware '$phase' request must contain a string '$targetMember'"
            }
            $routingId = $targetProperty.Value
            $requestObject.PSObject.Properties.Remove($targetProperty.Name)
        }
        if ($routingId -isnot [string]) {
            throw "State-aware '$phase' request must contain a string '$targetMember'"
        }
    }

    $json = $requestObject | ConvertTo-Json -Compress -Depth 12
    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($json))
    @{
        Operation    = [string]$phase
        TargetFlag   = $targetFlag
        TargetId     = $routingId
        SandboxId    = if ($targetMember -eq 'sandboxId') { $routingId } else { $null }
        ConfigBase64 = $b64
    }
}

# Launch one state-aware phase and return without waiting, so a caller can start
# another phase while this one is still running. Complete it with Wait-StateAware.
# With -WriteStdin the handle's Stdin is a writable stream the caller writes and
# closes; with -StdinFile, cmd.exe redirects that file (or NUL) onto stdin, as
# `wxc-exec ... < file` would.
#
# Drive wxc-exec via System.Diagnostics.Process rather than Start-Process
# -Wait: the state-aware phase process exits as soon as it has driven the
# daemon, but the daemon lives on. Start-Process -Wait does a process-tree
# (job-object) wait and would block until the surviving daemon also exits.
# WaitForExit()/ReadToEnd() here wait only on the direct phase process (the
# daemon does not inherit its stdio), matching how real SDK callers behave;
# capturing stderr this way also keeps wxc-exec's warnings off PowerShell's
# error stream (a bare `&` + `2>` throws under $ErrorActionPreference=Stop).
function Start-StateAware {
    [CmdletBinding()]
    param(
        [hashtable]$Request,
        [string]$ConfigFile,
        [string]$SandboxId,
        [string]$SessionId,
        [int]$WindowsPort,
        [switch]$DryRun,
        [switch]$WriteStdin,
        [string]$StdinFile
    )

    $invocation = ConvertTo-StateAwareInvocation `
        -Request $Request -ConfigFile $ConfigFile -SandboxId $SandboxId `
        -SessionId $SessionId -WindowsPort $WindowsPort

    $argList = @('--operation', $invocation.Operation)
    if ($invocation.TargetFlag) {
        $argList += @($invocation.TargetFlag, $invocation.TargetId)
    }
    if ($DryRun) { $argList += '--dry-run' }
    if ($Debug) { $argList += '--debug' }
    $argList += @('--config-base64', $invocation.ConfigBase64)

    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    if ($StdinFile) {
        $psi.FileName = $env:ComSpec
        $quoted = ($argList | ForEach-Object { "`"$_`"" }) -join ' '
        $psi.Arguments = "/d /s /c `"`"$WxcExec`" $quoted < `"$StdinFile`"`""
    } else {
        $psi.FileName = $WxcExec
        foreach ($a in $argList) { $psi.ArgumentList.Add($a) }
        $psi.RedirectStandardInput = [bool]$WriteStdin
    }
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true

    $proc = [System.Diagnostics.Process]::new()
    $proc.StartInfo = $psi
    $null = $proc.Start()

    # Read both pipes async so neither can fill and stall the child while this
    # caller is off starting another phase.
    @{
        Process    = $proc
        Stdin      = if ($WriteStdin) { $proc.StandardInput.BaseStream } else { $null }
        StdoutTask = $proc.StandardOutput.ReadToEndAsync()
        StderrTask = $proc.StandardError.ReadToEndAsync()
        StartedAt  = [DateTime]::UtcNow
    }
}

# Close a Start-StateAware -WriteStdin handle's stdin, tolerating a pipe the
# executor already closed by exiting.
function Close-StateAwareStdin {
    param([hashtable]$Handle)
    try { $Handle.Stdin.Close() } catch { }
}

# Provision and start a sandbox for one test, returning its ID, or $null after
# recording the failure.
function New-StartedStdinSandbox {
    $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_provision.json'
    $envObj = Assert-ResultEnvelope $r "stdin test sandbox provision"
    if ($null -eq $envObj) { return $null }
    $id = [string]$envObj.result.sandboxId
    $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' -SandboxId $id
    if ($null -eq (Assert-ResultEnvelope $r "stdin test sandbox start")) {
        Remove-StdinSandbox $id
        return $null
    }
    $id
}

# Deprovision a test sandbox that quarantine may already have deleted.
function Remove-StdinSandbox {
    param([string]$Id)
    try { $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $Id } catch { }
}

# Once the sandbox's interrupted run is over, check that the command never ran
# its step after end-of-file.
function Assert-StdinCutShortNeverSeen {
    param([string]$Id, [string]$Marker)
    $probe = @{ phase = 'exec'; sandboxId = $Id; process = @{
        commandLine = "sh -c 'test -e /tmp/$Marker && echo MARKER-FOUND || echo NO-MARKER'"
        timeout = 60000 } }
    $deadline = (Get-Date).AddSeconds(180)
    do {
        $r = Invoke-StateAware -Request $probe
        $busy = $r.Stderr -match 'already has an exec in flight'
        if ($busy) { Start-Sleep -Seconds 2 }
    } while ($busy -and (Get-Date) -lt $deadline)
    Assert-True (-not $busy) "the interrupted run ended (stderr: $($r.Stderr.Trim()))"
    Assert-True ($r.Stdout -notmatch 'MARKER-FOUND') `
        "the command never acted on its cut-short input (stdout: $($r.Stdout.Trim()))"
    Assert-True (($r.Stdout -match 'NO-MARKER') -or ($r.ExitCode -ne 0)) `
        "the probe ran or the sandbox was quarantined (stderr: $($r.Stderr.Trim()))"
}

# Complete a Start-StateAware handle. Returns
# @{ ExitCode; Stdout; Stderr; StartedAt; EndedAt } with UTC timestamps.
function Wait-StateAware {
    param([hashtable]$Handle)

    $stdoutText = $Handle.StdoutTask.GetAwaiter().GetResult()
    $stderrText = $Handle.StderrTask.GetAwaiter().GetResult()
    $Handle.Process.WaitForExit()
    $endedAt = [DateTime]::UtcNow
    $exitCode = $Handle.Process.ExitCode
    $Handle.Process.Dispose()
    @{
        ExitCode  = $exitCode
        Stdout    = if ($null -eq $stdoutText) { "" } else { [string]$stdoutText }
        Stderr    = if ($null -eq $stderrText) { "" } else { [string]$stderrText }
        StartedAt = $Handle.StartedAt
        EndedAt   = $endedAt
    }
}

# Start a phase like Start-StateAware but leave stdout unread, so a caller can
# watch for a marker line while the process is still running. Pair with
# Wait-StateAwareLines, which returns the same shape as Wait-StateAware.
function Start-StateAwareLines {
    [CmdletBinding()]
    param(
        [hashtable]$Request,
        [string]$ConfigFile,
        [string]$SandboxId,
        [string]$SessionId,
        [int]$WindowsPort
    )

    $invocation = ConvertTo-StateAwareInvocation `
        -Request $Request -ConfigFile $ConfigFile -SandboxId $SandboxId `
        -SessionId $SessionId -WindowsPort $WindowsPort

    $argList = @('--operation', $invocation.Operation)
    if ($invocation.TargetFlag) {
        $argList += @($invocation.TargetFlag, $invocation.TargetId)
    }
    if ($Debug) { $argList += '--debug' }
    $argList += @('--config-base64', $invocation.ConfigBase64)

    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $WxcExec
    foreach ($a in $argList) { $psi.ArgumentList.Add($a) }
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true

    $proc = [System.Diagnostics.Process]::new()
    $proc.StartInfo = $psi
    $null = $proc.Start()

    # Stderr drains async so a large stderr cannot stall the child while this
    # caller is reading stdout a line at a time.
    @{
        Process     = $proc
        StderrTask  = $proc.StandardError.ReadToEndAsync()
        Buffered    = New-Object System.Collections.Generic.List[string]
        PendingLine = $null
        StartedAt   = [DateTime]::UtcNow
    }
}

# Read stdout lines until one matches $Marker, keeping them for the eventual
# Wait-StateAwareLines. $false if the stream ends or the wait runs out.
function Wait-StateAwareMarker {
    param(
        [hashtable]$Handle,
        [string]$Marker,
        [int]$TimeoutSec = 60
    )

    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSec)
    while ([DateTime]::UtcNow -lt $deadline) {
        if ($null -eq $Handle.PendingLine) {
            $Handle.PendingLine = $Handle.Process.StandardOutput.ReadLineAsync()
        }
        if (-not $Handle.PendingLine.Wait(250)) { continue }
        $line = $Handle.PendingLine.GetAwaiter().GetResult()
        $Handle.PendingLine = $null
        if ($null -eq $line) { return $false }
        $null = $Handle.Buffered.Add($line)
        if ($line -match $Marker) { return $true }
    }
    $false
}

# Complete a Start-StateAwareLines handle, rejoining the lines already read with
# the rest of the stream.
function Wait-StateAwareLines {
    param([hashtable]$Handle)

    if ($null -ne $Handle.PendingLine) {
        $pending = $Handle.PendingLine.GetAwaiter().GetResult()
        $Handle.PendingLine = $null
        if ($null -ne $pending) { $null = $Handle.Buffered.Add($pending) }
    }
    $rest = $Handle.Process.StandardOutput.ReadToEndAsync().GetAwaiter().GetResult()
    $stderrText = $Handle.StderrTask.GetAwaiter().GetResult()
    $Handle.Process.WaitForExit()
    $endedAt = [DateTime]::UtcNow
    $exitCode = $Handle.Process.ExitCode
    $Handle.Process.Dispose()

    $stdout = [string]::Join([Environment]::NewLine, $Handle.Buffered)
    if (-not [string]::IsNullOrEmpty($rest)) {
        if ($stdout.Length -gt 0) { $stdout += [Environment]::NewLine }
        $stdout += $rest
    }
    @{
        ExitCode  = $exitCode
        Stdout    = $stdout
        Stderr    = if ($null -eq $stderrText) { "" } else { [string]$stderrText }
        StartedAt = $Handle.StartedAt
        EndedAt   = $endedAt
    }
}

# Parse or clone a state-aware request, move lifecycle routing to executor
# arguments, encode the remaining phase-specific payload, and run wxc-exec.
# A `wslc:{{SANDBOX_ID}}` fixture placeholder retains backend identity during
# static corpus parsing and is replaced as one unit by the full real ID.
# Returns @{ ExitCode; Stdout; Stderr }.
function Invoke-StateAware {
    [CmdletBinding()]
    param(
        [hashtable]$Request,
        [string]$ConfigFile,
        [string]$SandboxId,
        [string]$SessionId,
        [int]$WindowsPort,
        [switch]$DryRun
    )

    Wait-StateAware (Start-StateAware `
        -Request $Request -ConfigFile $ConfigFile -SandboxId $SandboxId `
        -SessionId $SessionId -WindowsPort $WindowsPort -DryRun:$DryRun)
}

# Like Invoke-StateAware but records the wall-clock arrival time of each stdout
# line. It uses the same parsed/cloned request preparation and CLI routing, then
# observes each newline-terminated line as soon as the child flushes it. Returns
# @{ ExitCode; Stdout; Stderr; Lines = @(@{ Text; At }) } (At = UTC DateTime).
function Invoke-StateAwareStreaming {
    param(
        [string]$ConfigFile,
        [hashtable]$Request,
        [string]$SandboxId
    )

    $invocation = ConvertTo-StateAwareInvocation `
        -Request $Request -ConfigFile $ConfigFile -SandboxId $SandboxId

    $argList = @('--operation', $invocation.Operation)
    if ($invocation.TargetFlag) {
        $argList += @($invocation.TargetFlag, $invocation.TargetId)
    }
    if ($Debug) { $argList += '--debug' }
    $argList += @('--config-base64', $invocation.ConfigBase64)

    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $WxcExec
    foreach ($a in $argList) { $psi.ArgumentList.Add($a) }
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true

    $proc = [System.Diagnostics.Process]::new()
    $proc.StartInfo = $psi
    $null = $proc.Start()

    # Drain stderr async so a large stderr can never deadlock the stdout read.
    $stderrTask = $proc.StandardError.ReadToEndAsync()

    $lines = New-Object System.Collections.Generic.List[object]
    $sb = [System.Text.StringBuilder]::new()
    while ($true) {
        $line = $proc.StandardOutput.ReadLineAsync().GetAwaiter().GetResult()
        if ($null -eq $line) { break }
        $null = $lines.Add(@{ Text = $line; At = [DateTime]::UtcNow })
        $null = $sb.AppendLine($line)
    }
    $proc.WaitForExit()
    $stderrText = $stderrTask.GetAwaiter().GetResult()
    $exitCode = $proc.ExitCode
    $proc.Dispose()
    @{
        ExitCode = $exitCode
        Stdout   = $sb.ToString()
        Stderr   = if ($null -eq $stderrText) { "" } else { [string]$stderrText }
        Lines    = $lines
    }
}

# Parse the wxc-exec stdout envelope; $null if not valid JSON.
function Parse-Envelope {
    param([string]$Stdout)
    if ([string]::IsNullOrWhiteSpace($Stdout)) { return $null }
    try { $Stdout | ConvertFrom-Json } catch { $null }
}

# The executor writes the exec error envelope after any warnings and the
# diagnostic buffer, so it is the last non-empty line on stderr.
function Parse-StderrEnvelope {
    param([string]$Stderr)
    $last = ($Stderr -split '\r?\n' | Where-Object { $_.Trim() } | Select-Object -Last 1)
    Parse-Envelope -Stdout $last
}

# Which arm of the envelope is present.
function Envelope-Arm {
    param($Envelope)
    if ($null -eq $Envelope) { return '<empty>' }
    if ($Envelope.PSObject.Properties.Name -contains 'result') { return 'result' }
    if ($Envelope.PSObject.Properties.Name -contains 'error') { return 'error' }
    '<unknown>'
}

# The epoch seconds a stamped exec printed before and after its sleep; $null if
# the run did not report both.
function Get-ExecInterval {
    param([string]$Stdout)
    $stamps = @($Stdout -split '\r?\n' | Where-Object { $_.Trim() -match '^\d+$' } | ForEach-Object { [long]$_.Trim() })
    if ($stamps.Count -lt 2) { return $null }
    @{ Start = $stamps[0]; End = $stamps[-1] }
}

# Is the daemon process currently running?
function Test-DaemonRunning {
    $null -ne (Get-Process -Name $DaemonProcName -ErrorAction SilentlyContinue)
}

# Bind port 0 on every IPv4 address so the OS picks a port free on loopback
# and the host's addresses, then release it.
function Get-FreeTcpPort {
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Any, 0)
    $listener.Start()
    try {
        $listener.LocalEndpoint.Port
    } finally {
        $listener.Stop()
    }
}

# Connect to a mapped host port and return the bytes the container's listener
# sends back, or $null. Binding inside the container succeeds in any Linux
# netns whether or not the host mapping was ever configured, so only this
# round trip shows the forward exists.
function Get-TcpResponse {
    param([int]$Port, [string]$Address = '127.0.0.1', [int]$TimeoutMs = 5000, [int]$RetryMs = 250)

    $ip = [System.Net.IPAddress]::Parse($Address)
    $deadline = (Get-Date).AddMilliseconds($TimeoutMs)
    while ((Get-Date) -lt $deadline) {
        $client = [System.Net.Sockets.TcpClient]::new($ip.AddressFamily)
        try {
            $connect = $client.ConnectAsync($ip, $Port)
            if ($connect.Wait(1000) -and $client.Connected) {
                $stream = $client.GetStream()
                $stream.ReadTimeout = 2000
                $buffer = New-Object byte[] 256
                $read = $stream.Read($buffer, 0, $buffer.Length)
                if ($read -gt 0) {
                    return [System.Text.Encoding]::ASCII.GetString($buffer, 0, $read)
                }
            }
        } catch {
            # Listener not up yet, or the forward is absent; retry until the deadline.
        } finally {
            $client.Dispose()
        }
        Start-Sleep -Milliseconds $RetryMs
    }
    $null
}

# Provision and start a sandbox with a mapped host port, retrying when another
# process takes the port first. WSLC installs a bridged sandbox's forward when
# its container starts and a proxied sandbox's when its built-in proxy starts
# at provision, so a port claimed in between fails that phase with HRESULT
# 0x80072740.
function New-PortMappedSandbox {
    param(
        [int]$MaxAttempts = 3,
        [scriptblock]$ProvisionOnPort = {
            param([int]$Port)
            Invoke-StateAware -ConfigFile 'wslc_state_aware_provision_port_mappings.json' -WindowsPort $Port
        }
    )

    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        $port = Get-FreeTcpPort
        $provision = & $ProvisionOnPort $port
        $provisionEnv = Parse-Envelope -Stdout $provision.Stdout
        if ((Envelope-Arm $provisionEnv) -ne 'result') {
            if (-not (Test-PortTaken $provisionEnv) -or $attempt -eq $MaxAttempts) {
                return @{ Port = $port; SandboxId = $null; Provision = $provision; Start = $null }
            }
            Write-Host "  host port $port was taken before provision; retrying" -ForegroundColor DarkGray
            continue
        }

        $sandboxId = [string]$provisionEnv.result.sandboxId
        $start = Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' -SandboxId $sandboxId
        $startEnv = Parse-Envelope -Stdout $start.Stdout

        if (-not (Test-PortTaken $startEnv) -or $attempt -eq $MaxAttempts) {
            return @{ Port = $port; SandboxId = $sandboxId; Provision = $provision; Start = $start }
        }

        Write-Host "  host port $port was taken before start; retrying" -ForegroundColor DarkGray
        try {
            $null = Invoke-StateAware `
                -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $sandboxId
        } catch { }
    }
}

function Test-PortTaken {
    param($Envelope)
    (Envelope-Arm $Envelope) -eq 'error' -and "$($Envelope.error.message)" -match '0x80072740'
}

$script:TestResults = @()
$script:currentTestPassed = $true
$script:currentTestFirstFailReason = $null

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if ($Condition) {
        Write-Host "  PASS: $Message" -ForegroundColor Green
    } else {
        Write-Host "  FAIL: $Message" -ForegroundColor Red
        if ($script:currentTestPassed) { $script:currentTestFirstFailReason = $Message }
        $script:currentTestPassed = $false
    }
}

function Run-StateAwareTest {
    param([string]$Name, [scriptblock]$Body)
    Write-Host ""
    Write-Host "[$Name]" -ForegroundColor Cyan
    $script:currentTestPassed = $true
    $script:currentTestFirstFailReason = $null
    try {
        & $Body
    } catch {
        Assert-True $false "test body threw: $($_.Exception.Message)"
    }
    $script:TestResults += [pscustomobject]@{
        Name   = $Name
        Passed = $script:currentTestPassed
        Reason = $script:currentTestFirstFailReason
    }
    return $script:currentTestPassed
}

# Assert a provision/start/stop/deprovision envelope succeeded and return the
# parsed envelope (or $null on failure).
function Assert-ResultEnvelope {
    param($Result, [string]$What)
    $envObj = Parse-Envelope -Stdout $Result.Stdout
    $arm = Envelope-Arm $envObj
    if ($arm -ne 'result') {
        Write-Host "  Envelope arm: $arm" -ForegroundColor Red
        Write-Host "  Stdout: $($Result.Stdout)" -ForegroundColor Gray
        Write-Host "  Stderr: $($Result.Stderr)" -ForegroundColor Gray
        Assert-True $false "$What returned a result envelope"
        return $null
    }
    Assert-True ($Result.ExitCode -eq 0) "$What exit code = 0 on success"
    return $envObj
}

function Assert-ErrorEnvelope {
    param($Result, [string]$ExpectedCode, [string]$What)
    $envObj = Parse-Envelope -Stdout $Result.Stdout
    $isExpected = (Envelope-Arm $envObj) -eq 'error' -and
        $envObj.error.code -eq $ExpectedCode -and $Result.ExitCode -ne 0
    if (-not $isExpected) {
        Write-Host "  Stdout: $($Result.Stdout)" -ForegroundColor Gray
        Write-Host "  Stderr: $($Result.Stderr)" -ForegroundColor Gray
    }
    Assert-True $isExpected "$What returns $ExpectedCode and exits non-zero"
    return $envObj
}

function Get-SandboxBootId {
    param([string]$SandboxId, [string]$What)

    # The Linux boot ID identifies the VM, not an individual container.
    $r = Invoke-StateAware -Request @{
        version = '1.1.0-alpha'
        phase = 'exec'
        sandboxId = $SandboxId
        process = @{ commandLine = 'cat /proc/sys/kernel/random/boot_id'; timeout = 30000 }
    }
    $bootId = $r.Stdout.Trim()
    $valid = $r.ExitCode -eq 0 -and
        $bootId -cmatch '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
    if (-not $valid) {
        Write-Host "  Stdout: $($r.Stdout)" -ForegroundColor Gray
        Write-Host "  Stderr: $($r.Stderr)" -ForegroundColor Gray
    }
    Assert-True $valid "$What reads a valid VM boot ID"
    if ($valid) { return $bootId }
    return $null
}

function Assert-SandboxSizing {
    param([string]$SandboxId, [int]$CpuCount, [int]$MemoryMb, [string]$What)

    $r = Invoke-StateAware -Request @{
        version = '1.1.0-alpha'
        phase = 'exec'
        sandboxId = $SandboxId
        process = @{
            commandLine = 'nproc; awk ''/^MemTotal:/ { print $2 }'' /proc/meminfo'
            timeout = 30000
        }
    }
    $values = $r.Stdout.Trim() -split '\s+'
    $valid = $r.ExitCode -eq 0 -and $values.Count -eq 2 -and
        $values[0] -match '^\d+$' -and $values[1] -match '^\d+$'
    Assert-True $valid "$What reports guest CPU count and memory"
    if (-not $valid) {
        Write-Host "  Stdout: $($r.Stdout)" -ForegroundColor Gray
        Write-Host "  Stderr: $($r.Stderr)" -ForegroundColor Gray
        return
    }
    Assert-True ([int]$values[0] -eq $CpuCount) `
        "$What has $CpuCount CPUs (reported $($values[0]))"
    $expectedKiB = [long]$MemoryMb * 1024

    # Allow up to 10% for guest-kernel reservations excluded from MemTotal.
    $minimumKiB = [math]::Ceiling($expectedKiB * 0.9)
    Assert-True ([long]$values[1] -ge $minimumKiB -and [long]$values[1] -le $expectedKiB) `
        "$What guest memory is within 10% below $MemoryMb MB (reported $($values[1]) KiB)"
}

# Provision a throwaway sandbox and return its sandbox_id (or $null).
function Provision-Sandbox {
    param([string]$ConfigFile = 'wslc_state_aware_provision.json')
    $r = Invoke-StateAware -ConfigFile $ConfigFile
    $envObj = Parse-Envelope -Stdout $r.Stdout
    if ((Envelope-Arm $envObj) -ne 'result') { return $null }
    [string]$envObj.result.sandboxId
}

function Get-SandboxNetworkRecord {
    param([string]$SandboxId, [switch]$Proxy)
    $hash = [System.Security.Cryptography.SHA256]::HashData(
        [System.Text.Encoding]::UTF8.GetBytes($SandboxId))
    $key = -join ($hash[0..7] | ForEach-Object { $_.ToString('x2') })
    $suffix = if ($Proxy) { '.json' } else { '.network.json' }
    $stores = Join-Path $env:LOCALAPPDATA 'Microsoft\MXC\wslc\stores'
    Get-ChildItem -Path $stores -Filter "$key$suffix" -Recurse -File -ErrorAction SilentlyContinue
}

function Get-SandboxAddress {
    param([string]$SandboxId)

    $r = Invoke-StateAware -Request @{
        phase = 'exec'
        sandboxId = $SandboxId
        process = @{ commandLine = 'hostname -i'; timeout = 30000 }
    }
    if ($r.Stdout -match '\b(\d{1,3}(\.\d{1,3}){3})\b') { return $Matches[1] }
    return $null
}

function Get-AddressSubnet {
    param([string]$Ip)
    ($Ip -split '\.')[0..2] -join '.'
}

# ---------------- Backend-availability probe ----------------

# The shortened idle watchdog ($env:MXC_WSLC_DAEMON_IDLE_*) is only honored by a
# daemon THIS harness spawns (the first phase process passes the env down). A
# daemon that predates the harness keeps its own (default 300s) timeout, so the
# ~50s test H idle-teardown assertion would fail deterministically against it.
# Capture that state before the first provision (which may spawn the daemon) so
# test H can skip the idle assertion instead of failing on a reused daemon.
$script:PreExistingDaemon = Test-DaemonRunning
if ($script:PreExistingDaemon) {
    Write-Host "NOTE: a wxc-wslc-daemon predates this harness; it does not honor the shortened idle watchdog, so the idle-teardown assertion (test H) will be skipped." -ForegroundColor Yellow
}

$probe = Invoke-StateAware -ConfigFile 'wslc_state_aware_provision.json'
$probeEnv = Parse-Envelope -Stdout $probe.Stdout
if ($null -ne $probeEnv -and $probeEnv.error.code -eq 'backend_unavailable') {
    if ("$($probeEnv.error.message)" -match 'control protocol') {
        Write-Host "FAILED: a daemon from another build is running, so this build can't be tested: $($probeEnv.error.message)" -ForegroundColor Red
        exit 1
    }
    Write-Host "SKIPPED: wxc-exec reports backend_unavailable (built without --features wslc, or no WSLC runtime)" -ForegroundColor Yellow
    exit 0
}
if ($null -ne $probeEnv -and $null -ne $probeEnv.result -and $null -ne $probeEnv.result.sandboxId) {
    $probeSandboxId = [string]$probeEnv.result.sandboxId
    Write-Host "Backend probe: provisioned $probeSandboxId, deprovisioning ..." -ForegroundColor DarkGray
    $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $probeSandboxId
} elseif ($null -ne $probeEnv -and $null -ne $probeEnv.error) {
    Write-Host "WARN: probe provision errored (code=$($probeEnv.error.code)): $($probeEnv.error.message)" -ForegroundColor Yellow
    Write-Host "  Continuing -- individual tests will report specific failures." -ForegroundColor Yellow
}

# ---------------- Lifecycle A: core lifecycle + warm reuse ----------------

$script:sandboxId = $null
$deprovisionedOk = $false
try {
    # A1: provision returns wslc:<32-hex>.
    Run-StateAwareTest "A: provision (sandbox_id format)" {
        $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_provision.json'
        $envObj = Assert-ResultEnvelope $r "provision"
        if ($envObj) {
            $script:sandboxId = [string]$envObj.result.sandboxId
            Assert-True ($script:sandboxId -match '^wslc:[0-9a-f]{32}$') `
                "sandbox_id matches wslc:<32-hex> ($script:sandboxId)"
        }
    } | Out-Null

    # A2: start.
    $startedOk = $false
    if ($null -ne $script:sandboxId) {
        $startedOk = Run-StateAwareTest "A: start (provision + start sequence)" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' -SandboxId $script:sandboxId
            $envObj = Assert-ResultEnvelope $r "start"
            if ($envObj) {
                Assert-True ($null -eq $envObj.result.metadata) "result.metadata absent (no start metadata in v1)"
            }
        }
    }

    # A3: exec basic -- streamed stdout, not an envelope.
    $execedOk = $false
    if ($startedOk) {
        $execedOk = Run-StateAwareTest "A: exec (basic)" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_exec_basic.json' -SandboxId $script:sandboxId
            Assert-True ($r.ExitCode -eq 0) "exit code = 0 on success"
            Assert-True ($r.Stdout -match 'wslc-state-aware-exec-marker') `
                "stdout contains the script's output (relayed live, not enveloped)"
            $maybeEnv = Parse-Envelope -Stdout $r.Stdout
            Assert-True ($null -eq $maybeEnv -or $null -eq $maybeEnv.error) `
                "stdout is not a state-aware error envelope on success"
        }
    }

    # A3b: LIVE DRIP -- prove output is streamed incrementally, not buffered and
    # dumped at exit. The script prints PART1, sleeps 3s, then prints PART2. With
    # live streaming the harness observes PART1 ~3s before PART2; a buffer-then-
    # dump impl would surface both lines together at process exit (gap ~0).
    # Asserting the inter-line arrival gap is the airtight liveness proof a
    # content-only "stdout contains X" check cannot give.
    #
    # De-flake / tolerance: the two outcomes are cleanly separated -- buffered
    # ~0s vs streamed ~$dripSleepSec. We assert the observed gap is at least
    # $dripMinGapSec, chosen as roughly half the sleep so it stays far above the
    # buffered-dump floor while absorbing up to ~$($dripSleepSec - $dripMinGapSec)s
    # of scheduler / pipe-relay jitter (first-byte latency on PART1 shrinks the
    # measured gap, so a generous margin below the full sleep is what keeps this
    # from false-failing under CI load). Widen $dripSleepSec, not $dripMinGapSec,
    # if a slower host is ever observed.
    if ($execedOk) {
        Run-StateAwareTest "A: exec (live drip -- incremental streaming)" {
            $dripSleepSec = 3.0
            $dripMinGapSec = 1.5
            $r = Invoke-StateAwareStreaming -ConfigFile 'wslc_state_aware_exec_drip.json' -SandboxId $script:sandboxId
            Assert-True ($r.ExitCode -eq 0) "drip exec exit code = 0"
            $p1 = $r.Lines | Where-Object { $_.Text -match 'DRIP-PART1' } | Select-Object -First 1
            $p2 = $r.Lines | Where-Object { $_.Text -match 'DRIP-PART2' } | Select-Object -First 1
            Assert-True ($null -ne $p1) "PART1 line observed on stdout"
            Assert-True ($null -ne $p2) "PART2 line observed on stdout"
            if ($p1 -and $p2) {
                $gapSec = ($p2.At - $p1.At).TotalSeconds
                Assert-True ($gapSec -ge $dripMinGapSec) `
                    ("PART1 arrived >={0:N1}s before PART2 (gap {1:N2}s, sleep {2:N1}s) -- streamed live, not buffered" -f $dripMinGapSec, $gapSec, $dripSleepSec)
            }
        } | Out-Null
    }

    # A4: WARM REUSE -- in-container state continuity across separate wxc-exec
    # invocations. exec #1 writes /tmp/wslc_sa_marker; exec #2 (a fresh
    # wxc-exec process) reads it back. This only succeeds if the daemon kept
    # the SAME container warm between the two invocations -- a cold container
    # per exec would have an empty /tmp.
    if ($execedOk) {
        Run-StateAwareTest "A: warm reuse (in-container state continuity)" {
            $w = Invoke-StateAware -ConfigFile 'wslc_state_aware_exec_write_marker.json' -SandboxId $script:sandboxId
            Assert-True ($w.ExitCode -eq 0) "exec #1 (write /tmp marker) exit 0"
            $rd = Invoke-StateAware -ConfigFile 'wslc_state_aware_exec_read_marker.json' -SandboxId $script:sandboxId
            Assert-True ($rd.ExitCode -eq 0) "exec #2 (read /tmp marker) exit 0"
            Assert-True ($rd.Stdout -match 'wslc-warm-marker-content') `
                "exec #2 sees the marker exec #1 wrote (container stayed warm across wxc-exec processes)"
        } | Out-Null
    }

    # A5: exit-code propagation across invocations (1, 7, 0). Each invocation
    # reports its own exit code, and a success after two non-zero exits proves
    # a non-zero exit does not wedge the warm session.
    if ($execedOk) {
        Run-StateAwareTest "A: multi-exec (exit code propagation)" {
            foreach ($pair in @(
                    @{ file = 'wslc_state_aware_exec_exit_1.json'; code = 1 },
                    @{ file = 'wslc_state_aware_exec_exit_7.json'; code = 7 },
                    @{ file = 'wslc_state_aware_exec_exit_0.json'; code = 0 }
                )) {
                $r = Invoke-StateAware -ConfigFile $pair.file -SandboxId $script:sandboxId
                Assert-True ($r.ExitCode -eq $pair.code) `
                    "exec 'exit $($pair.code)' propagates exit code $($pair.code) (got $($r.ExitCode))"
            }
        } | Out-Null
    }

    # A6: per-invocation env plumbing.
    if ($execedOk) {
        Run-StateAwareTest "A: multi-exec (per-invocation env)" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_exec_env.json' -SandboxId $script:sandboxId
            Assert-True ($r.ExitCode -eq 0) "exit code = 0"
            Assert-True ($r.Stdout -match 'MY_SA_VAR=state-aware-env-value') `
                "wire env block reaches the container ($($r.Stdout.Trim()))"
        } | Out-Null
    }

    # A6b: the environment scope reaches process launch through the daemon, not
    # just the one-shot runner. The probe counts HOSTNAME in the real
    # environment rather than expanding $HOSTNAME, which the image's shell
    # fabricates whether or not the variable was inherited.
    if ($execedOk) {
        Run-StateAwareTest "A: exec (verbatim env replaces the image environment)" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_exec_env_replace.json' -SandboxId $script:sandboxId
            Assert-True ($r.ExitCode -eq 0) "exit code = 0"
            Assert-True ($r.Stdout -match 'MY_SA_VAR=\[replaced\]') `
                "the caller's entry reaches the container"
            Assert-True ($r.Stdout -match 'HOSTCOUNT=\[0\]') `
                "the image environment is absent ($($r.Stdout.Trim()))"
        } | Out-Null
    }

    if ($execedOk) {
        Run-StateAwareTest "A: exec (inheritDefaultEnv layers over the image environment)" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_exec_env_inherit.json' -SandboxId $script:sandboxId
            Assert-True ($r.ExitCode -eq 0) "exit code = 0"
            Assert-True ($r.Stdout -match 'MY_SA_VAR=\[layered\]') `
                "the caller's entry reaches the container"
            Assert-True ($r.Stdout -match 'HOSTCOUNT=\[1\]') `
                "the image environment survives ($($r.Stdout.Trim()))"
        } | Out-Null
    }

    # The two states that carry no entries. They differ only in the scope the
    # daemon is told to apply, so nothing else distinguishes them on the wire.
    if ($execedOk) {
        Run-StateAwareTest "A: exec (omitted env takes the image environment)" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_exec_env_default.json' -SandboxId $script:sandboxId
            Assert-True ($r.ExitCode -eq 0) "exit code = 0"
            Assert-True ($r.Stdout -match 'HOSTCOUNT=\[1\]') `
                "the image environment survives ($($r.Stdout.Trim()))"
        } | Out-Null
    }

    if ($execedOk) {
        Run-StateAwareTest "A: exec (explicitly empty env leaves the child nothing)" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_exec_env_empty.json' -SandboxId $script:sandboxId
            Assert-True ($r.ExitCode -eq 0) "exit code = 0"
            Assert-True ($r.Stdout -match 'HOSTCOUNT=\[0\]') `
                "the image environment is absent ($($r.Stdout.Trim()))"
            # PWD and SHLVL are fabricated by the shell itself, so an emptied
            # environment reads back as those two and nothing else.
            Assert-True ($r.Stdout -match 'VARCOUNT=\[2\]') `
                "only the shell's own variables remain ($($r.Stdout.Trim()))"
        } | Out-Null
    }

    # A7: the exact exec root rejects immutable filesystem policy
    # structurally. Direct WSLc policy tests retain the backend validation.
    if ($execedOk) {
        Run-StateAwareTest "A: exec (filesystem policy rejected structurally)" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_exec_rejected_filesystem.json' -SandboxId $script:sandboxId
            Assert-True ($r.ExitCode -ne 0) "exit code is non-zero (contract rejected)"
            $envObj = Parse-Envelope -Stdout $r.Stdout
            $code = if ($envObj) { $envObj.error.code } else { '<no envelope>' }
            Assert-True ($code -eq 'malformed_request') "error.code is 'malformed_request' (got '$code')"
            $msg = if ($envObj) { [string]$envObj.error.message } else { '' }
            Assert-True ($msg -match 'unknown field `filesystem`') "error.message reports the closed filesystem field (got '$msg')"
        } | Out-Null
    }

    # A8: stop.
    $stoppedOk = $false
    if ($execedOk) {
        $stoppedOk = Run-StateAwareTest "A: stop (full lifecycle through stop)" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_stop.json' -SandboxId $script:sandboxId
            $null = Assert-ResultEnvelope $r "stop"
        }
    }

    # A9: deprovision.
    if ($stoppedOk) {
        $deprovPassed = Run-StateAwareTest "A: deprovision (full lifecycle through deprovision)" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $script:sandboxId
            $null = Assert-ResultEnvelope $r "deprovision"
        }
        if ($deprovPassed) { $deprovisionedOk = $true }
    }

    # A10: stale-id -- stop against the just-deprovisioned sandbox is
    # not_provisioned (the daemon no longer knows the id).
    if ($deprovisionedOk) {
        Run-StateAwareTest "A: stale id (stop on deprovisioned sandbox)" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_stop.json' -SandboxId $script:sandboxId
            Assert-True ($r.ExitCode -ne 0) "exit code is non-zero (stop on stale sandbox failed as expected)"
            $envObj = Parse-Envelope -Stdout $r.Stdout
            $code = if ($envObj) { $envObj.error.code } else { '<no envelope>' }
            Assert-True ($code -eq 'not_provisioned') "error.code is 'not_provisioned' (got '$code')"
        } | Out-Null
    }
} finally {
    if ($null -ne $script:sandboxId -and -not $deprovisionedOk) {
        Write-Host ""
        Write-Host "[cleanup] best-effort deprovision of $script:sandboxId" -ForegroundColor DarkGray
        try { $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $script:sandboxId } catch { }
    }
}

# ---------------- Lifecycle B: filesystem volumes ----------------

# A separate sandbox provisioned with rw + ro volume mounts. Exercises the
# provision-time volume mapping end-to-end: a file written by the container to
# the rw mount is visible on the host, and the ro mount rejects writes.
$script:BTestRoot = 'C:\mxc_wslc_sa_test'
$script:fsSandboxId = $null
$fsDeprovisionedOk = $false
try {
    New-Item -Path "$script:BTestRoot\rw" -ItemType Directory -Force | Out-Null
    New-Item -Path "$script:BTestRoot\ro" -ItemType Directory -Force | Out-Null
    'ro-seed-content' | Set-Content -Path "$script:BTestRoot\ro\seed.txt" -NoNewline

    $fsProvisionedOk = Run-StateAwareTest "B: provision (rw + ro volumes)" {
        $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_provision_with_filesystem.json'
        $envObj = Assert-ResultEnvelope $r "filesystem provision"
        if ($envObj) {
            $script:fsSandboxId = [string]$envObj.result.sandboxId
            Assert-True ($script:fsSandboxId -match '^wslc:[0-9a-f]{32}$') `
                "sandbox_id matches wslc:<32-hex> ($script:fsSandboxId)"
        }
    }

    $fsStartedOk = $false
    if ($fsProvisionedOk) {
        $fsStartedOk = Run-StateAwareTest "B: start" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' -SandboxId $script:fsSandboxId
            $null = Assert-ResultEnvelope $r "filesystem start"
        }
    }

    if ($fsStartedOk) {
        Run-StateAwareTest "B: rw mount write visible on host" {
            $req = @{
                phase     = 'exec'
                sandboxId = $script:fsSandboxId
                process   = @{ commandLine = "sh -c 'echo host-visible-content > /mnt/c/mxc_wslc_sa_test/rw/from_container.txt; echo wrote'"; timeout = 30000 }
            }
            $r = Invoke-StateAware -Request $req
            Assert-True ($r.ExitCode -eq 0) "container write to rw mount exit 0"
            $hostPath = "$script:BTestRoot\rw\from_container.txt"
            Assert-True (Test-Path $hostPath) "host sees the file the container wrote ($hostPath)"
            if (Test-Path $hostPath) {
                $content = (Get-Content $hostPath -Raw).Trim()
                Assert-True ($content -eq 'host-visible-content') "host file content matches ('$content')"
            }
        } | Out-Null

        Run-StateAwareTest "B: ro mount read succeeds" {
            $req = @{
                phase     = 'exec'
                sandboxId = $script:fsSandboxId
                process   = @{ commandLine = 'cat /mnt/c/mxc_wslc_sa_test/ro/seed.txt'; timeout = 30000 }
            }
            $r = Invoke-StateAware -Request $req
            Assert-True ($r.ExitCode -eq 0) "container read of ro mount exit 0"
            Assert-True ($r.Stdout -match 'ro-seed-content') "container reads host-seeded ro content"
        } | Out-Null

        Run-StateAwareTest "B: ro mount write denied" {
            $req = @{
                phase     = 'exec'
                sandboxId = $script:fsSandboxId
                process   = @{ commandLine = "sh -c 'echo x > /mnt/c/mxc_wslc_sa_test/ro/should_fail.txt && echo WROTE || echo BLOCKED'"; timeout = 30000 }
            }
            $r = Invoke-StateAware -Request $req
            Assert-True ($r.Stdout -match 'BLOCKED') "write to ro mount is blocked"
            Assert-True (-not (Test-Path "$script:BTestRoot\ro\should_fail.txt")) "no file created on host ro path"
        } | Out-Null
    }

    if ($fsProvisionedOk) {
        Run-StateAwareTest "B: stop" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_stop.json' -SandboxId $script:fsSandboxId
            $null = Assert-ResultEnvelope $r "filesystem stop"
        } | Out-Null
        $fsDeprovPassed = Run-StateAwareTest "B: deprovision" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $script:fsSandboxId
            $null = Assert-ResultEnvelope $r "filesystem deprovision"
        }
        if ($fsDeprovPassed) { $fsDeprovisionedOk = $true }
    }
} finally {
    if ($null -ne $script:fsSandboxId -and -not $fsDeprovisionedOk) {
        Write-Host ""
        Write-Host "[cleanup] best-effort deprovision of $script:fsSandboxId" -ForegroundColor DarkGray
        try { $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $script:fsSandboxId } catch { }
    }
    Remove-Item -Recurse -Force $script:BTestRoot -ErrorAction SilentlyContinue
}

# ---------------- Lifecycle C: bridged network + cooperative proxy ----------------

# Provisioned with egress, ingress and hostLoopback all allow (bridged).
# WSLc cannot enforce a deny on either inbound axis while bridged;
# exec injects HTTP(S)_PROXY from runtimeConfig.networkProxy without restating
# the immutable network posture. Asserts the
# proxy env reaches the container (the full functional proxy round-trip is
# covered by the one-shot run_wslc_proxy_test.ps1).
$script:netSandboxId = $null
$netDeprovisionedOk = $false
try {
    $netProvisionedOk = Run-StateAwareTest "C: provision (bridged network)" {
        $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_provision_bridged.json'
        $envObj = Assert-ResultEnvelope $r "bridged provision"
        if ($envObj) { $script:netSandboxId = [string]$envObj.result.sandboxId }
    }

    $netStartedOk = $false
    if ($netProvisionedOk) {
        $netStartedOk = Run-StateAwareTest "C: start" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' -SandboxId $script:netSandboxId
            $null = Assert-ResultEnvelope $r "bridged start"
        }
    }

    if ($netStartedOk) {
        Run-StateAwareTest "C: exec injects cooperative proxy env" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_exec_proxy.json' -SandboxId $script:netSandboxId
            Assert-True ($r.ExitCode -eq 0) "exit code = 0"
            Assert-True ($r.Stdout -match 'HTTP_PROXY=\[http://127\.0\.0\.1:8888\]') `
                "HTTP_PROXY injected into the container ($($r.Stdout.Trim()))"
            Assert-True ($r.Stdout -match 'https_proxy=\[http://127\.0\.0\.1:8888\]') `
                "https_proxy injected into the container"
        } | Out-Null

        # A replaced environment reaches the container as `env -i` arguments.
        Run-StateAwareTest "C: exec with a replaced environment gets the proxy" {
            $r = Invoke-StateAware -Request @{
                phase = 'exec'
                sandboxId = $script:netSandboxId
                runtimeConfig = @{ networkProxy = 'http://127.0.0.1:8888' }
                process = @{
                    commandLine = "sh -c 'echo FOO=[`$FOO] HTTP_PROXY=[`$HTTP_PROXY] NO_PROXY=[`$NO_PROXY]'"
                    env = @('FOO=bar', 'HTTP_PROXY=http://caller.invalid:1', 'NO_PROXY=*')
                    timeout = 30000
                }
            }
            Assert-True ($r.ExitCode -eq 0) "exit code = 0"
            Assert-True ($r.Stdout.Contains('FOO=[bar] HTTP_PROXY=[http://127.0.0.1:8888] NO_PROXY=[host.wslc.internal]')) `
                "proxy replaced the caller's proxy variables ($($r.Stdout.Trim()))"
        } | Out-Null

        Run-StateAwareTest "C: credential-bearing proxy with a replaced environment is rejected" {
            $r = Invoke-StateAware -Request @{
                phase = 'exec'
                sandboxId = $script:netSandboxId
                runtimeConfig = @{ networkProxy = 'http://user:hunter2@127.0.0.1:8888' }
                process = @{ commandLine = 'true'; env = @('FOO=bar'); timeout = 30000 }
            }
            Assert-True ($r.ExitCode -ne 0) "exit code is non-zero"
            $envObj = Parse-Envelope -Stdout $r.Stdout
            if (-not $envObj) { $envObj = Parse-StderrEnvelope -Stderr $r.Stderr }
            $code = if ($envObj) { $envObj.error.code } else { '<no envelope>' }
            Assert-True ($code -eq 'policy_validation') "error.code is 'policy_validation' (got '$code')"
            Assert-True (-not ($r.Stdout + $r.Stderr).Contains('hunter2')) "the password is not echoed"
        } | Out-Null
    }

    if ($netProvisionedOk) {
        Run-StateAwareTest "C: stop" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_stop.json' -SandboxId $script:netSandboxId
            $null = Assert-ResultEnvelope $r "bridged stop"
        } | Out-Null
        $netDeprovPassed = Run-StateAwareTest "C: deprovision" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $script:netSandboxId
            $null = Assert-ResultEnvelope $r "bridged deprovision"
        }
        if ($netDeprovPassed) { $netDeprovisionedOk = $true }
    }
} finally {
    if ($null -ne $script:netSandboxId -and -not $netDeprovisionedOk) {
        Write-Host ""
        Write-Host "[cleanup] best-effort deprovision of $script:netSandboxId" -ForegroundColor DarkGray
        try { $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $script:netSandboxId } catch { }
    }
}

# ---------------- Lifecycle CP: provision-time port mappings ----------------

# `wslc.provision.portMappings` is container-scoped, so the daemon applies it to
# the container this sandbox owns. The container starts a listener on the mapped
# container port and the assertion connects to the host port to read a sentinel
# back. Requires schema 1.1.0-alpha, the only contract declaring the field.
$script:portSandboxId = $null
$script:portStarted = $false
$portDeprovisionedOk = $false
$portSandbox = New-PortMappedSandbox
$hostPort = $portSandbox.Port
$script:portSandboxId = $portSandbox.SandboxId
try {
    $portProvisionedOk = Run-StateAwareTest "CP: provision (port mappings)" {
        $null = Assert-ResultEnvelope $portSandbox.Provision "port-mapping provision"
    }

    $portStartedOk = $false
    if ($portProvisionedOk) {
        $portStartedOk = Run-StateAwareTest "CP: start" {
            $null = Assert-ResultEnvelope $portSandbox.Start "port-mapping start"
            $script:portStarted = $true
        }
    }

    if ($portStartedOk) {
        Run-StateAwareTest "CP: host reaches the container through the mapped port ($hostPort -> 8080)" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_exec_port_bind.json' -SandboxId $script:portSandboxId
            Assert-True ($r.ExitCode -eq 0) "listener exec exit code = 0"
            Assert-True ($r.Stdout -match 'LISTENER_STARTED') "container listener started"

            $response = Get-TcpResponse -Port $hostPort
            Assert-True ($null -ne $response) `
                "host connected to 127.0.0.1:$hostPort (forward configured)"
            Assert-True ($response -match 'STATE_AWARE_PORT_MAPPING_OK') `
                "host read the container's sentinel back through the forward (got '$response')"
        } | Out-Null
    }

    if ($portProvisionedOk) {
        Run-StateAwareTest "CP: stop" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_stop.json' -SandboxId $script:portSandboxId
            $null = Assert-ResultEnvelope $r "port-mapping stop"
            $script:portStarted = $false
        } | Out-Null
        $portDeprovPassed = Run-StateAwareTest "CP: deprovision" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $script:portSandboxId
            $null = Assert-ResultEnvelope $r "port-mapping deprovision"
        }
        if ($portDeprovPassed) { $portDeprovisionedOk = $true }
    }
} finally {
    if ($null -ne $script:portSandboxId -and -not $portDeprovisionedOk) {
        Write-Host ""
        Write-Host "[cleanup] best-effort deprovision of $script:portSandboxId" -ForegroundColor DarkGray

        # Deprovisioning a started container can fail or strand container
        # processes, so stop it first when start succeeded.
        if ($script:portStarted) {
            try { $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_stop.json' -SandboxId $script:portSandboxId } catch { }
        }
        try { $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $script:portSandboxId } catch { }
    }
}

# ---------------- Lifecycle CQ: mapped-container ownership ----------------

# The forward belongs to one container, so a sibling listening on the same
# container port must not answer on it, a second container cannot take a host
# port already forwarded, and deprovisioning must release the port for reuse.
$script:cqSandboxId = $null
$script:cqStarted = $false
$script:cqSiblingId = $null
$script:cqCollisionId = $null
$script:cqReuseId = $null
$cqSandbox = New-PortMappedSandbox
$cqPort = $cqSandbox.Port
$script:cqSandboxId = $cqSandbox.SandboxId
try {
    $cqReady = Run-StateAwareTest "CQ: a port-mapped sandbox starts and listens on its forwarded port" {
        if (Assert-ResultEnvelope $cqSandbox.Provision "port-mapping provision") {
            if (Assert-ResultEnvelope $cqSandbox.Start "port-mapping start") {
                $script:cqStarted = $true
                $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_exec_port_bind.json' -SandboxId $script:cqSandboxId
                Assert-True ($r.ExitCode -eq 0) "listener exec exit code = 0"
                Assert-True ($r.Stdout -match 'LISTENER_STARTED') "container listener started"
            }
        }
    }

    if ($cqReady) {
        Run-StateAwareTest "CQ: an unmapped sibling on the same container port never answers the forward" {
            $script:cqSiblingId = Provision-Sandbox -ConfigFile 'wslc_state_aware_provision_unmapped_sibling.json'
            Assert-True ($null -ne $script:cqSiblingId) "sibling provisioned"
            if ($script:cqSiblingId) {
                $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' -SandboxId $script:cqSiblingId
                $s = Invoke-StateAware -ConfigFile 'wslc_state_aware_exec_sibling_port_bind.json' -SandboxId $script:cqSiblingId
                Assert-True ($s.Stdout -match 'LISTENER_STARTED') "sibling listener started on the same container port"

                $response = Get-TcpResponse -Port $cqPort
                Assert-True ($response -match 'STATE_AWARE_PORT_MAPPING_OK') `
                    "the forward answered from its own container (got '$response')"
                Assert-True ($response -notmatch 'SIBLING_SENTINEL_MUST_NOT_ESCAPE') `
                    "the unmapped sibling never reached the host port (got '$response')"
            }
        } | Out-Null

        Run-StateAwareTest "CQ: a second container cannot claim a host port already forwarded" {
            $p = Invoke-StateAware -ConfigFile 'wslc_state_aware_provision_port_mappings.json' -WindowsPort $cqPort
            $envObj = Parse-Envelope -Stdout $p.Stdout
            if ((Envelope-Arm $envObj) -eq 'result') {
                $script:cqCollisionId = [string]$envObj.result.sandboxId
                $s = Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' -SandboxId $script:cqCollisionId
                Assert-True ($s.ExitCode -ne 0) "the colliding sandbox failed to start"
                $startEnv = Parse-Envelope -Stdout $s.Stdout
                $code = if ($startEnv) { $startEnv.error.code } else { '<no envelope>' }
                Assert-True ($code -eq 'backend_error') "the collision surfaced as 'backend_error' (got '$code')"
                Assert-True ("$($startEnv.error.operation)" -eq 'WslcStartContainer') `
                    "the collision names WslcStartContainer (got '$($startEnv.error.operation)')"
                Assert-True ("$($startEnv.error.nativeCode)" -eq '0x80072740') `
                    "the collision carries nativeCode 0x80072740 (got '$($startEnv.error.nativeCode)')"
                Assert-True ("$($startEnv.error.message)" -match '0x80072740') `
                    "the message carries the address-in-use HRESULT (got '$($startEnv.error.message)')"
            } else {
                Assert-True $false "the colliding provision returned an envelope: $($p.Stdout)"
            }
        } | Out-Null
    }

    # Release the port, then prove a fresh sandbox can forward it again.
    if ($script:cqSandboxId) {
        if ($script:cqStarted) {
            $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_stop.json' -SandboxId $script:cqSandboxId
            $script:cqStarted = $false
        }
        $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $script:cqSandboxId
        $script:cqSandboxId = $null

        Run-StateAwareTest "CQ: deprovision releases the host port for reuse ($cqPort)" {
            $p = Invoke-StateAware -ConfigFile 'wslc_state_aware_provision_port_mappings.json' -WindowsPort $cqPort
            $envObj = Assert-ResultEnvelope $p "same-port reprovision"
            if ($envObj) {
                $script:cqReuseId = [string]$envObj.result.sandboxId
                $s = Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' -SandboxId $script:cqReuseId
                $null = Assert-ResultEnvelope $s "same-port start"
                $e = Invoke-StateAware -ConfigFile 'wslc_state_aware_exec_port_bind.json' -SandboxId $script:cqReuseId
                Assert-True ($e.Stdout -match 'LISTENER_STARTED') "listener started in the reusing sandbox"
                $response = Get-TcpResponse -Port $cqPort
                Assert-True ($response -match 'STATE_AWARE_PORT_MAPPING_OK') `
                    "the reused host port forwards again (got '$response')"
            }
        } | Out-Null
    }
} finally {
    foreach ($id in @($script:cqSiblingId, $script:cqCollisionId, $script:cqReuseId, $script:cqSandboxId)) {
        if ($id) {
            Write-Host "[cleanup] best-effort deprovision of $id" -ForegroundColor DarkGray
            try { $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_stop.json' -SandboxId $id } catch { }
            try { $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $id } catch { }
        }
    }
}

# ---------------- Lifecycle D: validation rejections ----------------
# Validation runs before any daemon call, so these never provision a real
# sandbox and need no cleanup. They cover the provision-phase honor-matrix
# rejection cells.

Run-StateAwareTest "D: provision (deniedPaths nested under mount rejected)" {
    $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_provision_rejected_denied.json'
    Assert-True ($r.ExitCode -ne 0) "exit code is non-zero (policy rejected)"
    $envObj = Parse-Envelope -Stdout $r.Stdout
    $code = if ($envObj) { $envObj.error.code } else { '<no envelope>' }
    Assert-True ($code -eq 'policy_validation') "error.code is 'policy_validation' (got '$code')"
} | Out-Null

Run-StateAwareTest "D: provision (egress allow entry without ports rejected)" {
    $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_provision_rejected_no_ports.json'
    Assert-True ($r.ExitCode -ne 0) "exit code is non-zero (policy rejected)"
    $envObj = Parse-Envelope -Stdout $r.Stdout
    $code = if ($envObj) { $envObj.error.code } else { '<no envelope>' }
    Assert-True ($code -eq 'policy_validation') "error.code is 'policy_validation' (got '$code')"
    $msg = if ($envObj) { [string]$envObj.error.message } else { '' }
    Assert-True ($msg -match 'an entry without ports allows every protocol') `
        "error.message explains the built-in proxy carries TCP only (got '$msg')"
} | Out-Null

# Lifecycle P runs these postures behind the built-in proxy.
Run-StateAwareTest "D: dry-run provision accepts every mixed posture" {
    $postures = @(@{ egress = @{ default = 'allow' } })
    foreach ($egress in @('deny', 'allow')) {
        foreach ($ingress in @('deny', 'allow')) {
            foreach ($hostLoopback in @('deny', 'allow')) {
                if ($egress -eq $ingress -and $ingress -eq $hostLoopback) { continue }
                $postures += @{
                    egress = @{ default = $egress }
                    ingress = @{ default = $ingress; hostLoopback = $hostLoopback }
                }
            }
        }
    }
    foreach ($network in $postures) {
        $label = ($network | ConvertTo-Json -Compress -Depth 4)
        $r = Invoke-StateAware -Request @{
            phase = 'provision'
            containment = 'wslc'
            network = $network
            wslc = @{ provision = @{ image = 'alpine:latest' } }
        } -DryRun
        $envObj = Parse-Envelope -Stdout $r.Stdout
        $accepted = $r.ExitCode -eq 0 -and (Envelope-Arm $envObj) -eq 'result'
        if (-not $accepted) { Write-Host "  Stdout: $($r.Stdout)" -ForegroundColor Gray }
        Assert-True $accepted "$label is accepted"
    }
} | Out-Null

Run-StateAwareTest "D: provision (runtime proxy rejected by exact contract)" {
    $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_provision_rejected_proxy.json'
    Assert-True ($r.ExitCode -ne 0) "exit code is non-zero (policy rejected)"
    $envObj = Parse-Envelope -Stdout $r.Stdout
    $code = if ($envObj) { $envObj.error.code } else { '<no envelope>' }
    Assert-True ($code -eq 'malformed_request') "error.code is 'malformed_request' (got '$code')"
    $msg = if ($envObj) { [string]$envObj.error.message } else { '' }
    Assert-True ($msg -match 'at `runtimeConfig`.*unknown field `runtimeConfig`') `
        "error.message identifies the closed runtimeConfig path (got '$msg')"
} | Out-Null

# No legacy member remains legal on either exact v0.9 network-bearing
# state-aware root, including empty lists and legacy default-valued fields.
$legacyNetworkFields = [ordered]@{
    defaultPolicy = 'block'
    enforcementMode = 'capabilities'
    allowedHosts = @()
    blockedHosts = @()
    allowLocalNetwork = $false
    proxy = @{ url = 'http://proxy.example:8080' }
}
foreach ($phase in @('provision', 'exec')) {
    foreach ($field in $legacyNetworkFields.Keys) {
        Run-StateAwareTest "D: $phase (legacy network.$field rejected structurally)" {
            $req = @{
                phase = $phase
                network = @{ $field = $legacyNetworkFields[$field] }
            }
            if ($phase -eq 'provision') {
                $req.containment = 'wslc'
                $req.wslc = @{ provision = @{ image = 'alpine:latest' } }
            } else {
                $req.sandboxId = 'wslc:0123456789abcdef0123456789abcdef'
                $req.process = @{ commandLine = 'echo LEGACY_NETWORK_MUST_NOT_RUN' }
            }
            $r = Invoke-StateAware -Request $req -DryRun
            Assert-True ($r.ExitCode -ne 0) "exit code is non-zero (contract rejected)"
            $envObj = Parse-Envelope -Stdout $r.Stdout
            $code = if ($envObj) { $envObj.error.code } else { '<no envelope>' }
            Assert-True ($code -eq 'malformed_request') "error.code is 'malformed_request' (got '$code')"
            $msg = if ($envObj) { [string]$envObj.error.message } else { '' }
            Assert-True ($msg.Contains("network.$field") -and $msg.Contains("unknown field ``$field``")) `
                "error.message identifies the removed network.$field path (got '$msg')"
        } | Out-Null
    }
}

# The exec contract accepts directional network syntax, then the backend rejects
# changing the network mode bound during provision.
Run-StateAwareTest "D: exec (directional network change rejected by policy)" {
    $req = @{
        phase = 'exec'
        sandboxId = 'wslc:0123456789abcdef0123456789abcdef'
        process = @{ commandLine = 'echo DIRECTIONAL_NETWORK_MUST_NOT_RUN' }
        network = @{
            egress = @{ default = 'allow' }
            ingress = @{ default = 'allow'; hostLoopback = 'allow' }
        }
    }
    $r = Invoke-StateAware -Request $req -DryRun
    Assert-True ($r.ExitCode -ne 0) "exit code is non-zero (policy rejected)"
    $envObj = Parse-Envelope -Stdout $r.Stdout
    $code = if ($envObj) { $envObj.error.code } else { '<no envelope>' }
    Assert-True ($code -eq 'policy_validation') "error.code is 'policy_validation' (got '$code')"
    $msg = if ($envObj) { [string]$envObj.error.message } else { '' }
    Assert-True ($msg -match 'network mode is bound to the provision phase') `
        "error.message identifies immutable exec network policy (got '$msg')"
} | Out-Null

# The exact start/stop contracts reject these policy sections before backend
# dispatch. Direct backend unit tests cover validate_post_provision_policy.
Run-StateAwareTest "D: start (filesystem rejected by exact contract)" {
    $req = @{ phase = 'start'; sandboxId = 'wslc:0123456789abcdef0123456789abcdef'; filesystem = @{ readwritePaths = @('C:\mxc_wslc_sa_test\rw') } }
    $r = Invoke-StateAware -Request $req
    Assert-True ($r.ExitCode -ne 0) "exit code is non-zero (request rejected structurally)"
    $envObj = Parse-Envelope -Stdout $r.Stdout
    $code = if ($envObj) { $envObj.error.code } else { '<no envelope>' }
    Assert-True ($code -eq 'malformed_request') "error.code is 'malformed_request' (got '$code')"
} | Out-Null

Run-StateAwareTest "D: start (runtimeConfig rejected by exact contract)" {
    $req = @{ phase = 'start'; sandboxId = 'wslc:0123456789abcdef0123456789abcdef'; runtimeConfig = @{ networkProxy = 'http://proxy.example:8080' } }
    $r = Invoke-StateAware -Request $req
    Assert-True ($r.ExitCode -ne 0) "exit code is non-zero (request rejected structurally)"
    $envObj = Parse-Envelope -Stdout $r.Stdout
    $code = if ($envObj) { $envObj.error.code } else { '<no envelope>' }
    Assert-True ($code -eq 'malformed_request') "error.code is 'malformed_request' (got '$code')"
    $msg = if ($envObj) { [string]$envObj.error.message } else { '' }
    Assert-True ($msg -match 'at `runtimeConfig`.*unknown field `runtimeConfig`') `
        "error.message identifies the closed runtimeConfig path (got '$msg')"
} | Out-Null

Run-StateAwareTest "D: stop (runtimeConfig rejected by exact contract)" {
    $req = @{ phase = 'stop'; sandboxId = 'wslc:0123456789abcdef0123456789abcdef'; runtimeConfig = @{ networkProxy = 'http://proxy.example:8080' } }
    $r = Invoke-StateAware -Request $req
    Assert-True ($r.ExitCode -ne 0) "exit code is non-zero (request rejected structurally)"
    $envObj = Parse-Envelope -Stdout $r.Stdout
    $code = if ($envObj) { $envObj.error.code } else { '<no envelope>' }
    Assert-True ($code -eq 'malformed_request') "error.code is 'malformed_request' (got '$code')"
    $msg = if ($envObj) { [string]$envObj.error.message } else { '' }
    Assert-True ($msg -match 'at `runtimeConfig`.*unknown field `runtimeConfig`') `
        "error.message identifies the closed runtimeConfig path (got '$msg')"
} | Out-Null

# ---------------- Lifecycle E: restart cycle (stop -> start again) ----------------

# Exercises stop -> re-start re-activation on the same sandbox. The daemon state
# machine allows it (stop sets started=false; start re-calls WslcStartContainer
# with no guard), but whether the WSLc SDK supports restarting a stopped
# container is a runtime behavior this probe DOCUMENTS rather than mandates.
# Hard assertions: every phase returns a well-formed envelope (no crash/hang);
# if the re-start succeeds, a follow-up exec on the same sandbox must work.
$script:reSandboxId = $null
$script:reRestartSucceeded = $false
$reDeprovisionedOk = $false
try {
    $reProvisionedOk = Run-StateAwareTest "E: provision (restart cycle)" {
        $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_provision.json'
        $envObj = Assert-ResultEnvelope $r "restart provision"
        if ($envObj) { $script:reSandboxId = [string]$envObj.result.sandboxId }
    }

    $reStartedOk = $false
    if ($reProvisionedOk) {
        $reStartedOk = Run-StateAwareTest "E: start #1" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' -SandboxId $script:reSandboxId
            $null = Assert-ResultEnvelope $r "restart start #1"
        }
    }

    if ($reStartedOk) {
        Run-StateAwareTest "E: exec #1 (before stop)" {
            $req = @{ phase = 'exec'; sandboxId = $script:reSandboxId; process = @{ commandLine = 'echo pre-restart-ok'; timeout = 30000 } }
            $r = Invoke-StateAware -Request $req
            Assert-True ($r.ExitCode -eq 0) "exec #1 exit 0"
            Assert-True ($r.Stdout -match 'pre-restart-ok') "exec #1 produces output"
        } | Out-Null

        $reStoppedOk = Run-StateAwareTest "E: stop" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_stop.json' -SandboxId $script:reSandboxId
            $null = Assert-ResultEnvelope $r "restart stop"
        }

        if ($reStoppedOk) {
            # Re-start after stop: PROBE. The daemon must return SOME well-formed
            # envelope (never crash/hang); record whether the SDK actually
            # supports it.
            Run-StateAwareTest "E: start #2 (re-start after stop) [SDK-behavior probe]" {
                $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' -SandboxId $script:reSandboxId
                $envObj = Parse-Envelope -Stdout $r.Stdout
                $arm = Envelope-Arm $envObj
                Assert-True ($arm -eq 'result' -or $arm -eq 'error') `
                    "re-start returns a well-formed envelope (arm=$arm), daemon did not crash"
                if ($arm -eq 'result') {
                    $script:reRestartSucceeded = $true
                    Write-Host "  INFO: WSLc supports restart-after-stop on the same sandbox" -ForegroundColor DarkGray
                } elseif ($arm -eq 'error') {
                    Write-Host "  INFO: WSLc does NOT support restart-after-stop (error.code=$($envObj.error.code)) -- documented limitation" -ForegroundColor DarkGray
                }
            } | Out-Null

            if ($script:reRestartSucceeded) {
                Run-StateAwareTest "E: exec #2 (after re-start)" {
                    $req = @{ phase = 'exec'; sandboxId = $script:reSandboxId; process = @{ commandLine = 'echo post-restart-ok'; timeout = 30000 } }
                    $r = Invoke-StateAware -Request $req
                    Assert-True ($r.ExitCode -eq 0) "exec after re-start exit 0"
                    Assert-True ($r.Stdout -match 'post-restart-ok') "exec after re-start produces output"
                } | Out-Null
            }
        }
    }

    if ($reProvisionedOk) {
        $reDeprovPassed = Run-StateAwareTest "E: deprovision" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $script:reSandboxId
            $null = Assert-ResultEnvelope $r "restart deprovision"
        }
        if ($reDeprovPassed) { $reDeprovisionedOk = $true }
    }
} finally {
    if ($null -ne $script:reSandboxId -and -not $reDeprovisionedOk) {
        Write-Host ""
        Write-Host "[cleanup] best-effort deprovision of $script:reSandboxId" -ForegroundColor DarkGray
        try { $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $script:reSandboxId } catch { }
    }
}

# ---------------- Lifecycle F: exec robustness + state-machine edges ----------------

# A single warm sandbox exercised through the exec surface's edge cases:
# exec-before-start rejection, per-process timeout isolation (the container
# survives a killed process), cwd honoring, and the deprovision/double-
# deprovision state-machine transitions.
$script:edgeSandboxId = $null
$edgeDeprovisionedOk = $false
try {
    $edgeProvisionedOk = Run-StateAwareTest "F: provision (exec-edge sandbox)" {
        $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_provision.json'
        $envObj = Assert-ResultEnvelope $r "edge provision"
        if ($envObj) { $script:edgeSandboxId = [string]$envObj.result.sandboxId }
    }

    # F1: exec BEFORE start -> not_started (the daemon knows the id but the
    # container has not been started).
    if ($edgeProvisionedOk) {
        Run-StateAwareTest "F: exec before start rejected (not_started)" {
            $req = @{ phase = 'exec'; sandboxId = $script:edgeSandboxId; process = @{ commandLine = 'echo should-not-run'; timeout = 30000 } }
            $r = Invoke-StateAware -Request $req
            Assert-True ($r.ExitCode -ne 0) "exit code is non-zero (exec before start rejected)"
            $envObj = Parse-StderrEnvelope -Stderr $r.Stderr
            $code = if ($envObj) { $envObj.error.code } else { '<no envelope>' }
            Assert-True ($code -eq 'not_started') "error.code is 'not_started' (got '$code')"
        } | Out-Null
    }

    $edgeStartedOk = $false
    if ($edgeProvisionedOk) {
        $edgeStartedOk = Run-StateAwareTest "F: start" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' -SandboxId $script:edgeSandboxId
            $null = Assert-ResultEnvelope $r "edge start"
        }
    }

    # F2: per-process timeout isolation. A short timeout SIGKILLs the sleeping
    # process (backend_error), but the keepalive container survives -- a
    # subsequent exec on the same warm sandbox succeeds.
    if ($edgeStartedOk) {
        Run-StateAwareTest "F: exec timeout kills process, container survives" {
            $slow = @{ phase = 'exec'; sandboxId = $script:edgeSandboxId; process = @{ commandLine = 'sleep 30'; timeout = 3000 } }
            $r = Invoke-StateAware -Request $slow
            Assert-True ($r.ExitCode -ne 0) "timed-out exec exits non-zero"
            $envObj = Parse-StderrEnvelope -Stderr $r.Stderr
            $code = if ($envObj) { $envObj.error.code } else { '<no envelope>' }
            Assert-True ($code -eq 'backend_error') "timeout maps to 'backend_error' (got '$code')"

            $after = @{ phase = 'exec'; sandboxId = $script:edgeSandboxId; process = @{ commandLine = 'echo survived-timeout'; timeout = 30000 } }
            $r2 = Invoke-StateAware -Request $after
            Assert-True ($r2.ExitCode -eq 0) "next exec after a timeout succeeds (container stayed warm)"
            Assert-True ($r2.Stdout -match 'survived-timeout') "warm container still executes commands"
        } | Out-Null
    }

    # F2b: the command emits output before its timeout fires, which is the case
    # where an envelope on stdout would corrupt the script's output.
    if ($edgeStartedOk) {
        Run-StateAwareTest "F: post-admission exec failure keeps stdout clean" {
            $req = @{ phase = 'exec'; sandboxId = $script:edgeSandboxId; process = @{ commandLine = "sh -c 'echo PRE_FAILURE_MARKER; sleep 30'"; timeout = 5000 } }
            $r = Invoke-StateAware -Request $req
            Assert-True ($r.ExitCode -ne 0) "post-admission failure exits non-zero"
            Assert-True ($r.Stdout -match 'PRE_FAILURE_MARKER') `
                "stdout carries the script's output ($($r.Stdout.Trim()))"
            Assert-True ($r.Stdout -notmatch '"error"') `
                "stdout carries no envelope fragment ($($r.Stdout.Trim()))"
            $envObj = Parse-StderrEnvelope -Stderr $r.Stderr
            $code = if ($envObj) { $envObj.error.code } else { '<no envelope>' }
            Assert-True ($code -eq 'backend_error') "error.code is 'backend_error' on stderr (got '$code')"
        } | Out-Null
    }

    # F2c: printf, not echo, so the script's stderr ends without a newline.
    if ($edgeStartedOk) {
        Run-StateAwareTest "F: exec error envelope survives unterminated script stderr" {
            $req = @{ phase = 'exec'; sandboxId = $script:edgeSandboxId; process = @{ commandLine = "sh -c 'printf SCRIPT_STDERR_NO_NEWLINE >&2; sleep 30'"; timeout = 5000 } }
            $r = Invoke-StateAware -Request $req
            Assert-True ($r.ExitCode -ne 0) "post-admission failure exits non-zero"
            Assert-True ($r.Stderr -match 'SCRIPT_STDERR_NO_NEWLINE') `
                "stderr carries the script's unterminated output"
            $envObj = Parse-StderrEnvelope -Stderr $r.Stderr
            $code = if ($envObj) { $envObj.error.code } else { '<no envelope>' }
            Assert-True ($code -eq 'backend_error') `
                "the envelope is still parseable on its own line (got '$code')"
        } | Out-Null
    }

    # F3: working directory (cwd) is honored per exec.
    if ($edgeStartedOk) {
        Run-StateAwareTest "F: exec honors working directory (cwd)" {
            $req = @{ phase = 'exec'; sandboxId = $script:edgeSandboxId; process = @{ commandLine = 'pwd'; cwd = '/tmp'; timeout = 30000 } }
            $r = Invoke-StateAware -Request $req
            Assert-True ($r.ExitCode -eq 0) "exit code = 0"
            Assert-True ($r.Stdout -match '(^|\s)/tmp\s*$') "pwd reports the requested cwd (/tmp) ($($r.Stdout.Trim()))"
        } | Out-Null
    }

    # F4: deprovision WHILE started (skip the explicit stop). deprovision removes
    # the entry regardless of started state, so it succeeds.
    if ($edgeStartedOk) {
        $edgeDeprovPassed = Run-StateAwareTest "F: deprovision while running (skip stop)" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $script:edgeSandboxId
            $null = Assert-ResultEnvelope $r "deprovision-while-running"
        }
        if ($edgeDeprovPassed) { $edgeDeprovisionedOk = $true }
    }

    # F5: double deprovision -> the second is not_provisioned (id already gone).
    if ($edgeDeprovisionedOk) {
        Run-StateAwareTest "F: double deprovision (second is not_provisioned)" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $script:edgeSandboxId
            Assert-True ($r.ExitCode -ne 0) "second deprovision exits non-zero"
            $envObj = Parse-Envelope -Stdout $r.Stdout
            $code = if ($envObj) { $envObj.error.code } else { '<no envelope>' }
            Assert-True ($code -eq 'not_provisioned') "error.code is 'not_provisioned' (got '$code')"
        } | Out-Null
    }
} finally {
    if ($null -ne $script:edgeSandboxId -and -not $edgeDeprovisionedOk) {
        Write-Host ""
        Write-Host "[cleanup] best-effort deprovision of $script:edgeSandboxId" -ForegroundColor DarkGray
        try { $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $script:edgeSandboxId } catch { }
    }
}

# ---------------- Lifecycle G: multi-container isolation ----------------

# Two independently provisioned sandboxes coexist under the one daemon. Their
# in-container filesystems are isolated (a /tmp marker in A is invisible in B),
# and the daemon refcounts correctly: deprovisioning A leaves B fully usable.
$script:mcSandboxA = $null
$script:mcSandboxB = $null
$mcADeprovisionedOk = $false
$mcBDeprovisionedOk = $false
try {
    $mcAProvOk = Run-StateAwareTest "G: provision sandbox A" {
        $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_provision.json'
        $envObj = Assert-ResultEnvelope $r "multi-container A provision"
        if ($envObj) { $script:mcSandboxA = [string]$envObj.result.sandboxId }
    }
    $mcBProvOk = Run-StateAwareTest "G: provision sandbox B" {
        $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_provision.json'
        $envObj = Assert-ResultEnvelope $r "multi-container B provision"
        if ($envObj) { $script:mcSandboxB = [string]$envObj.result.sandboxId }
    }

    if ($mcAProvOk -and $mcBProvOk) {
        Run-StateAwareTest "G: distinct sandbox ids" {
            Assert-True ($script:mcSandboxA -ne $script:mcSandboxB) `
                "A and B have distinct ids ($script:mcSandboxA vs $script:mcSandboxB)"
        } | Out-Null
    }

    $mcAStarted = $false
    $mcBStarted = $false
    if ($mcAProvOk) {
        $mcAStarted = Run-StateAwareTest "G: start sandbox A" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' -SandboxId $script:mcSandboxA
            $null = Assert-ResultEnvelope $r "multi-container A start"
        }
    }
    if ($mcBProvOk) {
        $mcBStarted = Run-StateAwareTest "G: start sandbox B" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' -SandboxId $script:mcSandboxB
            $null = Assert-ResultEnvelope $r "multi-container B start"
        }
    }

    # G: filesystem isolation -- a marker written in A must not appear in B.
    if ($mcAStarted -and $mcBStarted) {
        Run-StateAwareTest "G: /tmp marker in A is invisible in B" {
            $writeA = @{ phase = 'exec'; sandboxId = $script:mcSandboxA; process = @{ commandLine = "sh -c 'echo A-secret-content > /tmp/iso_marker; echo wrote'"; timeout = 30000 } }
            $ra = Invoke-StateAware -Request $writeA
            Assert-True ($ra.ExitCode -eq 0) "write marker in A exit 0"

            $readB = @{ phase = 'exec'; sandboxId = $script:mcSandboxB; process = @{ commandLine = "sh -c 'cat /tmp/iso_marker 2>/dev/null || echo NO_MARKER'"; timeout = 30000 } }
            $rb = Invoke-StateAware -Request $readB
            Assert-True ($rb.ExitCode -eq 0) "read attempt in B exit 0"
            Assert-True ($rb.Stdout -match 'NO_MARKER') "B does not see A's marker (isolated /tmp)"
            Assert-True (-not ($rb.Stdout -match 'A-secret-content')) "A's content never leaks into B"
        } | Out-Null
    }

    # G: refcount -- deprovision A, then B must still be usable (daemon stays up
    # because B is still live).
    if ($mcAProvOk) {
        $mcADeprovPassed = Run-StateAwareTest "G: deprovision A (B still live)" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $script:mcSandboxA
            $null = Assert-ResultEnvelope $r "multi-container A deprovision"
        }
        if ($mcADeprovPassed) { $mcADeprovisionedOk = $true }
    }

    if ($mcADeprovisionedOk -and $mcBStarted) {
        Run-StateAwareTest "G: exec B after A deprovisioned" {
            $req = @{ phase = 'exec'; sandboxId = $script:mcSandboxB; process = @{ commandLine = 'echo B-still-alive'; timeout = 30000 } }
            $r = Invoke-StateAware -Request $req
            Assert-True ($r.ExitCode -eq 0) "B exec after A deprovision exit 0 (daemon stayed up)"
            Assert-True ($r.Stdout -match 'B-still-alive') "B remains fully usable after A is gone"
        } | Out-Null
    }

    if ($mcBProvOk) {
        $mcBDeprovPassed = Run-StateAwareTest "G: deprovision B" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $script:mcSandboxB
            $null = Assert-ResultEnvelope $r "multi-container B deprovision"
        }
        if ($mcBDeprovPassed) { $mcBDeprovisionedOk = $true }
    }
} finally {
    if ($null -ne $script:mcSandboxA -and -not $mcADeprovisionedOk) {
        try { $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $script:mcSandboxA } catch { }
    }
    if ($null -ne $script:mcSandboxB -and -not $mcBDeprovisionedOk) {
        try { $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $script:mcSandboxB } catch { }
    }
}

# ---------------- Lifecycle N: per-sandbox networks ----------------

# The listener serves every connection, so a connection that should have been
# blocked doesn't hide the port-mapping check after it.
$nwListenerScript = @'
cat > /tmp/listen.py <<'EOF'
import socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 8080))
s.listen(8)
while True:
    c, _ = s.accept()
    c.sendall(b"PER_SANDBOX_NETWORK_LISTENER")
    c.close()
EOF
nohup python3 /tmp/listen.py >/tmp/listener.log 2>&1 &
sleep 1
echo LISTENER_STARTED
'@
function Start-NwListener {
    param([string]$SandboxId)

    $r = Invoke-StateAware -Request @{
        phase = 'exec'
        sandboxId = $SandboxId
        process = @{ commandLine = $nwListenerScript; timeout = 30000 }
    }
    Assert-True ($r.Stdout -match 'LISTENER_STARTED') "$SandboxId started its listener (stdout: $($r.Stdout.Trim()))"
    $ip = Get-SandboxAddress -SandboxId $SandboxId
    Assert-True ($null -ne $ip) "$SandboxId reports its IPv4 address"
    return $ip
}

function Connect-NwListener {
    param([string]$From, [string]$Ip)

    $connect = @"
python3 -c "
import socket
try:
    c = socket.create_connection(('$Ip', 8080), 5)
    print('REACHED', c.recv(64).decode())
except OSError as e:
    print('BLOCKED', type(e).__name__)
"
"@
    $r = Invoke-StateAware -Request @{
        phase = 'exec'
        sandboxId = $From
        process = @{ commandLine = $connect; timeout = 30000 }
    }
    return $r.Stdout.Trim()
}

$script:nwListenerId = $null
$script:nwPeerId = $null
$script:nwReuseId = $null
$script:nwListenerIp = $null
$script:nwPeerIp = $null
$script:nwListenerGone = $false
$nwSandbox = New-PortMappedSandbox
$nwPort = $nwSandbox.Port
$script:nwListenerId = $nwSandbox.SandboxId
try {
    $nwReady = Run-StateAwareTest "N: a port-mapped bridged sandbox listens on its address" {
        if (-not (Assert-ResultEnvelope $nwSandbox.Provision "listener provision")) { return }
        if (-not (Assert-ResultEnvelope $nwSandbox.Start "listener start")) { return }
        $script:nwListenerIp = Start-NwListener -SandboxId $script:nwListenerId
    }

    $nwPeerReady = $false
    if ($nwReady) {
        $nwPeerReady = Run-StateAwareTest "N: a second bridged sandbox in the same session listens on its address" {
            $script:nwPeerId = Provision-Sandbox -ConfigFile 'wslc_state_aware_provision_unmapped_sibling.json'
            Assert-True ($null -ne $script:nwPeerId) "peer provisioned"
            if ($null -eq $script:nwPeerId) { return }
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' -SandboxId $script:nwPeerId
            if (-not (Assert-ResultEnvelope $r "peer start")) { return }
            $script:nwPeerIp = Start-NwListener -SandboxId $script:nwPeerId
        }
    }

    if ($nwPeerReady) {
        Run-StateAwareTest "N: both sandboxes run in one VM on separate networks" {
            $listenerBoot = Get-SandboxBootId -SandboxId $script:nwListenerId -What 'the listener'
            $peerBoot = Get-SandboxBootId -SandboxId $script:nwPeerId -What 'the peer'
            Assert-True ($null -ne $listenerBoot -and $listenerBoot -ceq $peerBoot) `
                "both sandboxes report the same VM boot ID (listener $listenerBoot, peer $peerBoot)"
            Assert-True ((Get-AddressSubnet $script:nwListenerIp) -ne (Get-AddressSubnet $script:nwPeerIp)) `
                "the sandboxes are on different /24s (listener $($script:nwListenerIp), peer $($script:nwPeerIp))"
        } | Out-Null

        Run-StateAwareTest "N: each sandbox reaches its own listener but not the other's" {
            foreach ($s in @(
                    @{ Id = $script:nwListenerId; Own = $script:nwListenerIp; Other = $script:nwPeerIp },
                    @{ Id = $script:nwPeerId; Own = $script:nwPeerIp; Other = $script:nwListenerIp })) {
                $own = Connect-NwListener -From $s.Id -Ip $s.Own
                Assert-True ($own -ceq 'REACHED PER_SANDBOX_NETWORK_LISTENER') `
                    "$($s.Id) reached its own listener at $($s.Own):8080 (got '$own')"
                $other = Connect-NwListener -From $s.Id -Ip $s.Other
                Assert-True ($other -cmatch '^BLOCKED ') `
                    "$($s.Id) couldn't connect to the other sandbox at $($s.Other):8080 (got '$other')"
            }
        } | Out-Null

        Run-StateAwareTest "N: the mapped port still reaches its sandbox ($nwPort -> 8080)" {
            $response = Get-TcpResponse -Port $nwPort
            Assert-True ($response -match 'PER_SANDBOX_NETWORK_LISTENER') `
                "host read the listener's sentinel through the forward (got '$response')"
        } | Out-Null

        Run-StateAwareTest "N: each sandbox keeps DNS and outbound access" {
            $egress = 'python3 -c "import socket; socket.create_connection((''mcr.microsoft.com'', 443), 10); print(''EGRESS_OK'')"'
            foreach ($id in @($script:nwListenerId, $script:nwPeerId)) {
                $r = Invoke-StateAware -Request @{
                    phase = 'exec'
                    sandboxId = $id
                    process = @{ commandLine = $egress; timeout = 30000 }
                }
                Assert-True ($r.Stdout -match 'EGRESS_OK') `
                    "$id resolved and reached mcr.microsoft.com:443 (stdout: $($r.Stdout.Trim()); stderr: $($r.Stderr.Trim()))"
            }
        } | Out-Null
    }

    # A daemon that predates this harness may keep its records under another
    # LOCALAPPDATA.
    $nwIds = @($script:nwListenerId, $script:nwPeerId) | Where-Object { $_ }
    if ($nwIds -and -not $script:PreExistingDaemon) {
        Run-StateAwareTest "N: each bridged sandbox records its own network" {
            foreach ($id in $nwIds) {
                $count = @(Get-SandboxNetworkRecord $id).Count
                Assert-True ($count -eq 1) "$id has one network record (found $count)"
            }
        } | Out-Null
    }

    if ($nwPeerReady -and $script:nwListenerIp) {
        Run-StateAwareTest "N: deprovision deletes the network and frees its subnet" {
            $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_stop.json' -SandboxId $script:nwListenerId
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $script:nwListenerId
            if (-not (Assert-ResultEnvelope $r "listener deprovision")) { return }
            $script:nwListenerGone = $true
            if (-not $script:PreExistingDaemon) {
                $count = @(Get-SandboxNetworkRecord $script:nwListenerId).Count
                Assert-True ($count -eq 0) "the listener left no network record (found $count)"
            }

            $script:nwReuseId = Provision-Sandbox -ConfigFile 'wslc_state_aware_provision_unmapped_sibling.json'
            Assert-True ($null -ne $script:nwReuseId) "a third bridged sandbox provisioned"
            if ($null -eq $script:nwReuseId) { return }
            $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' -SandboxId $script:nwReuseId
            $reuseIp = Get-SandboxAddress -SandboxId $script:nwReuseId
            Assert-True ($reuseIp -and (Get-AddressSubnet $reuseIp) -eq (Get-AddressSubnet $script:nwListenerIp)) `
                "the third sandbox got the listener's freed /24, the lowest free one (got '$reuseIp', listener $($script:nwListenerIp))"
        } | Out-Null
    }
} finally {
    $remaining = @($script:nwReuseId, $script:nwPeerId)
    if (-not $script:nwListenerGone) { $remaining += $script:nwListenerId }
    foreach ($id in $remaining) {
        if ($id) {
            Write-Host "[cleanup] deprovision of $id" -ForegroundColor DarkGray
            try { $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_stop.json' -SandboxId $id } catch { }
            try { $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $id } catch { }
        }
    }
}

# ---------------- Lifecycle P: sandboxes behind the built-in proxy ----------------

# A Windows 127.0.0.1 server that answers every connection with an HTTP 200.
$pHostPort = Get-FreeTcpPort
$pHostServer = Start-Job -ArgumentList $pHostPort -ScriptBlock {
    param($Port)
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $Port)
    $listener.Start()
    $reply = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 200 OK`r`nContent-Length: 0`r`nConnection: close`r`n`r`n")
    $buffer = [byte[]]::new(4096)
    while ($true) {
        $client = $listener.AcceptTcpClient()
        try {
            $stream = $client.GetStream()
            $stream.ReadTimeout = 2000
            try { $null = $stream.Read($buffer, 0, $buffer.Length) } catch {}
            $stream.Write($reply, 0, $reply.Length)
            $client.Client.Shutdown([Net.Sockets.SocketShutdown]::Send)
        } catch {
        } finally {
            $client.Dispose()
        }
    }
}

# Each probe prints NAME=<HTTP status or verdict>; `p` asks the built-in proxy
# for a CONNECT tunnel.
$pProbeHelpers = @'
hp=${HTTPS_PROXY#http://}
p() { printf 'CONNECT %s HTTP/1.1\r\n\r\n' "$1" | nc -w 10 "${hp%:*}" "${hp##*:}" | head -n1 | cut -d' ' -f2; }
h() { printf 'GET / HTTP/1.0\r\n\r\n' | nc -w 10 "$1" "$2" | head -n1 | cut -d' ' -f2; }
d() { nc -z -w 3 "$1" "$2" && echo REACHED || echo BLOCKED; }
'@

function Invoke-PProbes {
    param([string]$SandboxId, [string[]]$Probes, [hashtable]$Request = @{}, [string[]]$ProcessEnv)

    $req = @{
        phase = 'exec'
        sandboxId = $SandboxId
        process = @{ commandLine = ($pProbeHelpers + "`n" + ($Probes -join "`n")); timeout = 60000 }
    }
    if ($ProcessEnv) { $req.process.env = $ProcessEnv }
    foreach ($key in $Request.Keys) { $req[$key] = $Request[$key] }
    $r = Invoke-StateAware -Request $req
    $values = @{}
    foreach ($line in ($r.Stdout -split '\r?\n')) {
        if ($line -match '^([A-Z_]+)=(.*)$') { $values[$Matches[1]] = $Matches[2].Trim() }
    }
    if ($r.ExitCode -ne 0) {
        Write-Host "  Stdout: $($r.Stdout)" -ForegroundColor Gray
        Write-Host "  Stderr: $($r.Stderr)" -ForegroundColor Gray
    }
    Assert-True ($r.ExitCode -eq 0) "$SandboxId ran its probes (exit $($r.ExitCode))"
    $values
}

function Assert-PProbes {
    param([hashtable]$Actual, [System.Collections.IDictionary]$Expected)
    foreach ($probe in $Expected.GetEnumerator()) {
        $value = $Actual[$probe.Key]
        Assert-True ("$value" -match "^$($probe.Value)$") "$($probe.Key) is '$($probe.Value)' (got '$value')"
    }
}

function New-PProvisionRequest {
    param([hashtable]$Network, [string]$Image = 'alpine:latest', [hashtable]$Provision = @{}, [string]$Proxy)

    $provisionConfig = @{ image = $Image }
    foreach ($key in $Provision.Keys) { $provisionConfig[$key] = $Provision[$key] }
    $req = @{
        version = '1.1.0-alpha'
        phase = 'provision'
        containment = 'wslc'
        network = $Network
        wslc = @{ provision = $provisionConfig }
    }
    if ($Proxy) { $req.runtimeConfig = @{ networkProxy = $Proxy } }
    $req
}

function New-PSandbox {
    param(
        [hashtable]$Network,
        [string]$Image = 'alpine:latest',
        [hashtable]$Provision = @{},
        [string]$Proxy
    )

    $req = New-PProvisionRequest -Network $Network -Image $Image -Provision $Provision -Proxy $Proxy
    $envObj = Assert-ResultEnvelope (Invoke-StateAware -Request $req) "provision"
    if (-not $envObj) { return $null }
    $id = [string]$envObj.result.sandboxId
    $script:pIds += $id
    $null = Assert-ResultEnvelope (Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' -SandboxId $id) "start"
    $id
}

function Get-ProxyRecordCount {
    $stores = Join-Path $env:LOCALAPPDATA 'Microsoft\MXC\wslc\stores'
    @(Get-ChildItem -Path $stores -Filter '*.json' -Recurse -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notlike '*.network.json' }).Count
}

$pEgressProbes = @(
    'echo PROXY_ENV=$HTTPS_PROXY'
    'echo ALLOWED=$(p 1.1.1.1:443)'
    'echo WRONG_PORT=$(p 1.1.1.1:80)'
    'echo DENIED=$(p 8.8.8.8:443)'
    'echo DIRECT=$(d 1.1.1.1 443)'
)
$pEgressExpected = [ordered]@{
    PROXY_ENV = 'http://10\.231\.\d+\.254:3128'; ALLOWED = '200'; WRONG_PORT = '403'
    DENIED = '403'; DIRECT = 'BLOCKED'
}
$pHostProbes = @(
    "echo HOST_DIRECT=`$(h host.wslc.internal $pHostPort)"
    "echo HOST_VIA_PROXY=`$(p host.wslc.internal:$pHostPort)"
    "echo LOOPBACK=`$(p 127.0.0.1:$pHostPort)"
)
$pHostExpected = [ordered]@{ HOST_DIRECT = '200'; HOST_VIA_PROXY = '200'; LOOPBACK = '403' }

$script:pIds = @()
$script:pFilteredId = $null
$script:pFilteredIp = $null
$script:pLoopbackDeniedId = $null
$script:pHostAddress = $null
try {
    $pFiltered = New-PortMappedSandbox -ProvisionOnPort {
        param([int]$Port)
        Invoke-StateAware -Request (New-PProvisionRequest -Image 'python:3.12-alpine' -Network @{
            egress = @{
                default = 'deny'
                allow = @(@{ to = @(@{ cidr = '1.1.1.1/32' }); ports = @(@{ port = 443; protocol = 'tcp' }) })
            }
            ingress = @{ default = 'deny'; hostLoopback = 'allow' }
        } -Provision @{
            portMappings = @(@{ windowsPort = $Port; containerPort = 8080; protocol = 'tcp' })
        })
    }
    $pMappedPort = $pFiltered.Port
    $script:pFilteredId = $pFiltered.SandboxId
    if ($script:pFilteredId) { $script:pIds += $script:pFilteredId }

    $pFilteredReady = Run-StateAwareTest "P: an allow-list sandbox with host loopback and a port mapping starts" {
        if (-not (Assert-ResultEnvelope $pFiltered.Provision "provision")) { return }
        if (-not (Assert-ResultEnvelope $pFiltered.Start "start")) { return }
        if (-not $script:PreExistingDaemon) {
            $count = @(Get-SandboxNetworkRecord $script:pFilteredId -Proxy).Count
            Assert-True ($count -eq 1) "the built-in proxy is recorded (found $count)"
        }
    }

    if ($pFilteredReady) {
        Run-StateAwareTest "P: egress passes only the allowed CIDR and port" {
            Assert-PProbes (Invoke-PProbes $script:pFilteredId $pEgressProbes) $pEgressExpected
        } | Out-Null

        Run-StateAwareTest "P: an exec that replaces its environment still goes through the proxy" {
            # python3 is in /usr/local/bin, which isn't on busybox's default PATH.
            # Some networks drop TLS with no server name, so the request names
            # one.one.one.one, which the proxy resolves to the allowed 1.1.1.1.
            $values = Invoke-PProbes $script:pFilteredId @(
                'echo PROXY_ENV=$HTTPS_PROXY'
                'echo NO_PROXY=$NO_PROXY'
                'echo NODE_USE_ENV_PROXY=[$NODE_USE_ENV_PROXY]'
                'echo FOO=$FOO'
                "python3 -c `"import urllib.request as u; print('HTTPS=' + str(u.urlopen('https://one.one.one.one/cdn-cgi/trace', timeout=10).status))`" 2>/dev/null || echo HTTPS=ERROR"
            ) -ProcessEnv @('FOO=bar', 'PATH=/usr/local/bin:/usr/bin:/bin', 'HTTPS_PROXY=http://caller.invalid:1', 'NO_PROXY=*')
            Assert-PProbes $values ([ordered]@{
                PROXY_ENV = 'http://10\.231\.\d+\.254:3128'; NO_PROXY = 'host\.wslc\.internal'
                NODE_USE_ENV_PROXY = '\[\]'; FOO = 'bar'; HTTPS = '200'
            })
        } | Out-Null

        Run-StateAwareTest "P: the workload reaches Windows loopback as host.wslc.internal" {
            Assert-PProbes (Invoke-PProbes $script:pFilteredId $pHostProbes) $pHostExpected
        } | Out-Null

        $pForwarding = Run-StateAwareTest "P: the mapped port reaches the workload through the proxy ($pMappedPort -> 8080)" {
            $script:pFilteredIp = Start-NwListener -SandboxId $script:pFilteredId
            $response = Get-TcpResponse -Port $pMappedPort
            Assert-True ($response -match 'PER_SANDBOX_NETWORK_LISTENER') `
                "host read the listener's sentinel through the forward (got '$response')"
        }

        if ($pForwarding) {
            Run-StateAwareTest "P: a second sandbox can't take the mapped port at provision, and the first keeps it" {
                $before = Get-ProxyRecordCount
                $r = Invoke-StateAware -Request (New-PProvisionRequest -Network @{ egress = @{ default = 'deny' } } -Provision @{
                    portMappings = @(@{ windowsPort = $pMappedPort; containerPort = 8080; protocol = 'tcp' })
                })
                $envObj = Assert-ErrorEnvelope $r 'backend_error' "a second provision mapping Windows port $pMappedPort"
                if ((Envelope-Arm $envObj) -eq 'result') { $script:pIds += [string]$envObj.result.sandboxId }
                Assert-True ("$($envObj.error.message)" -match '0x80072740') `
                    "the refusal carries the address-in-use HRESULT (got '$($envObj.error.message)')"
                if (-not $script:PreExistingDaemon) {
                    $after = Get-ProxyRecordCount
                    Assert-True ($after -eq $before) `
                        "the refused provision left no built-in proxy recorded ($before records before, $after after)"
                }
                $response = Get-TcpResponse -Port $pMappedPort
                Assert-True ($response -match 'PER_SANDBOX_NETWORK_LISTENER') `
                    "the first sandbox still answers on Windows port $pMappedPort (got '$response')"
            } | Out-Null
        }
    }

    Run-StateAwareTest "P: a deny-list sibling gets its own filter and no host loopback" {
        $id = New-PSandbox -Network @{
            egress = @{
                default = 'allow'
                deny = @(@{ to = @(@{ cidr = '1.1.1.1/32' }) })
            }
            ingress = @{ default = 'deny'; hostLoopback = 'deny' }
        }
        if (-not $id) { return }
        $probes = @(
            'echo DENIED=$(p 1.1.1.1:443)'
            'echo ALLOWED=$(p 1.0.0.1:443)'
            'nslookup host.wslc.internal >/dev/null 2>&1 && echo HOST_DNS=RESOLVED || echo HOST_DNS=REFUSED'
            "echo HOST_VIA_PROXY=`$(p host.wslc.internal:$pHostPort)"
            'echo DIRECT=$(d 1.0.0.1 443)'
        )
        if ($script:pFilteredIp) {
            $probes += "echo SIBLING_VIA_PROXY=`$(p $($script:pFilteredIp):8080)"
            $probes += "echo SIBLING_DIRECT=`$(d $($script:pFilteredIp) 8080)"
        }
        $values = Invoke-PProbes $id $probes
        $expected = [ordered]@{
            DENIED = '403'; ALLOWED = '200'; HOST_DNS = 'REFUSED'; HOST_VIA_PROXY = '403'; DIRECT = 'BLOCKED'
        }
        if ($script:pFilteredIp) {
            $expected.SIBLING_VIA_PROXY = '403'
            $expected.SIBLING_DIRECT = 'BLOCKED'
        }
        Assert-PProbes $values $expected
    } | Out-Null

    Run-StateAwareTest "P: an allow/allow/deny sandbox goes through the proxy without host loopback" {
        $script:pLoopbackDeniedId = New-PSandbox -Network @{
            egress = @{ default = 'allow' }
            ingress = @{ default = 'allow'; hostLoopback = 'deny' }
        }
        $id = $script:pLoopbackDeniedId
        if (-not $id) { return }
        if (-not $script:PreExistingDaemon) {
            $count = @(Get-SandboxNetworkRecord $id -Proxy).Count
            Assert-True ($count -eq 1) "the built-in proxy is recorded (found $count)"
        }
        $values = Invoke-PProbes $id @(
            'echo ALLOWED=$(p 1.1.1.1:443)'
            "echo LOOPBACK=`$(p 127.0.0.1:$pHostPort)"
            'nslookup host.wslc.internal >/dev/null 2>&1 && echo HOST_DNS=RESOLVED || echo HOST_DNS=REFUSED'
            "echo HOST_VIA_PROXY=`$(p host.wslc.internal:$pHostPort)"
            'echo DIRECT=$(d 1.1.1.1 443)'
        )
        Assert-PProbes $values ([ordered]@{
            ALLOWED = '200'; LOOPBACK = '403'; HOST_DNS = 'REFUSED'; HOST_VIA_PROXY = '403'; DIRECT = 'BLOCKED'
        })
    } | Out-Null

    # Cloudflare's port 8080 answers an absolute-form request like a proxy.
    Run-StateAwareTest "P: a provisioned custom proxy is the only way out" {
        $proxy = 'http://one.one.one.one:8080'
        $id = New-PSandbox -Proxy $proxy -Network @{ egress = @{ default = 'deny' } }
        if (-not $id) { return }
        $values = Invoke-PProbes $id @(
            'echo PROXY_ENV=$HTTP_PROXY'
            'echo VIA_PROXY=$(printf ''GET http://one.one.one.one/cdn-cgi/trace HTTP/1.1\r\nHost: one.one.one.one\r\nConnection: close\r\n\r\n'' | nc -w 10 one.one.one.one 8080 | head -n1 | cut -d'' '' -f2)'
            'echo DIRECT=$(d 1.1.1.1 80)'
        ) -Request @{ runtimeConfig = @{ networkProxy = $proxy } }
        Assert-PProbes $values ([ordered]@{
            PROXY_ENV = [regex]::Escape($proxy); VIA_PROXY = '[1-5]\d\d'; DIRECT = 'BLOCKED'
        })

        $r = Invoke-StateAware -Request @{
            phase = 'exec'
            sandboxId = $id
            runtimeConfig = @{ networkProxy = 'http://proxy.example:8080' }
            process = @{ commandLine = 'echo OTHER_PROXY_MUST_NOT_RUN'; timeout = 30000 }
        }
        Assert-True ($r.ExitCode -ne 0 -and -not $r.Stdout.Contains('OTHER_PROXY_MUST_NOT_RUN')) `
            "an exec naming another proxy is refused (exit $($r.ExitCode))"
        Assert-True (($r.Stdout + $r.Stderr) -match 'must match the proxy set at provision') `
            "the refusal names the provisioned proxy rule"
    } | Out-Null

    Run-StateAwareTest "P: a bridged sandbox keeps its provisioned proxy and reaches Windows loopback" {
        $id = New-PSandbox -Image 'python:3.12-alpine' -Proxy 'http://proxy.example:8080' -Network @{
            egress = @{ default = 'allow' }
            ingress = @{ default = 'allow'; hostLoopback = 'allow' }
        }
        if (-not $id) { return }
        if (-not $script:PreExistingDaemon) {
            $count = @(Get-SandboxNetworkRecord $id -Proxy).Count
            Assert-True ($count -eq 0) "no built-in proxy is recorded (found $count)"
        }
        $values = Invoke-PProbes $id @(
            'echo PROXY_ENV=$HTTP_PROXY'
            'echo NO_PROXY=$NO_PROXY'
            "echo HOST_DIRECT=`$(h host.wslc.internal $pHostPort)"
            "python3 -c `"import urllib.request as u; print('HOST_CLIENT=' + str(u.urlopen('http://host.wslc.internal:$pHostPort/', timeout=10).status))`" 2>/dev/null || echo HOST_CLIENT=ERROR"
            "python3 -c `"import socket; print('HOST_ADDRESS=' + socket.gethostbyname('host.wslc.internal'))`" 2>/dev/null || echo HOST_ADDRESS=UNRESOLVED"
        )
        Assert-PProbes $values ([ordered]@{
            PROXY_ENV = 'http://proxy\.example:8080'; NO_PROXY = 'host\.wslc\.internal'; HOST_DIRECT = '200'; HOST_CLIENT = '200'
            HOST_ADDRESS = '\d{1,3}(\.\d{1,3}){3}'
        })
        if ("$($values.HOST_ADDRESS)" -match '^\d{1,3}(\.\d{1,3}){3}$') { $script:pHostAddress = $values.HOST_ADDRESS }
    } | Out-Null

    # Every daemon session enables host loopback, so this address relays to
    # Windows loopback for any container that can reach it.
    if ($script:pLoopbackDeniedId -and $script:pHostAddress) {
        Run-StateAwareTest "P: a sandbox without host loopback can't reach the address host.wslc.internal resolves to ($($script:pHostAddress))" {
            $values = Invoke-PProbes $script:pLoopbackDeniedId @(
                "echo VIA_PROXY=`$(p $($script:pHostAddress):$pHostPort)"
                "echo DIRECT=`$(d $($script:pHostAddress) $pHostPort)"
            )
            Assert-PProbes $values ([ordered]@{ VIA_PROXY = '403'; DIRECT = 'BLOCKED' })
        } | Out-Null
    }

    if ($pFilteredReady) {
        Run-StateAwareTest "P: after a stop and start, the proxy still filters, relays host loopback and forwards the mapped port" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_stop.json' -SandboxId $script:pFilteredId
            if (-not (Assert-ResultEnvelope $r "stop")) { return }
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' -SandboxId $script:pFilteredId
            if (-not (Assert-ResultEnvelope $r "start")) { return }
            $values = Invoke-PProbes $script:pFilteredId ($pEgressProbes + $pHostProbes)
            Assert-PProbes $values $pEgressExpected
            Assert-PProbes $values $pHostExpected
            $ip = Start-NwListener -SandboxId $script:pFilteredId
            Assert-True ($ip -eq $script:pFilteredIp) `
                "the workload kept its address (got '$ip', had '$($script:pFilteredIp)')"
            $response = Get-TcpResponse -Port $pMappedPort
            Assert-True ($response -match 'PER_SANDBOX_NETWORK_LISTENER') `
                "host read the listener's sentinel through the forward again (got '$response')"
        } | Out-Null

        Run-StateAwareTest "P: deprovision removes the built-in proxy and frees its port for another sandbox" {
            $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_stop.json' -SandboxId $script:pFilteredId
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $script:pFilteredId
            if (-not (Assert-ResultEnvelope $r "deprovision")) { return }
            $script:pIds = @($script:pIds | Where-Object { $_ -ne $script:pFilteredId })
            if (-not $script:PreExistingDaemon) {
                $count = @(Get-SandboxNetworkRecord $script:pFilteredId -Proxy).Count
                Assert-True ($count -eq 0) "the built-in proxy's record is gone (found $count)"
            }
            $id = New-PSandbox -Image 'python:3.12-alpine' -Network @{ egress = @{ default = 'deny' } } -Provision @{
                portMappings = @(@{ windowsPort = $pMappedPort; containerPort = 8080; protocol = 'tcp' })
            }
            if (-not $id) { return }
            $null = Start-NwListener -SandboxId $id
            $response = Get-TcpResponse -Port $pMappedPort
            Assert-True ($response -match 'PER_SANDBOX_NETWORK_LISTENER') `
                "a new sandbox forwards Windows port $pMappedPort again (got '$response')"
        } | Out-Null
    }
} finally {
    foreach ($id in $script:pIds) {
        Write-Host "[cleanup] deprovision of $id" -ForegroundColor DarkGray
        try { $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_stop.json' -SandboxId $id } catch { }
        try { $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $id } catch { }
    }
    $pHostServer | Stop-Job
    $pHostServer | Remove-Job
}

# ---------------- Lifecycle CW: port mappings on Windows addresses ----------------

# The host's first IPv4 address other than loopback and link-local stands in
# for a LAN address.
$cwHostAddress = Get-NetIPAddress -AddressFamily IPv4 -AddressState Preferred -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' } |
    Select-Object -First 1 -ExpandProperty IPAddress
$cwBridged = @{ egress = @{ default = 'allow' }; ingress = @{ default = 'allow'; hostLoopback = 'allow' } }
$cwProxied = @{ egress = @{ default = 'deny' }; ingress = @{ default = 'allow'; hostLoopback = 'deny' } }
$script:cwIds = @()

function New-CwMapping([string]$Address, [int]$Port) {
    @{ windowsAddress = $Address; windowsPort = $Port; containerPort = 8080; protocol = 'tcp' }
}

function Invoke-CwProvision([hashtable]$Network, [object[]]$Mappings) {
    $req = New-PProvisionRequest -Network $Network -Image 'python:3.12-alpine' -Provision @{ portMappings = $Mappings }
    $r = Invoke-StateAware -Request $req
    $envObj = Parse-Envelope -Stdout $r.Stdout
    if ((Envelope-Arm $envObj) -eq 'result') { $script:cwIds += [string]$envObj.result.sandboxId }
    $r
}

function Start-CwSandbox([hashtable]$Network, [object[]]$Mappings, [string]$What) {
    $envObj = Assert-ResultEnvelope (Invoke-CwProvision $Network $Mappings) "$What provision"
    if (-not $envObj) { return $null }
    $id = [string]$envObj.result.sandboxId
    $start = Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' -SandboxId $id
    if (-not (Assert-ResultEnvelope $start "$What start")) { return $null }
    $id
}

function Remove-CwSandbox([string]$Id) {
    try { $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_stop.json' -SandboxId $Id } catch { }
    $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $Id
    $script:cwIds = @($script:cwIds | Where-Object { $_ -ne $Id })
    $r
}

function Test-CwPortFree([string]$Address, [int]$Port) {
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Parse($Address), $Port)
    try { $listener.Start(); $true } catch { $false } finally { $listener.Stop() }
}

if (-not $cwHostAddress) {
    Run-StateAwareTest "CW: the host has an IPv4 address other than loopback and link-local" {
        Assert-True $false "found no address for the Windows-address scenarios"
    } | Out-Null
} else {
    try {
        Run-StateAwareTest "CW: a proxied sandbox maps the host's address, and deprovision frees it ($cwHostAddress)" {
            $port = Get-FreeTcpPort
            foreach ($round in 'first', 'second') {
                $id = Start-CwSandbox $cwProxied @(New-CwMapping $cwHostAddress $port) "$round sandbox"
                if (-not $id) { return }
                $null = Start-NwListener -SandboxId $id
                $response = Get-TcpResponse -Address $cwHostAddress -Port $port
                Assert-True ($response -match 'PER_SANDBOX_NETWORK_LISTENER') `
                    "$round sandbox answers on ${cwHostAddress}:$port (got '$response')"
                $loopback = Get-TcpResponse -Port $port -TimeoutMs 2000
                Assert-True ($null -eq $loopback) "$round sandbox doesn't answer on 127.0.0.1:$port (got '$loopback')"
                $null = Assert-ResultEnvelope (Remove-CwSandbox $id) "$round sandbox deprovision"
            }
        } | Out-Null

        Run-StateAwareTest "CW: a bridged sandbox binds the host's address at start and frees it at stop" {
            $port = Get-FreeTcpPort
            $id = Start-CwSandbox $cwBridged @(New-CwMapping $cwHostAddress $port) "bridged"
            if (-not $id) { return }
            foreach ($round in 1, 2) {
                if ($round -eq 2) {
                    $start = Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' -SandboxId $id
                    if (-not (Assert-ResultEnvelope $start "second start")) { return }
                }
                $null = Start-NwListener -SandboxId $id
                $response = Get-TcpResponse -Address $cwHostAddress -Port $port
                Assert-True ($response -match 'PER_SANDBOX_NETWORK_LISTENER') `
                    "after start ${round}: answers on ${cwHostAddress}:$port (got '$response')"
                if ($round -eq 1) {
                    $stop = Invoke-StateAware -ConfigFile 'wslc_state_aware_stop.json' -SandboxId $id
                    if (-not (Assert-ResultEnvelope $stop "stop")) { return }
                    Assert-True (Test-CwPortFree $cwHostAddress $port) "${cwHostAddress}:$port is free while stopped"
                }
            }
            $null = Assert-ResultEnvelope (Remove-CwSandbox $id) "deprovision"
        } | Out-Null

        Run-StateAwareTest "CW: provision rejects the host's address without ingress allow" {
            $r = Invoke-CwProvision @{ egress = @{ default = 'allow' }; ingress = @{ default = 'deny' } } `
                @(New-CwMapping $cwHostAddress (Get-FreeTcpPort))
            $envObj = Assert-ErrorEnvelope $r 'policy_validation' "provision"
            Assert-True ("$($envObj.error.message)" -match "on $([regex]::Escape($cwHostAddress)) requires network\.ingress\.default 'allow'") `
                "the error names the mapping (got '$($envObj.error.message)')"
        } | Out-Null

        Run-StateAwareTest "CW: a bridged sandbox on an address no interface has fails at start" {
            $port = Get-FreeTcpPort
            $envObj = Assert-ResultEnvelope (Invoke-CwProvision $cwBridged @(New-CwMapping '192.0.2.1' $port)) "provision"
            if (-not $envObj) { return }
            $id = [string]$envObj.result.sandboxId
            $startEnv = Assert-ErrorEnvelope (Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' -SandboxId $id) `
                'backend_error' "start"
            Assert-True ("$($startEnv.error.nativeCode)" -eq '0x80072741') `
                "start carries nativeCode 0x80072741 (got '$($startEnv.error.nativeCode)')"
            Assert-True ("$($startEnv.error.message)" -match "could not bind a port mapping \(windowsPort $port on 192\.0\.2\.1\)") `
                "the error names the mapping (got '$($startEnv.error.message)')"
            $null = Assert-ResultEnvelope (Remove-CwSandbox $id) "deprovision"
        } | Out-Null

        # A specific address and 0.0.0.0 on one port bind in either order, and
        # the specific mapping takes that address's connections. 127.0.0.1
        # and 0.0.0.0 collide in either order.
        $cwShadowCases = @(
            @{ First = '0.0.0.0'; Second = '127.0.0.1'; Binds = $false }
            @{ First = '0.0.0.0'; Second = $cwHostAddress; Binds = $true }
            @{ First = '127.0.0.1'; Second = '0.0.0.0'; Binds = $false }
            @{ First = $cwHostAddress; Second = '0.0.0.0'; Binds = $true }
        )
        foreach ($case in $cwShadowCases) {
            $outcome = if ($case.Binds) { 'both bind' } else { 'the second fails' }
            Run-StateAwareTest "CW: $($case.First) then $($case.Second) on one port: $outcome" {
                $port = Get-FreeTcpPort
                $first = Start-CwSandbox $cwBridged @(New-CwMapping $case.First $port) "first sandbox"
                if (-not $first) { return }
                $null = Start-NwListener -SandboxId $first
                $envObj = Assert-ResultEnvelope (Invoke-CwProvision $cwBridged @(New-CwMapping $case.Second $port)) "second provision"
                if (-not $envObj) { return }
                $second = [string]$envObj.result.sandboxId
                $start = Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' -SandboxId $second
                if ($case.Binds) {
                    if (-not (Assert-ResultEnvelope $start "second start")) { return }
                    $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_exec_port_bind.json' -SandboxId $second
                    Assert-True ($r.Stdout -match 'LISTENER_STARTED') "second sandbox's listener started"
                    $payload = @{ ($case.First) = 'PER_SANDBOX_NETWORK_LISTENER'; ($case.Second) = 'STATE_AWARE_PORT_MAPPING_OK' }
                    $specific = if ($case.First -eq '0.0.0.0') { $case.Second } else { $case.First }
                    $response = Get-TcpResponse -Port $port
                    Assert-True ($response -match $payload['0.0.0.0']) `
                        "the 0.0.0.0 sandbox answers on 127.0.0.1:$port (got '$response')"
                    $response = Get-TcpResponse -Address $specific -Port $port
                    Assert-True ($response -match $payload[$specific]) `
                        "the $specific sandbox answers on ${specific}:$port (got '$response')"
                } else {
                    $startEnv = Assert-ErrorEnvelope $start 'backend_error' "second start"
                    Assert-True ("$($startEnv.error.nativeCode)" -eq '0x80072740') `
                        "second start carries nativeCode 0x80072740 (got '$($startEnv.error.nativeCode)')"
                }
                foreach ($id in $second, $first) {
                    $null = Assert-ResultEnvelope (Remove-CwSandbox $id) "deprovision"
                }
            } | Out-Null
        }
    } finally {
        foreach ($id in $script:cwIds) {
            Write-Host "[cleanup] deprovision of $id" -ForegroundColor DarkGray
            try { $null = Remove-CwSandbox $id } catch { }
        }
    }
}

# ---------------- Lifecycle J: exec concurrency ----------------

# Placed ahead of H because H drives the daemon to exit. Each scenario needs two
# phases in flight at once -- overlapping runs on separate sandboxes, a refused
# same-container second exec, and a lifecycle command issued mid-run -- so all
# three use Start-StateAware rather than the sequential Invoke-StateAware.
$script:ccSandboxA = $null
$script:ccSandboxB = $null
$ccADeprovisionedOk = $false
$ccBDeprovisionedOk = $false
try {
    $ccAReady = $false
    $ccBReady = $false
    $ccAProvOk = Run-StateAwareTest "J: provision sandbox A" {
        $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_provision.json'
        $envObj = Assert-ResultEnvelope $r "concurrency A provision"
        if ($envObj) { $script:ccSandboxA = [string]$envObj.result.sandboxId }
    }
    $ccBProvOk = Run-StateAwareTest "J: provision sandbox B" {
        $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_provision.json'
        $envObj = Assert-ResultEnvelope $r "concurrency B provision"
        if ($envObj) { $script:ccSandboxB = [string]$envObj.result.sandboxId }
    }
    if ($ccAProvOk) {
        $ccAReady = Run-StateAwareTest "J: start sandbox A" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' -SandboxId $script:ccSandboxA
            $null = Assert-ResultEnvelope $r "concurrency A start"
        }
    }
    if ($ccBProvOk) {
        $ccBReady = Run-StateAwareTest "J: start sandbox B" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' -SandboxId $script:ccSandboxB
            $null = Assert-ResultEnvelope $r "concurrency B start"
        }
    }

    # J1: both sandboxes share one utility VM, so their clocks agree and the two
    # runs can be compared directly. Serialized runs cannot overlap at all.
    if ($ccAReady -and $ccBReady) {
        Run-StateAwareTest "J: execs on two sandboxes overlap in wall clock" {
            $stamped = "sh -c 'date +%s; sleep 6; date +%s'"
            $sleepA = @{ phase = 'exec'; sandboxId = $script:ccSandboxA; process = @{ commandLine = $stamped; timeout = 60000 } }
            $sleepB = @{ phase = 'exec'; sandboxId = $script:ccSandboxB; process = @{ commandLine = $stamped; timeout = 60000 } }

            $handleA = Start-StateAware -Request $sleepA
            $handleB = Start-StateAware -Request $sleepB
            $ra = Wait-StateAware $handleA
            $rb = Wait-StateAware $handleB

            Assert-True ($ra.ExitCode -eq 0) "A exec exit 0"
            Assert-True ($rb.ExitCode -eq 0) "B exec exit 0"

            $ia = Get-ExecInterval -Stdout $ra.Stdout
            $ib = Get-ExecInterval -Stdout $rb.Stdout
            Assert-True ($null -ne $ia -and $null -ne $ib) "both runs reported an in-container start and end"
            if ($null -ne $ia -and $null -ne $ib) {
                $overlapSec = [math]::Min($ia.End, $ib.End) - [math]::Max($ia.Start, $ib.Start)
                Assert-True ($overlapSec -ge 2) `
                    "the two 6s runs overlapped by ${overlapSec}s inside their containers"
            }
        } | Out-Null
    }

    # J2: the refusal is a pre-admission error, so it reaches the client as an
    # envelope on stderr rather than a terminal stream frame.
    if ($ccAReady) {
        Run-StateAwareTest "J: second exec on the same sandbox is refused as busy" {
            $blocker = @{ phase = 'exec'; sandboxId = $script:ccSandboxA; process = @{ commandLine = "sh -c 'echo blocker-ready; sleep 6; echo blocker-done'"; timeout = 30000 } }
            $second = @{ phase = 'exec'; sandboxId = $script:ccSandboxA; process = @{ commandLine = 'echo should-not-run'; timeout = 30000 } }

            $blockerHandle = Start-StateAwareLines -Request $blocker
            $ready = Wait-StateAwareMarker -Handle $blockerHandle -Marker 'blocker-ready'
            Assert-True $ready "the first exec reported running inside its container"
            $rs = Invoke-StateAware -Request $second

            Assert-True ($rs.ExitCode -ne 0) "the refused exec exits non-zero"
            Assert-True ($rs.Stdout -notmatch 'should-not-run') "the refused command never ran"
            $envObj = Parse-StderrEnvelope -Stderr $rs.Stderr
            $code = if ($envObj) { $envObj.error.code } else { '<no envelope>' }
            $message = if ($envObj) { [string]$envObj.error.message } else { '' }
            Assert-True ($code -eq 'backend_error') "busy surfaces as 'backend_error' (got '$code')"
            Assert-True ($message -match 'already has an exec in flight') `
                "the message names the single-flight slot (got '$message')"

            $rb = Wait-StateAwareLines $blockerHandle
            Assert-True ($rb.ExitCode -eq 0) "the first exec is unaffected by the refusal"
            Assert-True ($rb.Stdout -match 'blocker-done') "the first exec ran to completion"
        } | Out-Null
    }

    # J3: stop must wait for the run instead of deleting the container under it,
    # so its wall clock covers the rest of the 4s exec.
    if ($ccBReady) {
        $ccStopWaited = Run-StateAwareTest "J: stop during an in-flight exec waits for the run" {            $longRun = @{ phase = 'exec'; sandboxId = $script:ccSandboxB; process = @{ commandLine = "sh -c 'echo run-ready; sleep 6; echo run-survived'"; timeout = 30000 } }

            $execHandle = Start-StateAwareLines -Request $longRun
            $ready = Wait-StateAwareMarker -Handle $execHandle -Marker 'run-ready'
            Assert-True $ready "the exec reported running inside its container"
            $stopHandle = Start-StateAware -ConfigFile 'wslc_state_aware_stop.json' -SandboxId $script:ccSandboxB
            $rstop = Wait-StateAware $stopHandle
            $rexec = Wait-StateAwareLines $execHandle

            Assert-True ($rexec.ExitCode -eq 0) "the in-flight exec still exits 0"
            Assert-True ($rexec.Stdout -match 'run-survived') "the run was not cut short by the stop"
            $null = Assert-ResultEnvelope $rstop "stop issued during an exec"
            $stopSec = [math]::Round(($rstop.EndedAt - $rstop.StartedAt).TotalSeconds, 2)
            Assert-True ($stopSec -ge 1.5) `
                "stop took ${stopSec}s, so it waited for the run rather than racing it"
        } | Out-Null
    }

    # J4: a long exec on A must not delay a full lifecycle on another sandbox,
    # so C's own run has to fall inside A's. Both sandboxes share one utility VM,
    # so their in-container stamps are on the same clock.
    if ($ccAReady) {
        Run-StateAwareTest "J: a long exec on A does not block lifecycle work on another sandbox" {
            $blocker = @{ phase = 'exec'; sandboxId = $script:ccSandboxA; process = @{ commandLine = "sh -c 'echo blocker-ready; date +%s; sleep 25; date +%s; echo blocker-done'"; timeout = 60000 } }
            $blockerHandle = Start-StateAwareLines -Request $blocker
            $ready = Wait-StateAwareMarker -Handle $blockerHandle -Marker 'blocker-ready'
            Assert-True $ready "A's exec reported running inside its container"

            $sandboxC = $null
            $icC = $null
            try {
                $rp = Invoke-StateAware -ConfigFile 'wslc_state_aware_provision.json'
                $envObj = Assert-ResultEnvelope $rp "C provision during A's exec"
                if ($envObj) { $sandboxC = [string]$envObj.result.sandboxId }

                if ($sandboxC) {
                    $rs = Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' -SandboxId $sandboxC
                    $null = Assert-ResultEnvelope $rs "C start during A's exec"

                    $req = @{ phase = 'exec'; sandboxId = $sandboxC; process = @{ commandLine = "sh -c 'date +%s; echo C-ran-during-A; date +%s'"; timeout = 30000 } }
                    $re = Invoke-StateAware -Request $req
                    Assert-True ($re.ExitCode -eq 0) "C exec during A's exec exits 0"
                    Assert-True ($re.Stdout -match 'C-ran-during-A') "C produced its own output"
                    $icC = Get-ExecInterval -Stdout $re.Stdout

                    $rstop = Invoke-StateAware -ConfigFile 'wslc_state_aware_stop.json' -SandboxId $sandboxC
                    $null = Assert-ResultEnvelope $rstop "C stop during A's exec"
                }
            } finally {
                if ($sandboxC) {
                    try { $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $sandboxC } catch { }
                }
            }

            $rb = Wait-StateAwareLines $blockerHandle
            Assert-True ($rb.ExitCode -eq 0) "A's exec still exits 0"
            Assert-True ($rb.Stdout -match 'blocker-done') "A's exec ran to completion"

            $iaA = Get-ExecInterval -Stdout $rb.Stdout
            Assert-True ($null -ne $iaA -and $null -ne $icC) "both runs reported in-container stamps"
            if ($null -ne $iaA -and $null -ne $icC) {
                Assert-True ($icC.Start -ge $iaA.Start -and $icC.End -le $iaA.End) `
                    "C ran inside A's run: A $($iaA.Start)..$($iaA.End), C $($icC.Start)..$($icC.End)"
            }
        } | Out-Null
    }

    if ($ccAProvOk) {
        $ccADeprovPassed = Run-StateAwareTest "J: deprovision A" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $script:ccSandboxA
            $null = Assert-ResultEnvelope $r "concurrency A deprovision"
        }
        if ($ccADeprovPassed) { $ccADeprovisionedOk = $true }
    }
    if ($ccBProvOk) {
        $ccBDeprovPassed = Run-StateAwareTest "J: deprovision B" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $script:ccSandboxB
            $null = Assert-ResultEnvelope $r "concurrency B deprovision"
        }
        if ($ccBDeprovPassed) { $ccBDeprovisionedOk = $true }
    }
} finally {
    if ($null -ne $script:ccSandboxA -and -not $ccADeprovisionedOk) {
        try { $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $script:ccSandboxA } catch { }
    }
    if ($null -ne $script:ccSandboxB -and -not $ccBDeprovisionedOk) {
        try { $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $script:ccSandboxB } catch { }
    }
}

# ---------------- Lifecycle S: stdin forwarding ----------------

# The executor forwards its own stdin when it is not a terminal. Two sandboxes,
# so a stdin flood into one can be shown not to hold up an exec in the other.
$script:inSandbox = $null
$script:inPeer = $null
$inDeprovisionedOk = $false
$inPeerDeprovisionedOk = $false
$script:inTestRoot = Join-Path $env:TEMP "mxc_wslc_sa_stdin_$PID"
try {
    $inReady = $false
    $inPeerReady = $false
    $inProvOk = Run-StateAwareTest "S: provision stdin sandbox" {
        $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_provision.json'
        $envObj = Assert-ResultEnvelope $r "stdin provision"
        if ($envObj) { $script:inSandbox = [string]$envObj.result.sandboxId }
    }
    $inPeerProvOk = Run-StateAwareTest "S: provision peer sandbox" {
        $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_provision.json'
        $envObj = Assert-ResultEnvelope $r "stdin peer provision"
        if ($envObj) { $script:inPeer = [string]$envObj.result.sandboxId }
    }
    if ($inProvOk) {
        $inReady = Run-StateAwareTest "S: start stdin sandbox" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' -SandboxId $script:inSandbox
            $null = Assert-ResultEnvelope $r "stdin start"
        }
    }
    if ($inPeerProvOk) {
        $inPeerReady = Run-StateAwareTest "S: start peer sandbox" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' -SandboxId $script:inPeer
            $null = Assert-ResultEnvelope $r "stdin peer start"
        }
    }
    $null = New-Item -ItemType Directory -Force -Path $script:inTestRoot

    if ($inReady) {
        Run-StateAwareTest "S: piped host stdin reaches the command" {
            $req = @{ phase = 'exec'; sandboxId = $script:inSandbox; process = @{ commandLine = 'cat'; timeout = 60000 } }
            $h = Start-StateAware -Request $req -WriteStdin
            $payload = [System.Text.Encoding]::UTF8.GetBytes("PIPED-STDIN-LINE`n")
            $h.Stdin.Write($payload, 0, $payload.Length)
            Close-StateAwareStdin $h
            $r = Wait-StateAware $h
            Assert-True ($r.ExitCode -eq 0) "cat exits 0 (stderr: $($r.Stderr.Trim()))"
            Assert-True ($r.Stdout -match 'PIPED-STDIN-LINE') "cat echoed the piped input (got '$($r.Stdout.Trim())')"
        } | Out-Null

        Run-StateAwareTest "S: a redirected file reaches the command" {
            $file = Join-Path $script:inTestRoot 'input.txt'
            [System.IO.File]::WriteAllText($file, "FILE-STDIN-LINE-1`nFILE-STDIN-LINE-2`n")
            $req = @{ phase = 'exec'; sandboxId = $script:inSandbox; process = @{ commandLine = 'wc -l'; timeout = 60000 } }
            $r = Wait-StateAware (Start-StateAware -Request $req -StdinFile $file)
            Assert-True ($r.ExitCode -eq 0) "wc exits 0 (stderr: $($r.Stderr.Trim()))"
            Assert-True ($r.Stdout.Trim() -eq '2') "wc counted the file's two lines (got '$($r.Stdout.Trim())')"
        } | Out-Null

        Run-StateAwareTest "S: every byte value arrives unchanged" {
            $bytes = [byte[]]::new(1024 * 1024)
            for ($i = 0; $i -lt $bytes.Length; $i++) { $bytes[$i] = [byte]($i % 256) }
            $expected = ([System.Security.Cryptography.SHA256]::HashData($bytes) |
                ForEach-Object { $_.ToString('x2') }) -join ''
            $req = @{ phase = 'exec'; sandboxId = $script:inSandbox; process = @{ commandLine = 'sha256sum'; timeout = 60000 } }
            $h = Start-StateAware -Request $req -WriteStdin
            $h.Stdin.Write($bytes, 0, $bytes.Length)
            Close-StateAwareStdin $h
            $r = Wait-StateAware $h
            Assert-True ($r.ExitCode -eq 0) "sha256sum exits 0 (stderr: $($r.Stderr.Trim()))"
            $actual = ($r.Stdout.Trim() -split '\s+')[0]
            Assert-True ($actual -eq $expected) "1 MiB of every byte value hashes the same in the container ($actual vs $expected)"
        } | Out-Null

        Run-StateAwareTest "S: the command sees end-of-file only once host stdin closes" {
            $req = @{ phase = 'exec'; sandboxId = $script:inSandbox; process = @{ commandLine = "sh -c 'cat; echo CAT-SAW-EOF'"; timeout = 60000 } }
            $h = Start-StateAware -Request $req -WriteStdin
            $payload = [System.Text.Encoding]::UTF8.GetBytes("BEFORE-EOF`n")
            $h.Stdin.Write($payload, 0, $payload.Length)
            $h.Stdin.Flush()
            $exitedEarly = $h.Process.WaitForExit(3000)
            Assert-True (-not $exitedEarly) "the command is still reading while host stdin is open"
            Close-StateAwareStdin $h
            $r = Wait-StateAware $h
            Assert-True ($r.ExitCode -eq 0) "the command exits 0 after end-of-file (stderr: $($r.Stderr.Trim()))"
            Assert-True ($r.Stdout -match 'BEFORE-EOF') "input written before end-of-file arrived"
            Assert-True ($r.Stdout -match 'CAT-SAW-EOF') "cat returned once host stdin closed"
        } | Out-Null

        Run-StateAwareTest "S: an empty stdin ends the command cleanly" {
            $req = @{ phase = 'exec'; sandboxId = $script:inSandbox; process = @{ commandLine = 'wc -c'; timeout = 60000 } }
            $r = Wait-StateAware (Start-StateAware -Request $req -StdinFile 'NUL')
            Assert-True ($r.ExitCode -eq 0) "wc exits 0 (stderr: $($r.Stderr.Trim()))"
            Assert-True ($r.Stdout.Trim() -eq '0') "wc read no bytes (got '$($r.Stdout.Trim())')"
        } | Out-Null

        Run-StateAwareTest "S: a host stdin that never closes does not hold up a command that ignores it" {
            $req = @{ phase = 'exec'; sandboxId = $script:inSandbox; process = @{ commandLine = 'echo IGNORES-STDIN'; timeout = 60000 } }
            $h = Start-StateAware -Request $req -WriteStdin
            $exited = $h.Process.WaitForExit(60000)
            Assert-True $exited "the executor exited while its stdin was still open"
            if (-not $exited) { try { $h.Process.Kill() } catch { } }
            Close-StateAwareStdin $h
            $r = Wait-StateAware $h
            Assert-True ($r.ExitCode -eq 0) "the command exits 0 (stderr: $($r.Stderr.Trim()))"
            Assert-True ($r.Stdout -match 'IGNORES-STDIN') "the command ran"
        } | Out-Null
    }

    if ($inReady -and $inPeerReady) {
        Run-StateAwareTest "S: a stdin flood into a command that ignores it starves nothing" {
            $flooded = @{ phase = 'exec'; sandboxId = $script:inSandbox; process = @{ commandLine = "sh -c 'sleep 8; echo FLOODED-DONE'"; timeout = 60000 } }
            $h = Start-StateAware -Request $flooded -WriteStdin
            $flood = [byte[]]::new(32 * 1024 * 1024)
            $writeTask = $h.Stdin.WriteAsync($flood, 0, $flood.Length)
            Start-Sleep -Seconds 2

            $peer = @{ phase = 'exec'; sandboxId = $script:inPeer; process = @{ commandLine = 'echo PEER-RAN'; timeout = 60000 } }
            $watch = [System.Diagnostics.Stopwatch]::StartNew()
            $rp = Invoke-StateAware -Request $peer
            $watch.Stop()
            Assert-True ($rp.ExitCode -eq 0) "the peer exec exits 0 (stderr: $($rp.Stderr.Trim()))"
            Assert-True ($rp.Stdout -match 'PEER-RAN') "the peer exec ran"
            Assert-True ($watch.Elapsed.TotalSeconds -lt 20) `
                ("the peer exec finished in {0:N1}s while the flood was backed up" -f $watch.Elapsed.TotalSeconds)
            Assert-True (-not $writeTask.IsCompleted) "the flood was still backed up behind the ignoring command"

            # The WSLc SDK reports the exit of a process that left this much
            # input unread about two minutes late.
            $exited = $h.Process.WaitForExit(240000)
            Assert-True $exited "the flooded exec finished instead of deadlocking"
            if (-not $exited) { try { $h.Process.Kill() } catch { } }
            try { $null = $writeTask.Wait(10000) } catch { }
            Close-StateAwareStdin $h
            $r = Wait-StateAware $h
            Assert-True ($r.ExitCode -eq 0) "the flooded exec exits 0 (stderr: $($r.Stderr.Trim()))"
            Assert-True ($r.Stdout -match 'FLOODED-DONE') "the flooded command ran to completion"
        } | Out-Null
    }

    # A run whose process cannot be confirmed stopped keeps the process's stdin
    # open until its container is quarantined and deleted, so these cases each
    # take a sandbox of their own.
    Run-StateAwareTest "S: a reader timed out while its stdin is open never sees end-of-file" {
        $id = New-StartedStdinSandbox
        if ($null -eq $id) { return }
        try {
            $req = @{ phase = 'exec'; sandboxId = $id; process = @{ commandLine = "sh -c 'cat; touch /tmp/saw-eof'"; timeout = 3000 } }
            $h = Start-StateAware -Request $req -WriteStdin
            $exited = $h.Process.WaitForExit(240000)
            Assert-True $exited "the executor exited after the timeout"
            if (-not $exited) { try { $h.Process.Kill() } catch { } }
            Close-StateAwareStdin $h
            $r = Wait-StateAware $h
            Assert-True ($r.ExitCode -ne 0) "a timed-out exec exits non-zero"
            Assert-StdinCutShortNeverSeen $id 'saw-eof'
        } finally {
            Remove-StdinSandbox $id
        }
    } | Out-Null

    Run-StateAwareTest "S: input cut short by a dropped stdin connection is never taken as complete" {
        $id = New-StartedStdinSandbox
        if ($null -eq $id) { return }
        try {
            $req = @{ phase = 'exec'; sandboxId = $id; process = @{ commandLine = "sh -c 'cat > /tmp/staged && mv /tmp/staged /tmp/published'" } }
            $h = Start-StateAware -Request $req -WriteStdin
            $partial = [System.Text.Encoding]::UTF8.GetBytes("PARTIAL-INPUT`n")
            $h.Stdin.Write($partial, 0, $partial.Length)
            $h.Stdin.Flush()
            Start-Sleep -Seconds 3

            # Killing the executor drops its stdin connection before end-of-file.
            try { $h.Process.Kill() } catch { }
            $null = $h.Process.WaitForExit(30000)
            Close-StateAwareStdin $h
            $null = Wait-StateAware $h
            Assert-StdinCutShortNeverSeen $id 'published'
        } finally {
            Remove-StdinSandbox $id
        }
    } | Out-Null

    Run-StateAwareTest "S: a reader whose executor is killed before sending any input does not hold the sandbox" {
        $id = New-StartedStdinSandbox
        if ($null -eq $id) { return }
        try {
            $req = @{ phase = 'exec'; sandboxId = $id; process = @{ commandLine = "sh -c 'cat; touch /tmp/saw-eof'" } }
            $h = Start-StateAware -Request $req -WriteStdin
            Start-Sleep -Seconds 3

            # No input has been sent, so no stdin connection exists yet.
            try { $h.Process.Kill() } catch { }
            $null = $h.Process.WaitForExit(30000)
            Close-StateAwareStdin $h
            $null = Wait-StateAware $h
            Assert-StdinCutShortNeverSeen $id 'saw-eof'
        } finally {
            Remove-StdinSandbox $id
        }
    } | Out-Null

    foreach ($entry in @(
        @{ Name = 'stdin'; Id = $script:inSandbox; Var = 'inDeprovisionedOk' },
        @{ Name = 'peer'; Id = $script:inPeer; Var = 'inPeerDeprovisionedOk' }
    )) {
        if ($null -eq $entry.Id) { continue }
        $deprovOk = Run-StateAwareTest "S: deprovision $($entry.Name) sandbox" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $entry.Id
            $null = Assert-ResultEnvelope $r "stdin $($entry.Name) deprovision"
        }
        if ($deprovOk) { Set-Variable -Name $entry.Var -Value $true }
    }
} finally {
    if ($null -ne $script:inSandbox -and -not $inDeprovisionedOk) {
        try { $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $script:inSandbox } catch { }
    }
    if ($null -ne $script:inPeer -and -not $inPeerDeprovisionedOk) {
        try { $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $script:inPeer } catch { }
    }
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $script:inTestRoot
}

# ---------------- Lifecycle K: explicit sessions ----------------

$sharedSandboxes = @(
    @{ Name = 'A1'; Id = $null; Started = $false; Released = $false; BootId = $null },
    @{ Name = 'A2'; Id = $null; Started = $false; Released = $false; BootId = $null }
)
$independentSandbox = @{
    Name = 'B'; Id = $null; Started = $false; Released = $false; BootId = $null
}
$resizedSandbox = @{
    Name = 'C'; Id = $null; Started = $false; Released = $false
}
$resizedSession = @{
    Name = 'C'; Id = $null; Released = $false; Sandboxes = @($resizedSandbox)
}
$explicitSessions = @(
    @{ Name = 'A'; Id = $null; Released = $false; Sandboxes = $sharedSandboxes },
    @{ Name = 'B'; Id = $null; Released = $false; Sandboxes = @($independentSandbox) },
    $resizedSession
)
$sharedSession = $explicitSessions[0]
$independentSession = $explicitSessions[1]
$sessionFixture = Get-Content (Join-Path $ConfigDir 'wslc_state_aware_provision_session.json') -Raw |
    ConvertFrom-Json
$sessionSizing = $sessionFixture.wslc.provisionSession
try {
    Run-StateAwareTest "K: dry-run provision-session mints nothing" {
        $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_provision_session.json' -DryRun
        $envObj = Assert-ResultEnvelope $r "dry-run provision-session"
        if ($envObj) {
            Assert-True ($null -eq $envObj.result.sessionId) `
                "a dry run must not mint a session id"
        }
    } | Out-Null

    foreach ($session in @($sharedSession, $independentSession)) {
        $provisioned = Run-StateAwareTest "K: provision-session $($session.Name) with identical sizing" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_provision_session.json'
            $envObj = Assert-ResultEnvelope $r "provision-session $($session.Name)"
            if ($envObj) {
                $session.Id = [string]$envObj.result.sessionId
                Assert-True ($session.Id -cmatch '^wslcsess:[0-9a-f]{32}$') `
                    "session_id matches wslcsess:<32 lowercase hex>"
                Assert-True ($null -eq $envObj.result.sandboxId) `
                    "provision-session returns no sandbox id"
            }
        }
        if (-not $provisioned) { continue }

        foreach ($sandbox in $session.Sandboxes) {
            Run-StateAwareTest "K: provision and start sandbox $($sandbox.Name) in session $($session.Name)" {
                $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_provision_in_session.json' `
                    -SessionId $session.Id
                $envObj = Assert-ResultEnvelope $r "provision sandbox $($sandbox.Name)"
                if ($null -eq $envObj) { return }
                $sandbox.Id = [string]$envObj.result.sandboxId
                Assert-True ($sandbox.Id -cmatch '^wslc:[0-9a-f]{32}$') `
                    "sandbox_id matches wslc:<32 lowercase hex>"

                $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' `
                    -SandboxId $sandbox.Id
                $envObj = Assert-ResultEnvelope $r "start sandbox $($sandbox.Name)"
                $sandbox.Started = $null -ne $envObj -and $r.ExitCode -eq 0
                if ($sandbox.Started) {
                    $sandbox.BootId = Get-SandboxBootId -SandboxId $sandbox.Id -What $sandbox.Name
                }
            } | Out-Null
        }
    }

    Run-StateAwareTest "K: two sandboxes share the named session's VM" {
        Assert-True ($sharedSandboxes[0].Started -and $sharedSandboxes[1].Started) `
            "both sandboxes are running at the same time"
        Assert-True (-not [string]::IsNullOrEmpty($sharedSandboxes[0].BootId) -and
            $sharedSandboxes[0].BootId -ceq $sharedSandboxes[1].BootId) `
            "two sandboxes in the same session have the same VM boot ID"
        foreach ($sandbox in $sharedSandboxes) {
            if ($sandbox.Started) {
                Assert-SandboxSizing -SandboxId $sandbox.Id -What $sandbox.Name `
                    -CpuCount $sessionSizing.cpuCount -MemoryMb $sessionSizing.memoryMb
            }
        }
    } | Out-Null

    Run-StateAwareTest "K: identical sizing creates two distinct sessions and VMs" {
        Assert-True (-not [string]::IsNullOrEmpty($sharedSession.Id) -and
            -not [string]::IsNullOrEmpty($independentSession.Id) -and
            $sharedSession.Id -cne $independentSession.Id) `
            "two sessions with identical settings have different IDs"
        Assert-True ($sharedSandboxes[0].Started -and $independentSandbox.Started) `
            "sandboxes in both sessions are live simultaneously"
        Assert-True (-not [string]::IsNullOrEmpty($sharedSandboxes[0].BootId) -and
            -not [string]::IsNullOrEmpty($independentSandbox.BootId) -and
            $sharedSandboxes[0].BootId -cne $independentSandbox.BootId) `
            "identically sized sessions have different VM boot IDs"
    } | Out-Null

    foreach ($sandbox in $sharedSandboxes) {
        Run-StateAwareTest "K: session release is refused while sandbox $($sandbox.Name) remains" {
            Assert-True $sandbox.Started "sandbox $($sandbox.Name) was started"
            if (-not $sandbox.Started) { return }
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision_session.json' `
                -SessionId $sharedSession.Id
            $null = Assert-ErrorEnvelope $r 'policy_validation' "release of a held session"
            $bootId = Get-SandboxBootId -SandboxId $sandbox.Id -What $sandbox.Name
            Assert-True (-not [string]::IsNullOrEmpty($bootId) -and
                $bootId -ceq $sandbox.BootId) "the refused release leaves the sandbox usable"
        } | Out-Null

        Run-StateAwareTest "K: stop and deprovision shared sandbox $($sandbox.Name)" {
            Assert-True (-not [string]::IsNullOrEmpty($sandbox.Id)) `
                "sandbox $($sandbox.Name) was provisioned"
            if (-not $sandbox.Id) { return }
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_stop.json' -SandboxId $sandbox.Id
            $null = Assert-ResultEnvelope $r "stop sandbox $($sandbox.Name)"
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' `
                -SandboxId $sandbox.Id
            $envObj = Assert-ResultEnvelope $r "deprovision sandbox $($sandbox.Name)"
            $sandbox.Released = $null -ne $envObj -and $r.ExitCode -eq 0
        } | Out-Null
    }

    Run-StateAwareTest "K: deprovision-session once both shared sandboxes are gone" {
        Assert-True ($sharedSandboxes[0].Released -and $sharedSandboxes[1].Released) `
            "both sandboxes were deprovisioned before their session"
        if (-not $sharedSession.Id) { return }
        $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision_session.json' `
            -SessionId $sharedSession.Id
        $envObj = Assert-ResultEnvelope $r "release session A"
        $sharedSession.Released = $null -ne $envObj -and $r.ExitCode -eq 0
    } | Out-Null

    Run-StateAwareTest "K: the identically sized session survives the other's release" {
        Assert-True ($sharedSession.Released -and $independentSandbox.Started) `
            "session A is gone while session B still has a running sandbox"
        if (-not $sharedSession.Released -or -not $independentSandbox.Started) { return }
        $bootId = Get-SandboxBootId -SandboxId $independentSandbox.Id -What 'surviving session B'
        Assert-True (-not [string]::IsNullOrEmpty($bootId) -and
            $bootId -ceq $independentSandbox.BootId) `
            "releasing session A leaves session B's original VM usable"
    } | Out-Null

    Run-StateAwareTest "K: different CPU and memory sizing reaches each session's guest" {
        Assert-True ($sharedSession.Released -and $independentSandbox.Started) `
            "session A returned its warm store while session B remains live"
        if (-not $sharedSession.Released -or -not $independentSandbox.Started) { return }
        Assert-SandboxSizing -SandboxId $independentSandbox.Id -What 'session B' `
            -CpuCount $sessionSizing.cpuCount -MemoryMb $sessionSizing.memoryMb

        $r = Invoke-StateAware -Request @{
            version = '1.1.0-alpha'
            phase = 'provision-session'
            containment = 'wslc'
            wslc = @{ provisionSession = @{ cpuCount = 2; memoryMb = 4096 } }
        }
        $envObj = Assert-ResultEnvelope $r "provision differently sized session C"
        if ($null -eq $envObj) { return }
        $resizedSession.Id = [string]$envObj.result.sessionId

        $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_provision_in_session.json' `
            -SessionId $resizedSession.Id
        $envObj = Assert-ResultEnvelope $r "provision sandbox C"
        if ($null -eq $envObj) { return }
        $resizedSandbox.Id = [string]$envObj.result.sandboxId
        $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' `
            -SandboxId $resizedSandbox.Id
        $envObj = Assert-ResultEnvelope $r "start sandbox C"
        $resizedSandbox.Started = $null -ne $envObj -and $r.ExitCode -eq 0
        if (-not $resizedSandbox.Started) { return }
        Assert-SandboxSizing -SandboxId $resizedSandbox.Id -What 'session C' `
            -CpuCount 2 -MemoryMb 4096

        $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_stop.json' `
            -SandboxId $resizedSandbox.Id
        $null = Assert-ResultEnvelope $r "stop sandbox C"
        $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' `
            -SandboxId $resizedSandbox.Id
        $envObj = Assert-ResultEnvelope $r "deprovision sandbox C"
        $resizedSandbox.Released = $null -ne $envObj -and $r.ExitCode -eq 0
        $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision_session.json' `
            -SessionId $resizedSession.Id
        $envObj = Assert-ResultEnvelope $r "release session C"
        $resizedSession.Released = $null -ne $envObj -and $r.ExitCode -eq 0
    } | Out-Null

    Run-StateAwareTest "K: a released session is no longer addressable" {
        Assert-True $sharedSession.Released "session A was released"
        if (-not $sharedSession.Released) { return }
        $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision_session.json' `
            -SessionId $sharedSession.Id
        $null = Assert-ErrorEnvelope $r 'not_provisioned' "release of an already released session"
    } | Out-Null

    Run-StateAwareTest "K: stop and deprovision the independent session's sandbox" {
        Assert-True (-not [string]::IsNullOrEmpty($independentSandbox.Id)) `
            "session B's sandbox was provisioned"
        if (-not $independentSandbox.Id) { return }
        $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_stop.json' `
            -SandboxId $independentSandbox.Id
        $null = Assert-ResultEnvelope $r "stop session B's sandbox"
        $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' `
            -SandboxId $independentSandbox.Id
        $envObj = Assert-ResultEnvelope $r "deprovision session B's sandbox"
        $independentSandbox.Released = $null -ne $envObj -and $r.ExitCode -eq 0
    } | Out-Null

    Run-StateAwareTest "K: deprovision the independent session" {
        Assert-True $independentSandbox.Released "session B's sandbox was deprovisioned"
        if (-not $independentSession.Id) { return }
        $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision_session.json' `
            -SessionId $independentSession.Id
        $envObj = Assert-ResultEnvelope $r "release session B"
        $independentSession.Released = $null -ne $envObj -and $r.ExitCode -eq 0
    } | Out-Null

    Run-StateAwareTest "K: provision naming an unknown session is refused" {
        $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_provision_in_session.json' `
            -SessionId 'wslcsess:00000000000000000000000000000000'
        $envObj = Assert-ErrorEnvelope $r 'not_provisioned' "provision in an unknown session"
        Assert-True ($null -eq $envObj.result.sandboxId) `
            "a refused provision mints no sandbox"
    } | Out-Null

    Run-StateAwareTest "K: malformed placement and release IDs return malformed_id" {
        foreach ($dryRun in @($false, $true)) {
            foreach ($phase in @('provision', 'deprovision-session')) {
                $req = @{
                    version = '1.1.0-alpha'
                    phase = $phase
                    containment = 'wslc'
                }
                if ($phase -eq 'provision') {
                    $req.wslc = @{ provision = @{ sessionId = 'wslcsess:not-hex' } }
                } else {
                    $req.sessionId = 'wslcsess:not-hex'
                }
                $r = Invoke-StateAware -Request $req -DryRun:$dryRun
                $null = Assert-ErrorEnvelope $r 'malformed_id' "$phase with a malformed session id"
            }
        }
    } | Out-Null
} finally {
    foreach ($session in $explicitSessions) {
        foreach ($sandbox in $session.Sandboxes) {
            if (-not $sandbox.Id -or $sandbox.Released) { continue }
            Run-StateAwareTest "K: cleanup sandbox $($sandbox.Name)" {
                $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' `
                    -SandboxId $sandbox.Id
                $envObj = Parse-Envelope -Stdout $r.Stdout
                if ((Envelope-Arm $envObj) -eq 'error' -and
                    $envObj.error.code -eq 'not_provisioned') {
                    $sandbox.Released = $true
                } else {
                    $envObj = Assert-ResultEnvelope $r "cleanup sandbox $($sandbox.Name)"
                    $sandbox.Released = $null -ne $envObj -and $r.ExitCode -eq 0
                }
            } | Out-Null
        }
    }
    foreach ($session in $explicitSessions) {
        if (-not $session.Id -or $session.Released) { continue }
        Run-StateAwareTest "K: cleanup session $($session.Name)" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision_session.json' `
                -SessionId $session.Id
            $envObj = Parse-Envelope -Stdout $r.Stdout
            if ((Envelope-Arm $envObj) -eq 'error' -and
                $envObj.error.code -eq 'not_provisioned') {
                $session.Released = $true
            } else {
                $envObj = Assert-ResultEnvelope $r "cleanup session $($session.Name)"
                $session.Released = $null -ne $envObj -and $r.ExitCode -eq 0
            }
        } | Out-Null
    }
}

# ---------------- Lifecycle L: one warmed slot ----------------

Run-StateAwareTest "L: isolated provision names the cold store when the only warm slot is held" {
    $root = Join-Path ([IO.Path]::GetTempPath()) ("mxc-wslc-cold-" + [guid]::NewGuid().ToString('N'))
    $root = [IO.Path]::GetFullPath($root)
    $oldLocalAppData = $env:LOCALAPPDATA
    $oldStateRoot = $env:MXC_WSLC_STATE_ROOT
    $sessionIds = [System.Collections.Generic.List[string]]::new()
    $warmSandboxId = $null
    $coldSandboxId = $null
    $daemonProcess = $null
    $null = New-Item -ItemType Directory -Path $root
    try {

        # Keep this test's stores and daemon discovery separate from normal runs.
        $env:LOCALAPPDATA = $root
        $env:MXC_WSLC_STATE_ROOT = Join-Path $root 'records'
        & (Join-Path $RepoRoot 'scripts\setup-wslc.ps1') -WxcExecPath $WxcExec `
            -StoragePath (Join-Path $root 'create-and-run') -Image @('alpine:latest') `
            -DaemonSlots 1 -Force
        $setupExit = $LASTEXITCODE
        Assert-True ($setupExit -eq 0) "the private pool was warmed with -DaemonSlots 1"
        if ($setupExit -ne 0) { return }

        $coldStore = Join-Path $root 'mxc\wslc-store-slots\slot-1'
        Assert-True (-not (Test-Path $coldStore)) "setup left the second slot cold"

        $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_provision_session.json'
        $record = Get-Content (Join-Path $env:MXC_WSLC_STATE_ROOT 'daemon.json') -Raw | ConvertFrom-Json
        $daemonProcess = [System.Diagnostics.Process]::GetProcessById([int]$record.pid)
        $envObj = Assert-ResultEnvelope $r "create the warm session"
        if ($null -eq $envObj) { return }
        $warmSessionId = [string]$envObj.result.sessionId
        $sessionIds.Add($warmSessionId)

        $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_provision_in_session.json' `
            -SessionId $warmSessionId
        $envObj = Assert-ResultEnvelope $r "hold the only warm slot with a sandbox"
        if ($null -eq $envObj) { return }
        $warmSandboxId = [string]$envObj.result.sandboxId

        $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_provision_session.json'
        $envObj = Assert-ResultEnvelope $r "create a session on the second slot"
        if ($null -eq $envObj) { return }
        $coldSessionId = [string]$envObj.result.sessionId
        $sessionIds.Add($coldSessionId)

        $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_provision_in_session.json' `
            -SessionId $coldSessionId
        $envObj = Assert-ErrorEnvelope $r 'policy_validation' "isolated provision on the cold store"
        $coldSandboxId = [string]$envObj.result.sandboxId
        $message = [string]$envObj.error.message
        Assert-True ($message.Contains('daemon image store slot 1')) `
            "the refusal names the selected slot"
        Assert-True ($message.Contains($coldStore)) `
            "the refusal names the actual private store path"
        Assert-True ($message.Contains("cold for image 'alpine:latest'")) `
            "the refusal identifies the cold cache rather than a missing registry image"
        Assert-True ($message.Contains('No container was created')) `
            "the cold-store refusal happens before container creation"
        Assert-True ($null -eq $envObj.result.sandboxId) "the refused provision returns no sandbox"

        $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' -SandboxId $warmSandboxId
        $null = Assert-ResultEnvelope $r "start the original warm sandbox after the refusal"
        $null = Get-SandboxBootId -SandboxId $warmSandboxId -What 'the original warm sandbox'
    } finally {
        try {
            foreach ($sandboxId in @($warmSandboxId, $coldSandboxId)) {
                if (-not $sandboxId) { continue }
                $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' `
                    -SandboxId $sandboxId
                $null = Assert-ResultEnvelope $r "cleanup a private sandbox"
            }
            foreach ($sessionId in $sessionIds) {
                $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision_session.json' `
                    -SessionId $sessionId
                $envObj = Parse-Envelope -Stdout $r.Stdout
                if ((Envelope-Arm $envObj) -ne 'error' -or
                    $envObj.error.code -ne 'not_provisioned') {
                    $null = Assert-ResultEnvelope $r "cleanup a private session"
                }
            }
        } finally {
            try {
                if ($null -ne $daemonProcess -and -not $daemonProcess.WaitForExit(60000)) {
                    Assert-True $false "the private test daemon did not exit after cleanup"
                    Stop-Process -Id $daemonProcess.Id -Force
                    $daemonProcess.WaitForExit()
                }
            } finally {
                if ($null -ne $daemonProcess) { $daemonProcess.Dispose() }
                $env:LOCALAPPDATA = $oldLocalAppData
                $env:MXC_WSLC_STATE_ROOT = $oldStateRoot
            }
        }
        Remove-Item -LiteralPath $root -Recurse -Force
    }
} | Out-Null

# ---------------- Lifecycle R: recovery after a killed daemon ----------------

$rRoot = [IO.Path]::GetFullPath(
    (Join-Path ([IO.Path]::GetTempPath()) ("mxc-wslc-recovery-" + [guid]::NewGuid().ToString('N'))))
$rWslc = Join-Path $env:ProgramFiles 'WSL\wslc.exe'
$rOldLocalAppData = $env:LOCALAPPDATA
$rOldStateRoot = $env:MXC_WSLC_STATE_ROOT
$script:rFirstId = $null
$script:rSecondId = $null
$script:rProxiedId = $null

function Stop-RecoveryDaemon {
    $ErrorActionPreference = 'Continue'
    $record = Join-Path $env:MXC_WSLC_STATE_ROOT 'daemon.json'
    if (-not (Test-Path $record)) { return }
    $daemonPid = [int](Get-Content $record -Raw | ConvertFrom-Json).pid
    $daemon = Get-Process -Id $daemonPid -ErrorAction SilentlyContinue
    if ($null -eq $daemon -or $daemon.ProcessName -ne $DaemonProcName) { return }
    $daemon.Kill()
    $daemon.WaitForExit()

    # A killed daemon's WSLC session keeps running and holds its image store.
    $sessions = @(& $rWslc system session list 2>&1 | ForEach-Object {
        if ("$_" -match '^\s*\d+\s+(\d+)\s+(mxc-wslc-daemon-\S+)\s*$' -and [int]$Matches[1] -eq $daemonPid) {
            $Matches[2]
        }
    })
    foreach ($session in $sessions) {
        $null = & $rWslc --session $session system session terminate 2>&1
        if ($LASTEXITCODE -eq 0) { $session }
    }
}

$null = New-Item -ItemType Directory -Path $rRoot
try {
    $env:LOCALAPPDATA = $rRoot
    $env:MXC_WSLC_STATE_ROOT = Join-Path $rRoot 'records'

    $rLeftover = Run-StateAwareTest "R: a killed daemon leaves its sandbox's network recorded" {
        Assert-True (Test-Path $rWslc) "wslc.exe, which ends a killed daemon's WSLC session, is at $rWslc"
        if (-not (Test-Path $rWslc)) { return }
        $script:rFirstId = Provision-Sandbox -ConfigFile 'wslc_state_aware_provision_bridged.json'
        Assert-True ($null -ne $script:rFirstId) "a bridged sandbox provisioned in a private image store"
        if ($null -eq $script:rFirstId) { return }
        $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' -SandboxId $script:rFirstId
        $ip = Get-SandboxAddress -SandboxId $script:rFirstId
        Assert-True ((Get-AddressSubnet $ip) -eq '10.231.0') "the sandbox is on the first /24 (got '$ip')"

        $ended = @(Stop-RecoveryDaemon)
        Assert-True ($ended.Count -eq 1) `
            "the daemon was killed and its WSLC session ended (ended: $($ended -join ', '))"
        $count = @(Get-SandboxNetworkRecord $script:rFirstId).Count
        Assert-True ($count -eq 1) "the killed daemon's network is still recorded (found $count)"
    }

    if ($rLeftover) {
        Run-StateAwareTest "R: the next daemon session deletes the leftover network" {
            $script:rSecondId = Provision-Sandbox -ConfigFile 'wslc_state_aware_provision_bridged.json'
            Assert-True ($null -ne $script:rSecondId) "a new daemon provisioned a bridged sandbox in the same store"
            if ($null -eq $script:rSecondId) { return }
            $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' -SandboxId $script:rSecondId
            $count = @(Get-SandboxNetworkRecord $script:rFirstId).Count
            Assert-True ($count -eq 0) "the leftover network's record is gone (found $count)"
            $ip = Get-SandboxAddress -SandboxId $script:rSecondId
            Assert-True ((Get-AddressSubnet $ip) -eq '10.231.0') `
                "the new sandbox got the deleted network's /24, the lowest free one (got '$ip')"

            $script:rProxiedId = Provision-Sandbox -ConfigFile 'wslc_state_aware_provision_proxied.json'
            Assert-True ($null -ne $script:rProxiedId) "the same daemon provisioned a proxied sandbox"
        } | Out-Null
    }

    if ($script:rSecondId) {
        Run-StateAwareTest "R: a proxied create-and-run deletes a killed daemon's leftover networks" {
            $ended = @(Stop-RecoveryDaemon)
            Assert-True ($ended.Count -eq 1) `
                "the daemon was killed and its WSLC session ended (ended: $($ended -join ', '))"
            $count = @(Get-SandboxNetworkRecord $script:rSecondId).Count
            Assert-True ($count -eq 1) "the killed daemon's network is still recorded (found $count)"
            if ($script:rProxiedId) {
                $count = @(Get-SandboxNetworkRecord $script:rProxiedId -Proxy).Count
                Assert-True ($count -eq 1) "the killed daemon's built-in proxy is still recorded (found $count)"
            }

            $config = Join-Path $rRoot 'proxied-run.json'
            @{
                version = '1.0.0'
                containerId = 'wslc-recovery-proxied-run'
                containment = 'wslc'
                process = @{ commandLine = 'echo RECOVERY_PROXIED_RUN_OK' }
                network = @{
                    egress = @{ default = 'allow'; deny = @(@{ to = @(@{ cidr = '8.8.8.8/32' }) }) }
                    ingress = @{ default = 'deny'; hostLoopback = 'deny' }
                }
                wslc = @{
                    image = 'alpine:latest'
                    storagePath = Join-Path $rRoot 'mxc\wslc-store-slots\slot-0'
                }
            } | ConvertTo-Json -Depth 8 | Set-Content -Path $config -Encoding utf8

            $prevPref = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            $output = & $WxcExec --debug --config $config 2>&1 | Out-String
            $exitCode = $LASTEXITCODE
            $ErrorActionPreference = $prevPref

            Assert-True ($exitCode -eq 0 -and $output -match 'RECOVERY_PROXIED_RUN_OK') `
                "the proxied run in the daemon's image store succeeded (exit $exitCode)"
            Assert-True ($output -match 'Removed sandbox networks left by an earlier daemon') `
                "the proxied run reported deleting the leftover network"
            $count = @(Get-SandboxNetworkRecord $script:rSecondId).Count
            Assert-True ($count -eq 0) "the leftover network's record is gone (found $count)"
            if ($script:rProxiedId) {
                Assert-True ($output -match 'Removed the built-in proxy left by an earlier run') `
                    "the proxied run reported deleting the leftover built-in proxy"
                $count = @(Get-SandboxNetworkRecord $script:rProxiedId -Proxy).Count
                Assert-True ($count -eq 0) "the leftover built-in proxy's record is gone (found $count)"
            }
            if ($exitCode -ne 0) { Write-Host $output -ForegroundColor Gray }
        } | Out-Null
    }
} finally {
    $null = Stop-RecoveryDaemon
    $env:LOCALAPPDATA = $rOldLocalAppData
    $env:MXC_WSLC_STATE_ROOT = $rOldStateRoot
    Remove-Item -LiteralPath $rRoot -Recurse -Force -ErrorAction SilentlyContinue
}

# ---------------- Lifecycle S: store isolation from create-and-run ----------------

# A store's VHDX admits one live session, and the daemon used to default to the
# create-and-run store, so this combination is what failed. Must stay ahead of
# test H, which drives the daemon to exit.
Run-StateAwareTest "S: create-and-run execution succeeds while a sandbox is live" {
    $script:storeSandbox = Provision-Sandbox
    Assert-True ($null -ne $script:storeSandbox) "provisioned a sandbox to hold the daemon's store"
    if ($null -eq $script:storeSandbox) { return }

    try {
        Assert-True (Test-DaemonRunning) "the daemon is live and holding its store slot"

        $oneShotConfig = Join-Path $RepoRoot "tests\examples\wslc_hello_world.json"
        if (-not (Test-Path $oneShotConfig)) {
            Assert-True $false "create-and-run fixture not found at $oneShotConfig"
            return
        }

        $prevPref = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        $output = & $WxcExec --config $oneShotConfig 2>&1 | Out-String
        $exitCode = $LASTEXITCODE
        $ErrorActionPreference = $prevPref

        Assert-True ($exitCode -eq 0) "create-and-run run exits 0 while a sandbox is provisioned"
        Assert-True ($output -notmatch '0x80070020') `
            "create-and-run run reports no sharing violation (got: $($output.Trim()))"
        Assert-True ($output -match 'Hello from WSL Container') `
            "create-and-run run produced its own output"
    } finally {
        $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' `
            -SandboxId $script:storeSandbox
    }
}

# ---------------- Lifecycle H: idle teardown ----------------

# All sandboxes above have been deprovisioned, so the daemon's live-container
# count is zero. With the shortened idle watchdog it must self-exit within the
# idle window. Poll until the process is gone or the deadline passes. This must
# stay the second-to-last lifecycle -- it drives the daemon to exit.
Run-StateAwareTest "H: daemon idles out after last deprovision" {
    if ($script:PreExistingDaemon) {
        # A daemon that predates the harness keeps its own (default) idle
        # timeout, so the shortened window this assertion relies on does not
        # apply. Skip rather than fail deterministically on a reused daemon.
        Write-Host "  SKIP: a pre-existing daemon does not honor the shortened idle watchdog" -ForegroundColor DarkYellow
        return
    }
    if (-not (Test-DaemonRunning)) {
        # Already gone (e.g. torn down during an inter-lifecycle gap). That is
        # itself a valid idle-teardown observation.
        Assert-True $true "daemon already exited (idle teardown observed)"
    } else {
        $deadline = (Get-Date).AddSeconds($script:IdleTimeoutSecs + ($script:IdlePollSecs * 3) + 15)
        while ((Test-DaemonRunning) -and (Get-Date) -lt $deadline) {
            Start-Sleep -Seconds $script:IdlePollSecs
        }
        Assert-True (-not (Test-DaemonRunning)) `
            "daemon exited within the idle window (~$($script:IdleTimeoutSecs)s after going idle)"
    }
} | Out-Null

# ---------------- Lifecycle I: idle recovery (daemon respawns) ----------------

# After the idle teardown above, a fresh provision must transparently respawn
# the daemon -- idle teardown is a warm-cache eviction, not a one-way terminal
# state. Runs LAST because it depends on the daemon having exited.
$script:recSandboxId = $null
$recDeprovisionedOk = $false
try {
    $recProvisionedOk = Run-StateAwareTest "I: provision after idle teardown (daemon respawns)" {
        $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_provision.json'
        $envObj = Assert-ResultEnvelope $r "post-teardown provision"
        if ($envObj) {
            $script:recSandboxId = [string]$envObj.result.sandboxId
            Assert-True ($script:recSandboxId -match '^wslc:[0-9a-f]{32}$') `
                "sandbox_id matches wslc:<32-hex> ($script:recSandboxId)"
        }
        Assert-True (Test-DaemonRunning) "daemon is running again after the fresh provision"
    }

    $recStartedOk = $false
    if ($recProvisionedOk) {
        $recStartedOk = Run-StateAwareTest "I: start after recovery" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_start.json' -SandboxId $script:recSandboxId
            $null = Assert-ResultEnvelope $r "post-teardown start"
        }
    }

    if ($recStartedOk) {
        Run-StateAwareTest "I: exec after recovery" {
            $req = @{ phase = 'exec'; sandboxId = $script:recSandboxId; process = @{ commandLine = 'echo recovered-ok'; timeout = 30000 } }
            $r = Invoke-StateAware -Request $req
            Assert-True ($r.ExitCode -eq 0) "exec on the respawned daemon exit 0"
            Assert-True ($r.Stdout -match 'recovered-ok') "respawned daemon executes commands normally"
        } | Out-Null
    }

    if ($recProvisionedOk) {
        $recDeprovPassed = Run-StateAwareTest "I: deprovision after recovery" {
            $r = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $script:recSandboxId
            $null = Assert-ResultEnvelope $r "post-teardown deprovision"
        }
        if ($recDeprovPassed) { $recDeprovisionedOk = $true }
    }
} finally {
    if ($null -ne $script:recSandboxId -and -not $recDeprovisionedOk) {
        Write-Host ""
        Write-Host "[cleanup] best-effort deprovision of $script:recSandboxId" -ForegroundColor DarkGray
        try { $null = Invoke-StateAware -ConfigFile 'wslc_state_aware_deprovision.json' -SandboxId $script:recSandboxId } catch { }
    }
}

# ---------------- Summary ----------------

$total  = $script:TestResults.Count
$failed = @($script:TestResults | Where-Object { -not $_.Passed }).Count
$passed = $total - $failed

Write-Host ""
Write-Host "==========================" -ForegroundColor Cyan
if ($failed -eq 0) {
    Write-Host "$passed/$total passed" -ForegroundColor Green
    exit 0
} else {
    Write-Host "$passed/$total passed, $failed FAILED:" -ForegroundColor Red
    $script:TestResults | Where-Object { -not $_.Passed } | ForEach-Object {
        $line = if ($_.Reason) { "  FAIL: $($_.Name) - $($_.Reason)" } else { "  FAIL: $($_.Name)" }
        Write-Host $line -ForegroundColor Red
    }
    exit 1
}
