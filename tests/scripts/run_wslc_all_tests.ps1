# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

# WSLC (WSL Container) E2E test runner.
# Requires: Windows 11, WSL2 enabled, WSLC SDK installed, and either network
# access to the test images' registries or those images already cached.
# Cannot run in GitHub Actions CI (needs WSL2 + WSLC runtime).
#
# Runs the one-shot WSLC configs directly, then delegates to
# run_wslc_state_aware_tests.ps1 for the state-aware lifecycle suite, folding its
# result into the overall summary (so this is the single entry point for all
# WSLC E2E coverage).
#
# Usage:
#   .\run_wslc_all_tests.ps1              # release build (default), pulls images first
#   .\run_wslc_all_tests.ps1 -Debug       # debug build
#   .\run_wslc_all_tests.ps1 -SkipSetup   # skip pre-pull (assume cache is warm)
#
# Image pre-pull:
#   Warm the create-and-run store and three daemon stores. The lifecycle
#   fixtures deny egress, so -SkipSetup requires all of these stores to be warm.
#
# Prerequisites for tar import tests:
#
#   1. Rootfs tar (wslc_tar_import_rootfs.json):
#      docker pull alpine:latest
#      docker run --name alpine-tmp alpine:latest true
#      docker export alpine-tmp -o C:\workspace\alpine.tar
#      docker rm alpine-tmp
#
#   2. Docker image archive (wslc_tar_import_docker_save.json):
#      docker save alpine:latest -o C:\workspace\alpine-docker-save.tar
#
# Notes:
#   - wslc_custom_registry.json requires network access to mcr.microsoft.com
#   - Tar import tests are skipped if the tar files are not present

param(
    [switch]$Debug,
    [string]$WxcExecPath,
    [switch]$SkipSetup
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$TestConfigs = Join-Path $RepoRoot "tests\configs"

# Find binary -- prefer explicit path, then probe target-specific and default
# dirs. Use the host arch to determine which target to use.
$Target = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') {
    'aarch64-pc-windows-msvc'
} else {
    'x86_64-pc-windows-msvc'
}
$Profile = if ($Debug) { "debug" } else { "release" }

if ($WxcExecPath) {
    $WxcExec = $WxcExecPath
} else {
    $CandidatePaths = @(
        (Join-Path $RepoRoot "src\target\$Target\$Profile\wxc-exec.exe"),
        (Join-Path $RepoRoot "src\target\$Profile\wxc-exec.exe")
    )
    $WxcExec = $CandidatePaths | Where-Object { Test-Path $_ } | Select-Object -First 1
}

if (-not $WxcExec -or -not (Test-Path $WxcExec)) {
    Write-Host "ERROR: wxc-exec.exe not found." -ForegroundColor Red
    Write-Host "Searched:" -ForegroundColor Yellow
    foreach ($p in $CandidatePaths) { Write-Host "  - $p" -ForegroundColor Yellow }
    Write-Host "Build with: cargo build --features wslc $(if (-not $Debug) { '--release ' })--target $Target" -ForegroundColor Yellow
    Write-Host "Or pass -WxcExecPath explicitly." -ForegroundColor Yellow
    exit 1
}

# Preflight: warm the create-and-run store and stores for the implicit session
# and two explicit sessions.
if (-not $SkipSetup) {
    $SetupScript = Join-Path $RepoRoot "scripts\setup-wslc.ps1"
    if (Test-Path $SetupScript) {
        Write-Host "Pre-pulling WSLC images (pass -SkipSetup to skip)..." -ForegroundColor Cyan
        # Pull every image referenced by the wslc_*.json test configs except
        # the tar-import variants (those are imported at run time from the
        # caller-supplied tar file, not pulled from a registry).
        $images = @(
            "alpine:latest",
            "python:3.12-alpine",
            "mcr.microsoft.com/cbl-mariner/base/core:2.0",
            "ghcr.io/linuxserver/baseimage-alpine:3.21",
            "quay.io/fedora/fedora-minimal:latest"
        )
        & $SetupScript -WxcExecPath $WxcExec -Image $images -DaemonSlots 3 -Force
        if ($LASTEXITCODE -ne 0) {
            Write-Host "ERROR: setup-wslc.ps1 failed; daemon store slots 0 through 2 may be cold." -ForegroundColor Red
            Write-Host "  The delegated lifecycle suite refuses registry pulls, so it cannot recover." -ForegroundColor Yellow
            Write-Host "  Resolve the setup failure above, or pass -SkipSetup if all stores are warm." -ForegroundColor Yellow
            exit 1
        }
        Write-Host ""
    } else {
        Write-Host "WARN: $SetupScript not found; assuming images are pre-pulled." -ForegroundColor Yellow
    }
}

# Probes maps each NAME=VALUE line the workload prints to a regex its value
# must match. Returns the first mismatch, or "" when all match.
function Test-WslcProbes([string]$Output, [System.Collections.IDictionary]$Probes) {
    foreach ($name in $Probes.Keys) {
        $m = [regex]::Match($Output, "(?m)^$([regex]::Escape($name))=(.*?)[ \t\r]*$")
        if (-not $m.Success) { return "$name not printed" }
        if ($m.Groups[1].Value -notmatch "^(?:$($Probes[$name]))$") {
            return "$name expected '$($Probes[$name])', got '$($m.Groups[1].Value)'"
        }
    }
    return ""
}

# Config names are relative to tests\configs; configs written at test time are
# passed as full paths.
function Resolve-WslcConfig([string]$ConfigFile) {
    if ([IO.Path]::IsPathRooted($ConfigFile)) { $ConfigFile } else { Join-Path $TestConfigs $ConfigFile }
}

# Helper: run a single WSLC test config
function Run-WslcTest {
    param(
        [string]$ConfigFile,
        [int]$ExpectedExit = 0,
        [string[]]$OutputContains = @(),
        [string[]]$OutputNotContains = @(),
        [string]$OutputMatches = "",
        [System.Collections.IDictionary]$Probes = $null,
        [switch]$ForceDebug,
        [hashtable]$EnvVars = $null,
        [string]$As = "",
        [scriptblock]$PostExitCheck = $null
    )

    $configPath = Resolve-WslcConfig $ConfigFile
    if (-not (Test-Path $configPath)) {
        Write-Host "  $ConfigFile ... " -NoNewline
        Write-Host "SKIP (file not found)" -ForegroundColor Yellow
        return @{ Name = $(if ($As) { $As } else { $ConfigFile }); Pass = $true; Skipped = $true; Reason = "File not found" }
    }

    # Skip if the config references a tar file that doesn't exist locally
    $configJson = Get-Content $configPath -Raw | ConvertFrom-Json
    $tarPath = $configJson.wslc.imageTarPath
    if ($tarPath -and -not (Test-Path $tarPath)) {
        Write-Host "  $ConfigFile ... " -NoNewline
        Write-Host "SKIP (tar not found: $tarPath)" -ForegroundColor Yellow
        return @{ Name = $(if ($As) { $As } else { $ConfigFile }); Pass = $true; Skipped = $true; Reason = "Tar file not found: $tarPath" }
    }

    Write-Host "  $(if ($As) { $As } else { $ConfigFile }) ... " -NoNewline

    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    # Scoped to this one invocation so a policy or budget override cannot leak
    # into the tests that follow.
    $restore = @{}
    if ($EnvVars) {
        foreach ($k in $EnvVars.Keys) {
            $restore[$k] = [Environment]::GetEnvironmentVariable($k)
            [Environment]::SetEnvironmentVariable($k, $EnvVars[$k])
        }
    }
    $wxcArgs = @()
    if ($Debug -or $ForceDebug) {
        $wxcArgs += "--debug"
    }
    $wxcArgs += $configPath
    $output = & $WxcExec @wxcArgs 2>&1 | Out-String
    $exitCode = $LASTEXITCODE
    $ErrorActionPreference = $prevPref
    foreach ($k in $restore.Keys) {
        [Environment]::SetEnvironmentVariable($k, $restore[$k])
    }

    # Access violation (0xC0000005) or other hard crashes corrupt WSL runtime
    # state, causing subsequent WslcCreateSession calls to fail with
    # ERROR_SHARING_VIOLATION. Recover by restarting WSL.
    $isCrash = ($exitCode -lt -1000000000) -or ($exitCode -eq -2147483645)
    if ($isCrash) {
        Write-Host "" # newline before recovery message
        Write-Host "    [recovery] Process crashed (exit $exitCode) -- restarting WSL..." -ForegroundColor Yellow
        $null = wsl --shutdown 2>&1
        Start-Sleep 15
    }

    $pass = $true
    $reason = ""

    if ($exitCode -ne $ExpectedExit) {
        $pass = $false
        $reason = "Expected exit $ExpectedExit, got $exitCode"
    }

    foreach ($s in $OutputContains) {
        if ($pass -and $s -and $output -notmatch [regex]::Escape($s)) {
            $pass = $false
            $reason = "Output missing '$s'"
        }
    }

    foreach ($s in $OutputNotContains) {
        if ($pass -and $s -and $output -match [regex]::Escape($s)) {
            $pass = $false
            $reason = "Output unexpectedly contained '$s'"
        }
    }

    # OutputMatches is a regex pattern (no escaping).
    if ($pass -and $OutputMatches -and $output -notmatch $OutputMatches) {
        $pass = $false
        $reason = "Output did not match regex '$OutputMatches'"
    }

    if ($pass -and $Probes) {
        $reason = Test-WslcProbes $output $Probes
        $pass = -not $reason
    }

    # PostExitCheck runs after exit/output gates pass. Receives ($id, $output)
    # and must return truthy. Use for externally-observable state assertions.
    if ($pass -and $PostExitCheck) {
        $containerId = $configJson.containerId
        try {
            $checkResult = & $PostExitCheck $containerId $output
            if (-not $checkResult) {
                $pass = $false
                $reason = "PostExitCheck returned false"
            }
        } catch {
            $pass = $false
            $reason = "PostExitCheck threw: $_"
        }
    }

    if ($pass) {
        Write-Host "PASS" -ForegroundColor Green
    } else {
        Write-Host "FAIL" -ForegroundColor Red
        Write-Host "    Reason: $reason" -ForegroundColor Red
        $meaningful = $output -split "`n" | Where-Object { $_.Trim() -ne "" } | Select-Object -Last 5
        foreach ($line in $meaningful) {
            Write-Host "    > $($line.TrimEnd())" -ForegroundColor Gray
        }
    }

    # Brief delay between tests to let the WSLC runtime fully release
    # session resources (mounts, networking) before the next test starts.
    Start-Sleep 2

    return @{ Name = $(if ($As) { $As } else { $ConfigFile }); Pass = $pass; Skipped = $false; Reason = $reason }
}

# Banner
Write-Host "`nWSLC E2E Tests" -ForegroundColor Cyan
Write-Host "==============" -ForegroundColor Cyan
Write-Host "Binary: $WxcExec`n" -ForegroundColor Gray

# Run tests
[System.Collections.ArrayList]$results = @()

Write-Host "--- Basic Tests ---" -ForegroundColor Cyan
$null = $results.Add((Run-WslcTest "wslc_env_vars.json" -OutputContains "MY_VAR="))
$null = $results.Add((Run-WslcTest "wslc_exit_code.json" -ExpectedExit 42 -OutputContains "About to exit with code 42"))
$null = $results.Add((Run-WslcTest "wslc_stderr.json" -OutputContains "stdout message"))
$null = $results.Add((Run-WslcTest "wslc_large_output.json"))

# `containerId` is optional, and WSLc refuses the empty session name that an
# omitted one used to produce (WSLC_E_INVALID_SESSION_NAME, 0x80040608). Every
# other config here sets the field, so this is the only guard on that path.
$null = $results.Add((Run-WslcTest "wslc_no_container_id.json" -OutputContains "NO_CONTAINER_ID_OK"))
$null = $results.Add((Run-WslcTest "wslc_test_hook_marker.json" -As "the test-only exit-code failure command runs normally"))

Write-Host "`n--- Environment Tests ---" -ForegroundColor Cyan
# PYTHON_VERSION is baked into the image by ENV. Unlike PATH and TERM, no shell
# fabricates it when it starts without one, so its absence is real evidence that
# the image environment was replaced rather than a shell default reading back.
$null = $results.Add((Run-WslcTest "wslc_env_default_block.json" -OutputMatches 'PYVER=\[3\.\d'))
$null = $results.Add((Run-WslcTest "wslc_env_empty.json" -OutputMatches 'PYVER=\[\][\s\S]*FOO=\[\]'))
$null = $results.Add((Run-WslcTest "wslc_env_verbatim.json" -OutputMatches 'PYVER=\[\][\s\S]*FOO=\[bar\]'))
$null = $results.Add((Run-WslcTest "wslc_env_inherit.json" -OutputMatches 'PYVER=\[3\.\d[\s\S]*FOO=\[bar\][\s\S]*LANG=\[C\.OVERRIDDEN\][\s\S]*LANGCOUNT=\[1\]'))

Write-Host "`n--- Filesystem Tests ---" -ForegroundColor Cyan

# Fixed paths must match tests\configs\wslc_filesystem.json and
# tests\configs\wslc_readonly_mount.json.
$fsFixtureDir = "C:\wslcfs"
$readonlyFixtureDir = "C:\wslcro"
$readonlyFixture = Join-Path $readonlyFixtureDir "test.txt"

function Remove-FilesystemFixtures {
    Remove-Item -Recurse -Force $fsFixtureDir -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force $readonlyFixtureDir -ErrorAction SilentlyContinue
}

# Both filesystem configs mount a host directory the suite owns outright, so a
# run needs nothing hand-made and never touches C:\workspace, where the
# prerequisites above tell the developer to keep alpine.tar.  wslc_filesystem
# only needs its mount target to exist; wslc_readonly_mount also reads
# test.txt, seeded the way the LXC and bubblewrap suites seed theirs
# (run_lxc_filesystem_test.sh:21, run_bwrap_filesystem_test.sh:25).  The
# finally removes both roots, including the probe file a wrongly-writable
# mount would leave behind.
Remove-FilesystemFixtures
try {
    $null = New-Item -ItemType Directory -Path $fsFixtureDir -Force
    $null = New-Item -ItemType Directory -Path $readonlyFixtureDir -Force
    Set-Content -Path $readonlyFixture -Value "test content" -Encoding ascii

    # wslc_filesystem.json also asserts cpuCount + memoryMb enforcement via nproc and /proc/meminfo.
    $null = $results.Add((Run-WslcTest "wslc_filesystem.json" `
        -OutputMatches "(?s)PASS: filesystem mount visible.*PASS: cpuCount enforced.*PASS: memoryMb enforced"))
    $null = $results.Add((Run-WslcTest "wslc_readonly_mount.json" -OutputContains "Read succeeded"))
} finally {
    Remove-FilesystemFixtures
}

Write-Host "`n--- Object Validation Tests ---" -ForegroundColor Cyan
# Object-based validation (roadmap D6): a directory under readwritePaths and a
# Windows junction to that same directory under deniedPaths resolve to one
# filesystem object; the runner tightens both aliases to denied so the
# directory is not mounted and its secret is masked. Delegated to a standalone
# script that owns the directory+junction fixture (the config is never run
# without its on-disk aliasing).
$objScript = Join-Path $PSScriptRoot "run_wslc_object_test.ps1"
$objArgs = @{ WxcExecPath = $WxcExec }
if ($Debug) { $objArgs.Debug = $true }
& $objScript @objArgs
$objPass = ($LASTEXITCODE -eq 0)
$null = $results.Add(@{
    Name    = "wslc_filesystem_object.json"
    Pass    = $objPass
    Skipped = $false
    Reason  = $(if ($objPass) { "" } else { "object-validation test failed" })
})

# Denied-path `..`-through-junction pre-flight validation (comment 1): a deny
# that only lands inside a mounted tree after following a junction AND folding
# `..` across not-yet-created components must be rejected at pre-flight. Owns its
# own directory+junction fixture, like the object test above.
$ddtScript = Join-Path $PSScriptRoot "run_wslc_dotdot_alias_test.ps1"
$ddtArgs = @{ WxcExecPath = $WxcExec }
if ($Debug) { $ddtArgs.Debug = $true }
& $ddtScript @ddtArgs
$ddtPass = ($LASTEXITCODE -eq 0)
$null = $results.Add(@{
    Name    = "wslc_denied_dotdot_alias.json"
    Pass    = $ddtPass
    Skipped = $false
    Reason  = $(if ($ddtPass) { "" } else { "dotdot-alias validation test failed" })
})

Write-Host "`n--- Denied Masking / Most-Specific Tests ---" -ForegroundColor Cyan
# Denied-path masking and most-specific-path-wins on WSLC. Each is delegated to
# a standalone script that owns its on-disk fixture (a read-write mount plus
# unmounted denied siblings / parent), since the config is meaningless without
# the fixture. WSLC masks by NOT mounting the denied path (see policy_mapping.rs).
$maskScript = Join-Path $PSScriptRoot "run_wslc_denied_masking_test.ps1"
$maskArgs = @{ WxcExecPath = $WxcExec }
if ($Debug) { $maskArgs.Debug = $true }
& $maskScript @maskArgs
$maskPass = ($LASTEXITCODE -eq 0)
$null = $results.Add(@{
    Name    = "wslc_denied_masking.json"
    Pass    = $maskPass
    Skipped = $false
    Reason  = $(if ($maskPass) { "" } else { "denied-masking test failed" })
})

$mspScript = Join-Path $PSScriptRoot "run_wslc_most_specific_test.ps1"
$mspArgs = @{ WxcExecPath = $WxcExec }
if ($Debug) { $mspArgs.Debug = $true }
& $mspScript @mspArgs
$mspPass = ($LASTEXITCODE -eq 0)
$null = $results.Add(@{
    Name    = "wslc_most_specific_denied_parent.json"
    Pass    = $mspPass
    Skipped = $false
    Reason  = $(if ($mspPass) { "" } else { "most-specific test failed" })
})

Write-Host "`n--- Network Tests ---" -ForegroundColor Cyan
# The pair is the oracle. Both fixtures run the same raw-IP TCP connect, so the
# only difference between a reached and a blocked verdict is the posture --
# a probe that cannot resolve DNS or has no interpreter reports neither.
$null = $results.Add((Run-WslcTest "wslc_network_isolated.json" `
    -OutputContains "NET_EGRESS_BLOCKED" -OutputNotContains "NET_EGRESS_REACHED"))
$null = $results.Add((Run-WslcTest "wslc_network_bridged.json" `
    -OutputContains "NET_EGRESS_REACHED"))
# `process.env` without `inheritDefaultEnv` is launched through `env -i NAME=VALUE`,
# which puts the injected proxy URL in argv and therefore in /proc/<pid>/cmdline.
$null = $results.Add((Run-WslcTest "wslc_network_proxy_credentials_rejected.json" -ExpectedExit 1 `
    -OutputContains "must not carry credentials" `
    -OutputNotContains "WSLC_PROXY_CREDENTIALS_SHOULD_NOT_RUN"))
# Delegate the cooperative proxy fixture to its owning script, which asserts
# HTTP_PROXY injection/scrub, NO_PROXY neutralization, and attacker-value
# removal -- assertions the marker-only Run-WslcTest path cannot make. Both
# environment scopes run: the injected variables reach the container through
# argv when the caller's environment replaces the image's, and through the SDK's
# setter when it layers over it.
$proxyScript = Join-Path $PSScriptRoot "run_wslc_proxy_test.ps1"
foreach ($proxyConfig in @("wslc_network_proxy.json", "wslc_network_proxy_inherit.json")) {
    $proxyArgs = @{ WxcExecPath = $WxcExec; ConfigFile = $proxyConfig }
    if ($Debug) { $proxyArgs.Debug = $true }
    & $proxyScript @proxyArgs
    $proxyPass = ($LASTEXITCODE -eq 0)
    $null = $results.Add(@{
        Name    = $proxyConfig
        Pass    = $proxyPass
        Skipped = $false
        Reason  = $(if ($proxyPass) { "" } else { "cooperative proxy test failed" })
    })
}
$null = $results.Add((Run-WslcTest "wslc_port_mapping_tcp.json" -OutputContains "PORT_MAPPING_TCP_OK"))
$null = $results.Add((Run-WslcTest "wslc_port_mapping_multiple.json" -OutputContains "PORT_MAPPING_MULTI_OK"))

Write-Host "`n--- Image Tests ---" -ForegroundColor Cyan
$null = $results.Add((Run-WslcTest "wslc_python_hello.json" -OutputContains "Hello from Python"))
$null = $results.Add((Run-WslcTest "wslc_python_stdlib.json"))
$null = $results.Add((Run-WslcTest "wslc_custom_registry.json" -OutputContains "Image pulled from MCR"))
$null = $results.Add((Run-WslcTest "wslc_custom_registry_ghcr.json" -OutputContains "Image pulled from GHCR"))
$null = $results.Add((Run-WslcTest "wslc_custom_registry_quay.json" -OutputContains "Image pulled from Quay"))
$null = $results.Add((Run-WslcTest "wslc_tar_import_rootfs.json" -OutputContains "Hello from tar-imported image"))
$null = $results.Add((Run-WslcTest "wslc_tar_import_docker_save.json" -OutputContains "Hello from docker-save image"))

Write-Host "`n--- Cold-Cache Tests ---" -ForegroundColor Cyan
# The preflight above warms the default store, so nothing else here reaches the
# cache-miss branch.
$ColdCacheStore = "C:\mxc_wslc_cold_cache_test"

# A predictable path any local user can pre-create is a path they can turn into
# a junction; deleting through one would reach whatever it targets.
function Clear-ColdCacheStore {
    if (-not (Test-Path $ColdCacheStore)) { return }
    $item = Get-Item $ColdCacheStore -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        Write-Host "  REFUSING to purge $ColdCacheStore -- it is a reparse point" -ForegroundColor Red
        exit 1
    }
    Remove-Item $ColdCacheStore -Recurse -Force -ErrorAction SilentlyContinue
}

Clear-ColdCacheStore
# --debug is forced: the pull and cache-hit signals are only logged there, and
# asserting on the workload marker alone would pass on a needless re-pull.
$null = $results.Add((Run-WslcTest "wslc_cold_cache_pull.json" -ForceDebug `
    -OutputContains "Pulling image 'busybox:latest'"))
$null = $results.Add((Run-WslcTest "wslc_cold_cache_pull.json" -ForceDebug `
    -OutputContains "Image 'busybox:latest' found" -OutputNotContains "Pulling image"))
# The store is warm now, so a miss here can only come from the denied posture.
Clear-ColdCacheStore
$null = $results.Add((Run-WslcTest "wslc_cold_cache_denied_egress.json" -ExpectedExit 1 `
    -OutputContains "egress default is deny" -OutputNotContains "SHOULD_NOT_RUN"))
# `Check the image name and tag` is unique to the non-retryable arm; every arm
# says `could not be pulled`.
$null = $results.Add((Run-WslcTest "wslc_cold_cache_unresolvable.json" -ExpectedExit 1 `
    -OutputContains "Check the image name and tag"))
Clear-ColdCacheStore

# A one-second budget on a real pull: the progress callback must abort it rather
# than let a stalled registry hold the lifecycle worker.
$null = $results.Add((Run-WslcTest "wslc_cold_cache_pull.json" -ExpectedExit -1 `
    -As "wslc_cold_cache_pull.json (deadline)" `
    -EnvVars @{ MXC_WSLC_PULL_TIMEOUT_SECS = "1" } `
    -OutputContains "did not finish pulling within 1s"))
Clear-ColdCacheStore

# The allowlist is covered by wslc_common's registry-policy tests, which drive
# the real registry read through a redirected HKCU key. A release binary has no
# override to point at a test key, which is what makes the policy trustworthy.

Write-Host "`n--- Built-in Proxy Tests ---" -ForegroundColor Cyan
# Egress rules run through the built-in proxy. Probes send a raw CONNECT and
# print the proxy's status code; DIRECT checks there is no route around it.
# Every run asserts its own teardown succeeded and, after the first, that the
# previous run left nothing behind.
$Leftover = "left by an earlier run"
$Clean = "[WSLC] Cleanup complete"
$NotClean = @($Leftover, "Cleanup failed")
$ResolvConfs = { @(Get-ChildItem $env:TEMP -Filter "mxc-wslc-gw-*-resolv.conf" -ErrorAction SilentlyContinue).Count }
$resolvConfsBefore = & $ResolvConfs
# A record outlives its run only if cleanup didn't finish.
$RecordsRoot = Join-Path $env:LOCALAPPDATA "Microsoft\MXC\wslc\stores"
$Records = { @(Get-ChildItem $RecordsRoot -Recurse -Filter "*.json" -File -ErrorAction SilentlyContinue | ForEach-Object FullName) }
$recordsBefore = & $Records

function Add-WslcResult([string]$Name, [bool]$Pass, [string]$Reason, [string]$Output = "") {
    Write-Host "  $Name ... " -NoNewline
    if ($Pass) {
        Write-Host "PASS" -ForegroundColor Green
    } else {
        Write-Host "FAIL" -ForegroundColor Red
        Write-Host "    Reason: $Reason" -ForegroundColor Red
        $Output -split "`n" | Where-Object { $_.Trim() -ne "" } | Select-Object -Last 5 |
            ForEach-Object { Write-Host "    > $($_.TrimEnd())" -ForegroundColor Gray }
    }
    $null = $results.Add(@{ Name = $Name; Pass = $Pass; Skipped = $false; Reason = $Reason })
}

# Start a --debug run without waiting for it.
function Start-WslcBackgroundRun([string]$ConfigFile) {
    $log = Join-Path $env:TEMP "mxc_wslc_$([guid]::NewGuid()).log"
    $proc = Start-Process -FilePath $WxcExec -PassThru -NoNewWindow `
        -ArgumentList @("--debug", "`"$(Resolve-WslcConfig $ConfigFile)`"") `
        -RedirectStandardOutput $log -RedirectStandardError "$log.err"
    $null = $proc.Handle
    @{ Process = $proc; Log = $log }
}

function Complete-WslcBackgroundRun($Run) {
    $Run.Process.WaitForExit()
    $output = (Get-Content $Run.Log -Raw) + (Get-Content "$($Run.Log).err" -Raw)
    Remove-Item $Run.Log, "$($Run.Log).err" -ErrorAction SilentlyContinue
    @{ Exit = $Run.Process.ExitCode; Output = "$output" }
}

$null = $results.Add((Run-WslcTest "wslc_network_egress_allow_rules.json" -ForceDebug `
    -OutputNotContains "Cleanup failed", 'DENY  "1.1.1.1:443"' `
    -OutputContains "Built-in proxy ready at http://10.231.1.254:3128", $Clean `
    -OutputMatches 'DENY  "8\.8\.8\.8:443" -> 8\.8\.8\.8 \(default\)' `
    -Probes ([ordered]@{
        PROXY_ENV = "OK"; RESOLV = "GATEWAY"; ALLOWED = "200"; ADJACENT = "403"
        WRONG_PORT = "403"; OTHER = "403"; HTTP_WRONG_PORT = "403"; DIRECT = "BLOCKED"
    })))
$null = $results.Add((Run-WslcTest "wslc_network_egress_port_ranges.json" -ForceDebug -OutputNotContains $NotClean -OutputContains $Clean `
    -Probes ([ordered]@{
        RANGE_START = "200"; RANGE_END = "200"; RANGE_BELOW = "403"; RANGE_ABOVE = "403"
        RANGE_OUTSIDE = "403"; LIST_FIRST = "200"; LIST_SECOND = "200"; LIST_OTHER = "403"
        ALL_PORTS_443 = "200"; ALL_PORTS_853 = "200"; UNLISTED = "403"
    })))
$null = $results.Add((Run-WslcTest "wslc_network_egress_cidr_except.json" -ForceDebug -OutputNotContains $NotClean -OutputContains $Clean `
    -Probes ([ordered]@{
        IN_RANGE = "200"; SECOND_TARGET = "200"; EXCEPT = "403"; DENY_WINS = "403"; OUTSIDE = "403"
        NAME_ALLOWED = "200"; NAME_DENIED = "403"; DNS = "RESOLVED"; DIRECT = "BLOCKED"
    })))
$null = $results.Add((Run-WslcTest "wslc_network_egress_deny_rules.json" -ForceDebug -OutputNotContains $NotClean `
    -OutputContains "network.egress.deny entry for 'udp' has no effect", $Clean `
    -Probes ([ordered]@{
        DENIED = "403"; DENIED_ANY_PORT = "403"; NAME_DENIED = "403"; PORT_DENIED = "403"
        PORT_OTHER = "200"; EXCEPT_ALLOWED = "200"; EXCEPT_SIBLING = "403"
        ANY_PROTOCOL_DENIED = "403"; ANY_PROTOCOL_OTHER = "200"; NAME_ALLOWED = "200"
        DNS = "RESOLVED"; UDP_DIRECT = "BLOCKED"; ICMP = "BLOCKED"; DIRECT = "BLOCKED"
    })))
# Proxied only because hostLoopback differs from the defaults. Reserved ranges
# stay denied even under an allow default, and the exit code passes through.
$null = $results.Add((Run-WslcTest "wslc_network_egress_reserved.json" -ExpectedExit 7 -ForceDebug -OutputNotContains $NotClean `
    -OutputContains 'DNS  "host.wslc.internal" refused (host loopback denied)', $Clean `
    -Probes ([ordered]@{
        DEFAULT = "200"; LOOPBACK = "403"; LOCALHOST = "403"; PROXY_SELF = "403"; GATEWAY_NET = "403"
        LINK_LOCAL = "403"; MULTICAST = "403"; UNSPECIFIED = "403"; HOST_LOOPBACK = "403"
        HOST_DNS = "REFUSED"; DIRECT = "BLOCKED"
    })))
$null = $results.Add((Run-WslcTest "wslc_network_egress_timeout.json" -ExpectedExit -1 -ForceDebug -OutputNotContains $NotClean `
    -OutputContains "TIMEOUT_STARTED", $Clean))
$null = $results.Add((Run-WslcTest "wslc_network_egress_allow_everything.json" -ForceDebug -OutputNotContains $NotClean -OutputContains $Clean `
    -Probes ([ordered]@{ ALLOWED = "200"; LOOPBACK = "403"; PROXY_SELF = "403"; LINK_LOCAL = "403" })))
# A real HTTPS client using the injected proxy variables and resolver.
$null = $results.Add((Run-WslcTest "wslc_network_egress_real_client.json" -ForceDebug -OutputNotContains $NotClean -OutputContains $Clean `
    -Probes ([ordered]@{
        TLS_IP = "200"; TLS_NAME = "200"; TLS_DENIED = "ERROR .*Tunnel connection failed: 403.*"
        TLS_BYPASS = "ERROR .*"; RESOLVED = "1\.[01]\.[01]\.1"; UDP_DIRECT = "BLOCKED"
        NODE_PROXY = "1"
    })))
# A raw frame handed to the gateway's MAC can't skip the proxy.
$null = $results.Add((Run-WslcTest "wslc_network_egress_raw_frame.json" -ForceDebug -OutputNotContains $NotClean -OutputContains $Clean `
    -Probes ([ordered]@{ RAW_SOCKET = "DENIED"; RAW_REPLY = "NONE" })))

function New-WslcTcpClient([string]$Address) {
    [Net.Sockets.TcpClient]::new([Net.IPAddress]::Parse($Address).AddressFamily)
}
function Test-WslcTcpConnect([string]$Address, [int]$Port) {
    $client = New-WslcTcpClient $Address
    try { return $client.ConnectAsync([Net.IPAddress]::Parse($Address), $Port).Wait(3000) } catch { return $false } finally { $client.Dispose() }
}

# Read the workload's reply on a mapped Windows address and port, check which
# of $Unreachable accept connections on the port, then send $Message. The
# workload exits once it receives that, so the check runs while the mapping is
# live. The proxy closes connections until the workload listens, so retry
# until it replies.
function Send-WslcMappedPort([string]$Address, [int]$Port, $Run, [string[]]$Unreachable = @(), [string]$Message = "FROM_$Port") {
    $deadline = (Get-Date).AddSeconds(120)
    while (-not $Run.Process.HasExited -and (Get-Date) -lt $deadline) {
        $client = New-WslcTcpClient $Address
        try {
            $client.Connect([Net.IPAddress]::Parse($Address), $Port)
            $stream = $client.GetStream()
            $stream.ReadTimeout = 30000
            $reader = [IO.StreamReader]::new($stream)
            $reply = $reader.ReadLine()
            if ($reply) {
                $reached = @($Unreachable | Where-Object { Test-WslcTcpConnect $_ $Port })
                $hello = [Text.Encoding]::ASCII.GetBytes("$Message`n")
                $stream.Write($hello, 0, $hello.Length)
                $client.Client.Shutdown([Net.Sockets.SocketShutdown]::Send)
                $null = $reader.ReadToEnd()
                return @{ Reply = $reply.Trim(); Reached = $reached }
            }
        } catch {
        } finally {
            $client.Dispose()
        }
        Start-Sleep 1
    }
    return @{ Reply = ""; Reached = @() }
}

# The host's IPv4 addresses other than loopback and link-local. Windows-address
# tests map the first.
$LanAddresses = @(Get-NetIPAddress -AddressFamily IPv4 -AddressState Preferred -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' } | ForEach-Object IPAddress)
$HostAddress = $LanAddresses | Select-Object -First 1

# Windows addresses a config's mappings expose on a port. 0.0.0.0 covers
# every IPv4 address but not ::1.
function Get-WslcExposedAddresses($Config, [int]$Port) {
    foreach ($m in @($Config.wslc.portMappings | Where-Object { $_.windowsPort -eq $Port })) {
        $address = if ($m.windowsAddress) { $m.windowsAddress } else { "127.0.0.1" }
        if ($address -eq "0.0.0.0") { "127.0.0.1"; $LanAddresses } else { $address }
    }
}

# Run a config whose workload serves its endpoints in order, each with
# `serve <containerPort> <n>`. Each endpoint is @{ Address; Port; To }: a
# Windows address (default 127.0.0.1) and port, and the container port
# expected to answer. While the first endpoint on each port is open, the port
# must be unreachable on loopback and LAN addresses the config doesn't map.
function Invoke-WslcMappedRun {
    param(
        [string]$ConfigFile,
        [hashtable[]]$Endpoints,
        [string]$As = "",
        [System.Collections.IDictionary]$Probes = [ordered]@{},
        [string[]]$OutputContains = @(),
        [string[]]$OutputNotContains = @()
    )
    $config = Get-Content -Raw (Resolve-WslcConfig $ConfigFile) | ConvertFrom-Json
    $run = Start-WslcBackgroundRun $ConfigFile
    $reason = ""
    $checked = @{}
    $n = 0
    foreach ($endpoint in $Endpoints) {
        $n++
        $address = if ($endpoint.Address) { $endpoint.Address } else { "127.0.0.1" }
        $port = $endpoint.Port
        $unreachable = @()
        if (-not $checked[$port]) {
            $checked[$port] = $true
            $exposed = @(Get-WslcExposedAddresses $config $port)
            $unreachable = @(@("127.0.0.1", "::1") + $LanAddresses | Where-Object { $exposed -notcontains $_ })
        }
        $sent = Send-WslcMappedPort $address $port $run $unreachable
        if ($sent.Reply -ne "MAPPED_$($endpoint.To)") {
            $reason = "${address}:$port replied '$($sent.Reply)', expected 'MAPPED_$($endpoint.To)'"
            break
        }
        # RECEIVED_n shows the mapping still worked after the reachability check.
        $Probes["RECEIVED_$n"] = "FROM_$port"
        if ($sent.Reached) { $reason = "Port $port is reachable on $($sent.Reached -join ', ')"; break }
    }
    $bg = Complete-WslcBackgroundRun $run
    if (-not $reason) {
        $reason = if ($bg.Exit -ne 0) { "Expected exit 0, got $($bg.Exit)" }
            elseif ($missing = @($OutputContains + $Clean) | Where-Object { -not $bg.Output.Contains($_) } | Select-Object -First 1) { "Output missing '$missing'" }
            elseif ($found = @($OutputNotContains + $NotClean) | Where-Object { $bg.Output.Contains($_) } | Select-Object -First 1) { "Output contains '$found'" }
            else { Test-WslcProbes $bg.Output $Probes }
    }
    Add-WslcResult $(if ($As) { $As } else { $ConfigFile }) (-not $reason) $reason $bg.Output
}
# Port mappings are relayed by the proxy under every proxied posture, and stay
# on the workload under bridged networking.
Invoke-WslcMappedRun "wslc_network_egress_port_mapping.json" @{ Port = 18080; To = 8080 } `
    -Probes ([ordered]@{ PROXY = "403"; DNS = "REFUSED"; DIRECT = "BLOCKED" })
Invoke-WslcMappedRun "wslc_network_egress_port_mapping_allow_rules.json" @{ Port = 18081; To = 8081 } `
    -Probes ([ordered]@{ ALLOWED = "200"; OTHER = "403"; DNS = "RESOLVED"; DIRECT = "BLOCKED" })
# The workload can't reach the proxy's relay listeners.
Invoke-WslcMappedRun "wslc_network_egress_port_mapping_allow_default.json" @{ Port = 18082; To = 8082 }, @{ Port = 18083; To = 8083 } `
    -Probes ([ordered]@{ ALLOWED = "200"; RELAY_PROXY = "403"; RELAY_DIRECT = "BLOCKED"; DIRECT = "BLOCKED" })
# Two Windows ports mapped to one container port.
Invoke-WslcMappedRun "wslc_network_egress_port_mapping_ingress_allow.json" @{ Port = 18084; To = 8084 }, @{ Port = 18085; To = 8084 } `
    -Probes ([ordered]@{ PROXY = "403"; DNS = "REFUSED" })
Invoke-WslcMappedRun "wslc_port_mapping_bridged_reached.json" @{ Port = 18086; To = 8086 } `
    -OutputNotContains "Built-in proxy ready"

# A custom proxy is the only destination, relayed by the built-in proxy. Probes
# send an absolute-form HTTP request through it to Cloudflare's port 8080, which
# answers it like a proxy would. A hostname keeps its URL and resolves to the
# built-in proxy; an IP is rewritten to the built-in proxy's address.
$null = $results.Add((Run-WslcTest "wslc_network_egress_custom_proxy_ip.json" -ForceDebug -OutputNotContains $NotClean `
    -OutputContains "Built-in proxy ready at http://10.231.1.254:8080/", "custom proxy: 10.231.1.254:8080 relays to 1.1.1.1:8080", $Clean `
    -Probes ([ordered]@{
        PROXY_ENV = "http://10\.231\.1\.254:8080/ http://10\.231\.1\.254:8080/"; NO_PROXY = ""; VIA_PROXY = "[1-5]\d\d"
        BUILT_IN = "ERROR .*"; DIRECT = "ERROR .*"; RESOLVED = "ERROR .*"
    })))
# TLS to the proxy verifies against its hostname through the relay.
$null = $results.Add((Run-WslcTest "wslc_network_egress_custom_proxy_https_name.json" -ForceDebug -OutputNotContains $NotClean `
    -OutputContains "Built-in proxy ready at https://one.one.one.one:8443", $Clean `
    -Probes ([ordered]@{
        PROXY_ENV = "https://one\.one\.one\.one:8443"; RESOLVED = "10\.231\.1\.254"; TLS_PROXY = "VERIFIED"
        TLS_OTHER_NAME = "ERROR .*"; DIRECT = "BLOCKED"
    })))
Invoke-WslcMappedRun "wslc_network_egress_port_mapping_network_proxy.json" @{ Port = 18089; To = 8089 } `
    -OutputContains "Built-in proxy ready at http://one.one.one.one:8080" `
    -Probes ([ordered]@{
        PROXY_ENV = "http://one\.one\.one\.one:8080"; RESOLVED = "10\.231\.1\.254"; VIA_PROXY = "[1-5]\d\d"; DIRECT = "BLOCKED"
    })

# Windows 127.0.0.1 servers answering every connection with an HTTP 200. The
# second port is never relayed to the workload.
$HostLoopbackPort = 18890
$UnrelayedPort = 18892
$hostLoopbackServers = foreach ($port in $HostLoopbackPort, $UnrelayedPort) {
    Start-Job -ArgumentList $port -ScriptBlock {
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
}
function Test-HostLoopbackServers {
    (Test-WslcTcpConnect "127.0.0.1" $HostLoopbackPort) -and (Test-WslcTcpConnect "127.0.0.1" $UnrelayedPort)
}
$deadline = (Get-Date).AddSeconds(30)
while (-not (Test-HostLoopbackServers) -and (Get-Date) -lt $deadline) { Start-Sleep 1 }
try {
    if (-not (Test-HostLoopbackServers)) {
        $null = $results.Add(@{ Name = "host loopback tests"; Pass = $false; Skipped = $false
            Reason = "Windows 127.0.0.1:$HostLoopbackPort or :$UnrelayedPort never accepted connections" })
    } else {
        # host.wslc.internal reaches the server directly and through the proxy;
        # the workload's own loopback stays denied.
        $null = $results.Add((Run-WslcTest "wslc_network_egress_host_loopback.json" -ForceDebug -OutputNotContains $NotClean `
            -OutputContains "Session reaches Windows loopback as host.wslc.internal", $Clean `
            -Probes ([ordered]@{
                NO_PROXY = "host\.wslc\.internal"; HOST_DNS = "10\.231\.1\.3"; HOST_DIRECT = "200"; HOST_VIA_PROXY = "200"
                LOOPBACK = "403"; ALLOWED = "200"; DENIED = "403"; DIRECT = "BLOCKED"
            })))
        # A bridged run reaches Windows loopback without the built-in proxy, and
        # its cooperative proxy exempts host.wslc.internal.
        $null = $results.Add((Run-WslcTest "wslc_network_bridged_host_loopback.json" -ForceDebug `
            -OutputContains "Session reaches Windows loopback as host.wslc.internal" -OutputNotContains "Built-in proxy ready" `
            -Probes ([ordered]@{ NO_PROXY = "host\.wslc\.internal"; HOST_DIRECT = "200"; DIRECT = "REACHED" })))
        Invoke-WslcMappedRun "wslc_network_egress_port_mapping_host_loopback.json" @{ Port = 18091; To = 8091 } `
            -Probes ([ordered]@{ HOST_DIRECT = "200"; DIRECT = "BLOCKED" })
        # A custom proxy on Windows 127.0.0.1 doesn't expose host.wslc.internal,
        # and the built-in proxy relays only the custom proxy's port.
        $null = $results.Add((Run-WslcTest "wslc_network_egress_custom_proxy_loopback.json" -ForceDebug -OutputNotContains $NotClean `
            -OutputContains "Built-in proxy ready at http://10.231.1.254:18890/", $Clean `
            -Probes ([ordered]@{
                PROXY_ENV = "http://10\.231\.1\.254:18890/"; VIA_PROXY = "200"; OTHER_PORT = "BLOCKED"
                HOST_DNS = "REFUSED"; DIRECT = "BLOCKED"
            })))
        # With a custom proxy, a proxy-aware client reaches host.wslc.internal
        # directly and everything else through the proxy.
        $null = $results.Add((Run-WslcTest "wslc_network_egress_custom_proxy_host_loopback.json" -ForceDebug -OutputNotContains $NotClean `
            -OutputContains "Built-in proxy ready at http://10.231.1.254:8080/", "Session reaches Windows loopback as host.wslc.internal", $Clean `
            -Probes ([ordered]@{
                NO_PROXY = "host\.wslc\.internal"; HOST_DIRECT = "200"; VIA_PROXY = "[1-5]\d\d"
                DIRECT = "BLOCKED"
            })))
    }
} finally {
    $hostLoopbackServers | Stop-Job
    $hostLoopbackServers | Remove-Job
}

# Rejected before any container is created.
$egressRejections = [ordered]@{
    "allow_udp"           = "network.egress.allow supports only protocol 'tcp' (got 'udp')"
    "allow_icmp"          = "network.egress.allow supports only protocol 'tcp' (got 'icmp')"
    "allow_any_protocol"  = "network.egress.allow supports only protocol 'tcp' (got 'any')"
    "allow_no_ports"      = "an entry without ports allows every protocol"
    "allow_ipv6"          = "network.egress CIDR 2606:4700::/32 is IPv6"
    "deny_ipv6"           = "network.egress CIDR 2001:db8::/32 is IPv6"
    "reserved_subnet"     = "which the built-in proxy reserves for its own networks"
    "network_proxy"       = "runtimeConfig.networkProxy cannot be combined with egress filtering"
    "network_proxy_egress_allow"  = "runtimeConfig.networkProxy with network.egress.default 'allow' requires bridged networking"
    "network_proxy_https_ip"      = "with an IP address or loopback host must use http://"
    "network_proxy_loopback"      = "runtimeConfig.networkProxy on Windows loopback must use 127.0.0.1 or localhost"
    "network_proxy_link_local"    = "runtimeConfig.networkProxy address 169.254.169.254 is inside 169.254.0.0/16"
    "port_mapping_udp"           = "unknown variant ``udp``"
    "port_mapping_duplicate"     = "windowsPort 18087 on 127.0.0.1 overlaps"
    "port_mapping_host_address"  = "windowsPort 18093 on 192.0.2.10 requires network.ingress.default 'allow'"
    "port_mapping_wildcard"      = "windowsPort 18093 on 0.0.0.0 requires network.ingress.default 'allow'"
    "port_mapping_mapped_ipv4"   = "windowsPort 18093 on 192.0.2.10 requires network.ingress.default 'allow'"
    "port_mapping_loopback_alias" = "on 127.0.0.2 isn't supported: WSLC forwards only 127.0.0.1"
    "port_mapping_multicast"     = "on 224.0.0.1 isn't supported: use a unicast address"
    "port_mapping_broadcast"     = "on 255.255.255.255 isn't supported: use a unicast address"
    "port_mapping_ipv6_any"      = "on :: isn't supported: WSLC doesn't forward IPv6 addresses other than ::1"
    "port_mapping_ipv6"          = "on 2001:db8::1 isn't supported: WSLC doesn't forward IPv6 addresses other than ::1"
    "port_mapping_hostname"      = "'host' is not an IP address literal"
}
foreach ($name in $egressRejections.Keys) {
    $null = $results.Add((Run-WslcTest "wslc_network_egress_$($name)_rejected.json" -ExpectedExit 1 `
        -OutputContains $egressRejections[$name] -OutputNotContains "WSLC_EGRESS_RULES_SHOULD_NOT_RUN"))
}# A proxy host Windows can't resolve leaves the backend unavailable.
$null = $results.Add((Run-WslcTest "wslc_network_egress_network_proxy_unresolvable.json" -ExpectedExit -1 `
    -OutputContains "could not resolve runtimeConfig.networkProxy host 'mxc-proxy.invalid' on Windows" `
    -OutputNotContains "WSLC_EGRESS_RULES_SHOULD_NOT_RUN"))

# An address on no Windows interface fails when WSLC binds it. The error names
# the mapping, and the next run finds nothing left behind.
$null = $results.Add((Run-WslcTest "wslc_network_egress_port_mapping_unbindable.json" -ExpectedExit -1 -ForceDebug `
    -OutputContains "0x80072741", "could not bind a port mapping (windowsPort 18095 on 192.0.2.1)" `
    -OutputNotContains (@("WSLC_EGRESS_RULES_SHOULD_NOT_RUN") + $NotClean)))

# Mappings on the host's address, loopback and 0.0.0.0. Configs naming the
# host's address are written at test time.
$TempConfigs = [Collections.Generic.List[string]]::new()
function New-WslcTempConfig([string]$Name, [string]$CommandLine, $Network, [object[]]$PortMappings, [string]$StoragePath) {
    $config = [ordered]@{
        version = "1.1.0-alpha"; containerId = "wslc-$($Name -replace '_', '-')"; containment = "wslc"
        process = @{ commandLine = $CommandLine }; network = $Network
        wslc = [ordered]@{ image = "alpine:latest"; portMappings = $PortMappings }
    }
    if ($StoragePath) { $config.wslc.storagePath = $StoragePath }
    $path = Join-Path $env:TEMP "mxc_wslc_$Name.json"
    [IO.File]::WriteAllText($path, ($config | ConvertTo-Json -Depth 10), [Text.UTF8Encoding]::new($false))
    $TempConfigs.Add($path)
    $path
}
# A listener that receives nothing ends the workload, so a failed endpoint
# doesn't wait out the listeners after it.
$Serve = 'serve() { echo "MAPPED_$1" | timeout 120 nc -l -p "$1" > /tmp/r; echo "RECEIVED_$2=$(cat /tmp/r)"; [ -s /tmp/r ] || exit 1; }'
$ProxyProbe = 'hp=${HTTPS_PROXY#http://}' + "`n" +
    'p() { printf ''CONNECT %s HTTP/1.1\r\n\r\n'' "$1" | nc -w 10 "${hp%:*}" "${hp##*:}" | head -n1 | cut -d'' '' -f2; }'
$BridgedNetwork = [ordered]@{ egress = @{ default = "allow" }; ingress = [ordered]@{ default = "allow"; hostLoopback = "allow" } }

# Each address returns its own container port's payload. A 0.0.0.0 mapping is
# reached on 127.0.0.1 and the host's address.
function Invoke-WslcWindowsAddressRun([string]$Name, [int]$Base, $Network, [string]$Prelude, [hashtable]$RunArgs) {
    $mappings = @(
        @{ windowsAddress = $HostAddress; windowsPort = $Base; containerPort = 8100; protocol = "tcp" }
        @{ windowsAddress = "127.0.0.1"; windowsPort = $Base + 1; containerPort = 8101; protocol = "tcp" }
        @{ windowsAddress = $HostAddress; windowsPort = $Base + 1; containerPort = 8102; protocol = "tcp" }
        @{ windowsAddress = "127.0.0.1"; windowsPort = $Base + 2; containerPort = 8103; protocol = "tcp" }
        @{ windowsAddress = $HostAddress; windowsPort = $Base + 2; containerPort = 8103; protocol = "tcp" }
        @{ windowsAddress = "::1"; windowsPort = $Base + 3; containerPort = 8104; protocol = "tcp" }
        @{ windowsAddress = "0.0.0.0"; windowsPort = $Base + 4; containerPort = 8105; protocol = "tcp" }
        @{ windowsAddress = "::1"; windowsPort = $Base + 4; containerPort = 8105; protocol = "tcp" }
    )
    $endpoints = @(foreach ($m in $mappings) {
        $addresses = if ($m.windowsAddress -eq "0.0.0.0") { "127.0.0.1", $HostAddress } else { $m.windowsAddress }
        foreach ($a in $addresses) { @{ Address = $a; Port = $m.windowsPort; To = $m.containerPort } }
    })
    $serves = for ($i = 0; $i -lt $endpoints.Count; $i++) { "serve $($endpoints[$i].To) $($i + 1)" }
    $config = New-WslcTempConfig $Name ((@($Prelude, $Serve) + $serves | Where-Object { $_ }) -join "`n") $Network $mappings
    Invoke-WslcMappedRun $config $endpoints -As "$Name ($HostAddress)" @RunArgs
}

if (-not $HostAddress) {
    Add-WslcResult "Windows address mappings" $false "The host has no IPv4 address other than loopback and link-local"
} else {
    Invoke-WslcWindowsAddressRun "windows_address_proxied" 18100 `
        ([ordered]@{ egress = @{ default = "deny" }; ingress = [ordered]@{ default = "allow"; hostLoopback = "deny" } }) `
        "$ProxyProbe`necho PROXY=`$(p 1.1.1.1:443)" `
        @{ OutputContains = @("Built-in proxy ready"); Probes = [ordered]@{ PROXY = "403" } }
    Invoke-WslcWindowsAddressRun "windows_address_bridged" 18110 $BridgedNetwork "" `
        @{ OutputNotContains = @("Built-in proxy ready") }

    # A proxied sandbox reaches another session's 0.0.0.0 mapping through the
    # host's address only when its egress allows that address. A runs in its
    # own store, since a store serves one run at a time.
    $listenerConfig = New-WslcTempConfig "windows_address_listener" `
        'for i in 1 2 3 4 5 6; do r=$(echo MAPPED_8120 | timeout 120 nc -l -p 8120); echo "RECEIVED=$r"; [ "$r" = STOP ] && break; done' `
        $BridgedNetwork @(@{ windowsAddress = "0.0.0.0"; windowsPort = 18120; containerPort = 8120; protocol = "tcp" }) $ColdCacheStore
    $connect = 'hp=${HTTPS_PROXY#http://}' + "`n" +
        'c() { { printf ''CONNECT %s HTTP/1.1\r\n\r\n'' "$1"; sleep 2; echo FROM_SANDBOX_B; } | timeout 30 nc -w 10 "${hp%:*}" "${hp##*:}" > /tmp/c; head -n1 /tmp/c | cut -d'' '' -f2; }' + "`n" +
        "echo CROSS=`$(c ${HostAddress}:18120)"
    $proxiedIngress = [ordered]@{ default = "deny"; hostLoopback = "deny" }
    $denied = New-WslcTempConfig "windows_address_cross_denied" $connect `
        ([ordered]@{ egress = [ordered]@{ default = "allow"; deny = @(@{ to = @(@{ cidr = "$HostAddress/32" }) }) }; ingress = $proxiedIngress }) @()
    $allowed = New-WslcTempConfig "windows_address_cross_allowed" $connect `
        ([ordered]@{ egress = @{ default = "allow" }; ingress = $proxiedIngress }) @()
    $listener = Start-WslcBackgroundRun $listenerConfig
    try {
        $ready = Send-WslcMappedPort "127.0.0.1" 18120 $listener -Message "READY"
        if ($ready.Reply -ne "MAPPED_8120") {
            Add-WslcResult "windows_address_cross_sandbox" $false "127.0.0.1:18120 replied '$($ready.Reply)', expected 'MAPPED_8120'"
        } else {
            $null = $results.Add((Run-WslcTest $denied -As "windows_address_cross_denied" -ForceDebug `
                -OutputContains "Built-in proxy ready", $Clean -OutputNotContains $NotClean -Probes ([ordered]@{ CROSS = "403" })))
            $null = $results.Add((Run-WslcTest $allowed -As "windows_address_cross_allowed" -ForceDebug `
                -OutputContains "Built-in proxy ready", $Clean -OutputNotContains $NotClean -Probes ([ordered]@{ CROSS = "200" })))
            $null = Send-WslcMappedPort "127.0.0.1" 18120 $listener -Message "STOP"
            $bg = Complete-WslcBackgroundRun $listener
            $reason = if ($bg.Exit -ne 0) { "Expected exit 0, got $($bg.Exit)" }
                elseif ($missing = @("RECEIVED=READY", "RECEIVED=FROM_SANDBOX_B", "RECEIVED=STOP") | Where-Object { -not $bg.Output.Contains($_) } | Select-Object -First 1) { "Output missing '$missing'" }
                else { "" }
            Add-WslcResult "windows_address_cross_sandbox (listener)" (-not $reason) $reason $bg.Output
        }
    } finally {
        if (-not $listener.Process.HasExited) {
            $listener.Process.Kill()
            $null = Complete-WslcBackgroundRun $listener
        }
        Clear-ColdCacheStore
    }
}
$TempConfigs | Remove-Item -ErrorAction SilentlyContinue

# The proxy image is imported into each store on first use from the tar beside
# wxc-exec. A copy of wxc-exec without the tar, then with the other
# architecture's tar, must fail before the workload runs and remove what it
# created; the import run that follows checks nothing was left.
Clear-ColdCacheStore
$ProxyBinDir = Join-Path $env:TEMP "mxc_wslc_proxy_bin_$([guid]::NewGuid())"
$null = New-Item -ItemType Directory $ProxyBinDir
Copy-Item $WxcExec, (Join-Path (Split-Path -Parent $WxcExec) "wslcsdk.dll") $ProxyBinDir
$RealWxcExec = $WxcExec
$WxcExec = Join-Path $ProxyBinDir (Split-Path -Leaf $RealWxcExec)
$null = $results.Add((Run-WslcTest "wslc_network_egress_cold_store.json" -ExpectedExit -1 `
    -As "wslc_network_egress_cold_store.json (proxy image missing)" `
    -OutputContains "is missing; reinstall MXC" -OutputNotContains "ALLOWED="))
$otherArch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'x86_64' } else { 'aarch64' }
Copy-Item (Join-Path $RepoRoot "src\mxc-sdk\assets\mxc-wslc-gateway-$otherArch.tar") `
    (Join-Path $ProxyBinDir "mxc-wslc-gateway.tar")
$null = $results.Add((Run-WslcTest "wslc_network_egress_cold_store.json" -ExpectedExit -1 `
    -As "wslc_network_egress_cold_store.json (proxy image mismatch)" `
    -OutputContains "is not the one this MXC build expects" -OutputNotContains "ALLOWED="))
$WxcExec = $RealWxcExec
Remove-Item $ProxyBinDir -Recurse -Force

$coldStoreProbes = [ordered]@{ ALLOWED = "200"; DENIED = "403" }
$null = $results.Add((Run-WslcTest "wslc_network_egress_cold_store.json" -ForceDebug `
    -As "wslc_network_egress_cold_store.json (proxy image import)" `
    -OutputContains "Loading Docker image archive", $Clean -OutputNotContains $NotClean -Probes $coldStoreProbes))
$null = $results.Add((Run-WslcTest "wslc_network_egress_cold_store.json" -ForceDebug `
    -As "wslc_network_egress_cold_store.json (proxy image cached)" `
    -OutputContains $Clean -OutputNotContains (@("Loading Docker image archive") + $NotClean) -Probes $coldStoreProbes))

# Two stores run their own proxies at the same time.
$concurrent = Start-WslcBackgroundRun "wslc_network_egress_cold_store.json"
$null = $results.Add((Run-WslcTest "wslc_network_egress_cidr_except.json" -ForceDebug -OutputNotContains $NotClean -OutputContains $Clean `
    -As "wslc_network_egress_cidr_except.json (concurrent)" `
    -Probes ([ordered]@{ IN_RANGE = "200"; EXCEPT = "403"; NAME_DENIED = "403"; DIRECT = "BLOCKED" })))
$bg = Complete-WslcBackgroundRun $concurrent
$reason = if ($bg.Exit -ne 0) { "Expected exit 0, got $($bg.Exit)" }
    elseif (-not $bg.Output.Contains($Clean)) { "Output missing '$Clean'" }
    else { Test-WslcProbes $bg.Output $coldStoreProbes }
Add-WslcResult "wslc_network_egress_cold_store.json (concurrent)" (-not $reason) $reason $bg.Output
Clear-ColdCacheStore

$reason = if ((& $ResolvConfs) -ne $resolvConfsBefore) { "Temporary resolv.conf files left in $env:TEMP" } else { "" }
Add-WslcResult "built-in proxy temporary files removed" (-not $reason) $reason

# A killed run leaves its proxy in the store; the next run removes it. WSL
# holds the store for a while after the client dies, so retry until it frees.
$killed = Start-WslcBackgroundRun "wslc_network_egress_long_run.json"
$deadline = (Get-Date).AddSeconds(120)
while (-not $killed.Process.HasExited -and (Get-Date) -lt $deadline -and
       -not (Select-String -Path $killed.Log -Pattern "Container started" -Quiet)) {
    Start-Sleep 1
}
if (-not $killed.Process.HasExited) { $killed.Process.Kill() }
$null = Complete-WslcBackgroundRun $killed
$prevPref = $ErrorActionPreference
$ErrorActionPreference = "Continue"
for ($i = 0; $i -lt 18; $i++) {
    $output = & $WxcExec --debug (Join-Path $TestConfigs "wslc_network_egress_allow_everything.json") 2>&1 | Out-String
    $exitCode = $LASTEXITCODE
    if ($output -notmatch "already held by another live session|0x80070020") { break }
    Start-Sleep 10
}
$ErrorActionPreference = $prevPref
$reason = if ($exitCode -ne 0) { "Expected exit 0, got $exitCode" }
    elseif ($output -notmatch "Removed the built-in proxy left by an earlier run") { "Output missing 'Removed the built-in proxy left by an earlier run'" }
    elseif (-not $output.Contains($Clean)) { "Output missing '$Clean'" }
    else { Test-WslcProbes $output ([ordered]@{ ALLOWED = "200" }) }
Add-WslcResult "wslc_network_egress_long_run.json (killed, proxy removed)" (-not $reason) $reason $output

$leftRecords = @(& $Records | Where-Object { $_ -notin $recordsBefore })
$reason = if ($leftRecords) { "Ownership records left: $($leftRecords -join ', ')" } else { "" }
Add-WslcResult "built-in proxy ownership records removed" (-not $reason) $reason

Write-Host "`n--- Timeout Tests ---" -ForegroundColor Cyan
$null = $results.Add((Run-WslcTest "wslc_timeout.json" -ExpectedExit -1 -ForceDebug `
    -OutputContains "Starting long task", $Clean -OutputNotContains "Cleanup failed"))

Write-Host "`n--- Target OS Tests ---" -ForegroundColor Cyan
$null = $results.Add((Run-WslcTest "wslc_target_os_windows_rejected.json" `
    -ExpectedExit 1 `
    -OutputContains "wslc.targetOs" `
    -OutputNotContains "unsupported target OS payload ran"))

Write-Host "`n--- Lifecycle Tests ---" -ForegroundColor Cyan
# `destroyOnExit: true` is a smoke test only: WSLC's session teardown reaps
# session-scoped containers regardless of AutoRemove, so `true` has no
# externally observable effect -- it is accepted because that teardown is
# exactly what it asks for.
$null = $results.Add((Run-WslcTest "wslc_destroy_on_exit_true.json" `
    -OutputContains "PASS: container ran (destroyOnExit=true)"))
# `false` asks for a container that outlives the run, which one-shot cannot
# deliver. It is refused before any container is created, so the payload must
# never run.
$null = $results.Add((Run-WslcTest "wslc_destroy_on_exit_false_rejected.json" `
    -ExpectedExit 1 `
    -OutputContains "destroyOnExit=false"))

Write-Host "`n--- Stdin Tests ---" -ForegroundColor Cyan
# wxc-exec forwards its own stdin to the container unless it is a terminal.
# Each case runs wslc_stdin.json with its command line replaced.

# Launch wxc-exec on wslc_stdin.json running $Command, without waiting. With
# -WriteStdin the handle's Stdin is a writable stream the caller writes and
# closes; with -StdinFile, cmd.exe redirects that file (or NUL) onto stdin.
function Start-WslcStdinRun {
    param(
        [string]$Command,
        [int]$TimeoutMs = 60000,
        [switch]$WriteStdin,
        [string]$StdinFile
    )

    $config = Get-Content (Join-Path $TestConfigs "wslc_stdin.json") -Raw | ConvertFrom-Json
    $config.process.commandLine = $Command
    $config.process.timeout = $TimeoutMs
    $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($config | ConvertTo-Json -Depth 10)))
    $argList = @()
    if ($Debug) { $argList += "--debug" }
    $argList += @("--config-base64", $encoded)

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
    $proc = [System.Diagnostics.Process]::Start($psi)
    @{
        Process    = $proc
        Stdin      = if ($WriteStdin) { $proc.StandardInput.BaseStream } else { $null }
        StdoutTask = $proc.StandardOutput.ReadToEndAsync()
        StderrTask = $proc.StandardError.ReadToEndAsync()
        Watch      = [System.Diagnostics.Stopwatch]::StartNew()
    }
}

# Close a Start-WslcStdinRun handle's stdin, tolerating a pipe wxc-exec already
# closed by exiting.
function Close-WslcStdin {
    param([hashtable]$Handle)
    try { $Handle.Stdin.Close() } catch { }
}

# Wait for a Start-WslcStdinRun handle, killing its whole process tree after
# $Seconds. Returns @{ Exited; ExitCode; Stdout; Stderr; Seconds }, or throws
# if the kill or the output streams do not finish within a bounded time.
function Wait-WslcStdinRun {
    param([hashtable]$Handle, [int]$Seconds = 120)
    $exited = $Handle.Process.WaitForExit($Seconds * 1000)
    if (-not $exited) {
        try { $Handle.Process.Kill($true) } catch { throw "could not kill the timed-out run: $_" }
        if (-not $Handle.Process.WaitForExit(30000)) {
            throw "the run was still alive 30 s after it was killed"
        }
    }
    $Handle.Watch.Stop()
    if (-not [System.Threading.Tasks.Task]::WaitAll(@($Handle.StdoutTask, $Handle.StderrTask), 30000)) {
        throw "the run's output streams were still open 30 s after it exited"
    }
    @{
        Exited   = $exited
        ExitCode = $Handle.Process.ExitCode
        Stdout   = $Handle.StdoutTask.Result
        Stderr   = $Handle.StderrTask.Result
        Seconds  = $Handle.Watch.Elapsed.TotalSeconds
    }
}

# Run one stdin case. $Body returns a failure reason, or nothing on success.
function Invoke-WslcStdinTest {
    param([string]$Name, [scriptblock]$Body)
    Write-Host "  $Name ... " -NoNewline
    $reason = $null
    try { $reason = & $Body } catch { $reason = "threw: $_" }
    $pass = -not $reason
    if ($pass) {
        Write-Host "PASS" -ForegroundColor Green
    } else {
        Write-Host "FAIL" -ForegroundColor Red
        Write-Host "    Reason: $reason" -ForegroundColor Red
    }
    Start-Sleep 2
    return @{ Name = "stdin: $Name"; Pass = $pass; Skipped = $false; Reason = "$reason" }
}

$stdinRoot = Join-Path $env:TEMP "mxc_wslc_stdin_$PID"
$null = New-Item -ItemType Directory -Force -Path $stdinRoot
try {
    $null = $results.Add((Invoke-WslcStdinTest "piped host stdin reaches the command" {
        $h = Start-WslcStdinRun -Command 'cat' -WriteStdin
        $payload = [Text.Encoding]::UTF8.GetBytes("PIPED-STDIN-LINE`n")
        $h.Stdin.Write($payload, 0, $payload.Length)
        Close-WslcStdin $h
        $r = Wait-WslcStdinRun $h
        if ($r.ExitCode -ne 0) { return "exit $($r.ExitCode) (stderr: $($r.Stderr.Trim()))" }
        if ($r.Stdout -notmatch 'PIPED-STDIN-LINE') { return "cat did not echo the input (got '$($r.Stdout.Trim())')" }
    }))

    $null = $results.Add((Invoke-WslcStdinTest "a redirected file reaches the command" {
        $file = Join-Path $stdinRoot 'input.txt'
        [IO.File]::WriteAllText($file, "FILE-STDIN-LINE-1`nFILE-STDIN-LINE-2`n")
        $r = Wait-WslcStdinRun (Start-WslcStdinRun -Command 'wc -l' -StdinFile $file)
        if ($r.ExitCode -ne 0) { return "exit $($r.ExitCode) (stderr: $($r.Stderr.Trim()))" }
        if ($r.Stdout -notmatch '(?m)^\s*2\s*$') { return "wc did not count two lines (got '$($r.Stdout.Trim())')" }
    }))

    $null = $results.Add((Invoke-WslcStdinTest "every byte value arrives unchanged" {
        $bytes = [byte[]]::new(1024 * 1024)
        for ($i = 0; $i -lt $bytes.Length; $i++) { $bytes[$i] = [byte]($i % 256) }
        $expected = ([Security.Cryptography.SHA256]::HashData($bytes) |
            ForEach-Object { $_.ToString('x2') }) -join ''
        $h = Start-WslcStdinRun -Command 'sha256sum' -WriteStdin
        $h.Stdin.Write($bytes, 0, $bytes.Length)
        Close-WslcStdin $h
        $r = Wait-WslcStdinRun $h
        if ($r.ExitCode -ne 0) { return "exit $($r.ExitCode) (stderr: $($r.Stderr.Trim()))" }
        if ($r.Stdout -notmatch $expected) { return "hash mismatch: expected $expected, got '$($r.Stdout.Trim())'" }
    }))

    $null = $results.Add((Invoke-WslcStdinTest "the command sees end-of-file only once host stdin closes" {
        $h = Start-WslcStdinRun -Command "sh -c 'cat; echo CAT-SAW-EOF'" -WriteStdin
        $payload = [Text.Encoding]::UTF8.GetBytes("BEFORE-EOF`n")
        $h.Stdin.Write($payload, 0, $payload.Length)
        $h.Stdin.Flush()
        $exitedEarly = $h.Process.WaitForExit(15000)
        Close-WslcStdin $h
        $r = Wait-WslcStdinRun $h
        if ($exitedEarly) { return "wxc-exec exited while host stdin was still open (stdout: '$($r.Stdout.Trim())')" }
        if ($r.ExitCode -ne 0) { return "exit $($r.ExitCode) (stderr: $($r.Stderr.Trim()))" }
        if ($r.Stdout -notmatch '(?s)BEFORE-EOF.*CAT-SAW-EOF') { return "missing input or end-of-file marker (got '$($r.Stdout.Trim())')" }
    }))

    $null = $results.Add((Invoke-WslcStdinTest "an empty stdin ends the command cleanly" {
        $r = Wait-WslcStdinRun (Start-WslcStdinRun -Command 'wc -c' -StdinFile 'NUL')
        if ($r.ExitCode -ne 0) { return "exit $($r.ExitCode) (stderr: $($r.Stderr.Trim()))" }
        if ($r.Stdout -notmatch '(?m)^\s*0\s*$') { return "wc read bytes from an empty stdin (got '$($r.Stdout.Trim())')" }
    }))

    $null = $results.Add((Invoke-WslcStdinTest "a host stdin that never closes does not hold up a command that ignores it" {
        $h = Start-WslcStdinRun -Command 'echo IGNORES-STDIN' -WriteStdin
        $r = Wait-WslcStdinRun $h -Seconds 60
        Close-WslcStdin $h
        if (-not $r.Exited) { return "wxc-exec did not exit within 60s while its stdin was open" }
        if ($r.ExitCode -ne 0) { return "exit $($r.ExitCode) (stderr: $($r.Stderr.Trim()))" }
        if ($r.Stdout -notmatch 'IGNORES-STDIN') { return "the command did not run (got '$($r.Stdout.Trim())')" }
    }))

    $null = $results.Add((Invoke-WslcStdinTest "a reader waiting on a stdin that never closes still times out" {
        $h = Start-WslcStdinRun -Command 'cat' -TimeoutMs 3000 -WriteStdin
        $r = Wait-WslcStdinRun $h -Seconds 120
        Close-WslcStdin $h
        Write-Host ("(took {0:N1}s) " -f $r.Seconds) -NoNewline -ForegroundColor Gray
        if (-not $r.Exited) { return "wxc-exec did not exit within 120s of a 3s timeout" }
        if ($r.ExitCode -ne -1) { return "expected exit -1, got $($r.ExitCode) (stderr: $($r.Stderr.Trim()))" }
        if (($r.Stdout + $r.Stderr) -notmatch 'timed out') { return "the timeout was not reported (stderr: $($r.Stderr.Trim()))" }
    }))

    # Host stdin stays open, so the marker could only come from stdin being
    # closed while the command was still running.
    $null = $results.Add((Invoke-WslcStdinTest "a timed-out reader that ignores SIGTERM never sees end-of-file" {
        $h = Start-WslcStdinRun -Command 'sh -c ''trap "" TERM; cat; echo SAW-EOF-BEFORE-STOP''' -TimeoutMs 3000 -WriteStdin
        $r = Wait-WslcStdinRun $h -Seconds 180
        Close-WslcStdin $h
        Write-Host ("(took {0:N1}s) " -f $r.Seconds) -NoNewline -ForegroundColor Gray
        if (-not $r.Exited) { return "wxc-exec did not exit within 180s of a 3s timeout" }
        if ($r.ExitCode -ne -1) { return "expected exit -1, got $($r.ExitCode) (stderr: $($r.Stderr.Trim()))" }
        if ($r.Stdout -match 'SAW-EOF-BEFORE-STOP') { return "the command saw end-of-file before it was stopped" }
    }))

    # The WSLc SDK reports the exit of a command that left a lot of input unread
    # late, and may drop output the command wrote after its input backed up.
    # A command that ends well after its input backs up is reported the minimum
    # 30 s late, the smallest delay the warning has to catch.
    $null = $results.Add((Invoke-WslcStdinTest "a stdin flood into a command that ignores it finishes without losing output silently" {
        $h = Start-WslcStdinRun -Command "sh -c 'sleep 40; echo FLOODED-DONE'" -TimeoutMs 120000 -WriteStdin
        $flood = [byte[]]::new(32 * 1024 * 1024)
        $null = $h.Stdin.WriteAsync($flood, 0, $flood.Length)
        $r = Wait-WslcStdinRun $h -Seconds 300
        Close-WslcStdin $h
        $warned = $r.Stderr -match 'reported the command''s exit late'
        Write-Host ("(took {0:N1}s, late-exit warning: {1}) " -f $r.Seconds, $warned) -NoNewline -ForegroundColor Gray
        if (-not $r.Exited) { return "wxc-exec did not exit within 300s" }
        if ($r.ExitCode -ne 0) { return "exit $($r.ExitCode) (stderr: $($r.Stderr.Trim()))" }
        if ($r.Stdout -notmatch 'FLOODED-DONE' -and -not $warned) { return "output was lost without a warning (stderr: $($r.Stderr.Trim()))" }
    }))

    # A terminal needs a console of its own: the runner's stdin may be a pipe.
    # cmd.exe in a new hidden console hands wxc-exec that console's input.
    $null = $results.Add((Invoke-WslcStdinTest "a terminal stdin is not forwarded and says so" {
        $config = Get-Content (Join-Path $TestConfigs "wslc_stdin.json") -Raw | ConvertFrom-Json
        $config.process.commandLine = "sh -c 'cat; echo TTY-SAW-EOF'"
        $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($config | ConvertTo-Json -Depth 10)))
        $out = Join-Path $stdinRoot 'tty.out'
        $err = Join-Path $stdinRoot 'tty.err'
        $cmdLine = "/d /s /c `"`"$WxcExec`" --config-base64 $encoded > `"$out`" 2> `"$err`"`""
        $proc = Start-Process -FilePath $env:ComSpec -ArgumentList $cmdLine -WindowStyle Hidden -PassThru
        if (-not $proc.WaitForExit(120000)) {
            try { $proc.Kill($true) } catch { }
            return "wxc-exec did not exit within 120s with a terminal stdin"
        }
        $stdout = Get-Content $out -Raw -ErrorAction SilentlyContinue
        $stderr = Get-Content $err -Raw -ErrorAction SilentlyContinue
        if ($proc.ExitCode -ne 0) { return "exit $($proc.ExitCode) (stderr: $stderr)" }
        if ($stderr -notmatch 'stdin is a terminal') { return "no terminal warning (stderr: $stderr)" }
        if ($stdout -notmatch 'TTY-SAW-EOF') { return "the command did not see end-of-file (stdout: $stdout)" }
    }))
} finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $stdinRoot
}

Write-Host "`n--- State-Aware Lifecycle Tests ---" -ForegroundColor Cyan
$saScript = Join-Path $PSScriptRoot "run_wslc_state_aware_tests.ps1"
$saArgs = @{ WxcExecPath = $WxcExec; SkipSetup = $true }
if ($Debug) { $saArgs.Debug = $true }
& $saScript @saArgs
$saPass = ($LASTEXITCODE -eq 0)
$null = $results.Add(@{
    Name    = "run_wslc_state_aware_tests.ps1 (lifecycle suite)"
    Pass    = $saPass
    Skipped = $false
    Reason  = $(if ($saPass) { "" } else { "state-aware lifecycle suite failed" })
})

# Summary
$passed = @($results | Where-Object { $_.Pass -and -not $_.Skipped }).Count
$failed = @($results | Where-Object { -not $_.Pass -and -not $_.Skipped }).Count
$skipped = @($results | Where-Object { $_.Skipped }).Count
$total = $results.Count
$executed = $passed + $failed

Write-Host "`n==============" -ForegroundColor Cyan
if ($failed -eq 0) {
    Write-Host "$passed/$total passed$(if ($skipped -gt 0) { ", $skipped skipped" })" -ForegroundColor Green
} else {
    Write-Host "$passed/$executed passed, $failed FAILED$(if ($skipped -gt 0) { " ($skipped skipped)" }):" -ForegroundColor Red
    $results | Where-Object { -not $_.Pass -and -not $_.Skipped } | ForEach-Object {
        Write-Host "  FAIL: $($_.Name) - $($_.Reason)" -ForegroundColor Red
    }
}

exit $(if ($failed -gt 0) { 1 } else { 0 })
