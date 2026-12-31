<#
.SYNOPSIS
Builds the Windows SDK test bundle for one Windows architecture.

.DESCRIPTION
Builds the IsolationSession and ProcessContainer streaming test payloads for
Rust, .NET, and Node, and the WSLC create-and-run and lifecycle payloads for
.NET and Node, stages the native dependencies and PowerShell suites, and checks
that every payload discovers its tests.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('x64', 'arm64')]
    [string]$Architecture,

    [Parameter(Mandatory)]
    [string]$OutputDirectory,

    [Parameter(Mandatory)]
    [string]$Pipeline,

    [Parameter(Mandatory)]
    [string]$BranchName,

    [Parameter(Mandatory)]
    [string]$SourceRef,

    [Parameter(Mandatory)]
    [string]$BuildId,

    [string]$Package,

    # Built with the isolation_session feature when not supplied.
    [string]$WxcExecPath,

    [string]$NuGetSource
)

$ErrorActionPreference = 'Stop'

$triple = @{ x64 = 'x86_64-pc-windows-msvc'; arm64 = 'aarch64-pc-windows-msvc' }[$Architecture]
$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$srcRoot = Join-Path $repoRoot 'src'
$nodeSdkRoot = Join-Path $repoRoot 'sdk\node'
$integrationRoot = Join-Path $nodeSdkRoot 'tests\integration'

function Invoke-Checked {
    param(
        [Parameter(Mandatory)][string]$Description,
        [Parameter(Mandatory)][scriptblock]$Command
    )

    $global:LASTEXITCODE = 0
    & $Command
    if ($LASTEXITCODE -ne 0) {
        throw "$Description failed with exit code $LASTEXITCODE."
    }
}

# Paths come from cargo's report, so any target directory works.
function Invoke-CargoBuild {
    param([Parameter(Mandatory)][string[]]$Arguments)

    Push-Location $srcRoot
    try {
        $messages = Invoke-Checked "cargo $($Arguments -join ' ')" {
            cargo @Arguments --locked --release --target $triple --message-format=json
        }
    }
    finally {
        Pop-Location
    }
    $messages | ForEach-Object {
        try { $_ | ConvertFrom-Json -ErrorAction Stop } catch { }
    } | Where-Object { $_.reason -eq 'compiler-artifact' }
}

function Invoke-CargoDebugBuild {
    param([Parameter(Mandatory)][string[]]$Arguments)

    Push-Location $srcRoot
    try {
        $messages = Invoke-Checked "cargo $($Arguments -join ' ')" {
            cargo @Arguments --locked --target $triple --message-format=json
        }
    }
    finally {
        Pop-Location
    }
    $messages | ForEach-Object {
        try { $_ | ConvertFrom-Json -ErrorAction Stop } catch { }
    } | Where-Object { $_.reason -eq 'compiler-artifact' }
}

function Get-CargoExecutable {
    param([object[]]$Artifacts, [string]$TargetName)

    $path = $Artifacts |
        Where-Object { $_.target.name -eq $TargetName -and $_.executable } |
        Select-Object -Last 1 -ExpandProperty executable
    if (-not $path) {
        throw "cargo reported no executable for $TargetName."
    }
    $path
}

function New-Directory {
    param([Parameter(Mandatory)][string]$Path)

    (New-Item -ItemType Directory -Force -Path $Path).FullName
}

if (Test-Path -LiteralPath $OutputDirectory) {
    Remove-Item -LiteralPath $OutputDirectory -Recurse -Force
}
$OutputDirectory = New-Directory $OutputDirectory

$sdkPackage = @('-p', 'mxc-sdk', '--features', 'isosession-test-support,isosession-new')
if (-not $WxcExecPath) {
    $WxcExecPath = Get-CargoExecutable (Invoke-CargoBuild @('build', '-p', 'wxc', '--features', 'isolation_session')) 'wxc-exec'
}
# Copy the executor now: a later build can write to the path it came from.
$bundleBin = New-Directory (Join-Path $OutputDirectory "bin\$Architecture")
$bundleWxcExec = Join-Path $bundleBin 'wxc-exec.exe'
Copy-Item -LiteralPath $WxcExecPath -Destination $bundleWxcExec
$testArtifacts = Invoke-CargoBuild (@('test') + $sdkPackage + @(
    '--test', 'isolation_session', '--test', 'sdk_helpers',
    '--test', 'streaming_processcontainer',
    '--test', 'wxc_e2e_tests_e2e_isolation_session_console', '--no-run'))
$probeArtifacts = Invoke-CargoBuild (@('build') + $sdkPackage + @('--example', 'sta_probe'))
$servicesProbe = Get-CargoExecutable (Invoke-CargoBuild @('build', '-p', 'wxc_ui_probe')) 'wxc-ui-probe'
$nativeFeatures = 'isolation_session,wslc'
if ($Architecture -eq 'x64') { $nativeFeatures += ',mxc-sdk/microvm' }
$nativeLibrary = Invoke-CargoBuild @('build', '-p', 'mxc_ffi', '--features', $nativeFeatures) |
    Where-Object { $_.target.name -eq 'mxc_ffi' } |
    ForEach-Object { $_.filenames } |
    Where-Object { [IO.Path]::GetExtension($_) -eq '.dll' } |
    Select-Object -Last 1
if (-not $nativeLibrary) {
    throw 'cargo reported no mxc_ffi.dll.'
}
# One invocation builds the test library and the example: another debug build
# of mxc_ffi with other features rewrites the library in place.
$testFfiArtifacts = Invoke-CargoDebugBuild @(
    'build', '-p', 'mxc_ffi', '--lib', '--example', 'attached_console_ffi',
    '--features', "$nativeFeatures,test-support,isosession-test-support,isosession-new")
$testNativeLibrary = $testFfiArtifacts |
    Where-Object { $_.target.name -eq 'mxc_ffi' } |
    ForEach-Object { $_.filenames } |
    Where-Object { [IO.Path]::GetExtension($_) -eq '.dll' } |
    Select-Object -Last 1
if (-not $testNativeLibrary) {
    throw 'cargo reported no test-support mxc_ffi.dll.'
}
$testAttachedConsole = Get-CargoExecutable $testFfiArtifacts 'attached_console_ffi'
$wslcDaemon = Get-CargoExecutable (Invoke-CargoBuild @('build', '-p', 'mxc-sdk', '--features', 'wslc', '--bin', 'wxc-wslc-daemon')) 'wxc-wslc-daemon'
$testWslcDaemon = Get-CargoExecutable (Invoke-CargoDebugBuild @(
    'build', '-p', 'mxc-sdk', '--features', 'wslc,test-support', '--bin', 'wxc-wslc-daemon')) 'wxc-wslc-daemon'
$testWxcExec = Get-CargoExecutable (Invoke-CargoDebugBuild @(
    'build', '-p', 'wxc', '--features', 'isosession-test-support,isosession-new')) 'wxc-exec'
$wslcTestArtifacts = Invoke-CargoBuild @('test', '-p', 'mxc-sdk', '--features', 'wslc', '--test', 'streaming_wslc', '--no-run')

# The wslc build feature stages the WSLC SDK library and gateway image beside mxc_ffi.
$wslcSdk = Join-Path (Split-Path -Parent $nativeLibrary) 'wslcsdk.dll'
$wslcGateway = Join-Path (Split-Path -Parent $nativeLibrary) 'mxc-wslc-gateway.tar'

$sdkBin = New-Directory (Join-Path $nodeSdkRoot "bin\$Architecture")
$retiredPlm = Join-Path $sdkBin 'plm.exe'
if (Test-Path -LiteralPath $retiredPlm) { Remove-Item -LiteralPath $retiredPlm }
Copy-Item -LiteralPath $bundleWxcExec, $servicesProbe, $nativeLibrary, $wslcDaemon, $wslcSdk, $wslcGateway -Destination $sdkBin -Force
foreach ($project in $nodeSdkRoot, $integrationRoot) {
    Push-Location $project
    try {
        # Registry timeouts are transient.
        for ($attempt = 1; ; $attempt++) {
            try {
                Invoke-Checked "npm ci in $project" { npm ci }
                break
            }
            catch {
                if ($attempt -ge 3) { throw }
                Write-Warning "$($_.Exception.Message) Retrying in $(15 * $attempt) seconds."
                Start-Sleep -Seconds (15 * $attempt)
            }
        }
        Invoke-Checked "npm run build in $project" { npm run build }
    }
    finally {
        Pop-Location
    }
}

$dotnetOut = Join-Path $OutputDirectory 'dotnet'
$publish = @(
    '-c', 'Release', '-f', 'net10.0', '-r', "win-$Architecture", '-p:MxcWithIsolationSession=true', '-p:MxcWithWslc=true',
    '--self-contained', 'true', '--nologo'
)
if ($Architecture -eq 'x64') { $publish += '-p:MxcWithMicrovm=true' }
if ($NuGetSource) {
    $publish += @('--source', $NuGetSource)
}
Invoke-Checked 'dotnet publish' {
    dotnet publish (Join-Path $repoRoot 'sdk\dotnet\Microsoft.Mxc.Sdk.Tests\Microsoft.Mxc.Sdk.Tests.csproj') @publish -o $dotnetOut
}
# The samples share one directory, so the bundle carries one copy of the runtime.
$dotnetSamplesOut = Join-Path $OutputDirectory 'dotnet-samples'
foreach ($project in 'run-with-containment-of-network\dotnet\Mxc.Sample.RunWithContainmentOfNetwork.csproj',
    'run-with-io-stdio-streaming\dotnet\Mxc.Sample.RunWithIoStdioStreaming.csproj') {
    Invoke-Checked "dotnet publish $project" {
        dotnet publish (Join-Path $repoRoot "samples\$project") @publish -o $dotnetSamplesOut
    }
}
foreach ($source in $testNativeLibrary, $testWslcDaemon) {
    $destination = Join-Path $dotnetOut (Split-Path -Leaf $source)
    Copy-Item -LiteralPath $source -Destination $destination -Force
    if ((Get-FileHash -LiteralPath $source).Hash -ne (Get-FileHash -LiteralPath $destination).Hash) {
        throw "The published .NET test bundle did not stage $(Split-Path -Leaf $source)."
    }
}

Copy-Item -LiteralPath $servicesProbe -Destination $bundleBin

$inproc = New-Directory (Join-Path $OutputDirectory 'inproc')
$finalPathProbe = Join-Path $inproc 'mxc-final-path-probe.exe'
$finalPathSource = Join-Path $repoRoot 'tests\regression_tests\test_cases\data\Issue694-FinalPathProbe.cs'
$fixtureCompiler = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path -LiteralPath $fixtureCompiler -PathType Leaf)) {
    throw "The inbox .NET Framework compiler is required: $fixtureCompiler"
}
Invoke-Checked 'Building the native final-path fixture' {
    & $fixtureCompiler /nologo /target:exe /platform:anycpu "/out:$finalPathProbe" $finalPathSource
}
Copy-Item -LiteralPath (Get-CargoExecutable $testArtifacts 'isolation_session') -Destination (Join-Path $inproc 'mxc-sdk-isolation-session-tests.exe')
Copy-Item -LiteralPath (Get-CargoExecutable $testArtifacts 'sdk_helpers') -Destination (Join-Path $inproc 'mxc-sdk-helpers-tests.exe')
Copy-Item -LiteralPath (Get-CargoExecutable $testArtifacts 'streaming_processcontainer') -Destination (Join-Path $inproc 'mxc-sdk-process-container-streaming-tests.exe')
Copy-Item -LiteralPath (Get-CargoExecutable $wslcTestArtifacts 'streaming_wslc') -Destination (Join-Path $inproc 'mxc-sdk-wslc-streaming-tests.exe')
Copy-Item -LiteralPath (Get-CargoExecutable $probeArtifacts 'sta_probe') -Destination (Join-Path $inproc 'sta_probe.exe')

# The console tests start `wxc-exec` and the `attached_console_ffi` example
# from beside them: test-support builds, which check the implementation each
# run activates.
Copy-Item -LiteralPath (Get-CargoExecutable $testArtifacts 'wxc_e2e_tests_e2e_isolation_session_console') -Destination (Join-Path $inproc 'mxc-sdk-isolation-session-console-tests.exe')
Copy-Item -LiteralPath $testWxcExec, $testAttachedConsole -Destination $inproc

# The Rust SDK starts the WSLC daemon from beside the running test binary, and
# both load wslcsdk.dll from there.
Copy-Item -LiteralPath $wslcDaemon, $wslcSdk -Destination $inproc

$nodeExe = (Get-Command node -CommandType Application | Select-Object -First 1).Source
Copy-Item -LiteralPath $nodeExe, (Join-Path (Split-Path -Parent $nodeExe) 'LICENSE') -Destination (New-Directory (Join-Path $OutputDirectory 'node'))

Copy-Item -Path (Join-Path $repoRoot 'tests\configs\isolation_session_*.json') -Destination (New-Directory (Join-Path $OutputDirectory 'test_configs'))
$scriptsOut = New-Directory (Join-Path $OutputDirectory 'test_scripts')
foreach ($name in 'run_isolation_session_tests.ps1', 'run_isolation_session_state_aware_tests.ps1', 'run_isolation_session_network_test.ps1') {
    Copy-Item -LiteralPath (Join-Path $repoRoot "tests\scripts\$name") -Destination $scriptsOut
}
$helperPaths = @(& (Join-Path $PSScriptRoot 'stage-isolation-session-test-helpers.ps1') `
    -SourceDirectory (Join-Path $repoRoot 'tests\scripts') -ScriptsDirectory $scriptsOut)

$integrationOut = New-Directory (Join-Path $OutputDirectory 'sdk-integration')
Copy-Item -Path (Join-Path $integrationRoot 'dist\isolation-session-*.test.js'), (Join-Path $integrationRoot 'dist\windows-process-container.test.js'), (Join-Path $integrationRoot 'dist\dev.test.js'), (Join-Path $integrationRoot 'dist\wslc-state-aware.test.js'), (Join-Path $integrationRoot 'dist\wslc-e2e.test.js'), (Join-Path $integrationRoot 'dist\nvx-json.test.js'), (Join-Path $integrationRoot 'dist\packaged-runtime-test.js'), (Join-Path $integrationRoot 'dist\test-helpers.js') -Destination (New-Directory (Join-Path $integrationOut 'dist'))
Copy-Item -LiteralPath (Join-Path $integrationRoot 'package.json'), (Join-Path $integrationRoot 'run-tests.js') -Destination $integrationOut
# Stages the SDK built above in place of the installed copy.
$modulesOut = New-Directory (Join-Path $integrationOut 'node_modules')
Get-ChildItem -LiteralPath (Join-Path $integrationRoot 'node_modules') -Force |
    Where-Object Name -ne '@microsoft' |
    Copy-Item -Destination $modulesOut -Recurse -Force
$sdkOut = New-Directory (Join-Path $modulesOut '@microsoft\mxc-sdk')
foreach ($name in 'bin', 'dist', 'node_modules', 'package.json', 'LICENSE.md') {
    $source = Join-Path $nodeSdkRoot $name
    if (Test-Path -LiteralPath $source) {
        Copy-Item -LiteralPath $source -Destination $sdkOut -Recurse -Force
    }
}
# Compiled below the integration suite, the samples resolve the SDK staged above.
foreach ($sample in 'run-with-containment-of-network', 'run-with-io-stdio-streaming') {
    Invoke-Checked "Compiling the Node sample $sample" {
        node (Join-Path $nodeSdkRoot 'node_modules\typescript\bin\tsc') -p (Join-Path $repoRoot "samples\$sample\node") `
            --outDir (Join-Path $integrationOut "samples\$sample")
    }
}
$nodeSdkBin = Join-Path $sdkOut "bin\$Architecture"
foreach ($source in $testNativeLibrary, $testWslcDaemon) {
    $destination = Join-Path $nodeSdkBin (Split-Path -Leaf $source)
    Copy-Item -LiteralPath $source -Destination $destination -Force
    if ((Get-FileHash -LiteralPath $source).Hash -ne (Get-FileHash -LiteralPath $destination).Hash) {
        throw "The Node integration bundle did not stage $(Split-Path -Leaf $source)."
    }
}

if ($Architecture -eq 'x64') {
    $nvxRuntime = Join-Path (Split-Path -Parent $nativeLibrary) 'aci-edge-sandboxes'
    if (-not (Test-Path -LiteralPath (Join-Path $nvxRuntime 'bundle-manifest.json') -PathType Leaf)) {
        throw "The MicroVM build did not stage its runtime at $nvxRuntime."
    }
    Copy-Item -LiteralPath $nvxRuntime -Destination $dotnetOut -Recurse -Force
    $nestedRuntime = Join-Path $sdkOut 'node_modules\@microsoft\mxc-sdk-nvx-runtime-win32-x64'
    if (Test-Path -LiteralPath $nestedRuntime) { Remove-Item -LiteralPath $nestedRuntime -Recurse -Force }
    $runtimePackage = New-Directory (Join-Path $modulesOut '@microsoft\mxc-sdk-nvx-runtime-win32-x64')
    $runtimeSource = Join-Path $repoRoot 'sdk\node-nvx-runtime'
    Copy-Item -LiteralPath (Join-Path $runtimeSource 'package.json'), (Join-Path $runtimeSource 'README.md') -Destination $runtimePackage
    Copy-Item -LiteralPath $nvxRuntime -Destination $runtimePackage -Recurse -Force
}

$manifest = [ordered]@{
    format_version = 1
    produced_at    = [DateTime]::UtcNow.ToString('o')
    branch_name    = $BranchName
    source_ref     = $SourceRef
    commit_sha     = (git -C $repoRoot rev-parse HEAD).Trim()
    build_id       = $BuildId
    pipeline       = $Pipeline
    triplet        = $triple
    features       = @('isolation_session', 'isosession-test-support', 'isosession-new', 'test-support', 'wslc', 'dotnetsdk', 'node-sdk-integration')
}
if ($Architecture -eq 'x64') { $manifest['features'] += 'microvm' }
if ($Package) {
    $manifest['package'] = $Package
}
$manifest | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path $OutputDirectory 'manifest.json') -Encoding utf8

$required = @(
    'manifest.json',
    "bin\$Architecture\wxc-exec.exe",
    "bin\$Architecture\wxc-ui-probe.exe",
    'inproc\mxc-sdk-isolation-session-tests.exe',
    'inproc\mxc-sdk-isolation-session-console-tests.exe',
    'inproc\wxc-exec.exe',
    'inproc\attached_console_ffi.exe',
    'inproc\mxc-sdk-helpers-tests.exe',
    'inproc\mxc-sdk-process-container-streaming-tests.exe',
    'inproc\mxc-sdk-wslc-streaming-tests.exe',
    'inproc\wxc-wslc-daemon.exe',
    'inproc\wslcsdk.dll',
    'inproc\mxc-final-path-probe.exe',
    'inproc\sta_probe.exe',
    'dotnet\Microsoft.Mxc.Sdk.Tests.exe',
    'dotnet\mxc_ffi.dll',
    'dotnet\wxc-wslc-daemon.exe',
    'dotnet\wslcsdk.dll',
    'dotnet\mxc-wslc-gateway.tar',
    'dotnet-samples\Mxc.Sample.RunWithContainmentOfNetwork.exe',
    'dotnet-samples\Mxc.Sample.RunWithIoStdioStreaming.exe',
    'dotnet-samples\mxc_ffi.dll',
    'node\node.exe',
    'node\LICENSE',
    'sdk-integration\package.json',
    'sdk-integration\run-tests.js',
    'sdk-integration\dist\isolation-session-state-aware.test.js',
    'sdk-integration\dist\windows-process-container.test.js',
    'sdk-integration\dist\dev.test.js',
    'sdk-integration\dist\wslc-state-aware.test.js',
    'sdk-integration\dist\wslc-e2e.test.js',
    'sdk-integration\dist\nvx-json.test.js',
    'sdk-integration\dist\packaged-runtime-test.js',
    'sdk-integration\samples\run-with-containment-of-network\main.js',
    'sdk-integration\samples\run-with-io-stdio-streaming\main.js',
    "sdk-integration\node_modules\@microsoft\mxc-sdk\bin\$Architecture\mxc_ffi.dll",
    "sdk-integration\node_modules\@microsoft\mxc-sdk\bin\$Architecture\wxc-ui-probe.exe",
    "sdk-integration\node_modules\@microsoft\mxc-sdk\bin\$Architecture\wxc-wslc-daemon.exe",
    "sdk-integration\node_modules\@microsoft\mxc-sdk\bin\$Architecture\wslcsdk.dll",
    "sdk-integration\node_modules\@microsoft\mxc-sdk\bin\$Architecture\mxc-wslc-gateway.tar",
    'test_scripts\run_isolation_session_tests.ps1',
    'test_scripts\run_isolation_session_state_aware_tests.ps1',
    'test_scripts\run_isolation_session_network_test.ps1'
)
if ($Architecture -eq 'x64') {
    $required += @(
        'dotnet\aci-edge-sandboxes\bundle-manifest.json',
        'dotnet\aci-edge-sandboxes\bin\aci_edge_agent.dll',
        'sdk-integration\node_modules\@microsoft\mxc-sdk-nvx-runtime-win32-x64\package.json',
        'sdk-integration\node_modules\@microsoft\mxc-sdk-nvx-runtime-win32-x64\aci-edge-sandboxes\bundle-manifest.json',
        'sdk-integration\node_modules\@microsoft\mxc-sdk-nvx-runtime-win32-x64\aci-edge-sandboxes\bin\aci_edge_agent.dll'
    )
}
$required += @($helperPaths | ForEach-Object { Join-Path 'test_scripts' $_ })
foreach ($relativePath in $required) {
    if (-not (Test-Path -LiteralPath (Join-Path $OutputDirectory $relativePath) -PathType Leaf)) {
        throw "The bundle is missing $relativePath."
    }
}
if (-not (Get-ChildItem -LiteralPath (Join-Path $OutputDirectory 'test_configs') -Filter '*.json')) {
    throw 'The bundle has no isolation-session test configs.'
}

function Assert-Discovery {
    param(
        [Parameter(Mandatory)][string]$Payload,
        [Parameter(Mandatory)][string]$Pattern,
        [Parameter(Mandatory)][scriptblock]$Command
    )

    $output = @(Invoke-Checked "Listing the $Payload" $Command)
    $output | ForEach-Object { Write-Host $_ }
    if (($output -join "`n") -notmatch $Pattern) {
        throw "The $Payload discovered no tests."
    }
}

Assert-Discovery 'in-process tests' '(?m)^[1-9][0-9]* tests, 0 benchmarks\r?$' {
    & (Join-Path $inproc 'mxc-sdk-isolation-session-tests.exe') --list
}
foreach ($test in 'dev_json_one_shot_pty_supports_interactive_input', 'dev_json_lifecycle_preserves_execution_and_caller_ownership') {
    Assert-Discovery "in-process $test" "(?m)^${test}: test\r?$" {
        & (Join-Path $inproc 'mxc-sdk-isolation-session-tests.exe') --list --exact $test
    }
}
foreach ($test in 'wxc_exec_create_and_run_behaves_as_a_terminal', 'wxc_exec_in_a_container_runs_an_interactive_shell', 'attached_console_ffi_runs_an_interactive_shell') {
    Assert-Discovery "console $test" "(?m)^${test}: test\r?$" {
        & (Join-Path $inproc 'mxc-sdk-isolation-session-console-tests.exe') --list --exact $test
    }
}
Assert-Discovery 'SDK helper tests' '(?m)^[1-9][0-9]* tests, 0 benchmarks\r?$' {
    & (Join-Path $inproc 'mxc-sdk-helpers-tests.exe') --list
}
& (Join-Path $PSScriptRoot 'test-policy-preparation-test-results.ps1')
$requiredProcessContainerTests = @(
    'streaming_processcontainer_bidirectional_stdio'
    'dev_json_processcontainer_capture_and_pipes'
    'dev_json_processcontainer_policy_feedback_restricts_current_request'
    'inherited_stdio_processcontainer_uses_caller_stdio'
    'merged_pipes_processcontainer_preserves_order_and_stdin_eof'
    'merged_pipes_processcontainer_keeps_other_output_handle_open'
)
foreach ($test in $requiredProcessContainerTests) {
    Assert-Discovery "ProcessContainer $test" "(?m)^${test}: test\r?$" {
        & (Join-Path $inproc 'mxc-sdk-process-container-streaming-tests.exe') --list --ignored --exact $test
    }
}
Assert-Discovery 'ProcessContainer merged-pipes rejection' '(?m)^merged_pipes_rejects_unsupported_backends_before_launch: test\r?$' {
    & (Join-Path $inproc 'mxc-sdk-process-container-streaming-tests.exe') --list --exact merged_pipes_rejects_unsupported_backends_before_launch
}
foreach ($test in 'streaming_wslc_spawn_forwards_stdin', 'streaming_wslc_run_reads_end_of_file', 'streaming_wslc_lifecycle_stdin') {
    Assert-Discovery "WSLC $test" "(?m)^${test}: test\r?$" {
        & (Join-Path $inproc 'mxc-sdk-wslc-streaming-tests.exe') --list --ignored --exact $test
    }
}
Assert-Discovery '.NET tests' 'Microsoft\.Mxc\.Sdk\.Tests' {
    & (Join-Path $dotnetOut 'Microsoft.Mxc.Sdk.Tests.exe') -list full
}
Assert-Discovery '.NET streaming tests' 'MxcProcessTests\.Streaming_WritesStdin_AndReadsEchoedStdout' {
    & (Join-Path $dotnetOut 'Microsoft.Mxc.Sdk.Tests.exe') -list full -class '*.MxcProcessTests'
}
Assert-Discovery '.NET native merged-pipes test' 'MxcProcessTests\.NativeMergedPipes_PreservesOrderAndStdinEof' {
    & (Join-Path $dotnetOut 'Microsoft.Mxc.Sdk.Tests.exe') -list full -class '*.MxcProcessTests'
}
Assert-Discovery '.NET public merged-pipes test' 'MxcProcessTests\.SpawnWithExtendedOptions_MergedPipesPreservesOrderAndStdinEof' {
    & (Join-Path $dotnetOut 'Microsoft.Mxc.Sdk.Tests.exe') -list full -class '*.MxcProcessTests'
}
Assert-Discovery '.NET exact-JSON creation tests' 'MxcProcessTests\.DevJson_CapturesOutputAndStreamsInput' {
    & (Join-Path $dotnetOut 'Microsoft.Mxc.Sdk.Tests.exe') -list full -class '*.MxcProcessTests'
}
Assert-Discovery '.NET prepared exact-JSON creation test' 'MxcProcessTests\.DevJson_CapturesOutputAndStreamsInput\(version: \\"1\.1\.0-alpha\\", preparePolicy: True\)' {
    & (Join-Path $dotnetOut 'Microsoft.Mxc.Sdk.Tests.exe') -list full -preEnumerateTheories -class '*.MxcProcessTests'
}
Assert-Discovery '.NET non-executing preparation test' 'DevEntryPointTests\.PolicyPreparationReturnsOwnedNativeRequestsWithoutLaunching' {
    & (Join-Path $dotnetOut 'Microsoft.Mxc.Sdk.Tests.exe') -list full -class '*.DevEntryPointTests'
}
foreach ($test in 'PolicyPreparationStoragePreservesLargeTextWithoutHtmlExpansion',
    'PolicyPreparationStoragePreservesDuplicateCommentMembers') {
    Assert-Discovery ".NET native preparation storage $test" "DevEntryPointTests\.$test\(nativePreparation: True\)" {
        & (Join-Path $dotnetOut 'Microsoft.Mxc.Sdk.Tests.exe') -list full -preEnumerateTheories -class '*.DevEntryPointTests'
    }
}
Assert-Discovery '.NET exact-JSON PTY tests' 'MxcContainerIsolationSessionE2ETests\.DevJson_PtySupportsInteractiveInputAndExitStatus' {
    & (Join-Path $dotnetOut 'Microsoft.Mxc.Sdk.Tests.exe') -list full -class '*.MxcContainerIsolationSessionE2ETests'
}
Assert-Discovery '.NET exact-JSON IsolationSession lifecycle tests' 'MxcLifecycleE2ETests\.DevJson_LifecyclePreservesResponsesExecutionAndCallerOwnership' {
    & (Join-Path $dotnetOut 'Microsoft.Mxc.Sdk.Tests.exe') -list full -class '*.MxcLifecycleE2ETests'
}
Assert-Discovery '.NET exact-JSON WSLC lifecycle tests' 'MxcLifecycleWslcE2ETests\.DevJson_WslcLifecyclePreservesResponsesExecutionAndCallerOwnership' {
    & (Join-Path $dotnetOut 'Microsoft.Mxc.Sdk.Tests.exe') -list full -class '*.MxcLifecycleWslcE2ETests'
}
Assert-Discovery '.NET NVX JSON lifecycle tests' 'MxcLifecycleNvxE2ETests\.DevJson_NvxLifecycleCaptureAndLiveStreams' {
    & (Join-Path $dotnetOut 'Microsoft.Mxc.Sdk.Tests.exe') -list full -class '*.MxcLifecycleNvxE2ETests'
}
Assert-Discovery '.NET WSLC lifecycle tests' 'MxcLifecycleWslcE2ETests\.' {
    & (Join-Path $dotnetOut 'Microsoft.Mxc.Sdk.Tests.exe') -list full -class '*.MxcLifecycleWslcE2ETests'
}
Assert-Discovery '.NET WSLC create-and-run tests' 'MxcContainerWslcE2ETests\.' {
    & (Join-Path $dotnetOut 'Microsoft.Mxc.Sdk.Tests.exe') -list full -class '*.MxcContainerWslcE2ETests'
}
foreach ($test in @(
        'MxcLifecycleWslcE2ETests.SpawnInContainer_ForwardsEveryByteAndClosingStdinEndsInput',
        'MxcLifecycleWslcE2ETests.SpawnInContainer_ClosingStdinLetsOutputBeReadToTheEndBeforeWaiting',
        'MxcLifecycleWslcE2ETests.SpawnInContainer_WaitGivesEndOfFileToStdinNobodyTook',
        'MxcLifecycleWslcE2ETests.SpawnInContainer_WaitAsyncGivesEndOfFileToStdinNobodyTook',
        'MxcLifecycleWslcE2ETests.RunInContainer_GivesACommandThatReadsStdinEndOfFile',
        'MxcLifecycleWslcE2ETests.RunInContainer_PreservesStructuredPostAdmissionWaitFailure',
        'MxcLifecycleWslcE2ETests.SpawnInContainer_WaitPreservesStructuredPostAdmissionWaitFailure',
        'MxcContainerWslcE2ETests.Spawn_ForwardsEveryByteAndClosingStdinEndsInput',
        'MxcContainerWslcE2ETests.Spawn_WaitClosesAnUntakenStdin',
        'MxcContainerWslcE2ETests.Spawn_ClosingStdinLetsOutputBeReadToTheEndBeforeWaiting',
        'MxcContainerWslcE2ETests.Run_GivesACommandThatReadsStdinEndOfFile',
        'MxcContainerWslcE2ETests.Run_PreservesStructuredPostAdmissionWaitFailure',
        'MxcContainerWslcE2ETests.Spawn_WaitPreservesStructuredPostAdmissionWaitFailure')) {
    $class = $test.Split('.')[0]
    Assert-Discovery ".NET $test" ([regex]::Escape($test)) {
        & (Join-Path $dotnetOut 'Microsoft.Mxc.Sdk.Tests.exe') -list full -class "*.$class"
    }
}
Push-Location $integrationOut
$env:MXC_SKIP_OS_BUILD_DEPENDENT_TESTS = '1'
$previousNvx = $env:MXC_ENABLE_NVX_TESTS
$env:MXC_ENABLE_NVX_TESTS = '0'
try {
    Assert-Discovery 'Node SDK integration suite' '(?m)^[^A-Za-z0-9]*tests\s+[1-9][0-9]*\r?$' {
        & (Join-Path $OutputDirectory 'node\node.exe') --test --test-force-exit dist/isolation-session-state-aware.test.js
    }
    Assert-Discovery 'Node ProcessContainer suite' '(?m)^[^A-Za-z0-9]*tests\s+[1-9][0-9]*\r?$' {
        & (Join-Path $OutputDirectory 'node\node.exe') --test --test-force-exit dist/windows-process-container.test.js
    }
    Assert-Discovery 'Node exact-JSON creation suite' '(?s)(?=.*V1.Dev spawnWithPtyJson supports an interactive terminal)(?=.*V1.Dev ProcessContainer services preserve executor-backed PTY enforcement and refusal)(?=.*V1.Dev installs both npm packages and discovers NVX without overrides)' {
        & (Join-Path $OutputDirectory 'node\node.exe') --test --test-force-exit dist/dev.test.js
    }
    Assert-Discovery 'Node prepared exact-JSON creation test' 'V1.Dev prepares filesystem ceilings for caller-accepted strict creation' {
        & (Join-Path $OutputDirectory 'node\node.exe') --test --test-force-exit dist/dev.test.js
    }
    Assert-Discovery 'Node NVX JSON lifecycle suite' 'V1.Dev NVX JSON lifecycle capture, live streams and overflow recovery' {
        & (Join-Path $OutputDirectory 'node\node.exe') --test --test-force-exit dist/nvx-json.test.js
    }
    Assert-Discovery 'Node WSLC lifecycle suite' 'WSLC state-aware lifecycle E2E' {
        & (Join-Path $OutputDirectory 'node\node.exe') --test --test-force-exit dist/wslc-state-aware.test.js
    }
    Assert-Discovery 'Node WSLC create-and-run suite' 'WSLC SDK E2E' {
        & (Join-Path $OutputDirectory 'node\node.exe') --test --test-force-exit dist/wslc-e2e.test.js
    }

    # A skipped Node suite lists no test names, so check that the bundled files
    # still define these tests.
    $wslcNodeTests = [ordered]@{
        'wslc-state-aware.test.js' = @(
            'preserves lifecycle, streaming, stdin, timeout, and stale-id behavior',
            'captured exec preserves structured post-admission wait failures',
            'process wait preserves structured post-admission wait failures')
        'wslc-e2e.test.js'         = @(
            'should forward every stdin byte to a spawned command',
            'should give a spawned command end-of-file when wait ends an untaken stdin',
            'should let output be read to the end before waiting once stdin is ended',
            'should give a command run to completion end-of-file on stdin',
            'captured run preserves structured post-admission wait failures',
            'spawned process wait preserves structured post-admission wait failures')
    }
    foreach ($file in $wslcNodeTests.Keys) {
        foreach ($name in $wslcNodeTests[$file]) {
            if (-not (Select-String -LiteralPath (Join-Path 'dist' $file) -SimpleMatch -Pattern $name -Quiet)) {
                throw "The Node WSLC suite $file no longer defines '$name'."
            }
        }
    }
}
finally {
    Remove-Item Env:MXC_SKIP_OS_BUILD_DEPENDENT_TESTS
    [Environment]::SetEnvironmentVariable('MXC_ENABLE_NVX_TESTS', $previousNvx)
    Pop-Location
}

$ErrorActionPreference = 'Continue'
$global:LASTEXITCODE = 0
$probeOutput = (& (Join-Path $inproc 'sta_probe.exe') invalid 2>&1 | ForEach-Object { "$_" }) -join "`n"
$probeExit = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
if ($probeExit -ne 2 -or $probeOutput -notmatch 'unknown mode: invalid') {
    throw "The packaged apartment probe did not start (exit $probeExit): $probeOutput"
}
$global:LASTEXITCODE = 0

Write-Host "Windows SDK test bundle for $Architecture staged at $OutputDirectory"
