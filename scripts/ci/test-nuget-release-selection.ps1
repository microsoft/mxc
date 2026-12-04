# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the MIT License.

# Exercise NuGet release selection and rejection without publishing packages.

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$selector = Join-Path $PSScriptRoot '..\..\.azure-pipelines\scripts\select-dotnet-nuget-packages.ps1'
$pipelinePath = Join-Path $PSScriptRoot '..\..\.azure-pipelines\1ES.Release.Nuget.yml'
$root = Join-Path ([IO.Path]::GetTempPath()) "mxc-nuget-release-$([guid]::NewGuid())"
New-Item -ItemType Directory -Path $root | Out-Null
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

function New-TestPackage {
    param(
        [string]$Directory,
        [string]$FileName,
        [string]$Id,
        [string]$Version
    )
    New-Item -ItemType Directory -Force -Path $Directory | Out-Null
    $archive = [IO.Compression.ZipFile]::Open(
        (Join-Path $Directory $FileName),
        [IO.Compression.ZipArchiveMode]::Create
    )
    try {
        $entry = $archive.CreateEntry("$Id.nuspec")
        $writer = [IO.StreamWriter]::new($entry.Open())
        try {
            $writer.Write("<package xmlns='http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd'><metadata><id>$Id</id><version>$Version</version></metadata></package>")
        } finally {
            $writer.Dispose()
        }
    } finally {
        $archive.Dispose()
    }
}

function Assert-Failure {
    param([string]$Payload, [string]$Release, [string]$Selection, [string]$Expected)
    try {
        & $selector -PayloadDirectory $Payload -ReleaseDirectory $Release -PackageSelection $Selection 6>&1 | Out-Null
    } catch {
        if ($_.Exception.Message -notmatch $Expected) {
            throw "Expected error matching '$Expected', got: $_"
        }
        if (Test-Path -LiteralPath $Release) {
            throw 'Invalid package selection must not stage any files.'
        }
        return
    }
    throw "Expected package selection to fail: $Expected"
}

function Test-SourceBuildGate {
    $azure = Join-Path $PSScriptRoot '..\..\.azure-pipelines'
    $template = Get-Content -LiteralPath (Join-Path $azure 'templates\Release.Validate.Source.Build.Steps.yml') -Raw
    $body = [regex]::Match($template, '(?m)^    script: \|\r?\n((?:      [^\r\n]*\r?\n)+)')
    if (-not $body.Success) { throw 'Source-build validation script is missing.' }
    $gate = [scriptblock]::Create(($body.Groups[1].Value -replace '(?m)^      ', ''))
    foreach ($name in 'Npm', 'Nuget') {
        $pipeline = Get-Content -LiteralPath (Join-Path $azure "1ES.Release.$name.yml") -Raw
        $gateIndex = $pipeline.IndexOf('- template: /.azure-pipelines/templates/Release.Validate.Source.Build.Steps.yml@self')
        $selectionIndex = $pipeline.IndexOf('displayName: Select ')
        if ($gateIndex -lt 0 -or $selectionIndex -le $gateIndex) {
            throw "$name releases must check the selected build before selecting or publishing packages."
        }
    }
    $vpack = Get-Content -LiteralPath (Join-Path $azure 'templates\Vpack.Package.Job.yml') -Raw
    $vpackGate = $vpack.IndexOf('- template: /.azure-pipelines/templates/Release.Validate.Source.Build.Steps.yml@self')
    if ($vpackGate -lt 0 -or $vpack.IndexOf('- download: MXC') -le $vpackGate) {
        throw 'Vpack must validate the source build before downloading or staging its binaries.'
    }
    if ($vpack -notmatch 'requireReleaseTag: false\r?\n\s+requireMatchingCommit: false') {
        throw 'Vpack must retain its existing branch and source-commit policy.'
    }

    $environment = @{
        SYSTEM_ACCESSTOKEN = 'fixture-token'
        SYSTEM_COLLECTIONURI = 'https://dev.azure.com/fixture/'
        SOURCE_PROJECT_ID = 'fixture-project'
        SOURCE_BUILD_ID = '42'
        SOURCE_PIPELINE_ID = '7'
        RELEASE_SOURCE_COMMIT = '0123456789abcdef0123456789abcdef01234567'
        RELEASE_SOURCE_REF = 'refs/tags/v1.2.3'
        REQUIRE_RELEASE_TAG = 'True'
        REQUIRE_MATCHING_COMMIT = 'True'
    }
    $previous = @{}
    function Invoke-RestMethod {
        param($Uri, $Method, $TimeoutSec, $Headers)
        if ($Method -ne 'Get' -or $TimeoutSec -ne 30 -or $Headers.Authorization -ne 'Bearer fixture-token') {
            throw 'Unexpected source-build lookup.'
        }
        switch ($Uri) {
            'https://dev.azure.com/fixture/fixture-project/_apis/build/builds/42?api-version=7.1' {
                if ($response -is [string]) { throw $response }
                return $response
            }
            'https://dev.azure.com/fixture/fixture-project/_apis/build/builds/42/timeline?api-version=7.1' {
                if ($timeline -is [string]) { throw $timeline }
                return $timeline
            }
            default { throw "Unexpected source-build lookup: $Uri" }
        }
    }
    try {
        foreach ($name in $environment.Keys) {
            $previous[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
            [Environment]::SetEnvironmentVariable($name, $environment[$name], 'Process')
        }
        foreach ($case in @(
            @{ Status = 'completed'; Result = 'succeeded'; Error = $null }
            @{ Status = 'completed'; Result = 'failed'; Error = 'must complete successfully' }
            @{ Status = 'completed'; Result = 'partiallySucceeded'; Error = 'must complete successfully' }
            @{ Status = 'completed'; Result = 'canceled'; Error = 'must complete successfully' }
            @{ Status = 'inProgress'; Result = $null; Error = 'must complete successfully' }
            @{ Status = 'notStarted'; Result = $null; Error = 'must complete successfully' }
            @{ Status = 'wrong-build'; Result = 'succeeded'; Error = 'does not match' }
            @{ Status = 'lookup-failed'; Result = $null; Error = 'fixture: build lookup failed' }
            @{ Status = 'completed'; Result = 'succeeded'; SourceCommit = 'abcdef0123456789abcdef0123456789abcdef01'; Error = 'does not match release commit' }
            @{ Status = 'completed'; Result = 'succeeded'; SourceCommit = ''; Error = 'does not match release commit' }
            @{ Status = 'completed'; Result = 'succeeded'; Environment = @{ RELEASE_SOURCE_COMMIT = '' }; Error = 'valid Build.SourceVersion' }
            @{ Status = 'completed'; Result = 'succeeded'; Environment = @{ RELEASE_SOURCE_COMMIT = '$(Build.SourceVersion)' }; Error = 'valid Build.SourceVersion' }
            @{ Status = 'completed'; Result = 'succeeded'; Environment = @{ REQUIRE_RELEASE_TAG = '' }; Error = 'boolean release tag policy' }
            @{ Status = 'completed'; Result = 'succeeded'; Environment = @{ RELEASE_SOURCE_REF = 'refs/heads/main' }; Error = 'requires refs/tags/v' }
            @{ Status = 'completed'; Result = 'succeeded'; Environment = @{ RELEASE_SOURCE_REF = 'refs/tags/test' }; Error = 'requires refs/tags/v' }
            @{ Status = 'completed'; Result = 'succeeded'; Environment = @{ RELEASE_SOURCE_REF = 'refs/tags/v' }; Error = 'requires refs/tags/v' }
            @{ Status = 'completed'; Result = 'succeeded'; Environment = @{ RELEASE_SOURCE_REF = ''; REQUIRE_RELEASE_TAG = 'True' }; Error = 'requires refs/tags/v' }
            @{ Status = 'completed'; Result = 'succeeded'; Environment = @{ RELEASE_SOURCE_REF = 'refs/heads/main'; REQUIRE_RELEASE_TAG = 'False' }; Error = $null }
            @{ Status = 'completed'; Result = 'succeeded'; Environment = @{ RELEASE_SOURCE_REF = 'refs/heads/main'; REQUIRE_RELEASE_TAG = 'False' }; SourceCommit = 'abcdef0123456789abcdef0123456789abcdef01'; Error = 'does not match release commit' }
            @{ Status = 'completed'; Result = 'succeeded'; Environment = @{ REQUIRE_MATCHING_COMMIT = '' }; Error = 'boolean source-commit policy' }
            @{ Status = 'completed'; Result = 'succeeded'; Environment = @{ RELEASE_SOURCE_REF = 'refs/heads/main'; REQUIRE_RELEASE_TAG = 'False'; REQUIRE_MATCHING_COMMIT = 'False' }; SourceCommit = 'abcdef0123456789abcdef0123456789abcdef01'; Error = $null }
            @{ Status = 'completed'; Result = 'succeeded'; Stage = 'Rust_Tests'; StageResult = 'skipped'; Error = "stage 'Rust_Tests' must complete successfully" }
            @{ Status = 'completed'; Result = 'succeeded'; Stage = 'Native_Fixtures'; StageResult = 'skipped'; Error = "stage 'Native_Fixtures' must complete successfully" }
            @{ Status = 'completed'; Result = 'succeeded'; Environment = @{ RELEASE_SOURCE_REF = 'refs/heads/main'; REQUIRE_RELEASE_TAG = 'False'; REQUIRE_MATCHING_COMMIT = 'False' }; SourceCommit = 'abcdef0123456789abcdef0123456789abcdef01'; Stage = 'Native_Fixtures'; StageResult = 'skipped'; Error = "stage 'Native_Fixtures' must complete successfully" }
            @{ Status = 'completed'; Result = 'succeeded'; Stage = 'Rust_Tests'; StageResult = 'failed'; Error = "stage 'Rust_Tests' must complete successfully" }
            @{ Status = 'completed'; Result = 'succeeded'; Stage = 'Native_Fixtures'; StageResult = 'succeededWithIssues'; Error = "stage 'Native_Fixtures' must complete successfully" }
            @{ Status = 'completed'; Result = 'succeeded'; Stage = 'Rust_Tests'; StageState = 'inProgress'; Error = "stage 'Rust_Tests' must complete successfully" }
            @{ Status = 'completed'; Result = 'succeeded'; MissingStage = 'Native_Fixtures'; Error = "missing required validation stage 'Native_Fixtures'" }
            @{ Status = 'completed'; Result = 'succeeded'; TimelineError = 'fixture: timeline lookup failed'; Error = 'fixture: timeline lookup failed' }
            @{ Status = 'completed'; Result = 'succeeded'; PreviousStageResult = 'failed'; Error = $null }
            @{ Status = 'completed'; Result = 'succeeded'; Stage = 'Rust_Tests'; StageResult = 'failed'; PreviousStageResult = 'succeeded'; Error = "stage 'Rust_Tests' must complete successfully" }
        )) {
            foreach ($name in $environment.Keys) {
                $value = $environment[$name]
                if ($case.ContainsKey('Environment') -and $case.Environment.ContainsKey($name)) {
                    $value = $case.Environment[$name]
                }
                [Environment]::SetEnvironmentVariable($name, $value, 'Process')
            }
            $response = @{
                id = 42
                definition = @{ id = 7 }
                status = $case.Status
                sourceVersion = $environment.RELEASE_SOURCE_COMMIT
            }
            if ($case.ContainsKey('SourceCommit')) { $response.sourceVersion = $case.SourceCommit }
            if ($case.Result) { $response.result = $case.Result }
            if ($case.Status -eq 'wrong-build') { $response.definition.id = 8 }
            if ($case.Status -eq 'lookup-failed') { $response = 'fixture: build lookup failed' }
            $records = @(foreach ($stageName in 'Rust_Tests', 'Native_Fixtures') {
                if ($case.ContainsKey('MissingStage') -and $case.MissingStage -eq $stageName) { continue }
                [pscustomobject]@{
                    type = 'Stage'
                    identifier = $stageName
                    attempt = 2
                    state = if ($case.ContainsKey('StageState') -and $case.Stage -eq $stageName) { $case.StageState } else { 'completed' }
                    result = if ($case.ContainsKey('StageResult') -and $case.Stage -eq $stageName) { $case.StageResult } else { 'succeeded' }
                }
            })
            if ($case.ContainsKey('PreviousStageResult')) {
                $records += [pscustomobject]@{
                    type = 'Stage'; identifier = 'Rust_Tests'; attempt = 1
                    state = 'completed'; result = $case.PreviousStageResult
                }
            }
            $timeline = @{ records = $records }
            if ($case.ContainsKey('TimelineError')) { $timeline = $case.TimelineError }
            $failure = $null
            try { & $gate 6>&1 | Out-Null } catch { $failure = $_ }
            if ($case.Error) {
                if (-not $failure -or $failure.Exception.Message -notmatch $case.Error) {
                    throw "Source-build gate did not reject $($case.Status)/$($case.Result) with '$($case.Error)': $failure"
                }
            } elseif ($failure) {
                throw "Source-build gate unexpectedly rejected case $($case | ConvertTo-Json -Compress): $($failure.Exception.Message)"
            }
        }
    } finally {
        foreach ($name in $previous.Keys) {
            [Environment]::SetEnvironmentVariable($name, $previous[$name], 'Process')
        }
    }
    foreach ($required in @(
        'RELEASE_SOURCE_COMMIT: $(Build.SourceVersion)'
        'RELEASE_SOURCE_REF: $(Build.SourceBranch)'
        'REQUIRE_RELEASE_TAG: ${{ parameters.requireReleaseTag }}'
        'REQUIRE_MATCHING_COMMIT: ${{ parameters.requireMatchingCommit }}'
    )) {
        if (-not $template.Contains($required)) { throw "Source-build gate is missing: $required" }
    }
    foreach ($setting in @(
        @{ Pipeline = 'Npm'; Value = 'true' }
        @{ Pipeline = 'Nuget'; Value = "`${{ eq(parameters.publishTarget, 'NuGet.org') }}" }
    )) {
        $pipeline = Get-Content -LiteralPath (Join-Path $azure "1ES.Release.$($setting.Pipeline).yml") -Raw
        $expected = '        - template: /.azure-pipelines/templates/Release.Validate.Source.Build.Steps.yml@self' +
            '\r?\n          parameters:\r?\n            requireReleaseTag: ' + [regex]::Escape($setting.Value)
        if ($pipeline -notmatch $expected) {
            throw "$($setting.Pipeline) must configure the public release tag requirement."
        }
    }
}

try {
    Test-SourceBuildGate
    $artifact = Join-Path $root 'artifact'
    New-Item -ItemType Directory -Path $artifact | Out-Null
    Copy-Item -LiteralPath $selector -Destination $artifact
    $selector = Join-Path $artifact 'select-dotnet-nuget-packages.ps1'
    foreach ($variant in @(
        @{ Name = 'public'; Version = '1.2.3' }
        @{ Name = 'internal'; Version = '1.2.3-internal-build123' }
    )) {
        $payload = Join-Path $artifact $variant.Name
        $nvx = Join-Path $payload 'nvx'
        $version = $variant.Version
        New-TestPackage $payload "Microsoft.Mxc.Sdk.$version.nupkg" 'Microsoft.Mxc.Sdk' $version
        New-TestPackage $nvx "Microsoft.Mxc.Sdk.Nvx.Runtime.$version.nupkg" 'Microsoft.Mxc.Sdk.Nvx.Runtime' $version
        $release = Join-Path $root "$($variant.Name)-release"
        $output = @(& $selector -PayloadDirectory $payload -ReleaseDirectory $release `
            -PackageSelection 'publish-nvx-runtime,publish-sdk' 6>&1 | ForEach-Object { "$_" })
        foreach ($package in @(
            @{ Name = 'sdk'; File = "Microsoft.Mxc.Sdk.$version.nupkg"; Source = $payload }
            @{ Name = 'nvx'; File = "Microsoft.Mxc.Sdk.Nvx.Runtime.$version.nupkg"; Source = $nvx }
        )) {
            $staged = Join-Path (Join-Path $release $package.Name) $package.File
            if (-not (Test-Path -LiteralPath $staged -PathType Leaf)) { throw "Missing $staged" }
            if ((Get-FileHash -LiteralPath $staged).Hash -ne
                (Get-FileHash -LiteralPath (Join-Path $package.Source $package.File)).Hash) {
                throw "Staged package differs from input: $staged"
            }
            if (-not ($output -contains "##vso[task.setvariable variable=NuGetPackagePath_$($package.Name)]$staged")) {
                throw "Missing pipeline variable for $($package.Name): $output"
            }
        }
    }

    $sdkOnly = Join-Path $root 'sdk-only'
    New-TestPackage $sdkOnly 'Microsoft.Mxc.Sdk.1.2.3.nupkg' 'Microsoft.Mxc.Sdk' '1.2.3'
    $sdkRelease = Join-Path $root 'sdk-release'
    & $selector -PayloadDirectory $sdkOnly -ReleaseDirectory $sdkRelease -PackageSelection 'publish-sdk'
    if (-not (Test-Path -LiteralPath (Join-Path $sdkRelease 'sdk\Microsoft.Mxc.Sdk.1.2.3.nupkg')) -or
        (Test-Path -LiteralPath (Join-Path $sdkRelease 'nvx'))) {
        throw 'SDK-only selection staged the wrong packages.'
    }

    $nvxOnly = Join-Path $root 'nvx-only'
    New-TestPackage (Join-Path $nvxOnly 'nvx') 'Microsoft.Mxc.Sdk.Nvx.Runtime.1.2.3.nupkg' 'Microsoft.Mxc.Sdk.Nvx.Runtime' '1.2.3'
    $nvxRelease = Join-Path $root 'nvx-release'
    & $selector -PayloadDirectory $nvxOnly -ReleaseDirectory $nvxRelease -PackageSelection 'publish-nvx-runtime'
    if (-not (Test-Path -LiteralPath (Join-Path $nvxRelease 'nvx\Microsoft.Mxc.Sdk.Nvx.Runtime.1.2.3.nupkg')) -or
        (Test-Path -LiteralPath (Join-Path $nvxRelease 'sdk'))) {
        throw 'NVX-only selection staged the wrong packages.'
    }

    $previousSelection = $env:MXC_NUGET_PACKAGES
    try {
        $env:MXC_NUGET_PACKAGES = 'publish-nvx-runtime'
        $envRelease = Join-Path $root 'environment-release'
        & $selector -PayloadDirectory $nvxOnly -ReleaseDirectory $envRelease
        if (-not (Test-Path -LiteralPath (Join-Path $envRelease 'nvx\Microsoft.Mxc.Sdk.Nvx.Runtime.1.2.3.nupkg')) -or
            (Test-Path -LiteralPath (Join-Path $envRelease 'sdk'))) {
            throw 'Pipeline environment selection staged the wrong packages.'
        }
    } finally {
        $env:MXC_NUGET_PACKAGES = $previousSelection
    }

    $mismatch = Join-Path $root 'mismatch'
    New-TestPackage $mismatch 'Microsoft.Mxc.Sdk.1.2.3.nupkg' 'Microsoft.Mxc.Sdk' '1.2.3'
    New-TestPackage (Join-Path $mismatch 'nvx') 'Microsoft.Mxc.Sdk.Nvx.Runtime.1.2.4.nupkg' 'Microsoft.Mxc.Sdk.Nvx.Runtime' '1.2.4'
    Assert-Failure $mismatch (Join-Path $root 'mismatch-release') 'publish-sdk,publish-nvx-runtime' 'versions do not match'

    $badIdentity = Join-Path $root 'bad-identity'
    New-TestPackage $badIdentity 'Microsoft.Mxc.Sdk.1.2.3.nupkg' 'Wrong.Package' '1.2.3'
    Assert-Failure $badIdentity (Join-Path $root 'bad-identity-release') 'publish-sdk' 'Invalid package identity'

    $badFilename = Join-Path $root 'bad-filename'
    New-TestPackage $badFilename 'Microsoft.Mxc.Sdk.1.2.3.nupkg' 'Microsoft.Mxc.Sdk' '1.2.4'
    Assert-Failure $badFilename (Join-Path $root 'bad-filename-release') 'publish-sdk' 'Invalid package version or filename'

    $multiple = Join-Path $root 'multiple'
    New-TestPackage $multiple 'Microsoft.Mxc.Sdk.1.2.3.nupkg' 'Microsoft.Mxc.Sdk' '1.2.3'
    New-TestPackage $multiple 'Microsoft.Mxc.Sdk.1.2.4.nupkg' 'Microsoft.Mxc.Sdk' '1.2.4'
    Assert-Failure $multiple (Join-Path $root 'multiple-release') 'publish-sdk' 'Expected exactly one'
    Assert-Failure $sdkOnly (Join-Path $root 'missing-release') 'publish-nvx-runtime' 'Missing package directory'
    Assert-Failure $payload (Join-Path $root 'empty-release') '' 'Select at least one'
    Assert-Failure $payload (Join-Path $root 'unknown-release') 'publish-other' 'Unknown package selection'
    Assert-Failure $payload (Join-Path $root 'duplicate-release') 'publish-sdk,publish-sdk' 'Duplicate package selection'

    $pipeline = Get-Content -LiteralPath $pipelinePath -Raw
    foreach ($required in @(
        'name: nugetPackages',
        'type: stringList',
        'select-dotnet-nuget-packages.ps1',
        "MXC_NUGET_PACKAGES: `${{ join(',', parameters.nugetPackages) }}"
    )) {
        if (-not $pipeline.Contains($required)) { throw "NuGet pipeline is missing: $required" }
    }
    if ($pipeline -notmatch '(?ms)name: nugetPackages\s+displayName: [^\r\n]+\s+type: stringList\s+default:\s+- publish-sdk\s+- publish-nvx-runtime\s+values:\s+- publish-sdk\s+- publish-nvx-runtime') {
        throw 'NuGet pipeline must default to both selectable packages.'
    }
    $publicStart = $pipeline.IndexOf("        - `${{ if eq(parameters.publishTarget, 'NuGet.org') }}:")
    $internalStart = $pipeline.IndexOf('        - ${{ else }}:', $publicStart)
    if ($publicStart -lt 0 -or $internalStart -lt 0) { throw 'NuGet publish targets are missing.' }
    $public = $pipeline.Substring($publicStart, $internalStart - $publicStart)
    $internal = $pipeline.Substring($internalStart)
    foreach ($target in @(
        @{ Text = $public; Task = 'EsrpRelease@12'; Sdk = 'nuget-release/sdk'; Nvx = 'nuget-release/nvx' }
        @{ Text = $internal; Task = '1ES.PublishNuget@1'; Sdk = 'NuGetPackagePath_sdk'; Nvx = 'NuGetPackagePath_nvx' }
    )) {
        $sdkCondition = $target.Text.IndexOf("`${{ if containsValue(parameters.nugetPackages, 'publish-sdk') }}")
        $nvxCondition = $target.Text.IndexOf("`${{ if containsValue(parameters.nugetPackages, 'publish-nvx-runtime') }}")
        if ($sdkCondition -lt 0 -or $nvxCondition -le $sdkCondition) {
            throw 'Both packages must be independently selectable, with the SDK first.'
        }
        $sdkStep = $target.Text.Substring($sdkCondition, $nvxCondition - $sdkCondition)
        $nvxStep = $target.Text.Substring($nvxCondition)
        if (-not $sdkStep.Contains($target.Task) -or -not $sdkStep.Contains($target.Sdk) -or
            -not $nvxStep.Contains($target.Task) -or -not $nvxStep.Contains($target.Nvx)) {
            throw "Incorrect package task or input for $($target.Task)."
        }
    }
    Write-Host 'NuGet release package selection tests passed.'
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force
}
