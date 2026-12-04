# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

param(
    [Parameter(Mandatory)]
    [string]$PackagesDirectory
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$config = Join-Path $root '.azure-pipelines\.nuget\nuget.public.config'
if ((Test-Path -LiteralPath $PackagesDirectory) -and
    (Get-ChildItem -LiteralPath $PackagesDirectory -Force | Select-Object -First 1)) {
    throw 'The dependency check requires an empty NuGet packages directory.'
}
$projects = @(git -C $root ls-files '*.csproj')
if ($LASTEXITCODE -ne 0) { throw 'Could not list tracked .NET projects.' }
if ($projects.Count -eq 0) { throw 'No tracked .NET projects found.' }

Push-Location $root
try {
    foreach ($project in $projects) {
        dotnet restore $project --configfile $config --packages $PackagesDirectory `
            --force --no-http-cache '-p:NuGetAudit=false' '-p:RestoreIgnoreFailedSources=false' `
            '-p:RestoreFallbackFolders='
        if ($LASTEXITCODE -ne 0) {
            throw "MxcDependencies NuGet restore failed for '$project'. Missing versions must be available upstream and cached by a feed Contributor before retrying. See docs/development/build-and-test/pull-requests.md#dependency-feed-check-dependency-feed-check."
        }
    }
} finally {
    Pop-Location
}
