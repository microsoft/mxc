// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

const assert = require("node:assert/strict");
const { execFileSync, spawnSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const {
  copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync,
} = require("node:fs");
const { createServer } = require("node:http");
const { tmpdir } = require("node:os");
const { dirname, join, resolve } = require("node:path");
const { test } = require("node:test");
const { checkNpmFeed } = require("../../ci/check-npm-feed");

const root = resolve(__dirname, "../../..");
const artifact = Buffer.from("fixture npm package");
const integrity = `sha512-${createHash("sha512").update(artifact).digest("base64")}`;

function trackedLocks(t, files) {
  const directory = mkdtempSync(join(tmpdir(), "mxc-feed-check-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  execFileSync("git", ["init", "--quiet", directory]);
  for (const [file, packages] of Object.entries(files)) {
    const path = join(directory, file);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, JSON.stringify({ lockfileVersion: 3, packages }));
    execFileSync("git", ["-C", directory, "add", "--", file]);
  }
  return directory;
}

async function feed(t, respond) {
  const server = createServer(respond);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  return `http://127.0.0.1:${server.address().port}/npm/registry/`;
}

function npmPackage(name, extra = {}) {
  return {
    version: "1.0.0",
    resolved: `https://registry.npmjs.org/${name}/-/${name.split("/").at(-1)}-1.0.0.tgz`,
    integrity,
    ...extra,
  };
}

test("npm feed check fetches scoped and optional cross-platform packages from every lockfile without installing them", async (t) => {
  const directory = trackedLocks(t, {
    "sdk/package-lock.json": {
      "": { name: "test-sdk" },
      "node_modules/windows-only": npmPackage("windows-only", { os: ["win32"], optional: true }),
      "node_modules/local": { resolved: "file:../local", link: true },
    },
    "tools/package-lock.json": {
      "node_modules/windows-only": npmPackage("windows-only"),
      "node_modules/@scope/tool": npmPackage("@scope/tool"),
    },
  });
  const requests = [];
  const registry = await feed(t, (request, response) => {
    requests.push(request.url);
    assert.equal(request.headers.authorization, undefined);
    response.end(artifact);
  });
  assert.deepEqual(await checkNpmFeed(directory, registry), { files: 2, packages: 2 });
  assert.deepEqual(requests.sort(), [
    "/npm/registry/@scope/tool/-/tool-1.0.0.tgz",
    "/npm/registry/windows-only/-/windows-only-1.0.0.tgz",
  ]);
});

for (const status of [401, 404]) {
  test(`npm feed check rejects uncached packages with HTTP ${status}`, async (t) => {
    const directory = trackedLocks(t, {
      "package-lock.json": { "node_modules/missing": npmPackage("missing") },
    });
    const registry = await feed(t, (_, response) => {
      response.writeHead(status);
      response.end();
    });
    await assert.rejects(checkNpmFeed(directory, registry), new RegExp(`missing.*HTTP ${status}`));
  });
}

test("npm feed check rejects feed content that differs from the locked artifact", async (t) => {
  const directory = trackedLocks(t, {
    "package-lock.json": { "node_modules/changed": npmPackage("changed") },
  });
  const registry = await feed(t, (_, response) => response.end("different package"));
  await assert.rejects(checkNpmFeed(directory, registry), /changed.*locked SHA-512/);
});

for (const mode of ["success", "missing", "warm-cache"]) {
  test(`NuGet feed check restores all projects without cached or public fallback (${mode})`, (t) => {
    const directory = mkdtempSync(join(tmpdir(), "mxc-nuget-feed-"));
    t.after(() => rmSync(directory, { recursive: true, force: true }));
    const helper = join(directory, "scripts", "ci", "check-nuget-feed.ps1");
    const config = join(directory, ".azure-pipelines", ".nuget", "nuget.public.config");
    mkdirSync(dirname(helper), { recursive: true });
    mkdirSync(dirname(config), { recursive: true });
    copyFileSync(join(root, "scripts", "ci", "check-nuget-feed.ps1"), helper);
    copyFileSync(join(root, ".azure-pipelines", ".nuget", "nuget.public.config"), config);
    const script = join(directory, "run.ps1");
    writeFileSync(script, `
$ErrorActionPreference = 'Stop'
$global:restored = @()
$packages = Join-Path $PSScriptRoot 'packages'
if ($env:MXC_FEED_MODE -eq 'warm-cache') {
    New-Item -ItemType Directory -Path $packages | Out-Null
    New-Item -ItemType File -Path (Join-Path $packages 'already-cached') | Out-Null
}
function global:git {
    $global:LASTEXITCODE = 0
    'sdk/Library.csproj'
    'samples/Example.csproj'
}
function global:dotnet {
    $arguments = @($args)
    if ($arguments[0] -ne 'restore') { throw 'Unexpected build or test execution' }
    foreach ($required in '--force', '--no-http-cache', '-p:RestoreIgnoreFailedSources=false', '-p:RestoreFallbackFolders=') {
        if ($arguments -notcontains $required) { throw "Missing restore argument: $required" }
    }
    $config = $arguments[[Array]::IndexOf($arguments, '--configfile') + 1]
    [xml]$settings = Get-Content -LiteralPath $config -Raw
    if ($null -eq $settings.configuration.packageSources.clear) { throw 'Inherited feeds were not cleared' }
    $sources = @($settings.configuration.packageSources.add)
    if ($sources.Count -ne 1 -or $sources[0].value -ne 'https://pkgs.dev.azure.com/shine-oss/mxc/_packaging/MxcDependencies/nuget/v3/index.json') {
        throw 'Public registry fallback enabled'
    }
    $global:restored += $arguments[1]
    $global:LASTEXITCODE = if ($env:MXC_FEED_MODE -eq 'missing') { 1 } else { 0 }
}
try {
    & (Join-Path $PSScriptRoot 'scripts/ci/check-nuget-feed.ps1') -PackagesDirectory $packages
} catch {
    Write-Output $_.Exception.Message
    Write-Output "Restored: $($global:restored -join ',')"
    exit 1
}
Write-Output "Restored: $($global:restored -join ',')"
`);
    const result = spawnSync("pwsh", ["-NoLogo", "-NoProfile", "-File", script], {
      env: { ...process.env, MXC_FEED_MODE: mode },
      encoding: "utf8",
      timeout: 30_000,
    });
    assert.ifError(result.error);
    const output = result.stdout + result.stderr;
    assert.equal(result.status, mode === "success" ? 0 : 1, output);
    if (mode === "success") {
      assert.match(output, /Restored: sdk\/Library.csproj,samples\/Example.csproj/);
    } else if (mode === "missing") {
      assert.match(output, /MxcDependencies NuGet restore failed/);
      assert.match(output, /feed Contributor/);
    } else {
      assert.match(output, /requires an empty NuGet packages directory/);
      assert.match(output, /Restored: \r?\n/);
    }
  });
}

test("required dependency-feed status fails if any ecosystem fails or skips", () => {
  const workflow = readFileSync(join(root, ".github", "workflows", "Dependency.Feed.Check.Job.yml"), "utf8");
  const gate = workflow.match(/run: \|\r?\n( +foreach \(\$name in 'CARGO_RESULT'[\s\S]*?)$/);
  assert.ok(gate, "The required status must execute the aggregate result check.");
  for (const failure of [null, "CARGO_RESULT", "NPM_RESULT", "NUGET_RESULT"]) {
    const result = spawnSync("pwsh", ["-NoLogo", "-NoProfile", "-Command", gate[1]], {
      env: {
        ...process.env,
        CARGO_RESULT: "success",
        NPM_RESULT: "success",
        NUGET_RESULT: "success",
        ...(failure && { [failure]: failure === "NUGET_RESULT" ? "skipped" : "failure" }),
      },
      encoding: "utf8",
      timeout: 30_000,
    });
    assert.ifError(result.error);
    assert.equal(result.status === 0, failure === null, result.stdout + result.stderr);
  }
});
