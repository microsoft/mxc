// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

const test = require("node:test");
const assert = require("node:assert/strict");
const { copyFileSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } = require("node:fs");
const { tmpdir } = require("node:os");
const { join, resolve } = require("node:path");
const { spawnSync } = require("node:child_process");

const root = resolve(__dirname, "..", "..");
const action = join(root, ".github", "actions", "rust-cache");
const primary = "1.93.1-x86_64-pc-windows-msvc";
const secondary = "1.94.0-x86_64-pc-windows-msvc";
const extra = "stable-x86_64-pc-windows-msvc";

function invoke(options = {}) {
  const directory = mkdtempSync(join(tmpdir(), "mxc rust cache-"));
  const actionDirectory = join(directory, "cache action");
  mkdirSync(actionDirectory);
  mkdirSync(join(directory, "src", "tools", "lxc"), { recursive: true });
  for (const file of ["select-toolchains.ps1", "invoke-command.ps1"]) {
    copyFileSync(join(action, file), join(actionDirectory, file));
  }
  const output = join(directory, "outputs");
  writeFileSync(output, "");
  const script = join(directory, "test.ps1");
  writeFileSync(script, `
$ErrorActionPreference = 'Stop'
$global:versions = $env:MXC_TEST_VERSIONS | ConvertFrom-Json -AsHashtable
function global:rustup {
    $call = @($args)
    $global:LASTEXITCODE = 0
    if (($call -join ' ') -eq 'show active-toolchain') {
        if ($env:MXC_TEST_SELECTION_FAILURE -eq '1') {
            $global:LASTEXITCODE = 19
            return
        }
        $selected = if ((Split-Path (Get-Location).Path -Leaf) -eq 'lxc') {
            $env:MXC_TEST_SECONDARY
        } else { $env:MXC_TEST_PRIMARY }
        "$selected (overridden by fixture rust-toolchain.toml)"
    } elseif (($call -join ' ') -eq 'toolchain list --quiet') {
        $env:MXC_TEST_INSTALLED | ConvertFrom-Json
    } elseif ($call.Count -eq 4 -and $call[0] -eq 'run' -and
              $call[2] -eq 'rustc' -and $call[3] -eq '-vV') {
        if (-not $global:versions.ContainsKey($call[1])) { throw "Unknown toolchain: $call" }
        $version = $global:versions[$call[1]]
        "rustc $version"
        "release: $version"
        'host: x86_64-pc-windows-msvc'
        "commit-hash: fixture-$version"
    } else { throw "Unexpected rustup command: $call" }
}
function global:rustc {
    $global:LASTEXITCODE = 0
    rustup run $env:MXC_TEST_PRIMARY rustc -vV
}
function global:cargo {
    $global:LASTEXITCODE = [int]$env:MXC_TEST_CARGO_EXIT
    if ($global:LASTEXITCODE) { [Console]::Error.WriteLine('fixture Cargo failure') }
    ConvertTo-Json -Compress -InputObject @{ arguments = @($args); cwd = (Get-Location).Path }
}
function Invoke-CacheProbe {
    $arguments = @($args)
    if ($env:MXC_TEST_ADAPTER -eq '1') {
        & (Join-Path $env:GITHUB_ACTION_PATH 'invoke-command.ps1') @arguments
    } else {
        $remaining = @($arguments | Select-Object -Skip 1)
        & $arguments[0] @remaining
    }
    if ($LASTEXITCODE) { throw "Cache metadata probe failed: $LASTEXITCODE" }
}
& (Join-Path $env:GITHUB_ACTION_PATH 'select-toolchains.ps1') 6>$null
$outputs = @{}
foreach ($line in Get-Content -LiteralPath $env:GITHUB_OUTPUT) {
    $name, $value = $line -split '=', 2
    $outputs[$name] = $value
}
$env:MXC_RUST_CACHE_TOOLCHAINS = $outputs['toolchains']
switch ($env:MXC_TEST_MODE) {
    'metadata' {
        Push-Location (Join-Path $env:GITHUB_WORKSPACE 'src/tools/lxc')
        & (Join-Path $env:GITHUB_ACTION_PATH 'invoke-command.ps1') cargo metadata --all-features --format-version 1 --no-deps
        exit $LASTEXITCODE
    }
    'format' {
        Invoke-Expression ($outputs['cmd-format'].Replace('{0}', 'rustup toolchain list --quiet'))
        exit $LASTEXITCODE
    }
    default {
        $transcript = @(Invoke-CacheProbe rustc -vV)
        $inventory = @(Invoke-CacheProbe rustup toolchain list --quiet)
        foreach ($toolchain in $inventory) {
            $transcript += @(Invoke-CacheProbe rustup run $toolchain rustc -vV)
        }
        ConvertTo-Json -Compress -InputObject @{
            inventory = $inventory
            transcript = $transcript
            selected = @($outputs['toolchains'] | ConvertFrom-Json)
        }
    }
}
`);
  try {
    const result = spawnSync("pwsh", ["-NoLogo", "-NoProfile", "-File", script], {
      cwd: directory,
      encoding: "utf8",
      timeout: 30_000,
      env: {
        ...process.env,
        GITHUB_WORKSPACE: directory,
        GITHUB_ACTION_PATH: actionDirectory,
        GITHUB_OUTPUT: output,
        MXC_RUST_CACHE_WORKSPACES: options.workspaces || "src -> target",
        MXC_TEST_PRIMARY: options.primary || primary,
        MXC_TEST_SECONDARY: options.secondary || options.primary || primary,
        MXC_TEST_INSTALLED: JSON.stringify([options.primary || primary, extra]),
        MXC_TEST_VERSIONS: JSON.stringify({
          [primary]: "1.93.1", [secondary]: "1.94.0", [extra]: options.extraVersion || "1.100.0",
        }),
        MXC_TEST_ADAPTER: options.adapter === false ? "0" : "1",
        MXC_TEST_MODE: options.mode || "probe",
        MXC_TEST_SELECTION_FAILURE: options.selectionFailure ? "1" : "0",
        MXC_TEST_CARGO_EXIT: String(options.cargoExit || 0),
      },
    });
    assert.ifError(result.error);
    return result;
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

function probe(options) {
  const result = invoke(options);
  assert.equal(result.status, 0, result.stdout + result.stderr);
  return JSON.parse(result.stdout);
}

test("cache probes ignore an unrelated installed compiler update", () => {
  assert.notDeepEqual(
    probe({ adapter: false, extraVersion: "1.100.0" }).transcript,
    probe({ adapter: false, extraVersion: "1.100.1" }).transcript,
    "the fixture must reproduce the upstream inventory-dependent fingerprint",
  );
  assert.deepEqual(probe({ extraVersion: "1.100.0" }), probe({ extraVersion: "1.100.1" }));
  assert.deepEqual(probe().inventory, [primary]);
});

test("cache probes retain changes to a selected workspace compiler", () => {
  assert.notDeepEqual(probe().transcript, probe({ primary: secondary }).transcript);
  const multiple = probe({
    workspaces: "src -> target\nsrc/tools/lxc -> target",
    secondary,
  });
  assert.deepEqual(multiple.inventory, [primary, secondary]);
  assert.notDeepEqual(multiple.transcript, probe().transcript);
});

test("Cargo metadata arguments, workspace and failure status pass through unchanged", () => {
  const result = invoke({ mode: "metadata" });
  assert.equal(result.status, 0, result.stdout + result.stderr);
  const metadata = JSON.parse(result.stdout);
  assert.deepEqual(metadata.arguments, ["metadata", "--all-features", "--format-version", "1", "--no-deps"]);
  assert.ok(metadata.cwd.endsWith(join("src", "tools", "lxc")));
  const failure = invoke({ mode: "metadata", cargoExit: 37 });
  assert.equal(failure.status, 37, failure.stdout + failure.stderr);
  assert.match(failure.stderr, /fixture Cargo failure/);
});

test("the emitted command format works from paths containing spaces", () => {
  const result = invoke({ mode: "format" });
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.equal(result.stdout.trim(), primary);
});

test("failed workspace toolchain resolution fails the cache setup explicitly", () => {
  const result = invoke({ selectionFailure: true });
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /Cannot select the Rust cache toolchain.*rustup exited 19/s);
});

test("GitHub workflows use the selected-toolchain cache adapter with upstream compatibility hashing", () => {
  const definition = readFileSync(join(action, "action.yml"), "utf8");
  assert.match(definition, /cmd-format: \$\{\{ steps\.toolchains\.outputs\.cmd-format \}\}/);
  assert.doesNotMatch(definition, /add-rust-environment-hash-key:\s*false/);
  const directory = join(root, ".github", "workflows");
  const workflows = readdirSync(directory).filter(file => /\.ya?ml$/.test(file))
    .map(file => [file, readFileSync(join(directory, file), "utf8")]);
  assert.ok(workflows.some(([, text]) => text.includes("uses: ./.github/actions/rust-cache")));
  for (const [file, text] of workflows) {
    assert.doesNotMatch(text, /uses: Swatinem\/rust-cache@/, file);
    for (const job of text.split(/^  [A-Za-z_][A-Za-z0-9_-]*:[ \t]*\r?$/m)) {
      if (!job.includes("uses: ./.github/actions/rust-cache")) continue;
      for (const installer of job.matchAll(
        /uses: actions-rust-lang\/setup-rust-toolchain@[^\r\n]+\r?\n((?:[ \t]{8,}[^\r\n]*(?:\r?\n|$))*)/g,
      )) {
        assert.match(installer[1], /cache: false/, `${file} must not restore an implicit toolchain-inventory cache`);
      }
    }
  }
  const consistency = readFileSync(join(directory, "Versioning.Checks.Job.yml"), "utf8");
  assert.match(consistency, /node --test[^\r\n]*scripts\/tests\/rust-cache\.test\.js/);
});
