// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

const { after, before, test } = require("node:test");
const assert = require("node:assert/strict");
const {
  copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync,
  rmSync, writeFileSync,
} = require("node:fs");
const { join, resolve } = require("node:path");
const { spawnSync } = require("node:child_process");
const { stripVTControlCharacters } = require("node:util");

const root = resolve(__dirname, "..", "..");
const templates = join(root, ".azure-pipelines", "templates");
const jobs = readFileSync(join(templates, "Native.Fixtures.Job.yml"), "utf8");
const steps = readFileSync(join(templates, "Rust.W365.Fixture.Steps.yml"), "utf8");
const setup = readFileSync(join(templates, "Rust.Setup.Steps.yml"), "utf8");
const integration = readFileSync(join(templates, "SDK.Integration.Test.Job.yml"), "utf8");
const library = process.platform === "win32" ? "mxc_ffi.dll"
  : process.platform === "darwin" ? "libmxc_ffi.dylib" : "libmxc_ffi.so";
let scratch;
let sequence = 0;

// Extract literal script blocks without interpreting Azure template expressions.
function blocks(text, kind) {
  const lines = text.split(/\r?\n/);
  const result = [];
  for (let i = 0; i < lines.length; i++) {
    const match = lines[i].match(new RegExp(`^(\\s*)- ${kind}: \\|$`));
    if (!match) continue;
    const indent = match[1].length + 4;
    const body = [];
    while (i + 1 < lines.length &&
      (lines[i + 1].trim() === "" || lines[i + 1].search(/\S/) >= indent)) {
      body.push(lines[++i].slice(indent));
    }
    result.push(body.join("\n"));
  }
  return result;
}

function runPowerShell(body, env = {}) {
  const script = join(scratch, `check-${++sequence}.ps1`);
  writeFileSync(script, `$ErrorActionPreference = 'Stop'\n${body}`);
  const result = spawnSync("pwsh", ["-NoProfile", "-File", script], {
    cwd: root,
    env: { ...process.env, ...env },
    encoding: "utf8",
    timeout: 30_000,
  });
  assert.ifError(result.error);
  return {
    status: result.status,
    output: stripVTControlCharacters(result.stdout + result.stderr),
  };
}

function quote(value) {
  return `'${value.replaceAll("'", "''")}'`;
}

before(() => {
  scratch = mkdtempSync(join(__dirname, ".azure-native-fixtures-"));
  mkdirSync(join(scratch, "scripts", "ci"), { recursive: true });
  mkdirSync(join(scratch, "src"));
  mkdirSync(join(scratch, "sdk", "node", "tests", "integration", "dist"), { recursive: true });
  writeFileSync(join(scratch, "sdk", "node", "tests", "integration", "dist", "w365-fixture.js"), "");
  copyFileSync(join(root, "scripts", "ci", "run-w365-node-fixture.ps1"),
    join(scratch, "scripts", "ci", "run-w365-node-fixture.ps1"));
});

after(() => {
  if (scratch) rmSync(scratch, { recursive: true, force: true });
});

test("native jobs use isolated native targets and official/private or unofficial/public setup", () => {
  assert.match(jobs, /^jobs:\r?$/m);
  assert.match(jobs, /native_fixtures_\$\{\{ target\.os \}\}/);
  for (const [os, arch, triplet] of [
    ["windows", "x64", "x86_64-pc-windows-msvc"],
    ["linux", "x64", "x86_64-unknown-linux-gnu"],
    ["macos", "arm64", "aarch64-apple-darwin"],
  ]) {
    assert.match(jobs, new RegExp(`os: ${os}\\s+arch: ${arch}\\s+triplet: ${triplet}`));
  }
  assert.match(jobs, /CARGO_TARGET_DIR: \$\(Build\.SourcesDirectory\)\/src\/target\/w365-fixture/);
  assert.match(jobs, /if eq\(parameters\.isOfficialBuild, true\).*:\s+rust:\s+rustToolchain:\s+toolchainFeed: .*Mxc-Azure-Feed.*\s+version: 'ms-prod-1\.93'/);
  assert.match(jobs, /authenticateOptions:\s+configFile: \$\(configTomlPath\)/);
  assert.match(jobs, /installOptions:\s+configFile: \$\(configTomlPath\)/);
  assert.match(jobs, /cacheOptions:\s+enabled: false\s+enableTargetCache: false/);
  assert.match(jobs, /template: Rust\.Setup\.Steps\.yml@self\s+parameters:\s+isOfficialBuild: \$\{\{ parameters\.isOfficialBuild \}\}\s+targetTriple: \$\(targetTriple\)/);
  assert.match(setup, /Cargo\.Setup\.Private\.yml@self\s+parameters:\s+authenticate: false\s+- task: 1ES\.Build\.Rust\.Setup@1/);
  assert.match(setup, /if eq\(parameters\.useVirtualRestore, false\)[\s\S]*cargo fetch --locked --target/);
  assert.match(setup, /- \$\{\{ else \}\}:\s+- template: Rust\.Toolchain\.Public\.yml@self[\s\S]+Cargo\.Setup\.Public\.yml@self/);
  assert.match(jobs, /templateContext:\s+outputs:\s+- output: pipelineArtifact/);
  assert.match(jobs, /artifactName: mxc-node-fixture-\$\{\{ target\.os \}\}/);
  assert.doesNotMatch(jobs, /EsrpCodeSigning|Rust\.Build\.Steps|signPattern/);
  assert.doesNotMatch(steps, /--no-default-features|--features "(?:hyperlight|microvm)|--features wslc/);
  assert.match(steps, /cargo build --locked --release --target .* -p mxc_ffi --features test-support --target-dir '\$\(CARGO_TARGET_DIR\)'/);
  assert.ok(steps.indexOf("-p mxc_ffi") > steps.lastIndexOf("--include-ignored"));
});

test("Node integration jobs reuse per-OS artifacts, including both Windows Node versions, without Rust", () => {
  for (const name of ["windows_node24", "windows_node26"]) {
    assert.match(integration, new RegExp(`name: ${name}\\s+os: windows`));
  }
  assert.match(integration, /artifact: mxc-node-fixture-\$\{\{ target\.os \}\}/);
  assert.match(integration, /run-w365-node-fixture\.ps1 -NativeDirectory '\$\(fixtureNativeDirectory\)'/);
  assert.doesNotMatch(integration, /Rust\.Toolchain|Cargo\.Setup|cargo build|libssl-dev|pkg-config/);
});

function runHelper(mode, nativeDirectory) {
  const directory = join(scratch, `native-${++sequence}`);
  mkdirSync(directory);
  if (mode !== "missing") writeFileSync(join(directory, library), "");
  const log = join(directory, "calls.jsonl");
  const helper = join(scratch, "scripts", "ci", "run-w365-node-fixture.ps1");
  const result = runPowerShell(`
$env:MXC_FFI_DIR = 'original-ffi'
$env:MXC_W365_TEST_OPENSSL = 'original-openssl'
$global:cargoCalls = 0
function cargo {
    $global:cargoCalls++
    if ($env:FIXTURE_MODE -eq 'build-failure') { $global:LASTEXITCODE = 19; return }
    $index = [Array]::IndexOf($args, '--target-dir')
    $output = Join-Path $args[$index + 1] 'debug'
    New-Item -ItemType Directory -Force -Path $output | Out-Null
    New-Item -ItemType File -Force -Path (Join-Path $output ${quote(library)}) | Out-Null
    $global:LASTEXITCODE = 0
}
function node {
    @{ arguments = @($args); ffi = $env:MXC_FFI_DIR; cwd = (Get-Location).Path; cargoCalls = $global:cargoCalls } |
      ConvertTo-Json -Compress | Add-Content -LiteralPath ${quote(log)}
    $global:LASTEXITCODE = if ($env:FIXTURE_MODE -eq 'node-failure') { 27 } else { 0 }
}
try {
    & ${quote(helper)} ${nativeDirectory ? `-NativeDirectory ${quote(directory)}` : ""}
} finally {
    if ($env:MXC_FFI_DIR -ne 'original-ffi' -or $env:MXC_W365_TEST_OPENSSL -ne 'original-openssl') {
        throw 'Fixture helper leaked environment overrides'
    }
}
`, { FIXTURE_MODE: mode });
  let calls = [];
  try { calls = readFileSync(log, "utf8").trim().split(/\r?\n/).map(JSON.parse); } catch {}
  return { ...result, calls, directory };
}

test("prebuilt native library bypasses Cargo and restores the caller environment", () => {
  const result = runHelper("success", true);
  assert.equal(result.status, 0, result.output);
  assert.equal(result.calls.length, 1);
  assert.equal(result.calls[0].cargoCalls, 0);
  assert.equal(result.calls[0].ffi, result.directory);
  assert.deepEqual(result.calls[0].arguments, ["--test", "dist/w365-fixture.js"]);
});

test("missing prebuilt library fails loudly without invoking Node or rebuilding", () => {
  const result = runHelper("missing", true);
  assert.notEqual(result.status, 0);
  assert.match(result.output, /W365 Node fixture native library is missing/);
  assert.equal(result.calls.length, 0);
});

test("omitting NativeDirectory preserves the existing isolated debug build", () => {
  const result = runHelper("success", false);
  assert.equal(result.status, 0, result.output);
  assert.equal(result.calls[0].cargoCalls, 1);
  assert.equal(result.calls[0].ffi, join(scratch, "src", "target", "w365-sdk-fixture", "debug"));
});

test("build and Node failures propagate while restoring environment overrides", () => {
  for (const [mode, prebuilt, message] of [
    ["build-failure", false, /W365 Node fixture native build failed/],
    ["node-failure", true, /W365 Node Dev JSON fixture failed/],
  ]) {
    const result = runHelper(mode, prebuilt);
    assert.notEqual(result.status, 0);
    assert.match(result.output, message);
    assert.doesNotMatch(result.output, /leaked environment/);
  }
});

test("artifact staging requires the FFI library and copies only known runtime files", () => {
  const stage = blocks(jobs, "pwsh").find(body => body.includes("$nativeLibrary"));
  const release = join(scratch, "stage-target", "test-triplet", "release");
  const output = join(scratch, "staged");
  mkdirSync(release, { recursive: true });
  mkdirSync(output);
  const body = stage.replaceAll("$(CARGO_TARGET_DIR)", join(scratch, "stage-target"))
    .replaceAll("$(targetTriple)", "test-triplet")
    .replaceAll("$(fixtureOutputDirectory)", output);
  const missing = runPowerShell(body);
  assert.notEqual(missing.status, 0);
  assert.match(missing.output, /fixture native library is missing/);
  for (const name of [library, "wslcsdk.dll", "mxc-wslc-gateway.tar", "shipping.exe", "mxc_ffi.pdb"]) {
    writeFileSync(join(release, name), "");
  }
  const result = runPowerShell(body);
  assert.equal(result.status, 0, result.output);
  assert.deepEqual(readdirSync(output).sort(), [library, "wslcsdk.dll", "mxc-wslc-gateway.tar"].sort());
});

test("moved Windows fixture keeps discovery checks, fresh executor and ignored fixtures", {
  skip: process.platform !== "win32",
}, () => {
  const native = blocks(steps, "pwsh").find(body => body.includes("$tests = cargo"));
  const triplet = "x86_64-pc-windows-msvc";
  const target = join(scratch, "native-target");
  const release = join(target, triplet, "release");
  mkdirSync(release, { recursive: true });
  writeFileSync(join(release, "wxc-exec.exe"), "");
  const body = native.replaceAll("${{ parameters.targetTriple }}", triplet)
    .replaceAll("$(CARGO_TARGET_DIR)", target);
  const names = [
    "lifecycle_contract_and_recovery_fixture", "transport_deadlines_fixture",
    "lifecycle_fresh_executor_fixture", "readiness_contract_fixture",
    "execution::native_execution_streams_fixture", "execution::native_execution_backpressure_fixture",
    "execution::native_execution_failure_and_disposal_fixture",
    "execution::execution_upgrade_validation_fixture", "execution::execution_fresh_executor_fixture",
  ];
  for (const omit of ["", "execution::execution_fresh_executor_fixture"]) {
    const result = runPowerShell(`
function cargo {
    if ($args -contains '--no-default-features' -or $args -notcontains '--release' -or $args -notcontains 'test-support') {
        throw 'Fixture build flags changed'
    }
    if ($args -contains '--list') {
        @(${names.filter(name => name !== omit).map(name => quote(`${name}: test`)).join(", ")})
    }
    if ($args -contains '--include-ignored') {
        if (-not (Test-Path -LiteralPath $env:MXC_W365_TEST_EXECUTOR)) { throw 'Executor override missing' }
        Write-Host 'Ran ignored fixtures'
    }
    $global:LASTEXITCODE = 0
}
${body}`);
    if (omit) {
      assert.notEqual(result.status, 0);
      assert.match(result.output, /Missing W365 fixture: execution::execution_fresh_executor_fixture/);
      assert.doesNotMatch(result.output, /Ran ignored fixtures/);
    } else {
      assert.equal(result.status, 0, result.output);
      assert.match(result.output, /Ran ignored fixtures/);
    }
  }
});

test("moved Unix fixture keeps all eight discovery checks and includes ignored fixtures", () => {
  const bash = process.platform === "win32"
    ? join(process.env.ProgramFiles, "Git", "bin", "bash.exe") : "bash";
  if (process.platform === "win32") assert.ok(existsSync(bash), "Git Bash is required for offline Unix script checks");
  const native = blocks(steps, "script")[0]
    .replaceAll("${{ parameters.targetTriple }}", "test-triplet")
    .replaceAll("$(CARGO_TARGET_DIR)", "fixture-output");
  const names = [
    "lifecycle_contract_and_recovery_fixture", "transport_deadlines_fixture",
    "readiness_contract_fixture", "execution::native_execution_streams_fixture",
    "execution::native_execution_backpressure_fixture", "execution::native_execution_failure_and_disposal_fixture",
    "execution::execution_upgrade_validation_fixture", "execution::execution_host_output_fixture",
  ];
  for (const omit of ["", "execution::execution_host_output_fixture"]) {
    const body = `
cargo() {
  [[ " $* " == *" --locked "* && " $* " == *" --release "* &&
     " $* " == *" --features test-support "* && " $* " == *" --target-dir fixture-output "* ]] || return 19
  if [[ " $* " == *" --list "* ]]; then
    printf '%s\\n' ${names.filter(name => name !== omit).map(name => `'${name}: test'`).join(" ")}
  elif [[ " $* " == *" --include-ignored "* ]]; then
    echo 'Ran ignored fixtures'
  fi
}
${native}
`;
    const result = spawnSync(bash, ["--noprofile", "--norc", "-c", body], {
      cwd: root, encoding: "utf8", timeout: 30_000,
    });
    assert.ifError(result.error);
    if (omit) {
      assert.notEqual(result.status, 0);
      assert.doesNotMatch(result.stdout, /Ran ignored fixtures/);
    } else {
      assert.equal(result.status, 0, result.stderr);
      assert.match(result.stdout, /Ran ignored fixtures/);
    }
  }
});
