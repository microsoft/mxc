// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

const test = require("node:test");
const assert = require("node:assert/strict");
const { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } = require("node:fs");
const { tmpdir } = require("node:os");
const { join, resolve } = require("node:path");
const { spawnSync } = require("node:child_process");
const { stripVTControlCharacters } = require("node:util");

const root = resolve(__dirname, "..", "..");
const workflowName = "W365.Fixture.Test.Job.yml";
const workflow = readFileSync(join(root, ".github", "workflows", workflowName), "utf8");
const commonCases = [
  "loopback_tls_fixture_serves_both_address_families",
  "lifecycle_contract_and_recovery_fixture",
  "transport_deadlines_fixture",
  "readiness_contract_fixture",
  "execution::native_execution_streams_fixture",
  "execution::native_execution_backpressure_fixture",
  "execution::native_execution_failure_and_disposal_fixture",
  "execution::execution_upgrade_validation_fixture",
];

function scalar(value) {
  return value.replace(/[ \t]+#.*$/, "").trim().replace(/^(['"])(.*)\1$/, "$2");
}

function matrixEntries(text) {
  const entries = [];
  let entry, indent;
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim() || line.trimStart().startsWith("#")) continue;
    const field = line.match(
      /^([ \t]*)(-[ \t]+)?(arch|runner|target|features|name_label|os_label|node_version):[ \t]*(.*)$/
    );
    if (field?.[2]) {
      entry = {};
      indent = field[1].length;
      entries.push(entry);
    } else if (entry && line.search(/\S/) <= indent) {
      entry = undefined;
    }
    if (entry && field) entry[field[3]] = scalar(field[4]);
  }
  return entries;
}

function matrixFixture(entries) {
  return "strategy:\n  matrix:\n    include:\n" + [...entries].reverse().map(entry =>
    Object.entries(entry).reverse().map(([key, value], index) =>
      `${index === 0 ? "        - " : "          "}${key}: '${value}'`
    ).join("\n")
  ).join("\n\n") + "\n";
}

function assertWindowsLanes(workflows) {
  for (const text of workflows) {
    const lanes = matrixEntries(text).map(({ arch, runner, target, features }) => ({
      arch, runner, target, features: [...new Set((features || "").split(/\s+/))].sort(),
    })).sort((a, b) => a.arch.localeCompare(b.arch));
    assert.deepEqual(lanes, [
      { arch: "arm64", runner: "windows-11-arm", target: "aarch64-pc-windows-msvc",
        features: ["isolation_session", "wslc"] },
      { arch: "x64", runner: "windows-2025", target: "x86_64-pc-windows-msvc",
        features: ["hyperlight", "isolation_session", "microvm", "wslc"] },
    ]);
  }
}

function fixtureStep() {
  const match = workflow.match(
    /      - name: Test W365 lifecycle and execution with trusted TLS fixtures\r?\n        run: \|\r?\n([\s\S]*?)\r?\n  result:/
  );
  assert.ok(match, "the native fixture step must exist");
  return match[1].replace(/^          /gm, "");
}

function runFixture(target, mode = "") {
  const directory = mkdtempSync(join(tmpdir(), "mxc-w365-ci-"));
  const script = join(directory, "fixture.ps1");
  const windows = target.endsWith("-windows-msvc");
  const cases = [
    ...commonCases,
    ...(windows
      ? ["lifecycle_fresh_executor_fixture", "execution::execution_fresh_executor_fixture"]
      : ["execution::execution_host_output_fixture"]),
  ];
  writeFileSync(script, `
$ErrorActionPreference = 'Stop'
$global:cases = @($env:MXC_CI_W365_CASES | ConvertFrom-Json)
function global:cargo {
    $arguments = @($args)
    foreach ($required in '--locked', '--target', '--target-dir', '--features', 'test-support') {
        if ($arguments -notcontains $required) { throw "Missing Cargo argument: $required" }
    }
    $targetIndex = [Array]::IndexOf($arguments, '--target')
    if ($arguments[$targetIndex + 1] -ne $env:MXC_CI_W365_TARGET) { throw 'Wrong target' }
    $directoryIndex = [Array]::IndexOf($arguments, '--target-dir')
    if ($arguments[$directoryIndex + 1] -ne 'target/w365-fixture') { throw 'Fixture build is not isolated' }
    $global:LASTEXITCODE = 0
    if ($arguments[0] -eq 'build') {
        Write-Output "MOCK_BUILD $arguments"
        if ($env:MXC_CI_W365_MODE -eq 'build-failure') {
            $global:LASTEXITCODE = 17
            return
        }
        if ($arguments -contains 'wxc') {
            $bin = Join-Path 'target/w365-fixture' "$env:MXC_CI_W365_TARGET/debug"
            New-Item -ItemType Directory -Path $bin -Force | Out-Null
            New-Item -ItemType File -Path (Join-Path $bin 'wxc-exec.exe') | Out-Null
        } elseif ($arguments -notcontains 'w365_execution') {
            throw 'Unexpected build target'
        }
        return
    }
    if ($arguments -notcontains 'w365_lifecycle') { throw 'Wrong integration target' }
    if ($arguments -contains '--list') {
        if ($env:MXC_CI_W365_MODE -eq 'discovery-failure') {
            $global:LASTEXITCODE = 19
            return
        }
        foreach ($case in $global:cases) {
            if ($env:MXC_CI_W365_MODE -ne 'missing-discovery' -or $case -ne $global:cases[-1]) {
                Write-Output "\${case}: test"
            }
        }
        return
    }
    foreach ($required in '--include-ignored', '--format', 'pretty', '--color', 'never') {
        if ($arguments -notcontains $required) { throw "Missing test argument: $required" }
    }
    if ($env:MXC_CI_W365_TARGET.EndsWith('-windows-msvc') -and
        -not (Test-Path $env:MXC_W365_TEST_EXECUTOR)) { throw 'Fixture executor was not selected' }
    Write-Output 'MOCK_EXECUTED'
    if ($env:MXC_CI_W365_MODE -eq 'empty-results') { return }
    foreach ($case in $global:cases) {
        if ($case -eq $global:cases[-1]) {
            if ($env:MXC_CI_W365_MODE -eq 'missing-result') { continue }
            if ($env:MXC_CI_W365_MODE -eq 'ignored-result') {
                Write-Output "test $case ... ignored"
                continue
            }
        }
        Write-Output "test $case ... ok"
    }
    if ($env:MXC_CI_W365_MODE -eq 'test-failure') { $global:LASTEXITCODE = 23 }
}
${fixtureStep().replaceAll("${{ matrix.target }}", target)}
`);
  try {
    const result = spawnSync("pwsh", ["-NoLogo", "-NoProfile", "-File", script], {
      cwd: directory,
      env: {
        ...process.env,
        MXC_CI_W365_CASES: JSON.stringify(cases),
        MXC_CI_W365_TARGET: target,
        MXC_CI_W365_MODE: mode,
      },
      encoding: "utf8",
      timeout: 30_000,
    });
    assert.ifError(result.error);
    return {
      status: result.status,
      output: stripVTControlCharacters(result.stdout + result.stderr),
    };
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

test("native fixture coverage retains every build host and stays off artifact dependencies", () => {
  const lanes = matrixEntries(workflow).map(({ runner, target }) => [runner, target]);
  assert.deepEqual(lanes.sort(), [
    ["windows-2025", "x86_64-pc-windows-msvc"],
    ["windows-11-arm", "aarch64-pc-windows-msvc"],
    ["ubuntu-24.04", "x86_64-unknown-linux-gnu"],
    ["ubuntu-26.04", "x86_64-unknown-linux-gnu"],
    ["ubuntu-24.04-arm", "aarch64-unknown-linux-gnu"],
    ["ubuntu-26.04-arm", "aarch64-unknown-linux-gnu"],
    ["macos-15", "aarch64-apple-darwin"],
  ].sort());
  for (const entry of ["Build.yml", "Validation.Tests.Scheduled.yml"]) {
    const text = readFileSync(join(root, ".github", "workflows", entry), "utf8");
    const caller = text.match(/^  w365-fixture-tests:\r?\n((?:    [^\r\n]*(?:\r?\n|$))+)/m);
    assert.ok(caller, `${entry} must run W365 fixtures`);
    assert.match(caller[1], /needs: dependency-feed-check/);
    assert.ok(caller[1].includes(`uses: ./.github/workflows/${workflowName}`));
    assert.doesNotMatch(text, /needs:[^\r\n]*w365-fixture-tests/);
  }
  for (const platform of ["Windows", "Linux", "MacOS"]) {
    const build = readFileSync(join(root, ".github", "workflows", `Build.${platform}.Job.yml`), "utf8");
    assert.doesNotMatch(build, /w365-fixture|--test w365_lifecycle/);
  }
  const manifest = readFileSync(join(root, "src", "mxc-sdk", "Cargo.toml"), "utf8");
  assert.match(manifest, /\[\[test\]\]\r?\nname = "w365_lifecycle"\r?\npath = "tests\/w365_lifecycle.rs"\r?\nrequired-features = \["test-support"\]/);
  const result = workflow.slice(workflow.indexOf("\n  result:"));
  assert.match(result, /name: W365 fixtures/);
  assert.match(result, /needs: fixture-tests/);
  assert.match(result, /if: \$\{\{ always\(\) \}\}/);
  assert.match(result, /FIXTURE_RESULT: \$\{\{ needs.fixture-tests.result \}\}/);
  assert.match(result, /test "\$FIXTURE_RESULT" = success/);
});

for (const target of [
  "x86_64-pc-windows-msvc",
  "aarch64-pc-windows-msvc",
  "x86_64-unknown-linux-gnu",
  "aarch64-unknown-linux-gnu",
  "aarch64-apple-darwin",
]) {
  test(`fixture step builds isolated helpers and requires every ${target} case to pass`, () => {
    const result = runFixture(target);
    assert.equal(result.status, 0, result.output);
    assert.match(result.output, /MOCK_BUILD .*--example w365_execution/);
    assert.equal((result.output.match(/MOCK_EXECUTED/g) || []).length, 1);
    assert.equal(/MOCK_BUILD .* -p wxc /.test(result.output), target.endsWith("-windows-msvc"));
  });
}

for (const [mode, error] of [
  ["build-failure", /Building the W365 fixture executor failed/],
  ["discovery-failure", /Listing W365 fixtures failed/],
  ["missing-discovery", /Missing required W365 fixture/],
  ["test-failure", /W365 fixtures failed/],
  ["missing-result", /Required W365 fixture did not pass/],
  ["ignored-result", /Required W365 fixture did not pass/],
  ["empty-results", /Required W365 fixture did not pass/],
]) {
  test(`fixture step rejects ${mode}`, () => {
    const result = runFixture("x86_64-pc-windows-msvc", mode);
    assert.notEqual(result.status, 0, result.output);
    assert.match(result.output, error);
  });
}

test("Unix fixture discovery requires the host-output regression", () => {
  const result = runFixture("x86_64-unknown-linux-gnu", "missing-discovery");
  assert.notEqual(result.status, 0, result.output);
  assert.match(result.output, /Missing required W365 fixture: execution::execution_host_output_fixture/);
});

test("Windows workspace suites preserve release features and run independently of packaging", () => {
  const tests = readFileSync(join(root, ".github", "workflows", "Test.Windows.Job.yml"), "utf8");
  const builds = readFileSync(join(root, ".github", "workflows", "Build.Windows.Job.yml"), "utf8");
  const shared = readFileSync(join(root, ".github", "workflows", "Build.Windows.Shared.Job.yml"), "utf8");
  assertWindowsLanes([tests, builds, shared]);
  assert.match(tests, /MXC_W365_TEST_OPENSSL=\$openssl/);
  assert.match(shared, /Force hyperlight-host rebuild/);
  for (const consumer of [tests, builds]) {
    assert.match(consumer, /name: windows-build-snapshot-\$\{\{ matrix.target \}\}/);
    assert.match(consumer, /cargo-build-snapshot\.ps1 -Mode Restore/);
    assert.doesNotMatch(consumer, /cargo clean/);
  }
  const commands = (text) => [...text.matchAll(
    /      - name: (Build|Build module lifetime regression fixture|Test)\r?\n        run: ([\s\S]*?)(?=\r?\n\r?\n|$)/g
  )].map(([, name, command]) => [name, command.replace(/\s+/g, " ").trim()]);
  assert.deepEqual(commands(tests), [
    ["Test", 'cargo test --locked --release --target ${{ matrix.target }} --no-default-features --features "${{ matrix.features }}"'],
  ]);
  assert.doesNotMatch(tests, /cargo build/);
  assert.doesNotMatch(tests, /fixture-build-result|FIXTURE_RESULT|windows-module-lifetime-fixture/);
  const testPosition = tests.search(/^[ \t]*- name: Test[ \t]*\r?$/m);
  const fixturePosition = tests.search(/^[ \t]*- name: Require the fixture library and debug symbols[ \t]*\r?$/m);
  const nvxPosition = tests.search(/^[ \t]*- name: Require NVX module lifetime regression[ \t]*\r?$/m);
  assert.ok(testPosition >= 0 && fixturePosition > testPosition && nvxPosition > fixturePosition,
    "the full suite must build its own fixture before output checks and the minimal-feature NVX gate");
  assert.doesNotMatch(builds, /- name: Test\r?\n/);
  assert.match(tests, /needs: test\r?\n +if: \$\{\{ always\(\) \}\}/);
  assert.match(tests, /TEST_RESULT: \$\{\{ needs.test.result \}\}/);
  assert.match(tests, /test "\$TEST_RESULT" = success/);
  for (const entry of ["Build.yml", "Validation.Tests.Scheduled.yml"]) {
    const text = readFileSync(join(root, ".github", "workflows", entry), "utf8");
    const caller = text.match(/^  windows-workspace-tests:\r?\n((?:    [^\r\n]*(?:\r?\n|$))+)/m);
    assert.ok(caller, `${entry} must run both Windows workspace suites`);
    assert.match(caller[1], /needs: windows-build/);
    assert.match(caller[1], /if: \$\{\{ always\(\) && !cancelled\(\) \}\}/);
    assert.match(caller[1], /uses: \.\/\.github\/workflows\/Test\.Windows\.Job\.yml/);
    assert.match(caller[1], /production-build-result: \$\{\{ needs.windows-build.result \}\}/);
    assert.doesNotMatch(text, /needs:[^\r\n]*windows-workspace-tests/);
    assert.match(text, /windows-build:\r?\n +needs: dependency-feed-check\r?\n +uses: \.\/\.github\/workflows\/Build\.Windows\.Shared\.Job\.yml/);
    assert.doesNotMatch(text, /windows-fixture-build|Build\.Windows\.Fixtures\.Job\.yml/);
  }
});

test("Windows matrix coverage permits reformatting but rejects lost hosts or features", () => {
  const text = readFileSync(join(root, ".github", "workflows", "Test.Windows.Job.yml"), "utf8");
  const entries = matrixEntries(text);
  const reformatted = entries.map(entry => ({
    ...entry, features: entry.features.split(/\s+/).reverse().join(" "),
  }));
  assertWindowsLanes([matrixFixture(reformatted).replace(/\n/g, "\r\n")]);
  assert.throws(() => assertWindowsLanes([matrixFixture(entries.slice(1))]));
  assert.throws(() => assertWindowsLanes([matrixFixture(entries.map(entry => ({
    ...entry, features: entry.features.replace(/\bmicrovm\b/, ""),
  })))]));
});

test("Windows workspace gates reject a failed production build even with artifacts from an earlier attempt", () => {
  const workflow = readFileSync(join(root, ".github", "workflows", "Test.Windows.Job.yml"), "utf8");
  const step = workflow.match(
    /      - name: Require the production build to succeed[\s\S]*?        run: \|\r?\n([\s\S]*?)(?=\r?\n      - uses:)/
  );
  assert.ok(step);
  assert.match(workflow, /PRODUCTION_RESULT: \$\{\{ inputs.production-build-result \}\}/);
  for (const production of ["success", "failure", "cancelled", "skipped"]) {
    const result = spawnSync("pwsh", ["-NoLogo", "-NoProfile", "-Command", step[1].replace(/^          /gm, "")], {
      env: { ...process.env, PRODUCTION_RESULT: production },
      encoding: "utf8",
      timeout: 30_000,
    });
    assert.ifError(result.error);
    const success = production === "success";
    assert.equal(result.status === 0, success, result.stdout + result.stderr);
    if (!success) {
      assert.match(stripVTControlCharacters(result.stderr), /Windows production build did not succeed:/);
    }
  }
});

test("the workspace consumer requires both its fixture DLL and PDB before the NVX gate", () => {
  const workflow = readFileSync(join(root, ".github", "workflows", "Test.Windows.Job.yml"), "utf8");
  const step = workflow.match(
    /      - name: Require the fixture library and debug symbols[\s\S]*?        run: \|\r?\n([\s\S]*?)(?=\r?\n      - name:)/
  );
  assert.ok(step);
  for (const missing of ["", "module_lifetime_fixture.dll", "module_lifetime_fixture.pdb"]) {
    const directory = mkdtempSync(join(tmpdir(), "mxc-module-fixture-"));
    try {
      const output = join(directory, "target", "x86_64-pc-windows-msvc", "release", "examples");
      mkdirSync(output, { recursive: true });
      for (const file of ["module_lifetime_fixture.dll", "module_lifetime_fixture.pdb"]) {
        if (file !== missing) writeFileSync(join(output, file), "");
      }
      const result = spawnSync("pwsh", ["-NoLogo", "-NoProfile", "-Command",
        step[1].replace(/^          /gm, "").replaceAll("${{ matrix.target }}", "x86_64-pc-windows-msvc")], {
        cwd: directory, encoding: "utf8", timeout: 30_000,
      });
      assert.ifError(result.error);
      assert.equal(result.status === 0, missing === "", result.stdout + result.stderr);
      if (missing) assert.ok(result.stderr.includes(missing), result.stderr);
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  }
});

test("Windows telemetry starts alongside production and gates downstream validation", () => {
  for (const entry of ["Build.yml", "Validation.Tests.Scheduled.yml"]) {
    const text = readFileSync(join(root, ".github", "workflows", entry), "utf8");
    const job = (name) => {
      const match = text.match(new RegExp(
        `^  ${name}:\\r?\\n((?:    [^\\r\\n]*(?:\\r?\\n|$))+)`, "m"));
      assert.ok(match, `${entry} must run ${name}`);
      return match[1];
    };
    const telemetry = job("windows-telemetry");
    assert.match(telemetry, /needs: dependency-feed-check/);
    assert.match(telemetry, /uses: \.\/\.github\/workflows\/Test\.Windows\.Telemetry\.Job\.yml/);
    assert.match(job("windows"), /needs: windows-build/);
    assert.doesNotMatch(job("windows"), /telemetry/);
    const aggregate = job("windows-validation");
    assert.match(aggregate, /needs: \[windows, windows-telemetry\]/);
    assert.match(aggregate, /if: \$\{\{ always\(\) \}\}/);
    assert.match(aggregate, /ARTIFACT_RESULT: \$\{\{ needs.windows.result \}\}/);
    assert.match(aggregate, /TELEMETRY_RESULT: \$\{\{ needs.windows-telemetry.result \}\}/);
    const script = aggregate.match(/        run: \|\r?\n([\s\S]*)$/);
    assert.ok(script, `${entry} must check both results`);
    for (const [artifact, telemetry] of [
      ["success", "success"],
      ...["failure", "cancelled", "skipped"].flatMap(result => [
        [result, "success"], ["success", result],
      ]),
    ]) {
      const result = spawnSync("pwsh", ["-NoLogo", "-NoProfile", "-Command",
        script[1].replace(/^          /gm, "")], {
        env: { ...process.env, ARTIFACT_RESULT: artifact, TELEMETRY_RESULT: telemetry },
        encoding: "utf8", timeout: 30_000,
      });
      assert.ifError(result.error);
      assert.equal(result.status === 0, artifact === "success" && telemetry === "success",
        `${entry}: artifacts=${artifact}, telemetry=${telemetry}\n${result.stdout}${result.stderr}`);
    }
    if (entry === "Build.yml") {
      assert.match(job("package-npm-sdk"), /needs: \[package-lock-check, windows-validation, linux, macos\]/);
    } else {
      for (const name of ["test-nightly", "test-weekly"]) {
        assert.match(job(name), /needs: \[windows-validation, linux, macos, windows-sdk-bundle\]/);
        assert.match(job(name), /needs.windows-validation.result == 'success'/);
      }
    }
  }
});

test("the validation runbook dispatches the canonical workflow with a supported plan", () => {
  const document = readFileSync(join(root, "docs", "development", "build-and-test",
    "ci-validation-infrastructure.md"), "utf8");
  const section = document.match(
    /## Testing Your Changes to the Validation Infrastructure\r?\n([\s\S]*?)(?=\r?\n## )/);
  assert.ok(section);
  const example = section[1].match(/```powershell\r?\n([\s\S]*?)```/);
  assert.ok(example, "dispatch the existing workflow rather than copying its job graph");
  const result = spawnSync("pwsh", ["-NoLogo", "-NoProfile", "-Command", `
$ErrorActionPreference = 'Stop'
function gh { ConvertTo-Json -Compress -InputObject @($args) }
${example[1]}
`], { encoding: "utf8", timeout: 30_000 });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stdout + result.stderr);
  const args = JSON.parse(result.stdout);
  assert.deepEqual(args.slice(0, 3), ["workflow", "run", "Validation.Tests.Scheduled.yml"]);
  const value = flag => {
    const index = args.indexOf(flag);
    assert.ok(index >= 0 && args[index + 1] && !args[index + 1].startsWith("-"), flag);
    return args[index + 1];
  };
  assert.equal(value("--repo"), "microsoft/mxc");
  value("--ref");
  const plan = value("-f").match(/^plan=(.+)$/);
  assert.ok(plan);
  const scheduled = readFileSync(join(root, ".github", "workflows", args[2]), "utf8");
  const dispatch = scheduled.match(/  workflow_dispatch:\r?\n([\s\S]*?)(?=^\S)/m);
  assert.ok(dispatch);
  const choices = [...dispatch[1].matchAll(/^[ \t]*-[ \t]+([a-z0-9-]+)[ \t]*\r?$/gm)]
    .map(match => match[1]);
  assert.ok(choices.includes(plan[1]), `unsupported dispatch plan: ${plan[1]}`);
});

test("default release telemetry tests run once per architecture off the artifact path", () => {
  const artifact = readFileSync(join(root, ".github", "workflows", "Build.Windows.Job.yml"), "utf8");
  const telemetry = readFileSync(join(root, ".github", "workflows", "Test.Windows.Telemetry.Job.yml"), "utf8");
  assert.doesNotMatch(artifact, /--lib mxc_common::telemetry::(?:consent|policy)/);
  assert.doesNotMatch(telemetry, /download-artifact|windows-build-snapshot|needs:/);
  const step = telemetry.match(
    /      - name: Test telemetry consent and policy in release mode\r?\n([\s\S]*)$/
  );
  assert.ok(step, "both default-feature release checks must remain required");
  assert.match(step[1], /working-directory: src/);
  assert.match(step[1], /CARGO_TARGET_DIR: target\/telemetry-component-check/);
  for (const module of ["consent", "policy"]) {
    const command = "cargo test --locked --release --target " +
      "${{ matrix.target }} -p mxc-sdk --lib mxc_common::telemetry::" + module;
    assert.equal(telemetry.split(command).length - 1, 1, `${module} must run exactly once per matrix host`);
  }
  assert.doesNotMatch(step[1], /--features|--all-features|--no-default-features/);
  assert.match(telemetry, /runner: windows-2025\r?\n +target: x86_64-pc-windows-msvc/);
  assert.match(telemetry, /runner: windows-11-arm\r?\n +target: aarch64-pc-windows-msvc/);
  assert.match(telemetry, /run: \.\\scripts\\ci\\check-telemetry-component\.ps1/);
  assert.match(telemetry, /workspaces: src -> target\/telemetry-component-check/);
  assert.match(telemetry, /key: telemetry-component-\$\{\{ matrix.arch \}\}/);
});

function assertConsumerCaches(workspace, artifact) {
  const keys = [];
  for (const [workflow, field] of [[workspace, "shared-key"], [artifact, "key"]]) {
    const cache = workflow.match(
      /      - uses: Swatinem\/rust-cache@[^\r\n]+\r?\n([\s\S]*?)(?=\r?\n      - name:)/
    );
    assert.ok(cache, "the consumer dependency cache must exist");
    const value = (name) => {
      const match = cache[1].match(new RegExp(`^[ \\t]*${name}:[ \\t]*(.*)$`, "m"));
      assert.ok(match, `${name} must be configured`);
      return scalar(match[1]);
    };
    assert.equal(value("workspaces").replace(/\s+/g, ""), "src->target");
    const key = value(field).replace(/\$\{\{\s*matrix\.target\s*\}\}/g, "${{ matrix.target }}");
    assert.ok(key.includes("${{ matrix.target }}"), "cache identity must distinguish target architectures");
    keys.push(key);
    assert.equal(value("cache-targets"), "true");
    assert.equal(value("cache-on-failure"), "false");
    assert.doesNotMatch(cache[1], /cache-(?:all|workspace)-crates:\s*['"]?true/);
    assert.ok(workflow.indexOf("Restore shared Windows build") > workflow.indexOf(cache[0]),
      "restore compatible production outputs after the consumer dependency cache");
  }
  assert.notEqual(keys[0], keys[1], "workspace and artifact dependency caches must stay separate");
}

test("Windows consumers retain compiled dependencies under separate test-variant cache keys", () => {
  assertConsumerCaches(
    readFileSync(join(root, ".github", "workflows", "Test.Windows.Job.yml"), "utf8"),
    readFileSync(join(root, ".github", "workflows", "Build.Windows.Job.yml"), "utf8"));
});

test("consumer cache checks allow namespace changes but reject shared or unscoped identities", () => {
  const workspace = readFileSync(join(root, ".github", "workflows", "Test.Windows.Job.yml"), "utf8");
  const artifact = readFileSync(join(root, ".github", "workflows", "Build.Windows.Job.yml"), "utf8");
  const key = (text, field, value) => text.replace(
    new RegExp(`(^[ \\t]*${field}:)[^\\r\\n]*`, "m"), `$1 '${value}'`);
  const renamed = key(workspace, "shared-key", "workspace-${{matrix.target}}-v99");
  assertConsumerCaches(renamed, key(artifact, "key", "artifact-${{ matrix.target }}-v42"));
  assert.throws(() => assertConsumerCaches(renamed,
    key(artifact, "key", "workspace-${{ matrix.target }}-v99")));
  assert.throws(() => assertConsumerCaches(key(workspace, "shared-key", "all-targets"), artifact));
  assert.throws(() => assertConsumerCaches(workspace.replace("cache-targets: true", "cache-targets: false"),
    artifact));
});

test("cached Windows producers regenerate Hyperlight assets after restore and before build", () => {
  for (const [file, buildName] of [
    ["Build.Windows.Shared.Job.yml", "Build"],
  ]) {
    const workflow = readFileSync(join(root, ".github", "workflows", file), "utf8");
    const cleanup = workflow.match(
      /      - name: Force hyperlight-host rebuild \(cache workaround\)\r?\n +if: matrix.target == 'x86_64-pc-windows-msvc'\r?\n +shell: pwsh\r?\n +run: ([^\r\n]+)/
    );
    assert.ok(cleanup, `${file} must regenerate assets missing from a restored target cache`);
    assert.equal(cleanup[1],
      "cargo clean --release --target ${{ matrix.target }} -p hyperlight-host");
    const position = workflow.indexOf(cleanup[0]);
    assert.ok(workflow.lastIndexOf("uses: Swatinem/rust-cache") < position, file);
    assert.ok(workflow.indexOf(`      - name: ${buildName}`) > position, file);
  }
});

test("shared Windows snapshots transfer compressed data and its bound metadata without recompression", () => {
  const shared = readFileSync(join(root, ".github", "workflows", "Build.Windows.Shared.Job.yml"), "utf8");
  assert.match(shared, /windows-build\.tar\.zst\r?\n +\$\{\{ runner.temp \}\}\/windows-build\.tar\.zst\.json/);
  assert.match(shared, /compression-level: 0/);
  for (const name of ["Test.Windows.Job.yml", "Build.Windows.Job.yml"]) {
    const consumer = readFileSync(join(root, ".github", "workflows", name), "utf8");
    assert.ok(consumer.includes("windows-build\\windows-build.tar.zst"), name);
  }
});

function assertNodeHosts(integration) {
  const lanes = matrixEntries(integration).map(({ os_label, runner, node_version }) => {
    const version = node_version?.match(/^v?(\d+)(?:\.\d+){0,2}$/);
    assert.ok(version, `unsupported Node version: ${node_version}`);
    return [os_label, runner, Number(version[1])];
  });
  assert.deepEqual(lanes.sort(), [
    ["windows", "windows-latest", 24],
    ["windows", "windows-latest", 26],
    ["linux", "ubuntu-24.04", 24],
    ["linux", "ubuntu-26.04", 24],
    ["macos", "macos-26", 24],
  ].sort());
}

test("Node host coverage tolerates patch updates and harmless matrix formatting", () => {
  const integration = readFileSync(join(root, ".github", "workflows", "SDK.Integration.Test.Job.yml"), "utf8");
  const entries = matrixEntries(integration);
  const updated = entries.map((entry, index) => ({
    ...entry, name_label: `host label ${index}`,
    node_version: `${entry.node_version.split(".")[0]}.99.1`,
  }));
  assertNodeHosts(matrixFixture(updated).replace(/\n/g, "\r\n"));
  assert.throws(() => assertNodeHosts(matrixFixture(entries.filter(entry =>
    !entry.node_version.startsWith("26")))));
  assert.throws(() => assertNodeHosts(matrixFixture(entries.map(entry => ({
    ...entry, runner: entry.runner === "ubuntu-26.04" ? "ubuntu-24.04" : entry.runner,
  })))));
});

test("Windows Node versions share one early native fixture build without changing Unix hosts", () => {
  const build = readFileSync(join(root, ".github", "workflows", "Build.yml"), "utf8");
  const producer = readFileSync(join(root, ".github", "workflows", "W365.Node.Fixture.Build.Job.yml"), "utf8");
  const integration = readFileSync(join(root, ".github", "workflows", "SDK.Integration.Test.Job.yml"), "utf8");
  assert.match(build, /w365-node-fixture-build:\r?\n +needs: dependency-feed-check\r?\n +uses: .*W365.Node.Fixture.Build.Job.yml/);
  assert.match(build, /sdk-integration-tests:\r?\n +needs: \[package-lock-check, package-npm-sdk, w365-node-fixture-build\]\r?\n +if: \$\{\{ always\(\) && !cancelled\(\) \}\}/);
  assert.match(build, /windows-fixture-result: \$\{\{ needs.w365-node-fixture-build.result \}\}/);
  assert.match(integration, /FIXTURE_RESULT: \$\{\{ inputs.windows-fixture-result \}\}/);
  assert.match(integration, /if \(\$env:FIXTURE_RESULT -ne 'success'\) \{\r?\n +throw "Windows fixture producer did not succeed:/);
  assert.match(producer, /runs-on: windows-latest/);
  assert.match(producer, /run-w365-node-fixture.ps1 -BuildOnly/);
  assert.match(producer, /workspaces: src -> target\/w365-sdk-fixture/);
  assert.match(producer, /name: w365-node-fixture-windows/);
  assert.match(producer, /path: src\/target\/w365-sdk-fixture\/debug\/mxc_ffi.dll/);
  assert.match(producer, /if-no-files-found: error/);
  assert.doesNotMatch(producer, /--release|setup-windows-linker/);
  assert.match(integration, /setup-rust-toolchain@[^\r\n]+\r?\n +if: matrix.os_label != 'windows'/);
  assert.match(integration, /name: Download the shared Windows native fixture\r?\n +if: matrix.os_label == 'windows'/);
  assert.match(integration, /run-w365-node-fixture.ps1 -NativeDirectory/);
  assert.match(integration, /name: Test W365 Dev JSON with an isolated native TLS fixture\r?\n +if: matrix.os_label != 'windows'/);
  assertNodeHosts(integration);
});

function runNodeFixture(mode) {
  const directory = mkdtempSync(join(tmpdir(), "mxc-node-fixture-"));
  const helper = join(directory, "scripts", "ci", "run-w365-node-fixture.ps1");
  mkdirSync(join(directory, "scripts", "ci"), { recursive: true });
  mkdirSync(join(directory, "src"));
  mkdirSync(join(directory, "sdk", "node", "tests", "integration", "dist"), { recursive: true });
  copyFileSync(join(root, "scripts", "ci", "run-w365-node-fixture.ps1"), helper);
  writeFileSync(join(directory, "sdk", "node", "tests", "integration", "dist", "w365-fixture.js"), "");
  const script = join(directory, "test.ps1");
  writeFileSync(script, `
$ErrorActionPreference = 'Stop'
$global:builds = 0
$global:tests = 0
$library = if ($IsWindows) { 'mxc_ffi.dll' } elseif ($IsMacOS) { 'libmxc_ffi.dylib' } else { 'libmxc_ffi.so' }
$prebuilt = Join-Path $PSScriptRoot 'downloaded fixture'
New-Item -ItemType Directory -Path $prebuilt | Out-Null
if ($env:MXC_NODE_FIXTURE_MODE -eq 'prebuilt') {
    New-Item -ItemType File -Path (Join-Path $prebuilt $library) | Out-Null
}
function global:cargo {
    if ($env:MXC_NODE_FIXTURE_MODE -in @('prebuilt', 'missing-prebuilt')) { throw 'Prebuilt consumer invoked Cargo' }
    $global:builds++
    $arguments = @($args)
    foreach ($required in 'build', '--locked', '-p', 'mxc_ffi', '--features', 'test-support', '--target-dir') {
        if ($arguments -notcontains $required) { throw "Missing Cargo argument: $required" }
    }
    if ($arguments -contains '--release') { throw 'Fixture profile changed' }
    $global:LASTEXITCODE = 0
    if ($env:MXC_NODE_FIXTURE_MODE -eq 'build-failure') { $global:LASTEXITCODE = 17; return }
    if ($env:MXC_NODE_FIXTURE_MODE -eq 'missing-output') { return }
    $bin = Join-Path $arguments[-1] 'debug'
    New-Item -ItemType Directory -Path $bin -Force | Out-Null
    New-Item -ItemType File -Path (Join-Path $bin $library) | Out-Null
}
function global:node {
    $global:tests++
    if ("$args" -ne '--test dist/w365-fixture.js') { throw 'Wrong fixture selection' }
    if (-not (Test-Path -LiteralPath (Join-Path $env:MXC_FFI_DIR $library))) { throw 'Wrong fixture library' }
    if ($env:MXC_NODE_FIXTURE_MODE -eq 'prebuilt' -and $env:MXC_FFI_DIR -ne $prebuilt) { throw 'Downloaded fixture was not selected' }
    $global:LASTEXITCODE = if ($env:MXC_NODE_FIXTURE_MODE -eq 'test-failure') { 23 } else { 0 }
}
$env:MXC_FFI_DIR = 'original-ffi'
$env:MXC_W365_TEST_OPENSSL = 'original-openssl'
$failed = $false
try {
    if ($env:MXC_NODE_FIXTURE_MODE -in @('prebuilt', 'missing-prebuilt')) {
        & '${helper.replaceAll("'", "''")}' -NativeDirectory $prebuilt
    } elseif ($env:MXC_NODE_FIXTURE_MODE -eq 'build-only') {
        & '${helper.replaceAll("'", "''")}' -BuildOnly
    } else {
        & '${helper.replaceAll("'", "''")}'
    }
} catch {
    $failed = $true
    Write-Output $_.Exception.Message
}
if ($env:MXC_FFI_DIR -ne 'original-ffi' -or $env:MXC_W365_TEST_OPENSSL -ne 'original-openssl') { throw 'Caller environment changed' }
Write-Output "COUNTS builds=$global:builds tests=$global:tests"
if ($failed) { exit 1 }
`);
  try {
    const result = spawnSync("pwsh", ["-NoLogo", "-NoProfile", "-File", script], {
      cwd: directory,
      env: { ...process.env, MXC_NODE_FIXTURE_MODE: mode },
      encoding: "utf8",
      timeout: 30_000,
    });
    assert.ifError(result.error);
    return { status: result.status, output: stripVTControlCharacters(result.stdout + result.stderr) };
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

test("Windows Node consumers reject unsuccessful producers even with a retained artifact", () => {
  const workflow = readFileSync(join(root, ".github", "workflows", "SDK.Integration.Test.Job.yml"), "utf8");
  const step = workflow.match(
    /      - name: Require the Windows fixture producer to succeed[\s\S]*?        run: \|\r?\n([\s\S]*?)(?=\r?\n      - uses:)/
  );
  assert.ok(step);
  for (const conclusion of ["success", "failure", "cancelled", "skipped"]) {
    const result = spawnSync("pwsh", ["-NoLogo", "-NoProfile", "-Command", step[1].replace(/^          /gm, "")], {
      env: { ...process.env, FIXTURE_RESULT: conclusion },
      encoding: "utf8",
      timeout: 30_000,
    });
    assert.ifError(result.error);
    assert.equal(result.status === 0, conclusion === "success", result.stdout + result.stderr);
    if (conclusion !== "success") {
      assert.match(stripVTControlCharacters(result.stderr), /Windows fixture producer did not succeed:/);
    }
  }
});

for (const [mode, status, expected] of [
  ["default", 0, /COUNTS builds=1 tests=1/],
  ["build-only", 0, /COUNTS builds=1 tests=0/],
  ["prebuilt", 0, /COUNTS builds=0 tests=1/],
  ["missing-prebuilt", 1, /W365 Node fixture native library missing:/],
  ["missing-output", 1, /W365 Node fixture native library missing:/],
  ["build-failure", 1, /W365 Node fixture native build failed/],
  ["test-failure", 1, /W365 Node Dev JSON fixture failed/],
]) {
  test(`Node fixture helper preserves isolation, errors and environment in ${mode} mode`, () => {
    const result = runNodeFixture(mode);
    assert.equal(result.status, status, result.output);
    assert.match(result.output, expected);
    assert.doesNotMatch(result.output, /Caller environment changed|Prebuilt consumer invoked Cargo/);
  });
}
