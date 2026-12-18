// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

const test = require("node:test");
const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } = require("node:fs");
const { tmpdir } = require("node:os");
const { join, resolve } = require("node:path");

const root = resolve(__dirname, "..", "..");
const build = readFileSync(join(root, ".github", "workflows", "Build.yml"), "utf8");
const experimental = join(root, ".github", "workflows", "Experimental.Windows.X64.Job.yml");

test("the diagnostic job runs only for PRs after the existing shared build", () => {
  assert.match(build, /x64-performance-experiment:\s*\n\s*if: \$\{\{ github\.event_name == 'pull_request' \}\}/);
  assert.match(build, /x64-performance-experiment:[\s\S]*?needs: windows-build[\s\S]*?Experimental\.Windows\.X64\.Job\.yml/);
  assert.match(build, /windows-workspace-tests:[\s\S]*?uses: \.\/\.github\/workflows\/Test\.Windows\.Job\.yml/);
});

test("x64 variants retain isolated caches and require bundle verification", () => {
  const workflow = readFileSync(experimental, "utf8").replace(/\r\n/g, "\n");
  for (const variant of [
    "cache-normal", "cache-aware", "jobs-4", "jobs-8", "sccache",
    "probe-wslc", "probe-full", "nvx-isolated",
  ]) {
    assert.match(workflow, new RegExp(`name: ${variant}\\b`));
  }
  assert.match(workflow, /runs-on: windows-2025/);
  assert.match(workflow, /github\.sha/);
  assert.match(workflow, /Restore cached staged runtime/);
  assert.match(workflow, /x64-ci-runtime-\$\{\{ matrix\.name \}\}-\$\{\{ github\.sha \}\}/);
  assert.match(workflow, /SCCACHE_GHA_ENABLED: ['"]off['"]/);
  assert.match(workflow, /crate_staged_bundle_opens_and_rejects_an_unverified_library/);
  assert.match(workflow, /signatures_reject_unsigned_tampered_and_other_publishers/);
  assert.match(workflow, /Verify tampered runtime is rejected/);
  assert.match(workflow, /inventory differs/);
  assert.ok(workflow.indexOf("Verify runtime signatures") < workflow.indexOf("Compile workspace tests"));
  assert.ok(workflow.indexOf("Verify tampered runtime is rejected") < workflow.indexOf("Compile workspace tests"));
  assert.match(workflow, /nvx_error_keeps_pending_worker_code_loaded/);
  assert.match(workflow, /module_lifetime_fixture\.dll/);
  assert.match(workflow, /module_lifetime_fixture\.pdb/);
});

test("the tamper gate accepts only the expected failing verifier result",
  { skip: process.platform !== "win32" }, () => {
    const workflow = readFileSync(experimental, "utf8").replace(/\r\n/g, "\n");
    const step = workflow.indexOf("      - name: Verify tampered runtime is rejected");
    const run = workflow.indexOf("        run: |\n", step);
    const end = workflow.indexOf("\n      - name:", run);
    assert.ok(step >= 0 && run >= 0 && end > run);
    const body = workflow.slice(run + "        run: |\n".length, end)
      .split("\n").map((line) => line.slice(10)).join("\n");
    const scratch = mkdtempSync(join(tmpdir(), "mxc-x64-tamper-gate-"));
    try {
      const source = join(scratch, "fixture.rs");
      writeFileSync(source, `
fn main() {
    match std::env::var("MXC_FAKE_VERIFIER").unwrap().as_str() {
        "reject" => { eprintln!("inventory differs"); std::process::exit(1); }
        "accept" => { eprintln!("inventory differs"); }
        _ => { eprintln!("unrelated failure"); std::process::exit(1); }
    }
}
`);
      for (const mode of ["reject", "accept", "other"]) {
        const work = join(scratch, mode, "src");
        const temp = join(scratch, mode, "temp");
        const bundle = join(work, "target", "x86_64-pc-windows-msvc", "release", "aci-edge-sandboxes");
        const deps = join(temp, "x64-ci-verifier", "x86_64-pc-windows-msvc", "release", "deps");
        mkdirSync(bundle, { recursive: true });
        mkdirSync(deps, { recursive: true });
        writeFileSync(join(bundle, "fixture.txt"), "fixture");
        const exe = join(deps, "nvx_bundle_integrity-fixture.exe");
        const compiled = spawnSync("rustc", [source, "-o", exe], { encoding: "utf8", timeout: 60_000 });
        assert.ifError(compiled.error);
        assert.equal(compiled.status, 0, compiled.stdout + compiled.stderr);
        const script = join(scratch, mode, "step.ps1");
        writeFileSync(script, body);
        const escaped = script.replace(/'/g, "''");
        const result = spawnSync("pwsh", ["-NoProfile", "-NonInteractive", "-Command",
          `. '${escaped}'; if (Test-Path variable:\\LASTEXITCODE) { exit $LASTEXITCODE }`], {
          cwd: work, encoding: "utf8", timeout: 60_000,
          env: { ...process.env, RUNNER_TEMP: temp, MXC_FAKE_VERIFIER: mode },
        });
        assert.ifError(result.error);
        if (mode === "reject") {
          assert.equal(result.status, 0, result.stdout + result.stderr);
        } else {
          assert.notEqual(result.status, 0, mode);
          assert.match(result.stdout + result.stderr, /signature gate did not reject/i);
        }
      }
    } finally {
      rmSync(scratch, { recursive: true, force: true });
    }
  });
