// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

const test = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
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
  const workflow = readFileSync(experimental, "utf8");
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
