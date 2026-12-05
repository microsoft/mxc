// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

const test = require("node:test");
const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const {
  appendFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, utimesSync, writeFileSync,
} = require("node:fs");
const { tmpdir } = require("node:os");
const { join, resolve } = require("node:path");

const root = resolve(__dirname, "..", "..");
const snapshot = join(root, "scripts", "ci", "cargo-build-snapshot.ps1");
const experiment = join(root, "scripts", "ci", "x64-ci-snapshot-experiment.ps1");
const target = "x86_64-pc-windows-msvc";

function run(command, args, cwd) {
  const result = spawnSync(command, args, { cwd, encoding: "utf8", timeout: 60_000 });
  assert.ifError(result.error);
  return result;
}

function fixture() {
  const scratch = mkdtempSync(join(tmpdir(), "mxc-x64-snapshot-"));
  const repository = join(scratch, "repository");
  const release = join(repository, "src", "target", target, "release");
  const profile = join(release, "aci-edge-sandboxes");
  const build = join(release, "build", "aci_edge_sandboxes-fixture", "out", "aci-edge-sandboxes");
  const archive = join(scratch, "snapshot.tar");
  mkdirSync(join(repository, "src"), { recursive: true });
  writeFileSync(join(repository, "src", "source.txt"), "producer source\n");
  for (const bundle of [profile, build]) {
    mkdirSync(join(bundle, "bin"), { recursive: true });
    writeFileSync(join(bundle, "bin", "agent.dll"), "producer runtime\n");
  }
  assert.equal(run("git", ["init", "--quiet"], repository).status, 0);
  assert.equal(run("git", ["add", "src/source.txt"], repository).status, 0);
  const saved = run("pwsh", ["-NoProfile", "-File", snapshot, "-Mode", "Save",
    "-Archive", archive, "-Target", target, "-RepositoryRoot", repository], root);
  assert.equal(saved.status, 0, saved.stdout + saved.stderr);
  return { scratch, repository, archive, profile, build };
}

function restore(f) {
  return run("pwsh", ["-NoProfile", "-File", experiment, "-Archive", f.archive,
    "-Target", target, "-RepositoryRoot", f.repository], root);
}

function setTreeTime(bundle, time) {
  for (const path of [join(bundle, "bin", "agent.dll"), join(bundle, "bin"), bundle]) {
    utimesSync(path, time, time);
  }
}

test("unchanged cached runtime trees keep their file and directory timestamps", () => {
  const f = fixture();
  try {
    const time = new Date("2020-01-02T03:04:05.000Z");
    for (const bundle of [f.profile, f.build]) setTreeTime(bundle, time);
    const restored = restore(f);
    assert.equal(restored.status, 0, restored.stdout + restored.stderr);
    for (const bundle of [f.profile, f.build]) {
      for (const path of [join(bundle, "bin", "agent.dll"), join(bundle, "bin"), bundle]) {
        assert.ok(Math.abs(statSync(path).mtimeMs - time.getTime()) < 2, path);
      }
    }
  } finally {
    rmSync(f.scratch, { recursive: true, force: true });
  }
});

test("different cached runtime bytes are replaced without preserving their timestamp", () => {
  const f = fixture();
  try {
    const file = join(f.profile, "bin", "agent.dll");
    const time = new Date("2001-01-02T03:04:05.000Z");
    writeFileSync(file, "different cached runtime\n");
    setTreeTime(f.profile, time);
    const restored = restore(f);
    assert.equal(restored.status, 0, restored.stdout + restored.stderr);
    assert.equal(readFileSync(file, "utf8"), "producer runtime\n");
    assert.notEqual(statSync(file).mtimeMs, time.getTime());
  } finally {
    rmSync(f.scratch, { recursive: true, force: true });
  }
});

test("an extra cached runtime file is rejected", () => {
  const f = fixture();
  try {
    writeFileSync(join(f.profile, "bin", "unexpected.dll"), "unexpected\n");
    const restored = restore(f);
    assert.notEqual(restored.status, 0);
    assert.match(restored.stdout + restored.stderr, /runtime bundle trees do not match/i);
  } finally {
    rmSync(f.scratch, { recursive: true, force: true });
  }
});

test("a corrupt snapshot is rejected before tracked source is overwritten", () => {
  const f = fixture();
  try {
    const source = join(f.repository, "src", "source.txt");
    writeFileSync(source, "do not overwrite\n");
    appendFileSync(f.archive, Buffer.from([0]));
    const restored = restore(f);
    assert.notEqual(restored.status, 0);
    assert.match(restored.stdout + restored.stderr, /snapshot archive checksum mismatch/i);
    assert.equal(readFileSync(source, "utf8"), "do not overwrite\n");
  } finally {
    rmSync(f.scratch, { recursive: true, force: true });
  }
});

test("a snapshot from another Git checkout is rejected before overwriting source", () => {
  const f = fixture();
  try {
    const source = join(f.repository, "src", "source.txt");
    const head = join(f.repository, ".git", "HEAD");
    writeFileSync(source, "do not overwrite\n");
    writeFileSync(head, "ref: refs/heads/different-checkout\n");
    const restored = restore(f);
    assert.notEqual(restored.status, 0);
    assert.match(restored.stdout + restored.stderr, /snapshot Git input differs/i);
    assert.equal(readFileSync(source, "utf8"), "do not overwrite\n");
    assert.equal(readFileSync(head, "utf8"), "ref: refs/heads/different-checkout\n");
  } finally {
    rmSync(f.scratch, { recursive: true, force: true });
  }
});

test("cached bundle paths cannot redirect restoration through a junction", () => {
  const f = fixture();
  try {
    const source = join(f.repository, "src", "source.txt");
    const build = join(f.repository, "src", "target", target, "release", "build");
    symlinkSync(f.profile, join(build, "aci_edge_sandboxes-redirect"), "junction");
    writeFileSync(source, "do not overwrite\n");
    const restored = restore(f);
    assert.notEqual(restored.status, 0);
    assert.match(restored.stdout + restored.stderr, /reparse point/i);
    assert.equal(readFileSync(source, "utf8"), "do not overwrite\n");
  } finally {
    rmSync(f.scratch, { recursive: true, force: true });
  }
});
