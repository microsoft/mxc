// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

"use strict";

const assert = require("node:assert/strict");
const { mkdtemp, readFile, rm, writeFile } = require("node:fs/promises");
const { tmpdir } = require("node:os");
const { join } = require("node:path");
const { test } = require("node:test");
const { downloadReleaseAsset } = require("../lib/download-release-asset");

const url = "https://example.test/release/asset.zip";

async function downloadFixture(t, responses) {
  const dir = await mkdtemp(join(tmpdir(), "mxc-release-download-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const destination = join(dir, "asset.zip");
  const target = `${destination}.part`;
  const run = t.mock.fn(async (command, args) => {
    assert.equal(command, "curl");
    assert.equal(args.at(-1), url);
    assert.equal(args[args.indexOf("--write-out") + 1], "%{http_code}");
    assert.equal(args[args.indexOf("--output") + 1], target);
    await assert.rejects(readFile(target), { code: "ENOENT" }, "partial transfer left behind");
    const { code, status, data } = responses.shift();
    if (data) await writeFile(target, data);
    if (code) {
      throw Object.assign(new Error("curl failed"), { code, stdout: String(status) });
    }
  });
  const sleep = t.mock.fn(async () => {});

  return {
    download: () => downloadReleaseAsset(url, destination, { run, sleep }),
    destination,
    run,
    sleep,
  };
}

test("restarts the release download after HTTP 618 and a partial transfer", async (t) => {
  const fixture = await downloadFixture(t, [
    { code: 22, status: 618 },
    { code: 18, status: 200, data: "partial asset" },
    { data: "complete asset" },
  ]);
  await fixture.download();
  assert.equal(await readFile(fixture.destination, "utf8"), "complete asset");
  assert.equal(fixture.run.mock.callCount(), 3);
  assert.equal(fixture.sleep.mock.callCount(), 2);
});

test("does not retry a release asset that returns HTTP 404", async (t) => {
  const fixture = await downloadFixture(t, [{ code: 22, status: 404 }]);
  await assert.rejects(fixture.download(), /HTTP 404/);
  assert.equal(fixture.run.mock.callCount(), 1);
  assert.equal(fixture.sleep.mock.callCount(), 0);
});

test("fails after exhausting the HTTP 618 retry budget", async (t) => {
  const fixture = await downloadFixture(t, Array(3).fill({ code: 22, status: 618 }));
  await assert.rejects(fixture.download(), /\(attempt 3\/3\): HTTP 618/);
  assert.equal(fixture.run.mock.callCount(), 3);
  await assert.rejects(readFile(fixture.destination), { code: "ENOENT" });
});
