// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

"use strict";

const { execFile } = require("node:child_process");
const { rename, rm } = require("node:fs/promises");
const { setTimeout: delay } = require("node:timers/promises");
const { promisify } = require("node:util");

const exec = promisify(execFile);
const MAX_ATTEMPTS = 3;
// GitHub release asset downloads can return 618, which curl does not retry by default.
const TRANSIENT_HTTP = new Set([408, 429, 500, 502, 503, 504, 522, 524, 618]);
// DNS, connect, partial transfer, timeout, empty reply, send/receive, and HTTP/2 stream errors.
const TRANSIENT_CURL = new Set([5, 6, 7, 18, 28, 52, 55, 56, 92]);

async function downloadReleaseAsset(url, destination, { run = exec, sleep = delay } = {}) {
  const partial = `${destination}.part`;
  for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
    try {
      await run("curl", [
        "-q", "-fsSL",
        "--connect-timeout", "10",
        "--max-time", "30",
        "--write-out", "%{http_code}",
        "--output", partial,
        "--", url,
      ]);
    } catch (error) {
      await rm(partial, { force: true });
      const status = Number(error.stdout);
      const httpError = error.code === 22 && status >= 400;
      const retryable = httpError
        ? TRANSIENT_HTTP.has(status)
        : TRANSIENT_CURL.has(error.code);
      const reason = httpError
        ? `HTTP ${status}`
        : `curl error ${error.code}: ${error.stderr?.trim() || error.message}`;

      if (!retryable || attempt === MAX_ATTEMPTS) {
        throw new Error(
          `Could not download ${url} (attempt ${attempt}/${MAX_ATTEMPTS}): ${reason}`,
          { cause: error },
        );
      }

      const waitMs = 1000 * 2 ** (attempt - 1);
      console.warn(
        `Download attempt ${attempt}/${MAX_ATTEMPTS} failed for ${url}: ${reason}; ` +
          `retrying in ${waitMs}ms`,
      );
      await sleep(waitMs);
      continue;
    }
    await rename(partial, destination);
    return;
  }
}

module.exports = { downloadReleaseAsset };
