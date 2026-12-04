#!/usr/bin/env node
// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

const { createHash } = require("node:crypto");
const { readFileSync } = require("node:fs");
const { resolve } = require("node:path");
const {
  checkPackageLocks,
  hasSha512Integrity,
} = require("../versioning/check-package-lock-integrity");

const registry =
  "https://pkgs.dev.azure.com/shine-oss/mxc/_packaging/MxcDependencies/npm/registry/";

async function checkNpmFeed(repoRoot, feedRegistry = registry) {
  const { files, issues } = checkPackageLocks(repoRoot);
  if (issues.length > 0) {
    throw new Error(issues.join("\n"));
  }
  if (files.length === 0) {
    throw new Error("No tracked package-lock.json files found.");
  }

  const packages = new Map();
  for (const file of files) {
    const lockfile = JSON.parse(readFileSync(resolve(repoRoot, file), "utf8"));
    for (const entry of Object.values(lockfile.packages)) {
      if (!URL.canParse(entry.resolved)) continue;
      const source = new URL(entry.resolved);
      if (source.hostname.toLowerCase() !== "registry.npmjs.org") continue;
      const url = `${feedRegistry}${source.pathname.slice(1)}`;
      const hashes = new Set(
        entry.integrity.split(/\s+/)
          .filter(hasSha512Integrity)
          .map((token) => Buffer.from(
            token.slice("sha512-".length).split("?", 1)[0], "base64"
          ).toString("base64"))
      );
      if (packages.has(url)) {
        const previous = packages.get(url);
        for (const hash of hashes) {
          if (!previous.has(hash)) hashes.delete(hash);
        }
        if (hashes.size === 0) {
          throw new Error(`Conflicting locked integrity for ${url} in ${file}.`);
        }
      }
      packages.set(url, hashes);
    }
  }

  const pending = [...packages];
  const failures = [];
  await Promise.all(Array.from({ length: Math.min(8, pending.length) }, async () => {
    while (pending.length > 0) {
      const [url, hashes] = pending.shift();
      try {
        const response = await fetch(url, { signal: AbortSignal.timeout(30_000) });
        if (!response.ok) {
          await response.body?.cancel();
          throw new Error(`HTTP ${response.status}`);
        }
        const hash = createHash("sha512");
        for await (const chunk of response.body) hash.update(chunk);
        if (!hashes.has(hash.digest("base64"))) {
          throw new Error("download does not match the locked SHA-512 integrity");
        }
      } catch (error) {
        failures.push(`${url}: ${error.message}`);
      }
    }
  }));
  if (failures.length > 0) {
    throw new Error(failures.sort().join("\n"));
  }
  return { files: files.length, packages: packages.size };
}

if (require.main === module) {
  checkNpmFeed(resolve(__dirname, "../..")).then(({ files, packages }) => {
    console.log(`MxcDependencies npm check passed: ${packages} packages in ${files} lockfiles.`);
  }).catch((error) => {
    console.error(`MxcDependencies npm check FAILED:\n${error.message}`);
    console.error(
      "Missing versions must be available upstream and cached by a feed Contributor before retrying. " +
      "See docs/development/build-and-test/pull-requests.md#dependency-feed-check-dependency-feed-check."
    );
    process.exitCode = 1;
  });
}

module.exports = { checkNpmFeed };
