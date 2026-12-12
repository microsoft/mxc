#!/usr/bin/env node
// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// Validates that the workspace Cargo.toml version and sdk/node/package.json version
// are in sync.  Run from the repository root:
//
//   node scripts/check-version-sync.js

const { readFileSync } = require("fs");
const { join } = require("path");

const repoRoot = join(__dirname, "..");

const cargoToml = readFileSync(join(repoRoot, "src", "Cargo.toml"), "utf8");
const cargoMatch = cargoToml.match(
  /\[workspace\.package\]\s*\n\s*version\s*=\s*"([^"]+)"/
);
if (!cargoMatch) {
  console.error(
    "ERROR: Could not find [workspace.package] version in src/Cargo.toml"
  );
  process.exit(1);
}
const cargoVersion = cargoMatch[1];

const packageJson = JSON.parse(
  readFileSync(join(repoRoot, "sdk", "node", "package.json"), "utf8")
);
const npmVersion = packageJson.version;

if (cargoVersion !== npmVersion) {
  console.error(
    `ERROR: Version mismatch — src/Cargo.toml has "${cargoVersion}" but sdk/node/package.json has "${npmVersion}"`
  );
  process.exit(1);
}

// The C# SDK version must also track the workspace version.
const csproj = readFileSync(
  join(repoRoot, "sdk", "dotnet", "Microsoft.Mxc.Sdk", "Microsoft.Mxc.Sdk.csproj"),
  "utf8"
);
const csharpMatch = csproj.match(/<Version>([^<]+)<\/Version>/);
if (!csharpMatch) {
  console.error(
    "ERROR: Could not find <Version> in sdk/dotnet/Microsoft.Mxc.Sdk/Microsoft.Mxc.Sdk.csproj"
  );
  process.exit(1);
}
const csharpVersion = csharpMatch[1].trim();
if (cargoVersion !== csharpVersion) {
  console.error(
    `ERROR: Version mismatch — src/Cargo.toml has "${cargoVersion}" but the C# SDK csproj has "${csharpVersion}"`
  );
  process.exit(1);
}

const pythonVersionSource = readFileSync(
  join(repoRoot, "sdk", "python", "src", "mxc", "_version.py"),
  "utf8"
);
const pythonProductVersion = pythonVersionSource.match(/^PRODUCT_VERSION = "([^"]+)"$/m)?.[1];
if (pythonProductVersion !== cargoVersion) {
  console.error(
    `ERROR: Python native product version "${pythonProductVersion}" does not match Cargo "${cargoVersion}"`
  );
  process.exit(1);
}

console.log(`Version sync OK: ${cargoVersion}`);
