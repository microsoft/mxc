// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const scripts = path.resolve(__dirname, "..");
const source = fs.readFileSync(path.join(scripts, "check-dotnet-api-parity.js"), "utf8");
const vocabularies = [
  ["VerboseLoggingOutcomeReason", "CaptureVerboseLoggingOutcomeReason"],
  ["VerboseLoggingProvider", "CaptureVerboseLoggingProvider"],
  ["AccessType", "AccessType"],
  ["ResourceType", "ResourceType"],
  ["NetworkDecisionReason", "NetworkDecisionReason"],
  ["ConfigurationRecommendation", "ConfigurationRecommendation"],
];

function check(transform = (_file, text) => text) {
  const output = [];
  let status = 0;
  const exited = {};
  try {
    vm.runInNewContext(source, {
      __dirname: scripts,
      require(name) {
        if (name !== "fs") return require(name);
        return {
          readFileSync(file, encoding) {
            return transform(file, fs.readFileSync(file, encoding));
          },
        };
      },
      console: { log: text => output.push(text), error: text => output.push(text) },
      process: { exit(code) { status = code; throw exited; } },
    });
  } catch (error) {
    if (error !== exited) throw error;
  }
  return { status, output: output.join("\n") };
}

test("diagnostics parity accepts the current Rust, .NET, and Node definitions", () => {
  assert.equal(check().status, 0);
});

test("diagnostics parity rejects Rust-only additions in every vocabulary", () => {
  for (const [name, nativeName] of vocabularies) {
    const result = check((file, text) =>
      path.basename(file) === (["AccessType", "ResourceType"].includes(name) ? "model.rs" : "capture_diagnostics.rs")
        ? text.replace(new RegExp(`(enum ${nativeName}\\s*\\{)`), "$1\n    FutureDiagnosticValue,")
        : text);
    assert.equal(result.status, 1, name);
    assert.match(result.output, new RegExp(`diagnostics ${name}`));
  }
});

test("diagnostics parity rejects Node JSON spelling drift in every vocabulary", () => {
  for (const [name] of vocabularies) {
    const result = check((file, text) =>
      file.endsWith(path.join("v1", "diagnostics.ts"))
        ? text.replace(new RegExp(`(export const ${name} = \\{[\\s\\S]*?\\w+: )'[^']+'`), "$1'wrongSpelling'")
        : text);
    assert.equal(result.status, 1, name);
    assert.match(result.output, /Node JSON "wrongSpelling"/);
  }
});

test("diagnostics parity rejects .NET-only members and permissive enum decoding", () => {
  for (const [name] of vocabularies) {
    const managedName = name === "ResourceType" ? "VerboseLoggingResourceType" : name;
    const result = check((file, text) =>
      path.basename(file) === "MxcDiagnostics.cs"
        ? text.replace(new RegExp(`(enum ${managedName}\\s*\\{)`), "$1 FutureDiagnosticValue,")
        : text);
    assert.equal(result.status, 1, name);
    assert.match(result.output, new RegExp(`diagnostics ${name} .NET enum`));
  }
  const permissive = check((file, text) =>
    path.basename(file) === "MxcDiagnostics.cs"
      ? text.replace("JsonStringEnumConverter<AccessType>(JsonNamingPolicy.CamelCase, false)",
        "JsonStringEnumConverter<AccessType>(JsonNamingPolicy.CamelCase, true)")
      : text);
  assert.equal(permissive.status, 1);
  assert.match(permissive.output, /reject integers/);
});
