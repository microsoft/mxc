// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

"use strict";

const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { dirname, join, resolve } = require("node:path");
const { test } = require("node:test");
const Ajv = require("ajv");
const { checkToolRequirements, schemaPath } = require("../check-tool-requirements");

const root = resolve(__dirname, "..", "..", "..");
const examplePath = join(root, "schemas", "examples", "tool-requirements", "sample.json");
const readJson = (path) => JSON.parse(readFileSync(path, "utf8"));
const schema = readJson(schemaPath);
const example = readJson(examplePath);
const validate = new Ajv({ allErrors: true, strict: false }).compile(schema);

test("tool requirements example validates against its declared schema", () => {
  assert.equal(resolve(dirname(examplePath), example.$schema), schemaPath);
  assert.equal(validate(example), true, JSON.stringify(validate.errors));
});

test("documentation examples match the sample and pass the catalog checker", () => {
  const doc = readFileSync(join(root, "docs", "tool-requirements.md"), "utf8");
  const blocks = [...doc.matchAll(/```json\r?\n([\s\S]*?)```/g)].map((match) => JSON.parse(match[1]));
  assert.deepEqual(blocks.find((block) => block.toolchain), example);

  const fragment = blocks.find((block) => block.parameters && !block.toolchain);
  const document = {
    schemaVersion: 0,
    mxcSchemaVersion: "1.0.0",
    toolchain: "examples",
    displayName: "Documentation examples",
    ...fragment,
    tools: [{
      id: "examples.example",
      tool: "example",
      executables: ["example"],
      version: "0.1.0",
      requirements: fragment.requirements.map((requirement) => requirement.id),
    }],
  };
  assert.deepEqual(checkToolRequirements({ "examples.json": document }), []);
});

for (const collection of ["tools", "intents"]) {
  test(`${collection} can mix requirement ids, local sets, and qualified sets`, () => {
    const document = structuredClone(example);
    document[collection][0].requirements = [
      "sample-cache", "settings", "other-toolchain:settings",
    ];
    assert.equal(validate(document), true, JSON.stringify(validate.errors));
  });

  test(`${collection} reject the removed uses field, even alongside requirements`, () => {
    for (const keepRequirements of [false, true]) {
      const document = structuredClone(example);
      document[collection][0].uses = ["settings"];
      if (!keepRequirements) delete document[collection][0].requirements;
      assert.equal(validate(document), false);
      assert.ok(validate.errors.some((error) =>
        error.keyword === "additionalProperties" &&
        error.params.additionalProperty === "uses"
      ));
    }
  });

  test(`${collection} reject malformed or duplicate selection references`, () => {
    for (const requirements of [
      ["other:settings:extra"], ["other:"], ["BadName"],
      ["settings", "settings"], [{ set: "settings" }],
    ]) {
      const document = structuredClone(example);
      document[collection][0].requirements = requirements;
      assert.equal(validate(document), false, JSON.stringify(requirements));
    }
  });
}

test("sets remain nonempty lists of local requirement ids, not qualified sets", () => {
  for (const requirements of [[], ["other:settings"], ["sample-cache", "sample-cache"]]) {
    const document = structuredClone(example);
    document.requirementSets.settings.requirements = requirements;
    assert.equal(validate(document), false, JSON.stringify(requirements));
  }
});

test("credentials remain descriptive needs, not permission grants", () => {
  const document = structuredClone(example);
  const credentials = document.requirements.find((requirement) => requirement.kind === "credentials");
  credentials.policy = { network: { egress: { default: "allow" } } };
  assert.equal(validate(document), false);
});

// A second toolchain whose `shared` set the sample can select as `other:shared`.
function otherToolchain() {
  const document = structuredClone(example);
  document.toolchain = "other";
  document.requirementSets = { shared: { requirements: ["sample-settings"] } };
  document.tools = [{ ...document.tools[0], id: "other.tool", requirements: ["shared"] }];
  delete document.intents;
  return document;
}

test("the example catalog passes the catalog check", () => {
  assert.deepEqual(checkToolRequirements({ sample: example }), []);
});

test("qualified set references resolve against other documents in the catalog", () => {
  const sample = structuredClone(example);
  sample.intents[0].requirements = ["fetch-access", "other:shared"];
  assert.deepEqual(checkToolRequirements({ sample, other: otherToolchain() }), []);

  for (const [reference, expected] of [
    ["other:sample-settings", /does not name a set in toolchain 'other'/],
    ["missing:shared", /toolchain 'missing', which is not in the catalog/],
    ["sample:settings", /qualifies its own toolchain/],
  ]) {
    sample.intents[0].requirements = [reference];
    const errors = checkToolRequirements({ sample, other: otherToolchain() });
    assert.equal(errors.length, 1, JSON.stringify(errors));
    assert.match(errors[0], expected);
  }
});

test("a document's toolchain must match its file name", () => {
  assert.deepEqual(checkToolRequirements({ [join("catalog", "sample.json")]: example }), []);
  const errors = checkToolRequirements({ [join("catalog", "node.json")]: example });
  assert.equal(errors.length, 1, JSON.stringify(errors));
  assert.match(errors[0], /toolchain 'sample' must match the file name 'node\.json'/);
});

test("requirement ids and set names share one namespace", () => {
  const document = structuredClone(example);
  document.requirementSets["sample-cache"] = { requirements: ["sample-cache"] };
  assert.ok(checkToolRequirements({ sample: document }).some((error) =>
    /set 'sample-cache' has the same name as a requirement/.test(error)));

  const duplicate = structuredClone(example);
  duplicate.requirements.push({ ...duplicate.requirements[0] });
  assert.ok(checkToolRequirements({ sample: duplicate }).some((error) =>
    /requirement id 'sample-settings' is defined more than once/.test(error)));
});

test("unresolved local references and set members are rejected", () => {
  const document = structuredClone(example);
  document.tools[0].requirements = ["no-such-name"];
  document.requirementSets.settings.requirements = ["no-such-requirement"];
  const errors = checkToolRequirements({ sample: document });
  assert.ok(errors.some((error) => /'no-such-name' does not name a local requirement or set/.test(error)));
  assert.ok(errors.some((error) => /set 'settings' lists unknown requirement 'no-such-requirement'/.test(error)));
});

test("replaces must name a local read-write requirement and intent tools must exist", () => {
  const redirect = {
    id: "sample-cache-redirect",
    policy: { process: { env: ["SAMPLE_CACHE=${HOST_CACHE}/sample"] } },
  };
  const valid = structuredClone(example);
  valid.requirements.push({ ...redirect, replaces: "sample-cache" });
  assert.deepEqual(checkToolRequirements({ sample: valid }), []);

  for (const [replaces, expected] of [
    ["no-such-cache", /replaces unknown requirement 'no-such-cache'/],
    ["sample-settings", /replaces 'sample-settings', which has no readwritePaths/],
  ]) {
    const document = structuredClone(example);
    document.requirements.push({ ...redirect, replaces });
    const errors = checkToolRequirements({ sample: document });
    assert.equal(errors.length, 1, JSON.stringify(errors));
    assert.match(errors[0], expected);
  }

  const intent = structuredClone(example);
  intent.intents[0].tool = "sample-missing";
  const errors = checkToolRequirements({ sample: intent });
  assert.equal(errors.length, 1, JSON.stringify(errors));
  assert.match(errors[0], /names tool 'sample-missing', which no tool policy/);
});

test("versions follow SemVer 2.0", () => {
  for (const [version, valid] of [
    ["1.2.3", true], ["0.1.0-alpha.1", true], ["1.0.0+build.5", true], ["1.0.0-rc.1+sha.abc", true],
    ["0.1.0-01", false], ["0.1.0-alpha..1", false], ["1.0", false], ["01.0.0", false],
  ]) {
    const document = structuredClone(example);
    document.tools[0].version = version;
    assert.equal(validate(document), valid, version);
  }
});

test("conditional requirements can't change network policy", () => {
  const document = structuredClone(example);
  const offline = { id: "sample-offline", onlyWhen: "network-denied", policy: { process: { env: ["SAMPLE_OFFLINE=1"] } } };
  document.requirements.push(offline);
  assert.equal(validate(document), true, JSON.stringify(validate.errors));
  offline.policy.network = { egress: { default: "deny" } };
  assert.equal(validate(document), false);
});

test("Windows-only folders in environment values require a windows-only requirement", () => {
  const document = structuredClone(example);
  const requirement = { id: "sample-env", policy: { process: { env: ["SAMPLE_HOME=${APPDATA}/sample"] } } };
  document.requirements.push(requirement);
  assert.equal(validate(document), false);
  requirement.platforms = ["windows"];
  assert.equal(validate(document), true, JSON.stringify(validate.errors));
});

test("executables use their canonical lowercase, extension-free names", () => {
  for (const [name, valid] of [
    ["python3", true], ["7z", true], ["g++", true], ["dotnet-ef", true],
    ["Python", false], ["node.exe", false], ["build.cmd", false], ["bin/tool", false], ["dir\\tool", false],
  ]) {
    const document = structuredClone(example);
    document.tools[0].executables = [name];
    assert.equal(validate(document), valid, name);
  }
});

test("$schema names the exact schema version when present", () => {
  for (const [value, valid] of [
    ["https://example.com/schemas/dev/tool-requirements.schema.0.5.0-alpha.json", true],
    ["tool-requirements.schema.0.5.0-alpha.json", true],
    ["../../dev/tool-requirements.schema.0.4.0-alpha.json", false],
    ["../../dev/other-tool-requirements.schema.0.5.0-alpha.json", false],
  ]) {
    const document = structuredClone(example);
    document.$schema = value;
    assert.equal(validate(document), valid, value);
  }
});

test("tool requirements keep MXC 1.0.0 network definitions unchanged", () => {
  const mxc = readJson(join(root, "schemas", "stable", "mxc-config.schema.1.0.0.json"));
  const visited = new Set();
  function compare(name) {
    if (visited.has(name)) return;
    visited.add(name);
    assert.ok(mxc.definitions[name], `missing MXC definition: ${name}`);
    assert.deepEqual(schema.definitions[name], mxc.definitions[name], name);
    function walk(value) {
      if (!value || typeof value !== "object") return;
      if (typeof value.$ref === "string") {
        assert.ok(value.$ref.startsWith("#/definitions/"));
        compare(value.$ref.slice("#/definitions/".length));
      }
      for (const child of Object.values(value)) walk(child);
    }
    walk(mxc.definitions[name]);
  }
  compare("Network");
});
