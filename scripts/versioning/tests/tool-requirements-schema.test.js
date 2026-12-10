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
