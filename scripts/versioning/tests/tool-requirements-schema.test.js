// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

"use strict";

const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { dirname, join, resolve } = require("node:path");
const { test } = require("node:test");
const Ajv = require("ajv");

const root = resolve(__dirname, "..", "..", "..");
const schemaPath = join(root, "schemas", "dev", "tool-requirements.schema.0.5.0-alpha.json");
const examplePath = join(root, "schemas", "examples", "tool-requirements", "sample.json");
const readJson = (path) => JSON.parse(readFileSync(path, "utf8"));
const schema = readJson(schemaPath);
const example = readJson(examplePath);
const validate = new Ajv({ allErrors: true, strict: false }).compile(schema);

test("tool requirements example validates against its declared schema", () => {
  assert.equal(resolve(dirname(examplePath), example.$schema), schemaPath);
  assert.equal(validate(example), true, JSON.stringify(validate.errors));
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
