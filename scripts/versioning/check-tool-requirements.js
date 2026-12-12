#!/usr/bin/env node
// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// Validates a set of toolchain requirement documents together: each against
// the tool-requirements schema, then the rules JSON Schema cannot express.
// Requirement ids and set names share one namespace per toolchain, so every
// requirements-list entry resolves to exactly one definition. Qualified
// `toolchain:set` entries must name a set in another document of the catalog.
//
//   node scripts/versioning/check-tool-requirements.js [file.json ...]
//
// Without arguments, checks the example catalog in schemas/examples/.

"use strict";

const { readdirSync, readFileSync } = require("fs");
const { basename, join, resolve } = require("path");
const Ajv = require("ajv");

const root = resolve(__dirname, "..", "..");
const schemaPath = join(root, "schemas", "dev", "tool-requirements.schema.0.5.0-alpha.json");
const exampleDir = join(root, "schemas", "examples", "tool-requirements");

let validateSchema;
function schemaValidator() {
  validateSchema ??= new Ajv({ allErrors: true, strict: false })
    .compile(JSON.parse(readFileSync(schemaPath, "utf8")));
  return validateSchema;
}

// `documents` maps a file path, whose base name must be `<toolchain>.json`
// (or `<toolchain>`), to parsed JSON.
// Returns a list of error messages; an empty list means the catalog is valid.
function checkToolRequirements(documents) {
  const errors = [];
  const validate = schemaValidator();
  const byToolchain = new Map();

  for (const [name, document] of Object.entries(documents)) {
    if (!validate(document)) {
      for (const error of validate.errors) {
        errors.push(`${name}${error.instancePath || ""}: ${error.message}`);
      }
      continue;
    }
    // Qualified references resolve by toolchain, so the file name must agree.
    const fileToolchain = basename(name).replace(/\.json$/i, "");
    if (fileToolchain !== document.toolchain) {
      errors.push(`${name}: toolchain '${document.toolchain}' must match the file name '${fileToolchain}.json'`);
      continue;
    }
    if (byToolchain.has(document.toolchain)) {
      errors.push(`${name}: toolchain '${document.toolchain}' is also defined by ${byToolchain.get(document.toolchain).name}`);
      continue;
    }
    byToolchain.set(document.toolchain, { name, document });
  }

  for (const { name, document } of byToolchain.values()) {
    const requirementIds = new Set();
    for (const requirement of document.requirements) {
      if (requirementIds.has(requirement.id)) {
        errors.push(`${name}: requirement id '${requirement.id}' is defined more than once`);
      }
      requirementIds.add(requirement.id);
    }

    const sets = document.requirementSets ?? {};
    for (const [setName, set] of Object.entries(sets)) {
      if (requirementIds.has(setName)) {
        errors.push(`${name}: set '${setName}' has the same name as a requirement; rename one so references are unambiguous`);
      }
      for (const id of set.requirements) {
        if (!requirementIds.has(id)) {
          errors.push(`${name}: set '${setName}' lists unknown requirement '${id}'`);
        }
      }
    }

    for (const requirement of document.requirements) {
      if (requirement.replaces === undefined) continue;
      const target = document.requirements.find((candidate) => candidate.id === requirement.replaces);
      if (!target) {
        errors.push(`${name}: requirement '${requirement.id}' replaces unknown requirement '${requirement.replaces}'`);
      } else if (!target.policy?.filesystem?.readwritePaths?.length) {
        errors.push(`${name}: requirement '${requirement.id}' replaces '${requirement.replaces}', which has no readwritePaths to downgrade`);
      }
    }

    const tools = new Set((document.tools ?? []).map((tool) => tool.tool));
    for (const intent of document.intents ?? []) {
      if (intent.tool !== undefined && !tools.has(intent.tool)) {
        errors.push(`${name}: intent '${intent.id}' names tool '${intent.tool}', which no tool policy in this toolchain defines`);
      }
    }

    for (const collection of ["tools", "intents"]) {
      for (const policy of document[collection] ?? []) {
        for (const reference of policy.requirements ?? []) {
          const problem = resolveReference(document, reference, requirementIds, byToolchain);
          if (problem) errors.push(`${name}: ${policy.id} requirement '${reference}' ${problem}`);
        }
      }
    }
  }

  return errors;
}

function resolveReference(document, reference, requirementIds, byToolchain) {
  const separator = reference.indexOf(":");
  if (separator < 0) {
    return requirementIds.has(reference) || Object.hasOwn(document.requirementSets ?? {}, reference)
      ? null
      : "does not name a local requirement or set";
  }
  const toolchain = reference.slice(0, separator);
  const setName = reference.slice(separator + 1);
  if (toolchain === document.toolchain) return "qualifies its own toolchain; use the local name";
  const target = byToolchain.get(toolchain);
  if (!target) return `names toolchain '${toolchain}', which is not in the catalog`;
  return Object.hasOwn(target.document.requirementSets ?? {}, setName)
    ? null
    : `does not name a set in toolchain '${toolchain}'`;
}

function main(paths) {
  const files = paths.length
    ? paths.map((path) => resolve(path))
    : readdirSync(exampleDir).filter((file) => file.endsWith(".json")).map((file) => join(exampleDir, file));
  const documents = {};
  for (const file of files) documents[file] = JSON.parse(readFileSync(file, "utf8"));
  const errors = checkToolRequirements(documents);
  if (errors.length) {
    console.error(`Tool requirements check FAILED:\n  ${errors.join("\n  ")}`);
    process.exit(1);
  }
  console.log(`Tool requirements OK: ${files.length} document(s).`);
}

if (require.main === module) main(process.argv.slice(2));

module.exports = { checkToolRequirements, schemaPath };
