// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

const { test } = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { resolve } = require("node:path");

const root = resolve(__dirname, "..", "..");
const read = (file) => readFileSync(resolve(root, file), "utf8").replace(/\r\n/g, "\n");
const templates = ".azure-pipelines/templates/";

function stages(source) {
  return new Map(
    source.split(/(?=^- stage: )/m).slice(1).map((block) => {
      const name = block.match(/^- stage: (\w+)/)[1];
      const dependencies = block.match(/^  dependsOn:(.*)((?:\n  - \w+)*)/m);
      assert.ok(dependencies, `${name} must declare dependencies explicitly`);
      const inline = dependencies[1].trim();
      const needs = inline === "[]" ? []
        : inline ? [inline]
        : [...dependencies[2].matchAll(/\n  - (\w+)/g)].map((match) => match[1]);
      return [name, { needs, block }];
    })
  );
}

function requireGraph(source) {
  const graph = stages(source);
  for (const name of ["Build_Binaries", "Rust_Tests", "Native_Fixtures", "Lint"]) {
    assert.deepEqual(graph.get(name)?.needs, [], `${name} must start independently`);
  }
  for (const name of ["Package_MXC", "Build_DotNet_SDK"]) {
    for (const dependency of ["Build_Binaries", "Rust_Tests", "Native_Fixtures", "Validate_Package_Locks"]) {
      assert.ok(graph.get(name)?.needs.includes(dependency), `${name} must require ${dependency}`);
    }
  }
  assert.ok(graph.get("Node_SDK_Integration_Tests")?.needs.includes("Package_MXC"));
  assert.ok(graph.get("Node_SDK_Integration_Tests")?.needs.includes("Native_Fixtures"));
  assert.ok(graph.get("DotNet_SDK_Tests")?.needs.includes("Native_Fixtures"));
  for (const [name, stage] of graph) {
    for (const need of stage.needs) {
      assert.ok(graph.has(need), `${name} references missing stage ${need}`);
    }
  }
  function visit(name, path = []) {
    assert.ok(!path.includes(name), `Stage dependency cycle: ${[...path, name]}`);
    for (const dependency of graph.get(name).needs) visit(dependency, [...path, name]);
  }
  for (const name of graph.keys()) visit(name);
  return graph;
}

test("Azure native builds and validation overlap while packages retain success gates", () => {
  const source = read(`${templates}1ES.Build.Stages.yml`);
  const graph = requireGraph(source);
  assert.match(graph.get("Rust_Tests").block, /template: Rust\.Test\.Job\.yml/);
  assert.match(graph.get("Native_Fixtures").block, /template: Native\.Fixtures\.Job\.yml/);
  assert.match(graph.get("Native_Fixtures").block, /template: DotNet\.Native\.Test\.Build\.Job\.yml/);
  for (const name of ["Package_MXC", "Build_DotNet_SDK"]) {
    const changed = source.replace(graph.get(name).block,
      graph.get(name).block.replace("  - Rust_Tests\n", ""));
    assert.throws(() => requireGraph(changed), /must require Rust_Tests/);
  }
  assert.throws(() => requireGraph(source.replace(
    "displayName: 'Build Executables'\n  dependsOn: []",
    "displayName: 'Build Executables'\n  dependsOn: Validate_Package_Locks"
  )), /Build_Binaries must start independently/);
});

test("shipping jobs never compile test-support or run native suites", () => {
  for (const file of ["Rust.Build.Job.yml", "Mac.Build.Job.yml"]) {
    const source = read(templates + file);
    assert.doesNotMatch(source, /cargo test|--features[^\n]*test-support|dotnet-test-support/);
    assert.doesNotMatch(source, /enableTest: 'true'/);
    assert.match(source, /EsrpCodeSigning@6/);
    assert.match(source, /templateContext:\s+outputs:\s+- output: pipelineArtifact/);
  }
});

test("production artifacts use output-scoped SDL without a no-output Guardian fallback", () => {
  for (const file of [
    "Mac.Build.Job.yml", "Rust.Build.Job.yml", "Native.Fixtures.Job.yml",
    "DotNet.Native.Test.Build.Job.yml", "DotNet.Build.Job.yml",
    "Package.NpmSdk.Job.yml", "Mxc.Binary.Packaging.Job.yml",
  ]) {
    const source = read(templates + file);
    assert.match(source, /templateContext:\s+outputs:\s+- output: pipelineArtifact/);
    assert.match(source, /targetPath: \$\([^\n]+\)/);
    assert.match(source, /artifactName: \S+/);
    assert.doesNotMatch(source, /1ES\.PublishPipelineArtifact@1|isProduction:\s*false/);
  }
  const mac = read(`${templates}Mac.Build.Job.yml`);
  assert.match(mac, /template: Rust\.Build\.Steps\.Official\.yml@self/);
  assert.match(mac, /toolchainFeed:[^\n]+Mxc-Azure-Feed/);
  assert.match(mac, /displayName: 'Sign macOS binary \(ESRP\)'/);
  assert.match(mac, /displayName: 'Notarize macOS binary \(ESRP\)'/);
});

test("NuGet variants share one signing session before either release payload is staged", () => {
  const source = read(`${templates}DotNet.Build.Job.yml`);
  const loops = [...source.matchAll(/^  - \$\{\{ each package in parameters\.nugetPackageVariants \}\}:/gm)];
  assert.equal(loops.length, 2);
  const packing = source.slice(loops[0].index, source.indexOf("  - ${{ if eq(parameters.isOfficialBuild, true) }}:", loops[0].index));
  assert.match(packing, /Verify \$\{\{ package\.displayName \}\} NVX runtime package/);
  assert.match(packing, /Verify \$\{\{ package\.displayName \}\} package contents/);
  const signing = source.slice(loops[0].index + packing.length, loops[1].index);
  assert.match(signing, /^    - task: EsrpCodeSigning@6/m);
  assert.equal([...signing.matchAll(/EsrpCodeSigning@6/g)].length, 1);
  assert.match(signing, /Pattern: Microsoft\.Mxc\.Sdk\*\.nupkg/);
  assert.match(signing, /"KeyCode": "CP-401405"/);
  assert.match(signing, /"OperationCode": "NuGetSign"/);
  assert.match(signing, /"OperationCode": "NuGetVerify"/);
  assert.match(source.slice(loops[1].index), /Stage \$\{\{ package\.displayName \}\} package for release/);
  assert.match(source, /Unstaged \.nupkg files remain/);
});

test("native suite jobs preserve platform, production features, and contract coverage", () => {
  const source = read(`${templates}Rust.Test.Job.yml`);
  for (const os of ["windows", "linux", "macos"]) {
    assert.match(source, new RegExp(`- os: ${os}\\n`));
  }
  for (const feature of ["hyperlight", "isolation_session", "microvm", "wslc", "dotnetsdk"]) {
    assert.match(source.match(/features: ([^\n]+)/)[1], new RegExp(`\\b${feature}\\b`));
  }
  assert.match(source, /cargo test --locked --release --target \$\(targetTriple\) \$\(testArgs\)/);
  assert.doesNotMatch(source, /^\s*- script: cargo build /m);
  assert.match(source, /--offline --no-fail-fast/);
  assert.match(source, /--no-default-features/);
  assert.match(source, /--skip 'core_modules::mxc_pty::tests::'/);
  for (const scenario of ["mxc_common::", "--doc", "mxc_contract_version_boundaries", "--lib state_aware", "--test state_aware"]) {
    assert.ok(source.includes(scenario), `Missing preserved suite: ${scenario}`);
  }
});

test(".NET debug native seams stay separate from production and keep their consumer", () => {
  const source = read(`${templates}DotNet.Native.Test.Build.Job.yml`);
  assert.match(source, /cargo build --locked -p mxc_ffi --features "test-support isolation_session wslc"/);
  assert.doesNotMatch(source, /--release/);
  assert.match(source, /sourceFolder: \$\(CARGO_TARGET_DIR\)\/\$\(targetTriple\)\/debug/);
  assert.match(source, /artifactName: mxc-dotnet-test-support-\$\(targetTriple\)/);
  assert.match(read(`${templates}DotNet.Test.Job.yml`),
    /artifact: mxc-dotnet-test-support-x86_64-pc-windows-msvc/);
});

test("official native lanes retain private Rust setup and disabled cross-run compiled caching", () => {
  for (const file of ["Rust.Test.Job.yml", "DotNet.Native.Test.Build.Job.yml"]) {
    const source = read(templates + file);
    assert.match(source, /template: Rust\.Setup\.Steps\.yml@self/);
    assert.match(source, /toolchainFeed: https:\/\/microsoft\.pkgs\.visualstudio\.com\/Dart/);
    assert.match(source, /enableTargetCache: false/);
  }
  const setup = read(`${templates}Rust.Setup.Steps.yml`);
  assert.ok(setup.indexOf("Cargo.Setup.Private.yml") < setup.indexOf("1ES.Build.Rust.Setup@1"));
  assert.match(setup, /authenticate: false/);
  assert.match(setup, /1ES\.Build\.Rust\.Restore@1/);
  assert.match(setup, /Rust\.Toolchain\.Public\.yml@self/);
  assert.match(setup, /if eq\(parameters\.useVirtualRestore, false\)[\s\S]*cargo fetch --locked --target/);
  assert.match(read(`${templates}Rust.Build.Steps.Official.yml`), /useVirtualRestore: true/);
});
