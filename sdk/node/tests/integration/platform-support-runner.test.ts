// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { it } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

it('configures dependencies before each isolated SDK check and restores them on exit', () =>
{
  const directory = mkdtempSync(join(tmpdir(), 'mxc-platform-support-runner-'));
  try
  {
    const scenarioTest = join(directory, 'scenario.mjs');
    writeFileSync(scenarioTest, `
import assert from 'node:assert/strict';
assert.ok(process.argv[2], 'The SDK check must receive its scenario');
console.log('scenario assertions executed');
`);
    const preload = join(directory, 'preload.mjs');
    const scenarios = [
      ['neither', 'false', 'false', 'false'],
      ['bubblewrap', 'false', 'true', 'true'],
      ['lxc', 'true', 'false', 'false'],
      ['both', 'true', 'true', 'true'],
      ['missing-proxy-tools', 'false', 'true', 'false'],
    ];

    for (const failAssertions of [false, true])
    {
      const log = join(directory, `calls-${failAssertions}.jsonl`);
      writeFileSync(preload, `
import ${JSON.stringify(import.meta.resolve('@microsoft/mxc-sdk/v1'))};
import assert from 'node:assert/strict';
import childProcess from 'node:child_process';
import { appendFileSync } from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
Object.defineProperty(process, 'platform', { value: 'linux' });
process.geteuid = () => 0;
const execFileSync = childProcess.execFileSync;
childProcess.execFileSync = (command, args) =>
{
  if (command === 'bash')
  {
    assert.equal(args[0], ${JSON.stringify(fileURLToPath(new URL('../../../../linux-platform-support-host.sh', import.meta.url)))});
    assert.equal(args.length, 4, 'Dependency setup must receive only three booleans');
    assert.ok(args.slice(1).every(value => value === 'true' || value === 'false'));
    appendFileSync(${JSON.stringify(log)}, JSON.stringify(['setup', ...args.slice(1)]) + '\\n');
    return '';
  }
  assert.equal(command, process.execPath);
  assert.equal(args[0], ${JSON.stringify(fileURLToPath(new URL('./host/platform-support-scenario.js', import.meta.url)))});
  appendFileSync(${JSON.stringify(log)}, JSON.stringify(['check', args[1]]) + '\\n');
  if (${failAssertions} && args[1] === 'lxc')
  {
    throw new Error('simulated SDK assertion failure');
  }
  const output = execFileSync(process.execPath, [${JSON.stringify(scenarioTest)}, args[1]], {
    encoding: 'utf8',
    env: { ...process.env, NODE_OPTIONS: undefined, NODE_TEST_CONTEXT: undefined },
  });
  process.stdout.write(output);
  return output;
};
syncBuiltinESMExports();
`);

      const result = spawnSync(process.execPath, [
        '--test',
        fileURLToPath(new URL('./host/platform-support.test.js', import.meta.url)),
      ], {
        encoding: 'utf8',
        env: {
          ...process.env,
          ENABLE_HOST_CHANGING_TESTS: '1',
          NODE_TEST_CONTEXT: undefined,
          NODE_OPTIONS: `--import=${pathToFileURL(preload).href}`,
        },
      });

      assert.ifError(result.error);
      assert.strictEqual(result.status, failAssertions ? 1 : 0, `${result.stdout}\n${result.stderr}`);
      const expected = scenarios.slice(0, failAssertions ? 3 : scenarios.length).flatMap(
        ([scenario, ...dependencies]) => [['setup', ...dependencies], ['check', scenario]],
      );
      expected.unshift(['setup', 'true', 'true', 'true']);
      expected.push(['setup', 'true', 'true', 'true']);
      const calls = readFileSync(log, 'utf8').trim().split('\n').map(line => JSON.parse(line));
      assert.deepStrictEqual(calls, expected);
      assert.match(result.stdout, /scenario assertions executed/);
    }
  }
  finally
  {
    rmSync(directory, { recursive: true, force: true });
  }
});
