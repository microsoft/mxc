// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { platform, tmpdir } from 'node:os';
import { join } from 'node:path';
import { it } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

it('executes platform-support scenario assertions from the ordinary test runner', { skip: platform() !== 'linux' }, () =>
{
  const directory = mkdtempSync(join(tmpdir(), 'mxc-platform-support-runner-'));
  try
  {
    const scenarioTest = join(directory, 'scenario.test.mjs');
    writeFileSync(scenarioTest, `
import { it } from 'node:test';
it('runs the scenario assertions', () => console.log('scenario assertions executed'));
`);
    const preload = join(directory, 'preload.mjs');
    writeFileSync(preload, `
import childProcess from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';
process.geteuid = () => 0;
const execFileSync = childProcess.execFileSync;
childProcess.execFileSync = (command, args, options) =>
{
  if (command !== 'bash')
  {
    return execFileSync(command, args, options);
  }
  const output = execFileSync(process.execPath, ['--test', ${JSON.stringify(scenarioTest)}],
    { env: options.env, encoding: 'utf8' });
  process.stdout.write(output);
  return output;
};
syncBuiltinESMExports();
`);

    const output = execFileSync(process.execPath, [
      '--test',
      fileURLToPath(new URL('./host/platform-support.test.js', import.meta.url)),
    ], {
      encoding: 'utf8',
      env: {
        ...process.env,
        MXC_PLATFORM_SUPPORT_HOST_TESTS: '1',
        MXC_PLATFORM_SUPPORT_TEST_SCENARIO: undefined,
        NODE_TEST_CONTEXT: undefined,
        NODE_OPTIONS: `--import=${pathToFileURL(preload).href}`,
      },
    });

    assert.match(output, /scenario assertions executed/,
      'The scenario test process must execute its assertions instead of silently skipping discovery');
  }
  finally
  {
    rmSync(directory, { recursive: true, force: true });
  }
});
