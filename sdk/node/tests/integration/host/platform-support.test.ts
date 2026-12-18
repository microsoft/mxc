// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

import { execFileSync } from 'node:child_process';
import { it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { linuxHostTestsEnabled } from '../linux-host-tests.js';

it('reports native Linux backend availability and diagnostics through the SDK', (test) =>
{
  if (!linuxHostTestsEnabled())
  {
    test.skip('requires the explicit host-changing test opt-in and root on Linux');
    return;
  }

  const setupScript = fileURLToPath(new URL('../../../../../linux-platform-support-host.sh', import.meta.url));
  const scenarioAssertions = fileURLToPath(new URL('./platform-support-scenario.js', import.meta.url));
  const scenarios = [
    ['neither', false, false, false],
    ['bubblewrap', false, true, true],
    ['lxc', true, false, false],
    ['both', true, true, true],
    ['missing-proxy-tools', false, true, false],
  ] as const;

  try
  {
    // Register cache-restored package files with APT before removing them.
    execFileSync('bash', [setupScript, 'true', 'true', 'true'], { stdio: 'inherit' });

    for (const [scenario, lxc, bubblewrap, proxy] of scenarios)
    {
      execFileSync('bash', [setupScript, String(lxc), String(bubblewrap), String(proxy)], {
        stdio: 'inherit',
      });
      execFileSync(process.execPath, [scenarioAssertions, scenario], { stdio: 'inherit' });
    }
  }
  finally
  {
    execFileSync('bash', [setupScript, 'true', 'true', 'true'], {
      stdio: 'inherit',
    });
  }
});
