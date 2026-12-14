// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { getPlatformSupport } from '@microsoft/mxc-sdk/v1';
import { linuxHostTestsEnabled } from '../linux-host-tests.js';

it('reports exactly the available Linux containment backends through the SDK', (test) =>
{
  if (!linuxHostTestsEnabled())
  {
    test.skip('requires the explicit host-changing test opt-in and root on Linux');
    return;
  }

  const scenario = process.env.MXC_PLATFORM_SUPPORT_TEST_SCENARIO;
  if (scenario === undefined)
  {
    execFileSync('bash', [
      fileURLToPath(new URL('../../../../../../tests/support/linux-platform-support-host.sh', import.meta.url)),
      process.execPath, '--test', fileURLToPath(import.meta.url),
    ], {
      stdio: 'inherit',
      env: { ...process.env, NODE_TEST_CONTEXT: undefined },
    });
    return;
  }

  const scenarios: Record<string, string[]> = {
    neither: [],
    bubblewrap: ['bubblewrap'],
    lxc: ['lxc'],
    both: ['bubblewrap', 'lxc'],
    'missing-proxy-tools': [],
  };
  const expectedMethods = scenarios[scenario];
  assert.ok(expectedMethods, `Unknown platform-support scenario: ${scenario}`);
  const support = getPlatformSupport();

  assert.deepStrictEqual(
    [...support.availableMethods].sort(),
    expectedMethods.sort(),
    `SDK discovery must report exactly the usable backends for ${scenario}`,
  );
  assert.strictEqual(
    support.isSupported,
    expectedMethods.length > 0,
    'The SDK must report support exactly when a backend is available',
  );
  if (scenario === 'both')
  {
    assert.strictEqual(support.reason, '', 'Both Linux backends are available');
  }
  const reason = support.reason?.toLowerCase();
  assert.strictEqual(
    reason?.includes('(bwrap) is not installed'),
    !expectedMethods.includes('bubblewrap') && scenario !== 'missing-proxy-tools',
    `Incorrect missing-Bubblewrap diagnostic for ${scenario}: ${support.reason}`,
  );
  assert.strictEqual(
    reason?.includes('lxc-ls'),
    !expectedMethods.includes('lxc'),
    `Incorrect missing-LXC diagnostic for ${scenario}: ${support.reason}`,
  );
  if (scenario === 'missing-proxy-tools')
  {
    assert.match(support.reason ?? '', /slirp4netns/, 'Missing proxy tooling must be observable');
  }

  assert.ok(!Object.hasOwn(support, 'unavailableReasons'), 'Absent diagnostics must remain absent');
  assert.ok(!Object.hasOwn(support, 'bubblewrapNetwork'), 'Absent network metadata must remain absent');
});
