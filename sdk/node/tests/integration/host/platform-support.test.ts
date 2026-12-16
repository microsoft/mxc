// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { getAvailableBackends, getPlatformSupport } from '@microsoft/mxc-sdk/v1';
import { linuxHostTestsEnabled } from '../linux-host-tests.js';

it('reports native Linux backend availability and diagnostics through the SDK', async (test) =>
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

  const nativeBinding = new URL('../bindings/probe.js', import.meta.resolve('@microsoft/mxc-sdk/v1'));
  const { readPlatformSupportJson } = await import(nativeBinding.href) as
    typeof import('../node_modules/@microsoft/mxc-sdk/dist/bindings/probe.js');
  const { isSupported, reason, availableMethods } = JSON.parse(readPlatformSupportJson());
  const support = getPlatformSupport();
  assert.deepStrictEqual(support, { isSupported, reason: reason ?? '', availableMethods },
    `The SDK must return the native Linux report for ${scenario}`);

  const installedBackends: Record<string, string[]> = {
    neither: [],
    bubblewrap: ['bubblewrap'],
    lxc: ['lxc'],
    both: ['bubblewrap', 'lxc'],
    'missing-proxy-tools': ['bubblewrap'],
  };
  assert.deepStrictEqual([...support.availableMethods].sort(), installedBackends[scenario],
    `Unexpected installed backends for ${scenario}`);
  assert.strictEqual(support.isSupported, installedBackends[scenario].length > 0,
    `Unexpected support flag for ${scenario}`);

  if (scenario === 'neither')
  {
    assert.ok(support.reason?.trim(),
      `Missing unsupported-host reason for ${scenario}: ${JSON.stringify(support)}`);
  }

  if (scenario === 'missing-proxy-tools')
  {
    const bubblewrap = getAvailableBackends().find(backend => backend.backend === 'bubblewrap');
    assert.ok(bubblewrap, 'Bubblewrap must remain available when proxy tools are missing');
    assert.strictEqual(bubblewrap.capabilities.includes('proxyEnforcement'), false,
      'Bubblewrap must not advertise proxy enforcement without its proxy tools');
    assert.ok(bubblewrap.warnings.some(warning => warning.includes('slirp4netns')),
      `Bubblewrap must explain the missing proxy tooling: ${JSON.stringify(bubblewrap)}`);
  }
});
