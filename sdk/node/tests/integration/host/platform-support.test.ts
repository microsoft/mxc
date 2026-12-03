// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

import assert from 'node:assert/strict';
import { it } from 'node:test';
import { getPlatformSupport } from '@microsoft/mxc-sdk/v1';
import { linuxHostTestsEnabled } from '../linux-host-tests.js';

it('reports exactly the available Linux containment backends through the SDK', () =>
{
  if (!linuxHostTestsEnabled())
  {
    return;
  }

  const configuredBackends = process.env.MXC_PLATFORM_SUPPORT_TEST_BACKENDS;
  assert.ok(
    configuredBackends !== undefined,
    'MXC_PLATFORM_SUPPORT_TEST_BACKENDS must describe the CI-installed backends (empty means none)',
  );
  const expectedMethods = configuredBackends === '' ? [] : configuredBackends.split(',');
  const support = getPlatformSupport();

  assert.deepStrictEqual(
    [...support.availableMethods].sort(),
    expectedMethods.sort(),
    'SDK discovery must report exactly the backends installed by the CI fixture',
  );
  assert.strictEqual(
    support.isSupported,
    expectedMethods.length > 0,
    'The SDK must report support exactly when a backend is available',
  );
  if (expectedMethods.length === 0)
  {
    assert.ok(support.reason?.trim(), 'An unsupported Linux host must explain why no backend is available');
  }

  assert.strictEqual(support.unavailableReasons, null, 'Linux discovery must return null unavailableReasons');
  assert.strictEqual(support.bubblewrapNetwork, null, 'Linux discovery must return null bubblewrapNetwork');
});
