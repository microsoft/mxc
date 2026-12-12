// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

import { describe, it } from 'node:test';
import assert from 'node:assert';
import { sdk } from './test-helpers.js';
import { linuxHostTestsEnabled } from './linux-host-tests.js';

describe('Platform support', () => {
  it('should report platform support information', () => {
    if (process.platform === 'linux' && !linuxHostTestsEnabled())
    {
      return;
    }

    const support = sdk.getPlatformSupport();
    assert.ok(typeof support.isSupported === 'boolean', 'isSupported should be a boolean');
    assert.ok(Array.isArray(support.availableMethods), 'availableMethods should be an array');
  });

  describe('In-process creation options', () => {
    const request = {
      command: 'cmd.exe /c echo test',
      network: { egress: { default: 'deny' as const } },
      ui: { disable: true },
      timeoutMs: 30000,
    };

    it('rejects unsupported dry-run before dispatching an operation', async () => {
      for (const operation of [sdk.spawn, sdk.run]) {
        await assert.rejects(
          operation(request, { dryRun: true } as never),
          /does not support dryRun/,
        );
      }
    });
  });
});
