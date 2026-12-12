// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

import { describe, it, beforeEach, afterEach, mock } from 'node:test';
import assert from 'node:assert';
import * as fs from 'node:fs';
import * as os from 'os';
import osDefault from 'node:os';
import { syncBuiltinESMExports } from 'node:module';
import * as path from 'path';
import { Worker } from 'node:worker_threads';
import {
  getPlatformSupport,
  getAvailableBackends,
  parseAvailableBackends,
  _resetPlatformSupportCache,
  _setProbeRunner,
  _parseBwrapVersion,
  _probeBubblewrap,
  _mapBwrapHelperResult,
  _bwrapProbeDeadlines,
  _runBwrapVersionCommand,
  _setBwrapFallbackDirectories,
  _setBwrapProbeWorkerFactory,
  _setBwrapVersionRunner,
  _probeBubblewrapNetwork,
  _setLinuxProbeRunner,
  _setLinuxProbeExec,
  _runLinuxProbe,
  _linuxProbeTimeouts,
  _setLxcAvailabilityProbe,
  _setDarwinBackendsReader,
  _setWindowsBackendDetectors,
  _setPlatformDiagnosticLogger,
  findWxcExecutable,
  _resetWxcExecutableCache,
  _setWxcExecutableVerifier,
} from '../../src/v1/platform.js';
import {
  _setProbeNativeDependencies,
  readAvailableBackendsJsonWithNative,
  readPlatformSupportJson,
} from '../../src/bindings/probe.js';
import { MxcError } from '../../src/v1/errors.js';

function linuxHostTestsEnabled(): boolean
{
  const optedIn = process.env.MXC_PLATFORM_SUPPORT_HOST_TESTS === '1';
  if (process.platform === 'linux' && optedIn && process.geteuid?.() === 0)
  {
    return true;
  }

  console.error('SKIP: Linux platform-support tests require MXC_PLATFORM_SUPPORT_HOST_TESTS=1 and root on Linux.');
  return false;
}

describe('native backend discovery', () => {
  afterEach(() => _setProbeNativeDependencies());

  it('projects Windows and Linux capability payloads with absent lists normalized', () => {
    assert.deepStrictEqual(parseAvailableBackends(JSON.stringify([
      { backend: 'processcontainer', tier: 'base-container', capabilities: [
        'captureDenials', 'filesystemDeniedPaths', 'filesystemEnumeratePaths',
        'ingressHostLoopbackAllow',
      ] },
      { backend: 'bubblewrap', capabilities: ['proxyEnforcement'], warnings: ['diagnostic'] },
      { backend: 'lxc' },
      { backend: 'seatbelt' },
      { backend: 'isolation_session' },
    ])), [
      { backend: 'processcontainer', tier: 'base-container', capabilities: [
        'captureDenials', 'filesystemDeniedPaths', 'filesystemEnumeratePaths',
        'ingressHostLoopbackAllow',
      ], warnings: [] },
      { backend: 'bubblewrap', capabilities: ['proxyEnforcement'], warnings: ['diagnostic'] },
      { backend: 'lxc', capabilities: [], warnings: [] },
      { backend: 'seatbelt', capabilities: [], warnings: [] },
      { backend: 'isolation_session', capabilities: [], warnings: [] },
    ]);
    assert.deepStrictEqual(parseAvailableBackends('[]'), []);
  });

  it('maps newer native names to unknown without claiming a supported capability', () => {
    assert.deepStrictEqual(parseAvailableBackends(JSON.stringify([{
      backend: 'new_backend', tier: 'new_tier', capabilities: ['new_capability'],
    }])), [{
      backend: 'unknown', tier: 'unknown', capabilities: ['unknown'], warnings: [],
    }]);
  });

  it('preserves historical V1 discovery tiers', () => {
    for (const tier of ['appcontainer-bfs', 'appcontainer-dacl']) {
      assert.deepStrictEqual(parseAvailableBackends(JSON.stringify([{
        backend: 'processcontainer', tier,
      }])), [{
        backend: 'processcontainer', tier, capabilities: [], warnings: [],
      }]);
    }
  });

  it('reports identity-less loopback proxy support without general ingress support', () => {
    assert.deepStrictEqual(parseAvailableBackends(JSON.stringify([{
      backend: 'processcontainer',
      tier: 'base-container',
      capabilities: ['identitylessLoopbackProxy'],
    }])), [{
      backend: 'processcontainer',
      tier: 'base-container',
      capabilities: ['identitylessLoopbackProxy'],
      warnings: [],
    }]);
  });

  it('rejects malformed discovery results instead of returning no backends', () => {
    for (const payload of [
      null, {}, [null], [[]], [{}], [{ backend: 1 }],
      [{ backend: 'lxc', tier: null }], [{ backend: 'lxc', capabilities: null }],
      [{ backend: 'lxc', capabilities: [1] }], [{ backend: 'lxc', warnings: [false] }],
    ]) {
      assert.throws(() => parseAvailableBackends(JSON.stringify(payload)),
        (error: unknown) => error instanceof MxcError && error.code === 'backend_error');
    }
    assert.throws(() => parseAvailableBackends('not JSON'),
      (error: unknown) => error instanceof MxcError && error.code === 'backend_error');
  });

  it('reads the FFI discovery export in process and frees before unloading', () => {
    const events: string[] = [];
    const pointer = { address: 1 };
    _setProbeNativeDependencies(
      (() => ({ handle: { unload: () => events.push('unload') } })) as never,
      ((_: unknown, spec: { symbol: string }) => {
        if (spec.symbol === 'mxc_available_backends_json') {
          return () => { events.push('discover'); return pointer; };
        }
        assert.strictEqual(spec.symbol, 'mxc_string_free');
        return (value: unknown) => {
          assert.strictEqual(value, pointer);
          events.push('free');
        };
      }) as never,
      (value: unknown) => {
        assert.strictEqual(value, pointer);
        events.push('decode');
        return '[{"backend":"lxc"}]';
      },
    );
    const first = getAvailableBackends();
    first[0].warnings.push('caller mutation');
    assert.deepStrictEqual(getAvailableBackends(), [{
      backend: 'lxc', capabilities: [], warnings: [],
    }]);
    assert.deepStrictEqual(events, [
      'discover', 'decode', 'free', 'unload', 'discover', 'decode', 'free', 'unload',
    ]);
  });

  it('unloads if the native export cannot be bound', () => {
    let unloaded = false;
    _setProbeNativeDependencies(
      (() => ({ handle: { unload: () => { unloaded = true; } } })) as never,
      (() => { throw new Error('missing native export'); }) as never,
    );
    assert.throws(() => getAvailableBackends(), /missing native export/);
    assert.strictEqual(unloaded, true);
  });

  it('frees owned results even if decoding fails', () => {
    for (const decode of [
      () => undefined,
      () => { throw new Error('decode failed'); },
    ]) {
      let freed = false;
      assert.throws(() => readAvailableBackendsJsonWithNative({
        availableBackends: () => 1,
        freeString: () => { freed = true; },
      }, decode));
      assert.strictEqual(freed, true);
    }
  });

  it('rejects null native results without freeing an allocation', () => {
    for (const pointer of [null, undefined, 0, 0n]) {
      assert.throws(() => readAvailableBackendsJsonWithNative({
        availableBackends: () => pointer,
        freeString: () => assert.fail('no allocation to free'),
      }), /null result/);
    }
  });
});

describe('native Linux platform support', () =>
{
  const resultPointer = { address: 1 };
  const cleanReport = {
    isSupported: true,
    reason: null,
    availableMethods: ['lxc', 'bubblewrap'],
  };
  let nativeJson: string | undefined;
  let nativePointer: unknown;
  let events: string[];
  const handle = { unload: () => events.push('unload') };
  const loadNative = () => ({ handle });
  const bindNative = (loadedHandle: unknown, spec: { symbol: string; parameters: unknown[] }) =>
  {
    assert.strictEqual(loadedHandle, handle);
    switch (spec.symbol)
    {
      case 'mxc_platform_support_json':
        assert.deepStrictEqual(spec.parameters, []);
        return (...args: unknown[]) =>
        {
          assert.deepStrictEqual(args, []);
          events.push('report');
          return nativePointer;
        };
      case 'mxc_string_free':
        return (pointer: unknown) =>
        {
          assert.strictEqual(pointer, resultPointer);
          events.push('free');
        };
      default:
        events.push(`unexpected export: ${spec.symbol}`);
        throw new Error(`Unexpected native export: ${spec.symbol}`);
    }
  };
  const decodeNative = (pointer: unknown) =>
  {
    assert.strictEqual(pointer, resultPointer);
    events.push('decode');
    return nativeJson;
  };

  beforeEach(() =>
  {
    mock.method(osDefault, 'platform', () => 'linux');
    syncBuiltinESMExports();
    _resetPlatformSupportCache();
    nativeJson = JSON.stringify(cleanReport);
    nativePointer = resultPointer;
    events = [];
    _setProbeNativeDependencies(loadNative as never, bindNative as never, decodeNative);
    _setPlatformDiagnosticLogger(() => {});
  });

  afterEach(() =>
  {
    mock.restoreAll();
    syncBuiltinESMExports();
    _setProbeNativeDependencies();
    _setPlatformDiagnosticLogger(null);
    _resetPlatformSupportCache();
  });

  for (const { name, report, expected } of [
    {
      name: 'success',
      report: cleanReport,
      expected: { isSupported: true, availableMethods: ['lxc', 'bubblewrap'] },
    },
    {
      name: 'partial failure',
      report: {
        isSupported: true,
        reason: 'Bubblewrap unavailable: user namespace denied\n',
        availableMethods: ['lxc'],
      },
      expected: { isSupported: true, availableMethods: ['lxc'] },
    },
    {
      name: 'total failure',
      report: {
        isSupported: false,
        reason: 'Bubblewrap: user namespace denied; LXC: container storage denied',
        availableMethods: [],
      },
      expected: {
        isSupported: false,
        reason: 'Bubblewrap: user namespace denied; LXC: container storage denied',
        availableMethods: [],
      },
    },
  ])
  {
    it(`projects native ${name} without absent metadata or successful reasons`, () =>
    {
      nativeJson = JSON.stringify(report);

      assert.deepStrictEqual(getPlatformSupport(), expected, `Native report: ${nativeJson}`);
      assert.deepStrictEqual(events, ['report', 'decode', 'free', 'unload'],
        `Native report must be read once, freed once, and unloaded: ${nativeJson}`);
    });
  }

  it('loads and releases a native handle for every direct report read', () =>
  {
    const load = mock.fn(loadNative);
    _setProbeNativeDependencies(load as never, bindNative as never, decodeNative);

    for (const availableMethods of [['lxc', 'bubblewrap'], ['bubblewrap']])
    {
      events = [];
      nativeJson = JSON.stringify({ ...cleanReport, availableMethods });

      assert.strictEqual(readPlatformSupportJson(), nativeJson, `Native report: ${nativeJson}`);
      assert.deepStrictEqual(events, ['report', 'decode', 'free', 'unload'],
        `Each direct read must release its native resources before returning: ${nativeJson}`);
    }

    assert.strictEqual(load.mock.callCount(), 2, 'Each direct read must load its own native handle');
  });

  it('caches clean native reports with null or empty reasons', () =>
  {
    for (const reason of [null, ''])
    {
      _resetPlatformSupportCache();
      events = [];
      nativeJson = JSON.stringify({ ...cleanReport, reason });
      const support = getPlatformSupport();

      assert.deepStrictEqual(support, {
        isSupported: true,
        availableMethods: ['lxc', 'bubblewrap'],
      }, `Native report: ${nativeJson}`);
      assert.strictEqual(getPlatformSupport(), support, `Native report: ${nativeJson}`);
      assert.deepStrictEqual(events, ['report', 'decode', 'free', 'unload'], `Native report: ${nativeJson}`);
    }
  });

  it('retries unsupported and partial reports until a clean success can be cached', () =>
  {
    for (const { report, expected } of [
      {
        report: { isSupported: true, reason: null, availableMethods: ['lxc'] },
        expected: { isSupported: true, availableMethods: ['lxc'] },
      },
      {
        report: { isSupported: true, reason: null, availableMethods: ['bubblewrap'] },
        expected: { isSupported: true, availableMethods: ['bubblewrap'] },
      },
      {
        report: { isSupported: false, reason: 'Neither Linux backend is available', availableMethods: [] },
        expected: { isSupported: false, reason: 'Neither Linux backend is available', availableMethods: [] },
      },
      {
        report: { isSupported: false, reason: null, availableMethods: [] },
        expected: { isSupported: false, availableMethods: [] },
      },
    ])
    {
      _resetPlatformSupportCache();
      events = [];
      nativeJson = JSON.stringify(report);
      const message = `Initial native report: ${nativeJson}`;

      assert.deepStrictEqual(getPlatformSupport(), expected, message);
      nativeJson = JSON.stringify(cleanReport);
      const recovered = getPlatformSupport();

      assert.deepStrictEqual(recovered, {
        isSupported: true,
        availableMethods: ['lxc', 'bubblewrap'],
      }, message);
      assert.strictEqual(getPlatformSupport(), recovered, message);
      assert.deepStrictEqual(events, [
        'report', 'decode', 'free', 'unload', 'report', 'decode', 'free', 'unload',
      ], message);
    }
  });

  it('surfaces native load and bind failures without caching an empty result', () =>
  {
    for (const boundary of ['load', 'bind'])
    {
      _resetPlatformSupportCache();
      events = [];
      const failure = new Error(`native ${boundary} failed`);
      const fail = () =>
      {
        throw failure;
      };
      const load = mock.fn(loadNative);
      const bind = mock.fn(bindNative);
      (boundary === 'load' ? load : bind).mock.mockImplementationOnce(fail);
      _setProbeNativeDependencies(
        load as never,
        bind as never,
        decodeNative,
      );

      assert.throws(() => getPlatformSupport(), new RegExp(failure.message), boundary);
      assert.deepStrictEqual(events, boundary === 'load' ? [] : ['unload'], boundary);
      events = [];

      assert.deepStrictEqual(getPlatformSupport(), {
        isSupported: true,
        availableMethods: ['lxc', 'bubblewrap'],
      }, `Recovery after native ${boundary} failure`);
      assert.deepStrictEqual(events, ['report', 'decode', 'free', 'unload'], boundary);
    }
  });

  it('unloads after a native invocation failure without freeing an unreturned result', () =>
  {
    const failure = new Error('native invocation failed');
    const bind = mock.fn(bindNative);
    bind.mock.mockImplementation((loadedHandle, spec) =>
    {
      const nativeFunction = bindNative(loadedHandle, spec);
      if (spec.symbol === 'mxc_platform_support_json')
      {
        return () =>
        {
          events.push('report');
          throw failure;
        };
      }
      return nativeFunction;
    });
    _setProbeNativeDependencies(loadNative as never, bind as never, decodeNative);

    assert.throws(() => readPlatformSupportJson(), (error: unknown) => error === failure,
      `Native invocation error must propagate: ${failure.message}`);
    assert.deepStrictEqual(events, ['report', 'unload'],
      `Native invocation failure must unload without decoding or freeing a result: ${failure.message}`);
  });

  it('rejects null native pointers without decoding or freeing and permits retry', () =>
  {
    for (const pointer of [null, 0n])
    {
      _resetPlatformSupportCache();
      events = [];
      nativePointer = pointer;
      const message = `Native pointer: ${String(pointer)}`;

      assert.throws(() => getPlatformSupport(), message);
      assert.deepStrictEqual(events, ['report', 'unload'], message);
      nativePointer = resultPointer;
      assert.strictEqual(getPlatformSupport().isSupported, true, message);
      assert.deepStrictEqual(events, ['report', 'unload', 'report', 'decode', 'free', 'unload'], message);
    }
  });

  it('frees owned native strings before unloading on decode failure and permits retry', () =>
  {
    for (const { name, decode } of [
      { name: 'undefined decoded string', decode: () => undefined },
      {
        name: 'decoder exception',
        decode: () =>
        {
          throw new Error('native decode failed');
        },
      },
    ])
    {
      _resetPlatformSupportCache();
      events = [];
      const decodeResult = mock.fn(decodeNative);
      decodeResult.mock.mockImplementationOnce((pointer: unknown) =>
      {
        decodeNative(pointer);
        return decode();
      });
      _setProbeNativeDependencies(loadNative as never, bindNative as never, decodeResult);

      assert.throws(() => getPlatformSupport(), name);
      assert.deepStrictEqual(events, ['report', 'decode', 'free', 'unload'], name);
      assert.strictEqual(getPlatformSupport().isSupported, true, name);
      assert.deepStrictEqual(events, [
        'report', 'decode', 'free', 'unload', 'report', 'decode', 'free', 'unload',
      ], name);
    }
  });
});

const isWindows = os.platform() === 'win32';

function readPidFileEventually(pidFile: string, timeoutMs = 5000): number {
  const pollBuffer = new Int32Array(new SharedArrayBuffer(4));
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      return Number.parseInt(fs.readFileSync(pidFile, 'utf8'), 10);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err;
      Atomics.wait(pollBuffer, 0, 0, 10);
    }
  }
  throw new Error(`probe did not write ${pidFile} within ${timeoutMs}ms`);
}

function isProcessGoneError(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException).code;
  return code === 'ENOENT' || code === 'ESRCH';
}

function assertProcessTerminated(pid: number, message: string): void {
  try {
    const stat = fs.readFileSync(`/proc/${pid}/stat`, 'utf8');
    const state = stat.slice(stat.lastIndexOf(') ') + 2, stat.lastIndexOf(') ') + 3);
    assert.strictEqual(state, 'Z', message);
  } catch (err) {
    if (!isProcessGoneError(err)) throw err;
  }
}

function directZombieChildren(): Set<number> {
  const zombies = new Set<number>();
  if (os.platform() !== 'linux') return zombies;
  for (const entry of fs.readdirSync('/proc')) {
    if (!/^\d+$/.test(entry)) continue;
    try {
      const status = fs.readFileSync(`/proc/${entry}/status`, 'utf8');
      if (
        status.match(/^PPid:\s+(\d+)$/m)?.[1] === String(process.pid) &&
        status.match(/^State:\s+(\w)/m)?.[1] === 'Z'
      ) {
        zombies.add(Number(entry));
      }
    } catch (err) {
      if (!isProcessGoneError(err)) throw err;
    }
  }
  return zombies;
}

function writeFakeBwrap(directory: string, version: string, mode = 0o755): string {
  const bwrap = path.join(directory, 'bwrap');
  fs.writeFileSync(bwrap, `#!/bin/sh\necho 'bubblewrap ${version}'\n`);
  fs.chmodSync(bwrap, mode);
  return bwrap;
}

function withBwrapSearch<T>(
  searchPath: string | undefined,
  fallbackDirectories: readonly string[],
  run: () => T,
): T {
  const originalPath = process.env.PATH;
  if (searchPath === undefined) {
    delete process.env.PATH;
  } else {
    process.env.PATH = searchPath;
  }
  _setBwrapFallbackDirectories(fallbackDirectories);
  try {
    return run();
  } finally {
    _setBwrapFallbackDirectories(null);
    if (originalPath === undefined) {
      delete process.env.PATH;
    } else {
      process.env.PATH = originalPath;
    }
  }
}

const allUiCapabilities = {
  canBlockClipboardRead: true,
  canBlockClipboardWrite: true,
  canBlockInputInjection: true,
  canBlockInputMethodChanges: true,
  canBlockExternalUiObjects: true,
  canBlockGlobalUiNamespace: true,
  canBlockDesktopSwitching: true,
  canBlockLogoffOrShutdown: true,
  canBlockSystemParameterChanges: true,
  canBlockDisplaySettingsChanges: true,
};

describe('getPlatformSupport on macOS', { skip: os.platform() !== 'darwin' }, () => {
  beforeEach(() => _resetPlatformSupportCache());
  afterEach(() => {
    _setDarwinBackendsReader(null);
    _resetPlatformSupportCache();
  });

  it('reports seatbelt when the native probe does', () => {
    _setDarwinBackendsReader(() => [{ backend: 'seatbelt', capabilities: [], warnings: [] }]);
    const support = getPlatformSupport();
    assert.strictEqual(support.isSupported, true);
    assert.deepStrictEqual(support.availableMethods, ['seatbelt']);
  });

  it('is unsupported when the native probe omits seatbelt', () => {
    _setDarwinBackendsReader(() => []);
    const support = getPlatformSupport();
    assert.strictEqual(support.isSupported, false);
    assert.deepStrictEqual(support.availableMethods, []);
    assert.match(support.reason ?? '', /sandbox_init/);
  });

  it('fails closed when the native probe throws', () => {
    _setDarwinBackendsReader(() => {
      throw new Error('mxc_ffi not found');
    });
    const support = getPlatformSupport();
    assert.strictEqual(support.isSupported, false);
    assert.match(support.reason ?? '', /mxc_ffi not found/);
  });
});

describe('getPlatformSupport probe integration', () => {
  beforeEach(() => {
    _resetPlatformSupportCache();
    _setWindowsBackendDetectors(() => [], () => false);
  });

  afterEach(() => {
    _setProbeRunner(null);
    _setWindowsBackendDetectors();
    _resetPlatformSupportCache();
  });

  it('omits bubblewrapNetwork off Linux', { skip: os.platform() === 'linux' }, () => {
    assert.strictEqual(getPlatformSupport().bubblewrapNetwork, undefined);
  });

  it(
    'omits absent bubblewrapNetwork on Linux',
    { skip: os.platform() !== 'linux' },
    () =>
    {
      if (!linuxHostTestsEnabled())
      {
        return;
      }

      assert.strictEqual(getPlatformSupport().bubblewrapNetwork, undefined);
    },
  );

  it('returns isolationTier when probe succeeds', { skip: !isWindows }, () => {
    let calls = 0;
    _setProbeRunner(() => {
      calls += 1;
      return JSON.stringify({
        tier: 'base-container',
        warnings: [],
        probes: { baseContainerApiPresent: true },
      });
    });
    const support = getPlatformSupport();
    assert.strictEqual(support.isSupported, true);
    assert.strictEqual(support.isolationTier, 'base-container');
    assert.ok(support.availableMethods.includes('processcontainer'));
    assert.strictEqual(calls, 1);
  });

  it('omits isolationTier when probe throws', { skip: !isWindows }, () => {
    _setProbeRunner(() => {
      throw new Error('boom');
    });
    const support = getPlatformSupport();
    assert.strictEqual(support.isolationTier, undefined);
    assert.strictEqual(support.isolationWarnings, undefined);
    assert.strictEqual(support.isSupported, false);
    assert.match(support.reason ?? '', /probe failed: boom/);
  });

  it('retries a transient Windows probe failure instead of caching unsupported', { skip: !isWindows }, () => {
    let calls = 0;
    _setProbeRunner(() => {
      if (++calls === 1) throw new Error('cold start timeout');
      return JSON.stringify({ tier: 'base-container', probes: { baseContainerApiPresent: true } });
    });
    const failed = getPlatformSupport();
    assert.strictEqual(failed.isSupported, false);
    assert.match(failed.reason ?? '', /cold start timeout/);
    const recovered = getPlatformSupport();
    assert.strictEqual(recovered.isSupported, true);
    assert.deepStrictEqual(recovered.availableMethods, ['processcontainer']);
    assert.strictEqual(getPlatformSupport(), recovered);
    assert.strictEqual(calls, 2);
  });

  it('caches a valid no-PSEC result and reports the host requirement', { skip: !isWindows }, () => {
    let calls = 0;
    _setProbeRunner(() => {
      calls++;
      return JSON.stringify({ probes: { baseContainerApiPresent: false } });
    });

    const support = getPlatformSupport();
    assert.strictEqual(support.isSupported, false);
    assert.deepStrictEqual(support.availableMethods, []);
    assert.match(support.reason ?? '', /requires PSEC/);
    assert.strictEqual(getPlatformSupport(), support);
    assert.strictEqual(calls, 1);
  });

  it('does not publish or cache partial Windows facts from malformed output', { skip: !isWindows }, () => {
    for (const probes of [[], null, { baseContainerApiPresent: 'true' }]) {
      _resetPlatformSupportCache();
      let calls = 0;
      _setProbeRunner(() => JSON.stringify({
        tier: 'base-container',
        warnings: ['partial warning'],
        probes: ++calls === 1 ? probes : { baseContainerApiPresent: true },
      }));
      const failed = getPlatformSupport();
      assert.strictEqual(failed.isSupported, false);
      assert.strictEqual(failed.isolationTier, undefined);
      assert.strictEqual(failed.isolationWarnings, undefined);
      assert.match(failed.reason ?? '', /probe failed/);
      assert.strictEqual(getPlatformSupport().isSupported, true);
      assert.strictEqual(calls, 2);
    }
  });

  it('supports a Windows host with only native feature-enabled WSLC', { skip: !isWindows }, () => {
    _setProbeRunner(() => JSON.stringify({ probes: { baseContainerApiPresent: false } }));
    _setWindowsBackendDetectors(
      () => [{ backend: 'wslc', capabilities: [], warnings: [] }],
      () => false,
    );
    const support = getPlatformSupport();
    assert.strictEqual(support.isSupported, true);
    assert.deepStrictEqual(support.availableMethods, ['wslc']);
  });

  it('supports a Windows host with only MicroVM', { skip: !isWindows }, () => {
    _setProbeRunner(() => JSON.stringify({ probes: { baseContainerApiPresent: false } }));
    _setWindowsBackendDetectors(
      () => [{ backend: 'microvm', capabilities: [], warnings: [] }],
      () => false,
    );
    const support = getPlatformSupport();
    assert.strictEqual(support.isSupported, true);
    assert.strictEqual(support.reason, '');
    assert.deepStrictEqual(support.availableMethods, ['microvm']);
  });

  it('refreshes MicroVM availability without rerunning the cached Windows probe', { skip: !isWindows }, () => {
    let available = false;
    let probeCalls = 0;
    _setProbeRunner(() => {
      probeCalls++;
      return JSON.stringify({ probes: { baseContainerApiPresent: false } });
    });
    _setWindowsBackendDetectors(
      () => available ? [{ backend: 'microvm', capabilities: [], warnings: [] }] : [],
      () => false,
    );
    const absent = getPlatformSupport();
    assert.strictEqual(absent.isSupported, false);
    assert.deepStrictEqual(absent.availableMethods, []);
    available = true;
    const present = getPlatformSupport();
    assert.strictEqual(present.isSupported, true);
    assert.deepStrictEqual(present.availableMethods, ['microvm']);
    available = false;
    const removed = getPlatformSupport();
    assert.strictEqual(removed.isSupported, false);
    assert.deepStrictEqual(removed.availableMethods, []);
    assert.strictEqual(probeCalls, 1);
  });

  it('retries failed native Windows discovery and reports its cause', { skip: !isWindows }, () => {
    let calls = 0;
    _setProbeRunner(() => JSON.stringify({ probes: { baseContainerApiPresent: false } }));
    _setWindowsBackendDetectors(() => {
      if (++calls === 1) throw new Error('native discovery temporarily unavailable');
      return [{ backend: 'wslc', capabilities: [], warnings: [] }];
    }, () => false);
    assert.match(getPlatformSupport().reason ?? '', /native discovery temporarily unavailable/);
    const support = getPlatformSupport();
    assert.strictEqual(support.isSupported, true);
    assert.deepStrictEqual(support.availableMethods, ['wslc']);
    assert.strictEqual(getPlatformSupport(), support);
    assert.strictEqual(calls, 3);
  });

  it('preserves historical V1 platform tiers', { skip: !isWindows }, () => {
    for (const tier of ['appcontainer-bfs', 'appcontainer-dacl']) {
      _resetPlatformSupportCache();
      _setProbeRunner(() => JSON.stringify({ tier, probes: { baseContainerApiPresent: true } }));
      const support = getPlatformSupport();
      assert.strictEqual(support.isSupported, true);
      assert.strictEqual(support.isolationTier, tier);
    }
  });

  it('omits isolationTier when probe returns malformed JSON', { skip: !isWindows }, () => {
    _setProbeRunner(() => 'not json');
    const support = getPlatformSupport();
    assert.strictEqual(support.isolationTier, undefined);
    assert.strictEqual(support.isolationWarnings, undefined);
  });

  it('rejects unknown tier strings via type narrowing', { skip: !isWindows }, () => {
    _setProbeRunner(() =>
      JSON.stringify({
        tier: 'future-tier',
        warnings: [],
        probes: { baseContainerApiPresent: true },
      }),
    );
    const support = getPlatformSupport();
    assert.strictEqual(support.isolationTier, undefined);
  });

  it('caches the platform-support result', { skip: !isWindows }, () => {
    let calls = 0;
    _setProbeRunner(() => {
      calls += 1;
      return JSON.stringify({
        tier: 'base-container',
        warnings: [],
        probes: { baseContainerApiPresent: true },
      });
    });
    const a = getPlatformSupport();
    const b = getPlatformSupport();
    assert.strictEqual(a, b, 'cached object identity');
    assert.strictEqual(a.isSupported, true);
    assert.strictEqual(calls, 1, 'probe should be invoked exactly once');
  });

  it('still returns base PlatformSupport shape on non-Windows', { skip: isWindows }, () => {
    if (process.platform === 'linux' && !linuxHostTestsEnabled())
    {
      return;
    }

    const support = getPlatformSupport();
    assert.strictEqual(support.isolationTier, undefined);
    assert.strictEqual(support.isolationWarnings, undefined);
    assert.strictEqual(support.uiCapabilities, undefined);
    assert.ok(Array.isArray(support.availableMethods));
  });

  // Partial-JSON tests: the probe binary's output is parsed permissively
  // — a future schema bump that adds fields must not break older SDKs,
  // and a downlevel probe that omits fields must not crash callers.
  // `populateIsolationFromProbe` is the single point of contact; the
  // tests below stress it via `_setProbeRunner`.
  it('handles probe JSON with only `tier`', { skip: !isWindows }, () => {
    _setProbeRunner(() =>
      JSON.stringify({ tier: 'base-container', probes: { baseContainerApiPresent: true } }),
    );
    const support = getPlatformSupport();
    assert.strictEqual(support.isSupported, true);
    assert.strictEqual(support.isolationTier, 'base-container');
    assert.strictEqual(
      support.isolationWarnings,
      undefined,
      'missing warnings array must leave isolationWarnings undefined',
    );
  });

  it('handles probe JSON with only `warnings`', { skip: !isWindows }, () => {
    _setProbeRunner(() => JSON.stringify({ warnings: ['msg-1', 'msg-2'] }));
    const support = getPlatformSupport();
    // No `tier` field → isolationTier stays unset; warnings still
    // surface so callers can observe degraded-detection state.
    assert.strictEqual(support.isolationTier, undefined);
    assert.deepStrictEqual(support.isolationWarnings, ['msg-1', 'msg-2']);
  });

  it('handles empty probe JSON object', { skip: !isWindows }, () => {
    _setProbeRunner(() => JSON.stringify({}));
    const support = getPlatformSupport();
    assert.strictEqual(support.isolationTier, undefined);
    assert.strictEqual(support.isolationWarnings, undefined);
  });

  it('filters non-string entries out of warnings array', { skip: !isWindows }, () => {
    _setProbeRunner(() =>
      JSON.stringify({
        tier: 'base-container',
        probes: { baseContainerApiPresent: true },
        warnings: ['ok', 42, null, { not: 'a string' }, 'ok2'],
      }),
    );
    const support = getPlatformSupport();
    assert.strictEqual(support.isSupported, true);
    assert.deepStrictEqual(support.isolationWarnings, ['ok', 'ok2']);
  });

  it('omits isolationWarnings when filtered warnings array is empty', { skip: !isWindows }, () => {
    _setProbeRunner(() =>
      JSON.stringify({
        tier: 'base-container',
        probes: { baseContainerApiPresent: true },
        warnings: [42, null], // every entry is non-string → empty after filter
      }),
    );
    const support = getPlatformSupport();
    assert.strictEqual(support.isSupported, true);
    assert.strictEqual(support.isolationTier, 'base-container');
    assert.strictEqual(support.isolationWarnings, undefined);
  });

  it('treats probe JSON that is a non-object (number, string, null) as unparseable', { skip: !isWindows }, () => {
    for (const payload of ['42', '"a string"', 'null']) {
      _resetPlatformSupportCache();
      _setProbeRunner(() => payload);
      const support = getPlatformSupport();
      assert.strictEqual(support.isolationTier, undefined, `payload=${payload}`);
      assert.strictEqual(support.isolationWarnings, undefined, `payload=${payload}`);
    }
  });

  it('surfaces portable UI capabilities from probes', { skip: !isWindows }, () => {
    _setProbeRunner(() =>
      JSON.stringify({
        tier: 'base-container',
        probes: {
          baseContainerApiPresent: true,
          uiCapabilities: allUiCapabilities,
        },
      }),
    );
    const support = getPlatformSupport();
    assert.strictEqual(support.isSupported, true);
    assert.deepStrictEqual(support.uiCapabilities, allUiCapabilities);
  });

  it('reports input-injection blocking unsupported from probe capabilities', { skip: !isWindows }, () => {
    _setProbeRunner(() =>
      JSON.stringify({
        tier: 'base-container',
        probes: {
          baseContainerApiPresent: true,
          uiCapabilities: {
            ...allUiCapabilities,
            canBlockInputInjection: false,
          },
        },
      }),
    );
    const support = getPlatformSupport();
    assert.strictEqual(support.isSupported, true);
    assert.strictEqual(support.uiCapabilities?.canBlockInputInjection, false);
    assert.strictEqual(support.uiCapabilities?.canBlockInputMethodChanges, true);
  });

  it('reports input-method and input-injection blocking unsupported from probe capabilities', { skip: !isWindows }, () => {
    _setProbeRunner(() =>
      JSON.stringify({
        tier: 'base-container',
        probes: {
          baseContainerApiPresent: true,
          uiCapabilities: {
            ...allUiCapabilities,
            canBlockInputInjection: false,
            canBlockInputMethodChanges: false,
          },
        },
      }),
    );
    const support = getPlatformSupport();
    assert.strictEqual(support.isSupported, true);
    assert.strictEqual(support.uiCapabilities?.canBlockInputInjection, false);
    assert.strictEqual(support.uiCapabilities?.canBlockInputMethodChanges, false);
    assert.strictEqual(support.uiCapabilities?.canBlockClipboardRead, true);
    assert.strictEqual(support.uiCapabilities?.canBlockDisplaySettingsChanges, true);
  });

  it('omits UI capabilities when probes block is absent', { skip: !isWindows }, () => {
    _setProbeRunner(() => JSON.stringify({ tier: 'base-container' }));
    const support = getPlatformSupport();
    assert.strictEqual(support.uiCapabilities, undefined);
  });

  it('omits UI capabilities when probe omits them', { skip: !isWindows }, () => {
    _setProbeRunner(() =>
      JSON.stringify({
        tier: 'base-container',
        probes: {
          baseContainerApiPresent: true,
        },
      }),
    );
    const support = getPlatformSupport();
    assert.strictEqual(support.isSupported, true);
    assert.strictEqual(support.uiCapabilities, undefined);
  });

  it('omits UI capabilities when probe returns a partial capability object', { skip: !isWindows }, () => {
    _setProbeRunner(() =>
      JSON.stringify({
        tier: 'base-container',
        probes: {
          baseContainerApiPresent: true,
          uiCapabilities: {
            canBlockClipboardRead: true,
          },
        },
      }),
    );
    const support = getPlatformSupport();
    assert.strictEqual(support.isSupported, true);
    assert.strictEqual(support.uiCapabilities, undefined);
  });
});

// findWxcExecutable failure-mode: the SDK's default probe runner calls
// findWxcExecutable() and throws if it returns null. Tests below
// confirm the function never throws — only ever returns a string path
// or `null` — even under hostile inputs to its env-var search seam.
describe('findWxcExecutable failure modes', () => {
  let prevBinDir: string | undefined;

  beforeEach(() => {
    prevBinDir = process.env.MXC_BIN_DIR;
    _resetWxcExecutableCache();
  });

  afterEach(() => {
    if (prevBinDir === undefined) {
      delete process.env.MXC_BIN_DIR;
    } else {
      process.env.MXC_BIN_DIR = prevBinDir;
    }
    _setWxcExecutableVerifier(null);
    _resetWxcExecutableCache();
  });

  it('returns a string or null and never throws under a nonexistent MXC_BIN_DIR', () => {
    // Point MXC_BIN_DIR at a path that definitely doesn't exist. The
    // function should silently fall through to its standard search,
    // returning either a real path (dev machine with binaries built)
    // or null (CI sans binaries). Both are acceptable — the contract
    // we care about is "does not throw".
    process.env.MXC_BIN_DIR = path.join(
      os.tmpdir(),
      `mxc-sdk-unit-no-such-dir-${process.pid}`,
    );
    const result = findWxcExecutable();
    assert.ok(result === null || typeof result === 'string', `got: ${result}`);
  });

  it('returns a string or null when MXC_BIN_DIR is empty', () => {
    process.env.MXC_BIN_DIR = '';
    const result = findWxcExecutable();
    assert.ok(result === null || typeof result === 'string');
  });

  it('does not cache a failed executable lookup', () => {
    process.env.MXC_BIN_DIR = path.join(
      os.tmpdir(),
      `mxc-sdk-unit-no-such-dir-${process.pid}`,
    );
    _setWxcExecutableVerifier(() => false);
    assert.strictEqual(findWxcExecutable(), null);

    _setWxcExecutableVerifier((candidate) => candidate.startsWith(process.env.MXC_BIN_DIR!));
    assert.ok(findWxcExecutable()?.startsWith(process.env.MXC_BIN_DIR));
  });

  it('honors an MXC_BIN_DIR override configured after a cached lookup', () => {
    delete process.env.MXC_BIN_DIR;
    _setWxcExecutableVerifier(() => true);
    const initial = findWxcExecutable();
    assert.ok(initial);

    const override = path.join(os.tmpdir(), `mxc-sdk-unit-override-${process.pid}`);
    process.env.MXC_BIN_DIR = override;

    const resolved = findWxcExecutable();
    assert.ok(resolved?.startsWith(override));
    assert.notStrictEqual(resolved, initial);
  });

  it('honors an MXC_BIN_DIR executable staged after caching a fallback', () => {
    const override = path.join(os.tmpdir(), `mxc-sdk-unit-override-${process.pid}`);
    const overrideExecutable = path.join(
      override,
      os.arch() === 'arm64' ? 'arm64' : 'x64',
      'wxc-exec.exe',
    );
    process.env.MXC_BIN_DIR = override;

    let overrideAvailable = false;
    _setWxcExecutableVerifier((candidate) =>
      candidate === overrideExecutable ? overrideAvailable : true,
    );

    const fallback = findWxcExecutable();
    assert.ok(fallback);
    assert.notStrictEqual(fallback, overrideExecutable);

    overrideAvailable = true;
    assert.strictEqual(findWxcExecutable(), overrideExecutable);
  });

  it('revalidates a cached executable before returning it', () => {
    let cachedPath: string | null = null;
    _setWxcExecutableVerifier((candidate) => candidate !== cachedPath);
    cachedPath = findWxcExecutable();
    assert.ok(cachedPath);

    const resolved = findWxcExecutable();
    assert.ok(resolved);
    assert.notStrictEqual(resolved, cachedPath);
  });
});

// IsolationSession availability is now reported by the native probe
// (`wxc-exec --probe` -> probes.isolationSessionAvailable). These tests stub
// the probe runner so the gate can be exercised deterministically without
// depending on the host's actual build.
describe('isolation_session availability gate', () => {
  beforeEach(() => {
    _resetPlatformSupportCache();
  });

  afterEach(() => {
    _setProbeRunner(null);
    _resetPlatformSupportCache();
  });

  it('includes isolation_session when the probe reports it available', { skip: !isWindows }, () => {
    _setProbeRunner(() =>
      JSON.stringify({ tier: 'base-container', probes: { isolationSessionAvailable: true } }),
    );
    const support = getPlatformSupport();
    assert.ok(support.isSupported, 'Windows is supported regardless of iso gate');
    assert.ok(
      support.availableMethods.includes('isolation_session'),
      `expected isolation_session present, got: ${support.availableMethods.join(',')}`,
    );
  });

  it('omits isolation_session when the probe reports it unavailable', { skip: !isWindows }, () => {
    _setProbeRunner(() =>
      JSON.stringify({ tier: 'base-container', probes: { isolationSessionAvailable: false } }),
    );
    const support = getPlatformSupport();
    assert.ok(
      !support.availableMethods.includes('isolation_session'),
      `expected isolation_session absent, got: ${support.availableMethods.join(',')}`,
    );
  });

  it('omits isolation_session when the probes block omits the field', { skip: !isWindows }, () => {
    _setProbeRunner(() => JSON.stringify({ tier: 'base-container', probes: {} }));
    const support = getPlatformSupport();
    assert.ok(!support.availableMethods.includes('isolation_session'));
  });

  it('omits isolation_session when the probe fails', { skip: !isWindows }, () => {
    _setProbeRunner(() => {
      throw new Error('probe failed');
    });
    const support = getPlatformSupport();
    assert.ok(!support.availableMethods.includes('processcontainer'));
    assert.ok(!support.availableMethods.includes('isolation_session'));
  });

  it('reports processcontainer when the native probe confirms PSEC', { skip: !isWindows }, () => {
    _setProbeRunner(() =>
      JSON.stringify({
        tier: 'base-container',
        probes: { baseContainerApiPresent: true, isolationSessionAvailable: false },
      }),
    );
    const support = getPlatformSupport();
    assert.ok(support.isSupported);
    assert.ok(support.availableMethods.includes('processcontainer'));
  });
});

describe('hyperlight availability gate', () => {
  beforeEach(() => {
    _resetPlatformSupportCache();
  });

  afterEach(() => {
    _setProbeRunner(null);
    _resetPlatformSupportCache();
  });

  it('includes hyperlight when the probe reports it available', { skip: !isWindows }, () => {
    _setProbeRunner(() =>
      JSON.stringify({ tier: 'base-container', probes: { hyperlightAvailable: true } }),
    );
    const support = getPlatformSupport();
    assert.ok(
      support.availableMethods.includes('hyperlight'),
      `expected hyperlight present, got: ${support.availableMethods.join(',')}`,
    );
  });

  it('omits hyperlight when the probe reports it unavailable', { skip: !isWindows }, () => {
    _setProbeRunner(() =>
      JSON.stringify({ tier: 'base-container', probes: { hyperlightAvailable: false } }),
    );
    const support = getPlatformSupport();
    assert.ok(
      !support.availableMethods.includes('hyperlight'),
      `expected hyperlight absent, got: ${support.availableMethods.join(',')}`,
    );
  });
});

// The Bubblewrap probe gates on version, not just presence: `--clearenv`
// (emitted unconditionally by the Rust argument builder) only exists in
// bwrap 0.5.0+. Mirrors the Rust tests in
// `src/backends/bubblewrap/common/src/bwrap_version.rs`.
describe('bwrap version parsing', () => {
  it('parses the standard `bwrap --version` output', () => {
    assert.deepStrictEqual(_parseBwrapVersion('bubblewrap 0.11.2\n'), [0, 11, 2]);
  });

  it('parses distro-patched and short version strings', () => {
    assert.deepStrictEqual(_parseBwrapVersion('bubblewrap 0.4.1-1'), [0, 4, 1]);
    assert.deepStrictEqual(_parseBwrapVersion('bubblewrap 0.6'), [0, 6, 0]);
  });

  it('honors the Debian `+really` marker', () => {
    // `X+reallyY` ships upstream Y, not X, so Y is the effective version.
    assert.deepStrictEqual(_parseBwrapVersion('bubblewrap 0.11.0+really0.10.0'), [0, 10, 0]);
    assert.deepStrictEqual(_parseBwrapVersion('bubblewrap 0.11.0+really0.10.0-1'), [0, 10, 0]);
  });

  it('returns null when no version token is present', () => {
    assert.strictEqual(_parseBwrapVersion(''), null);
    assert.strictEqual(_parseBwrapVersion('bwrap: command not found'), null);
  });

  it('fails closed on a stray number in unrelated output', () => {
    // Regression: searching for any numeric token let unrelated output clear
    // the gate — "some other tool 999" parsed as 999.0.0. Anchoring on the
    // `bubblewrap` package name is what keeps this fail-closed.
    assert.strictEqual(_parseBwrapVersion('some other tool 999'), null);
    assert.strictEqual(_parseBwrapVersion('bwrap 0.11.2'), null);
  });

  it('rejects components that overflow the Rust parser\'s u32', () => {
    // Shared contract with `bwrap_version.rs`: an out-of-range component is a
    // malformed banner, not a very new bwrap. Without this the SDK gate would
    // admit a banner the backend's gate rejects.
    assert.strictEqual(_parseBwrapVersion('bubblewrap 99999999999999999999.0.0'), null);
    assert.strictEqual(_parseBwrapVersion('bubblewrap 0.4294967296.0'), null);
    assert.deepStrictEqual(_parseBwrapVersion('bubblewrap 4294967295.0.0'), [4294967295, 0, 0]);
  });

  it('rejects junk after the patch component', () => {
    // Regression: components past the patch were dropped unchecked, so
    // "0.5.0.invalid" cleared the gate as 0.5.0.
    assert.strictEqual(_parseBwrapVersion('bubblewrap 0.5.0.invalid'), null);
    // A numeric fourth component is a plausible distro build, not junk.
    assert.deepStrictEqual(_parseBwrapVersion('bubblewrap 0.6.0.1'), [0, 6, 0]);
  });

  it('fails closed on a present but non-numeric component', () => {
    // "0.6.invalid" must not be read as 0.6.0 — only an absent component
    // defaults to 0.
    assert.strictEqual(_parseBwrapVersion('bubblewrap 0.6.invalid'), null);
    assert.strictEqual(_parseBwrapVersion('bubblewrap 0.beta.1'), null);
    assert.strictEqual(_parseBwrapVersion('bubblewrap 0.6.'), null);
    assert.deepStrictEqual(_parseBwrapVersion('bubblewrap 1'), [1, 0, 0]);
  });
});

describe('bwrap subprocess helpers', () => {
  it('publishes a worker result only after the anchor closes', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mxc-bwrap-anchor-order-'));
    const anchorPath = path.join(dir, 'anchor.js');
    fs.writeFileSync(
      anchorPath,
      "process.stdout.write('{\"kind\":\"notFound\"}\\n', () => process.exit(0));\n",
    );
    const shared = new SharedArrayBuffer(12 + 1024);
    const header = new Int32Array(shared, 0, 3);
    const workerReadyBarrier = new Int32Array(new SharedArrayBuffer(4));
    const anchorExitBarrier = new Int32Array(new SharedArrayBuffer(4));
    const worker = new Worker(
      new URL('../../src/bwrap-probe-worker.js', import.meta.url),
      {
        workerData: {
          shared,
          workerReadyBarrier: workerReadyBarrier.buffer,
          anchorExitBarrier: anchorExitBarrier.buffer,
          anchorPath,
          helperPath: anchorPath,
          probeTimeoutMs: 1000,
          publishTimeoutMs: 900,
          outputLimit: 1024,
        },
      },
    );
    worker.on('error', () => {});
    try {
      const readyWaitResult = Atomics.wait(workerReadyBarrier, 0, 0, 30000);
      assert.notStrictEqual(
        readyWaitResult,
        'timed-out',
        'worker did not finish startup',
      );
      const exitWaitResult = Atomics.wait(anchorExitBarrier, 0, 0, 5000);
      assert.notStrictEqual(exitWaitResult, 'timed-out');
      assert.strictEqual(
        Atomics.load(header, 0),
        0,
        'worker published from exit instead of waiting for close',
      );
      Atomics.store(anchorExitBarrier, 0, 2);
      Atomics.notify(anchorExitBarrier, 0);
      const waitResult = Atomics.wait(header, 0, 0, 5000);
      assert.notStrictEqual(waitResult, 'timed-out');
    } finally {
      if (Atomics.load(anchorExitBarrier, 0) === 1) {
        Atomics.store(anchorExitBarrier, 0, 2);
        Atomics.notify(anchorExitBarrier, 0);
      }
      worker.unref();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('ignores anchor stderr so diagnostics cannot stall cleanup', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mxc-bwrap-anchor-stderr-'));
    const anchorPath = path.join(dir, 'noisy-anchor.cjs');
    fs.writeFileSync(
      anchorPath,
      "const fs = require('node:fs');\n" +
        "fs.writeSync(2, Buffer.alloc(2 * 1024 * 1024, 'x'));\n" +
        "process.stdout.write('{\"kind\":\"notFound\"}\\n');\n",
    );
    const shared = new SharedArrayBuffer(12 + 1024);
    const header = new Int32Array(shared, 0, 3);
    const worker = new Worker(
      new URL('../../src/bwrap-probe-worker.js', import.meta.url),
      {
        workerData: {
          shared,
          anchorPath,
          helperPath: anchorPath,
          probeTimeoutMs: 1000,
          publishTimeoutMs: 900,
          outputLimit: 1024,
        },
      },
    );
    worker.on('error', () => {});
    try {
      const waitResult = Atomics.wait(header, 0, 0, 2000);
      assert.notStrictEqual(waitResult, 'timed-out');
      const length = Atomics.load(header, 1);
      assert.deepStrictEqual(
        JSON.parse(Buffer.from(shared, 12, length).toString()),
        { kind: 'notFound' },
      );
    } finally {
      worker.unref();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('maps bounded helper results', () => {
    assert.deepStrictEqual(_mapBwrapHelperResult({ kind: 'timeout' }, 50), {
      kind: 'failed',
      status: null,
      detail: 'timed out after 50ms',
    });
    assert.deepStrictEqual(_mapBwrapHelperResult({ kind: 'overflow' }), {
      kind: 'failed',
      status: null,
      detail: 'probe output exceeded the 65536-byte cap',
    });
    assert.deepStrictEqual(
      _mapBwrapHelperResult({ kind: 'notFound' }),
      { kind: 'notFound' },
    );
    assert.deepStrictEqual(
      _mapBwrapHelperResult({
        kind: 'completed',
        path: '/usr/bin/bwrap',
        status: 124,
        signal: null,
        stdout: '',
        stderr: 'wrapper failed\n',
      }),
      { kind: 'failed', status: 124, detail: 'wrapper failed' },
    );
    assert.deepStrictEqual(
      _mapBwrapHelperResult({
        kind: 'completed',
        path: '/usr/bin/bwrap',
        status: 126,
        signal: null,
        stdout: '',
        stderr: '',
      }),
      { kind: 'failed', status: 126, detail: '' },
    );
    assert.deepStrictEqual(
      _mapBwrapHelperResult({
        kind: 'completed',
        path: '/usr/bin/bwrap',
        status: 0,
        signal: null,
        stdout: 'bubblewrap 0.5.0\n',
        stderr: '',
      }),
      { kind: 'output', path: '/usr/bin/bwrap', stdout: 'bubblewrap 0.5.0\n' },
    );
  });

  it(
    'reaps the detached anchor after repeated probes',
    { skip: os.platform() !== 'linux' },
    () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mxc-bwrap-reap-'));
      const originalPath = process.env.PATH;
      const existingZombies = directZombieChildren();
      try {
        process.env.PATH = dir;
        _setBwrapFallbackDirectories([]);
        for (let i = 0; i < 5; i += 1) {
          assert.deepStrictEqual(_runBwrapVersionCommand(1000), { kind: 'notFound' });
        }

        const pollBuffer = new Int32Array(new SharedArrayBuffer(4));
        const deadline = Date.now() + 5000;
        while (Date.now() < deadline) {
          const newZombies = [...directZombieChildren()].filter(
            (pid) => !existingZombies.has(pid),
          );
          if (newZombies.length === 0) return;
          Atomics.wait(pollBuffer, 0, 0, 10);
        }
        const newZombies = [...directZombieChildren()].filter(
          (pid) => !existingZombies.has(pid),
        );
        assert.deepStrictEqual(newZombies, [], 'probe anchors must be reaped');
      } finally {
        _setBwrapFallbackDirectories(null);
        if (originalPath === undefined) {
          delete process.env.PATH;
        } else {
          process.env.PATH = originalPath;
        }
        fs.rmSync(dir, { recursive: true, force: true });
      }
    },
  );

  it(
    'bounds actual subprocess output at 64 KiB',
    { skip: os.platform() !== 'linux' },
    () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mxc-bwrap-overflow-'));
      const originalPath = process.env.PATH;
      try {
        const wrapper = path.join(dir, 'bwrap');
        fs.writeFileSync(
          wrapper,
          '#!/bin/sh\n' +
            "dd if=/dev/zero bs=70000 count=1 2>/dev/null | tr '\\000' x\n",
        );
        fs.chmodSync(wrapper, 0o755);
        process.env.PATH = `${dir}${path.delimiter}${originalPath ?? ''}`;

        assert.deepStrictEqual(_runBwrapVersionCommand(3000), {
          kind: 'failed',
          status: null,
          detail: 'probe output exceeded the 65536-byte cap',
        });
      } finally {
        if (originalPath === undefined) {
          delete process.env.PATH;
        } else {
          process.env.PATH = originalPath;
        }
        fs.rmSync(dir, { recursive: true, force: true });
      }
    },
  );

  it(
    'forwards a multi-chunk helper result without truncating its JSON',
    { skip: os.platform() !== 'linux' },
    () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mxc-bwrap-large-result-'));
      const originalPath = process.env.PATH;
      try {
        const wrapper = path.join(dir, 'bwrap');
        fs.writeFileSync(
          wrapper,
          '#!/bin/sh\n' +
            "printf 'bubblewrap 0.5.0 '\n" +
            "dd if=/dev/zero bs=60000 count=1 2>/dev/null | tr '\\000' x\n",
        );
        fs.chmodSync(wrapper, 0o755);
        process.env.PATH = `${dir}${path.delimiter}${originalPath ?? ''}`;

        const result = _runBwrapVersionCommand(3000);
        assert.strictEqual(result.kind, 'output');
        if (result.kind === 'output') {
          assert.ok(result.stdout.startsWith('bubblewrap 0.5.0 '));
          assert.ok(result.stdout.length > 60000);
        }
      } finally {
        if (originalPath === undefined) {
          delete process.env.PATH;
        } else {
          process.env.PATH = originalPath;
        }
        fs.rmSync(dir, { recursive: true, force: true });
      }
    },
  );

  it(
    'bounds a wrapper whose background descendant retains stdout and stderr',
    { skip: os.platform() !== 'linux' },
    () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mxc-bwrap-descendant-'));
      const originalPath = process.env.PATH;
      const originalPidFile = process.env.MXC_TEST_DESCENDANT_PID_FILE;
      const pidFile = path.join(dir, 'descendant.pid');
      let descendantPid: number | undefined;
      try {
        const wrapper = path.join(dir, 'bwrap');
        fs.writeFileSync(
          wrapper,
          '#!/bin/sh\n' +
            '(sleep 30) &\n' +
            'echo "$!" > "$MXC_TEST_DESCENDANT_PID_FILE"\n' +
            "exec /bin/echo 'bubblewrap 0.5.0'\n",
        );
        fs.chmodSync(wrapper, 0o755);
        process.env.PATH = `${dir}${path.delimiter}${originalPath ?? ''}`;
        process.env.MXC_TEST_DESCENDANT_PID_FILE = pidFile;

        const result = _runBwrapVersionCommand(1000);
        assert.deepStrictEqual(result, {
          kind: 'failed',
          status: null,
          detail: 'timed out after 1000ms',
        });
        descendantPid = readPidFileEventually(pidFile);
        const pollBuffer = new Int32Array(new SharedArrayBuffer(4));
        const deadline = Date.now() + 1000;
        let terminated = false;
        while (Date.now() < deadline) {
          try {
            const stat = fs.readFileSync(`/proc/${descendantPid}/stat`, 'utf8');
            const state = stat.slice(stat.lastIndexOf(') ') + 2, stat.lastIndexOf(') ') + 3);
            if (state === 'Z') {
              terminated = true;
              break;
            }
            Atomics.wait(pollBuffer, 0, 0, 10);
          } catch (err) {
            if (isProcessGoneError(err)) {
              terminated = true;
              break;
            }
            throw err;
          }
        }
        assert.ok(terminated, 'probe must terminate the background descendant');
      } finally {
        if (descendantPid !== undefined) {
          try {
            process.kill(descendantPid, 'SIGKILL');
          } catch (err) {
            if ((err as NodeJS.ErrnoException).code !== 'ESRCH') throw err;
          }
        }
        if (originalPath === undefined) {
          delete process.env.PATH;
        } else {
          process.env.PATH = originalPath;
        }
        if (originalPidFile === undefined) {
          delete process.env.MXC_TEST_DESCENDANT_PID_FILE;
        } else {
          process.env.MXC_TEST_DESCENDANT_PID_FILE = originalPidFile;
        }
        fs.rmSync(dir, { recursive: true, force: true });
      }
    },
  );

  it(
    'does not return a successful result before terminating closed-pipe descendants',
    { skip: os.platform() !== 'linux' },
    () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mxc-bwrap-closed-descendant-'));
      const originalPath = process.env.PATH;
      const originalPidFile = process.env.MXC_TEST_DESCENDANT_PID_FILE;
      const pidFile = path.join(dir, 'descendant.pid');
      let descendantPid: number | undefined;
      try {
        const wrapper = path.join(dir, 'bwrap');
        fs.writeFileSync(
          wrapper,
          '#!/bin/sh\n' +
            '(sleep 30) >/dev/null 2>&1 &\n' +
            'echo "$!" > "$MXC_TEST_DESCENDANT_PID_FILE"\n' +
            "exec /bin/echo 'bubblewrap 0.5.0'\n",
        );
        fs.chmodSync(wrapper, 0o755);
        process.env.PATH = `${dir}${path.delimiter}${originalPath ?? ''}`;
        process.env.MXC_TEST_DESCENDANT_PID_FILE = pidFile;

        const result = _runBwrapVersionCommand(1000);
        assert.deepStrictEqual(result, {
          kind: 'output',
          path: wrapper,
          stdout: 'bubblewrap 0.5.0\n',
        });
        descendantPid = readPidFileEventually(pidFile);
        assertProcessTerminated(
          descendantPid,
          'probe returned before terminating the background descendant',
        );
      } finally {
        if (descendantPid !== undefined) {
          try {
            process.kill(descendantPid, 'SIGKILL');
          } catch (err) {
            if ((err as NodeJS.ErrnoException).code !== 'ESRCH') throw err;
          }
        }
        if (originalPath === undefined) {
          delete process.env.PATH;
        } else {
          process.env.PATH = originalPath;
        }
        if (originalPidFile === undefined) {
          delete process.env.MXC_TEST_DESCENDANT_PID_FILE;
        } else {
          process.env.MXC_TEST_DESCENDANT_PID_FILE = originalPidFile;
        }
        fs.rmSync(dir, { recursive: true, force: true });
      }
    },
  );

  it('nests the probe and publish deadlines inside the caller budget', () => {
    for (const timeoutMs of [5000, 1000, 100, 2]) {
      const { probeTimeoutMs, publishTimeoutMs } = _bwrapProbeDeadlines(timeoutMs);
      assert.ok(probeTimeoutMs >= 1, `probe deadline must be positive for ${timeoutMs}ms`);
      assert.ok(
        probeTimeoutMs < publishTimeoutMs,
        `probe deadline must precede the publish deadline for ${timeoutMs}ms`,
      );
      assert.ok(
        publishTimeoutMs <= timeoutMs,
        `publish deadline must stay inside the caller budget for ${timeoutMs}ms`,
      );
    }
  });

  it('subtracts worker setup time from the caller-visible wait budget', async () => {
    const delay = new Int32Array(new SharedArrayBuffer(4));
    let worker: Worker | undefined;
    _setBwrapProbeWorkerFactory(() => {
      Atomics.wait(delay, 0, 0, 300);
      worker = new Worker('setInterval(() => {}, 1000);', { eval: true });
      return worker;
    });
    try {
      const started = Date.now();
      const result = _runBwrapVersionCommand(400);
      const elapsed = Date.now() - started;
      assert.deepStrictEqual(result, {
        kind: 'failed',
        status: null,
        detail: 'timed out after 400ms',
      });
      assert.ok(elapsed >= 350, `probe returned before its remaining budget: ${elapsed}ms`);
      assert.ok(elapsed < 550, `probe added a full wait after setup: ${elapsed}ms`);
    } finally {
      _setBwrapProbeWorkerFactory(null);
      if (worker) await worker.terminate();
    }
  });

  it('reports missing or corrupt worker modules without waiting for the probe timeout', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mxc-bwrap-worker-startup-'));
    const corruptWorker = path.join(dir, 'corrupt-worker.mjs');
    fs.writeFileSync(corruptWorker, 'export const = ;\n');
    const cases = [
      path.join(dir, 'missing-worker.mjs'),
      corruptWorker,
    ];
    const workers: Worker[] = [];

    try {
      for (const workerPath of cases) {
        _setBwrapProbeWorkerFactory((bootstrap, options) => {
          const worker = new Worker(bootstrap, {
            ...options,
            workerData: {
              ...(options.workerData as Record<string, unknown>),
              workerPath,
            },
          });
          workers.push(worker);
          return worker;
        });

        const started = Date.now();
        const result = _runBwrapVersionCommand(3000);
        const elapsed = Date.now() - started;

        assert.strictEqual(result.kind, 'failed');
        if (result.kind === 'failed') {
          assert.match(result.detail, /^probe worker failed to start:/);
          assert.doesNotMatch(result.detail, /timed out/i);
        }
        assert.ok(elapsed < 1500, `worker startup failure took ${elapsed}ms`);
      }
    } finally {
      _setBwrapProbeWorkerFactory(null);
      await Promise.all(workers.map((worker) => worker.terminate()));
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it(
    'returns within the caller-visible timeout when the probe hangs',
    { skip: os.platform() !== 'linux' },
    () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mxc-bwrap-bound-'));
      const originalPath = process.env.PATH;
      try {
        const wrapper = path.join(dir, 'bwrap');
        fs.writeFileSync(wrapper, '#!/bin/sh\nexec sleep 30\n');
        fs.chmodSync(wrapper, 0o755);
        process.env.PATH = `${dir}${path.delimiter}${originalPath ?? ''}`;

        const started = Date.now();
        const result = _runBwrapVersionCommand(1000);
        const elapsed = Date.now() - started;
        assert.deepStrictEqual(result, {
          kind: 'failed',
          status: null,
          detail: 'timed out after 1000ms',
        });
        // The supervision layers run inside the caller's budget, so the total
        // wait must not stack their margins on top of it.
        assert.ok(elapsed < 1500, `probe took ${elapsed}ms, expected under 1500ms`);
      } finally {
        if (originalPath === undefined) {
          delete process.env.PATH;
        } else {
          process.env.PATH = originalPath;
        }
        fs.rmSync(dir, { recursive: true, force: true });
      }
    },
  );

  it(
    'reports an existing wrapper with a missing interpreter as broken',
    { skip: os.platform() !== 'linux' },
    () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mxc-bwrap-missing-interpreter-'));
      const fallback = fs.mkdtempSync(path.join(os.tmpdir(), 'mxc-bwrap-fallback-'));
      try {
        const wrapper = path.join(dir, 'bwrap');
        fs.writeFileSync(wrapper, '#!/this/interpreter/does/not/exist\n');
        fs.chmodSync(wrapper, 0o755);

        // A working copy later in the search must not replace the broken one.
        writeFakeBwrap(fallback, '0.9.0');

        const result = withBwrapSearch(dir, [fallback], () => _runBwrapVersionCommand(1000));
        assert.strictEqual(result.kind, 'failed');
        if (result.kind === 'failed') {
          assert.strictEqual(result.status, null);
          assert.match(result.detail, /missing interpreter or loader/i);
        }
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
        fs.rmSync(fallback, { recursive: true, force: true });
      }
    },
  );

  it(
    'reports an actually missing bwrap executable as not found',
    { skip: os.platform() !== 'linux' },
    () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mxc-bwrap-missing-'));
      try {
        assert.deepStrictEqual(
          withBwrapSearch(dir, [], () => _runBwrapVersionCommand(1000)),
          { kind: 'notFound' },
        );
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    },
  );

  it(
    'finds bwrap in a fallback directory that PATH leaves out',
    { skip: os.platform() !== 'linux' },
    () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mxc-bwrap-path-'));
      const fallback = fs.mkdtempSync(path.join(os.tmpdir(), 'mxc-bwrap-fallback-'));
      try {
        const bwrap = writeFakeBwrap(fallback, '0.9.0');
        const expected = { kind: 'output', path: bwrap, stdout: 'bubblewrap 0.9.0\n' };

        assert.deepStrictEqual(
          withBwrapSearch(dir, [fallback], () => _runBwrapVersionCommand(3000)),
          expected,
        );
        assert.deepStrictEqual(
          withBwrapSearch(undefined, [fallback], () => _runBwrapVersionCommand(3000)),
          expected,
          'an unset PATH must still search the fallback directories',
        );
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
        fs.rmSync(fallback, { recursive: true, force: true });
      }
    },
  );

  it(
    'prefers the bwrap on PATH over a fallback directory',
    { skip: os.platform() !== 'linux' },
    () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mxc-bwrap-path-'));
      const fallback = fs.mkdtempSync(path.join(os.tmpdir(), 'mxc-bwrap-fallback-'));
      try {
        const preferred = writeFakeBwrap(dir, '0.6.0');
        writeFakeBwrap(fallback, '0.9.0');

        assert.deepStrictEqual(
          withBwrapSearch(dir, [fallback], () => _runBwrapVersionCommand(3000)),
          { kind: 'output', path: preferred, stdout: 'bubblewrap 0.6.0\n' },
        );
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
        fs.rmSync(fallback, { recursive: true, force: true });
      }
    },
  );

  it(
    'follows symlinks before `..` in a PATH entry, as the native lookup does',
    { skip: os.platform() !== 'linux' },
    () => {
      const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mxc-bwrap-dotdot-'));
      try {
        const release = path.join(root, 'srv', 'releases', 'v1');
        fs.mkdirSync(release, { recursive: true });
        fs.mkdirSync(path.join(root, 'srv', 'releases', 'bin'));
        fs.mkdirSync(path.join(root, 'opt', 'bin'), { recursive: true });
        fs.symlinkSync(release, path.join(root, 'opt', 'current'));
        writeFakeBwrap(path.join(root, 'srv', 'releases', 'bin'), '0.6.0');
        writeFakeBwrap(path.join(root, 'opt', 'bin'), '0.9.0');
        const entry = `${root}/opt/current/../bin`;

        assert.deepStrictEqual(
          withBwrapSearch(entry, [], () => _runBwrapVersionCommand(3000)),
          { kind: 'output', path: `${entry}/bwrap`, stdout: 'bubblewrap 0.6.0\n' },
        );
      } finally {
        fs.rmSync(root, { recursive: true, force: true });
      }
    },
  );

  it(
    'ignores a relative PATH entry',
    { skip: os.platform() !== 'linux' },
    () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mxc-bwrap-relative-'));
      try {
        writeFakeBwrap(dir, '0.9.0');

        assert.deepStrictEqual(
          withBwrapSearch(path.relative(process.cwd(), dir), [], () =>
            _runBwrapVersionCommand(3000),
          ),
          { kind: 'notFound' },
        );
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    },
  );

  it(
    'reports a bwrap file that is not executable',
    { skip: os.platform() !== 'linux' },
    () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mxc-bwrap-unexecutable-'));
      try {
        writeFakeBwrap(dir, '0.9.0', 0o644);

        const result = withBwrapSearch(dir, [], () => _runBwrapVersionCommand(3000));
        assert.strictEqual(result.kind, 'failed');
        if (result.kind === 'failed') {
          assert.match(result.detail, /not executable/);
          assert.ok(result.detail.includes(dir), result.detail);
        }
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    },
  );

  it(
    'terminates the probe when the helper exits without printing a result',
    { skip: os.platform() !== 'linux' },
    () => {
      // The wrapper kills the probe helper but keeps running. A separate
      // sentinel must retain process-group ownership until the worker kills the
      // whole group; using the helper itself as leader orphaned this wrapper.
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mxc-bwrap-no-result-'));
      const originalPath = process.env.PATH;
      const originalPidFile = process.env.MXC_TEST_DESCENDANT_PID_FILE;
      const pidFile = path.join(dir, 'probe.pid');
      let probePid: number | undefined;
      try {
        const wrapper = path.join(dir, 'bwrap');
        fs.writeFileSync(
          wrapper,
          '#!/bin/sh\n' +
            'echo "$$" > "$MXC_TEST_DESCENDANT_PID_FILE"\n' +
            'kill $PPID\n' +
            'sleep 30\n',
        );
        fs.chmodSync(wrapper, 0o755);
        process.env.PATH = `${dir}${path.delimiter}${originalPath ?? ''}`;
        process.env.MXC_TEST_DESCENDANT_PID_FILE = pidFile;

        const result = _runBwrapVersionCommand(1000);
        assert.strictEqual(result.kind, 'failed');
        if (result.kind === 'failed') {
          assert.match(result.detail, /exited without a result/i);
        }
        probePid = readPidFileEventually(pidFile);
        const pollBuffer = new Int32Array(new SharedArrayBuffer(4));
        const deadline = Date.now() + 1000;
        let terminated = false;
        while (Date.now() < deadline) {
          try {
            const stat = fs.readFileSync(`/proc/${probePid}/stat`, 'utf8');
            const state = stat.slice(stat.lastIndexOf(') ') + 2, stat.lastIndexOf(') ') + 3);
            if (state === 'Z') {
              terminated = true;
              break;
            }
            Atomics.wait(pollBuffer, 0, 0, 10);
          } catch (err) {
            if (isProcessGoneError(err)) {
              terminated = true;
              break;
            }
            throw err;
          }
        }
        assert.ok(terminated, 'probe must terminate after its helper exits');
      } finally {
        if (probePid !== undefined) {
          try {
            process.kill(probePid, 'SIGKILL');
          } catch (err) {
            if ((err as NodeJS.ErrnoException).code !== 'ESRCH') throw err;
          }
        }
        if (originalPath === undefined) {
          delete process.env.PATH;
        } else {
          process.env.PATH = originalPath;
        }
        if (originalPidFile === undefined) {
          delete process.env.MXC_TEST_DESCENDANT_PID_FILE;
        } else {
          process.env.MXC_TEST_DESCENDANT_PID_FILE = originalPidFile;
        }
        fs.rmSync(dir, { recursive: true, force: true });
      }
    },
  );
});

describe('bwrap minimum-version gate', () => {
  afterEach(() => {
    _setBwrapVersionRunner(null);
    _setLxcAvailabilityProbe(null);
    _setPlatformDiagnosticLogger(null);
    _resetPlatformSupportCache();
  });

  const withVersion = (stdout: string) =>
    _setBwrapVersionRunner(() => ({ kind: 'output', path: '/usr/bin/bwrap', stdout }));

  it('accepts a version exactly at the floor', () => {
    withVersion('bubblewrap 0.5.0\n');
    assert.deepStrictEqual(_probeBubblewrap(), { available: true });
  });

  it('accepts a version above the floor', () => {
    withVersion('bubblewrap 0.11.2\n');
    assert.deepStrictEqual(_probeBubblewrap(), { available: true });
  });

  it('rejects a version below the floor and names it', () => {
    // 0.4.1 has --ro-bind-try but not --clearenv.
    withVersion('bubblewrap 0.4.1\n');
    const probe = _probeBubblewrap();
    assert.strictEqual(probe.available, false);
    assert.strictEqual(
      probe.reason,
      'Bubblewrap (bwrap) 0.4.1 at /usr/bin/bwrap is too old: version 0.5.0 or newer is required ' +
        '(the sandbox uses `--clearenv`, added in bwrap 0.5.0). Upgrade the bubblewrap package.',
    );
  });

  it('rejects the release immediately below the floor', () => {
    withVersion('bubblewrap 0.4.99\n');
    assert.strictEqual(_probeBubblewrap().available, false);
  });

  it('does not let a `+really` version smuggle a below-floor bwrap past the gate', () => {
    // Regression: reading the leading version accepted this as 0.5.0, even
    // though the installed bwrap is 0.4.1 and has no `--clearenv`.
    withVersion('bubblewrap 0.5.0+really0.4.1\n');
    const probe = _probeBubblewrap();
    assert.strictEqual(probe.available, false);
    assert.match(probe.reason, /0\.4\.1 at \/usr\/bin\/bwrap is too old/);
  });

  it('fails closed on unparsable probe output', () => {
    withVersion('something else entirely\n');
    const probe = _probeBubblewrap();
    assert.strictEqual(probe.available, false);
    assert.strictEqual(
      probe.reason,
      'Could not determine the Bubblewrap (bwrap) version: `bwrap --version` printed ' +
        '"something else entirely". Version 0.5.0 or newer is required.',
    );
  });

  it('fails closed when unrelated output contains a number', () => {
    withVersion('some other tool 999\n');
    const probe = _probeBubblewrap();
    assert.strictEqual(probe.available, false);
    assert.match(probe.reason, /could not determine/i);
  });

  it('reports a missing binary as not installed', () => {
    _setBwrapVersionRunner(() => ({ kind: 'notFound' }));
    const probe = _probeBubblewrap();
    assert.strictEqual(probe.available, false);
    assert.strictEqual(
      probe.reason,
      'Bubblewrap (bwrap) is not installed: it was not found on PATH or in ' +
        '/usr/local/sbin, /usr/local/bin, /usr/sbin, /usr/bin, /sbin, /bin. ' +
        'Install it via your package manager (e.g., apt install bubblewrap). ' +
        'Version 0.5.0 or newer is required.',
    );
  });

  it('reports a present but broken binary distinctly from a missing one', () => {
    // A permissions/loader failure must not tell the user to install a
    // package they already have; the status and stderr must survive.
    _setBwrapVersionRunner(() => ({
      kind: 'failed',
      status: 126,
      detail: 'bwrap: permission denied',
    }));
    const probe = _probeBubblewrap();
    assert.strictEqual(probe.available, false);
    assert.strictEqual(
      probe.reason,
      'The Bubblewrap (bwrap) availability probe `bwrap --version` exited with status 126: ' +
        'bwrap: permission denied. Version 0.5.0 or newer is required; ' +
        'check PATH and the installation before using the Bubblewrap backend.',
    );
  });

  it('reports a timed-out probe as a failure rather than hanging', () => {
    // `getPlatformSupport()` is synchronous, so a hung `bwrap --version` must
    // surface as a bounded failure with the timeout named.
    _setBwrapVersionRunner(() => ({
      kind: 'failed',
      status: null,
      detail: 'timed out after 5000ms',
    }));
    const probe = _probeBubblewrap();
    assert.strictEqual(probe.available, false);
    assert.match(probe.reason, /timed out after 5000ms/);
    assert.doesNotMatch(probe.reason, /is present/);
  });

  it('describes a failure that has no exit status without claiming it never ran', () => {
    // A signal-terminated run also has a null status, so the wording must not
    // assert the process could not be executed.
    _setBwrapVersionRunner(() => ({
      kind: 'failed',
      status: null,
      detail: 'EACCES: permission denied',
    }));
    const probe = _probeBubblewrap();
    assert.strictEqual(probe.available, false);
    assert.match(probe.reason, /failed without an exit status/);
  });

});

describe('_probeBubblewrapNetwork', () => {
  afterEach(() => {
    _setLinuxProbeRunner(null);
    _resetPlatformSupportCache();
  });

  // The SDK backstop and the native per-probe bounds are separate constants in
  // separate languages. If the backstop drops below the native total, a slow
  // but *successful* proxy walk followed by a slow `lxc-ls` gets killed here
  // and reported as unsupported.
  it('keeps the probe backstop above the native worst-case walk', () => {
    assert.ok(
      _linuxProbeTimeouts.backstopMs > _linuxProbeTimeouts.nativeWorstCaseMs,
      `backstop ${_linuxProbeTimeouts.backstopMs}ms must exceed the native ` +
        `${_linuxProbeTimeouts.nativeWorstCaseMs}ms worst case`,
    );
    // Startup, PATH resolution and serialization sit outside the native
    // bounds, so a bare margin is not enough.
    assert.ok(
      _linuxProbeTimeouts.backstopMs - _linuxProbeTimeouts.nativeWorstCaseMs >= 5_000,
      'the backstop needs real headroom over the native total, not a bare margin',
    );
  });

  // The constant above can be correct while the option never reaches the child
  // process, which leaves `execFileSync` on its default of *no* timeout — a
  // hung `lxc-exec` then blocks the synchronous probe indefinitely. Assert the
  // spawn options themselves, not just the constants that feed them.
  it('passes the backstop timeout through to the probe process', () => {
    let observed: Record<string, unknown> | undefined;
    _setLinuxProbeExec((_file, _args, options) => {
      observed = options as unknown as Record<string, unknown>;
      return '[]';
    });
    try {
      _runLinuxProbe('/nonexistent/lxc-exec');
    } finally {
      _setLinuxProbeExec(null);
    }

    assert.ok(observed, 'the probe must spawn through execFileSync');
    assert.strictEqual(
      observed.timeout,
      _linuxProbeTimeouts.backstopMs,
      'the probe must be spawned with the backstop timeout',
    );
  });

  it('spawns the probe with the discovery flag and captured stdio', () => {
    let file: string | undefined;
    let args: string[] | undefined;
    _setLinuxProbeExec((f, a) => {
      file = f;
      args = a;
      return '[]';
    });
    try {
      _runLinuxProbe('/nonexistent/lxc-exec');
    } finally {
      _setLinuxProbeExec(null);
    }

    assert.strictEqual(file, '/nonexistent/lxc-exec');
    assert.deepStrictEqual(args, ['--available-backends']);
  });

  it('reports supported when the probe advertises proxyEnforcement', () => {
    _setLinuxProbeRunner(() =>
      JSON.stringify([{ backend: 'bubblewrap', capabilities: ['proxyEnforcement'] }]),
    );
    assert.deepStrictEqual(_probeBubblewrapNetwork(), {
      proxyEnforcement: 'supported',
      warnings: [],
    });
  });

  it('reports unsupported with the probe reason when the capability is absent', () => {
    _setLinuxProbeRunner(() =>
      JSON.stringify([{ backend: 'bubblewrap', warnings: ['slirp4netns not found'] }]),
    );
    const result = _probeBubblewrapNetwork();
    assert.strictEqual(result.proxyEnforcement, 'unsupported');
    assert.deepStrictEqual(result.warnings, ['slirp4netns not found']);
  });

  it('ignores capabilities reported for other backends', () => {
    _setLinuxProbeRunner(() =>
      JSON.stringify([
        { backend: 'lxc', capabilities: ['proxyEnforcement'] },
        { backend: 'bubblewrap', capabilities: [] },
      ]),
    );
    assert.strictEqual(_probeBubblewrapNetwork().proxyEnforcement, 'unsupported');
  });

  it('fails closed when the probe binary cannot run', () => {
    _setLinuxProbeRunner(() => {
      throw new Error('lxc-exec not found');
    });
    const result = _probeBubblewrapNetwork();
    assert.strictEqual(result.proxyEnforcement, 'unsupported');
    assert.match(result.warnings[0], /lxc-exec not found/);
  });

  it('fails closed on malformed JSON', () => {
    _setLinuxProbeRunner(() => 'not json');
    assert.strictEqual(_probeBubblewrapNetwork().proxyEnforcement, 'unsupported');
  });

  it('fails closed when the payload is not an array', () => {
    _setLinuxProbeRunner(() => JSON.stringify({ backend: 'bubblewrap' }));
    assert.strictEqual(_probeBubblewrapNetwork().proxyEnforcement, 'unsupported');
  });

  it('fails closed when bubblewrap is absent from the payload', () => {
    _setLinuxProbeRunner(() => JSON.stringify([{ backend: 'lxc' }]));
    const result = _probeBubblewrapNetwork();
    assert.strictEqual(result.proxyEnforcement, 'unsupported');
    assert.match(result.warnings[0], /did not report bubblewrap/);
  });

  // A newer native library can add capabilities this SDK has never heard of.
  // An unknown value must not be mistaken for `proxyEnforcement`.
  it('fails closed when the payload carries only unknown capabilities', () => {
    _setLinuxProbeRunner(() =>
      JSON.stringify([{ backend: 'bubblewrap', capabilities: ['someFutureCapability'] }]),
    );
    const result = _probeBubblewrapNetwork();
    assert.strictEqual(result.proxyEnforcement, 'unsupported');
    assert.ok(result.warnings.length > 0, 'an unsupported host must say why');
  });

  it('still recognises proxyEnforcement alongside an unknown capability', () => {
    _setLinuxProbeRunner(() =>
      JSON.stringify([
        { backend: 'bubblewrap', capabilities: ['someFutureCapability', 'proxyEnforcement'] },
      ]),
    );
    assert.strictEqual(_probeBubblewrapNetwork().proxyEnforcement, 'supported');
  });

  // `capabilities` and `warnings` are both optional on the wire
  // (`skip_serializing_if = "Vec::is_empty"`), so absent and null must be
  // handled as "no capabilities", never crash the parser.
  it('treats missing capabilities and warnings as an unsupported host', () => {
    _setLinuxProbeRunner(() => JSON.stringify([{ backend: 'bubblewrap' }]));
    const result = _probeBubblewrapNetwork();
    assert.strictEqual(result.proxyEnforcement, 'unsupported');
    assert.ok(result.warnings.length > 0, 'an unsupported host must say why');
  });

  it('fails closed when capabilities and warnings are null', () => {
    _setLinuxProbeRunner(() =>
      JSON.stringify([{ backend: 'bubblewrap', capabilities: null, warnings: null }]),
    );
    const result = _probeBubblewrapNetwork();
    assert.strictEqual(result.proxyEnforcement, 'unsupported');
    assert.ok(result.warnings.length > 0, 'an unsupported host must say why');
  });

  it('fails closed when the payload is JSON null', () => {
    _setLinuxProbeRunner(() => 'null');
    assert.strictEqual(_probeBubblewrapNetwork().proxyEnforcement, 'unsupported');
  });

  it('fails closed on empty probe output', () => {
    _setLinuxProbeRunner(() => '');
    assert.strictEqual(_probeBubblewrapNetwork().proxyEnforcement, 'unsupported');
  });

  // Entries are matched by wire name; a non-object entry must not throw.
  it('fails closed when the array holds non-object entries', () => {
    _setLinuxProbeRunner(() => JSON.stringify(['bubblewrap', null, 42]));
    assert.strictEqual(_probeBubblewrapNetwork().proxyEnforcement, 'unsupported');
  });

  // Non-string warnings are filtered out, so they must not surface as a
  // reason — but their absence must not leave the host unexplained either.
  it('never reports an unsupported host without a reason', () => {
    _setLinuxProbeRunner(() =>
      JSON.stringify([{ backend: 'bubblewrap', warnings: [1, null, {}] }]),
    );
    const result = _probeBubblewrapNetwork();
    assert.strictEqual(result.proxyEnforcement, 'unsupported');
    assert.ok(result.warnings.length > 0, 'a refusal must never be anonymous');
    for (const warning of result.warnings) {
      assert.strictEqual(typeof warning, 'string');
    }
  });
});
