// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

import { describe, it, beforeEach, afterEach, mock } from 'node:test';
import assert from 'node:assert';
import * as os from 'os';
import osDefault from 'node:os';
import { syncBuiltinESMExports } from 'node:module';
import * as path from 'path';
import {
  getPlatformSupport,
  getAvailableBackends,
  parseAvailableBackends,
  _resetPlatformSupportCache,
  _setProbeRunner,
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
  callPlatformSupportInMXC,
} from '../../src/bindings/probe.js';
import { MxcError } from '../../src/v1/errors.js';

function linuxHostTestsEnabled(): boolean
{
  const optedIn = process.env.ENABLE_HOST_CHANGING_TESTS === '1';
  if (process.platform === 'linux' && optedIn && process.geteuid?.() === 0)
  {
    return true;
  }

  console.error('SKIP: Linux platform-support tests require ENABLE_HOST_CHANGING_TESTS=1 and root on Linux.');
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

  it('rejects a relative MXC_FFI_DIR before loading any library', () => {
    const previous = process.env.MXC_FFI_DIR;
    process.env.MXC_FFI_DIR = path.join('relative', 'ffi');
    try {
      assert.throws(() => getAvailableBackends(), /MXC_FFI_DIR must be an absolute path/);
    } finally {
      if (previous === undefined) delete process.env.MXC_FFI_DIR;
      else process.env.MXC_FFI_DIR = previous;
    }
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
    reason: '',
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

  for (const { name, report } of [
    {
      name: 'success',
      report: cleanReport,
    },
    {
      name: 'partial failure',
      report: {
        isSupported: true,
        reason: 'Bubblewrap unavailable: user namespace denied\n',
        availableMethods: ['lxc'],
      },
    },
    {
      name: 'total failure',
      report: {
        isSupported: false,
        reason: 'Bubblewrap: user namespace denied; LXC: container storage denied',
        availableMethods: [],
      },
    },
  ])
  {
    it(`preserves the native ${name} report, including its reason`, () =>
    {
      nativeJson = JSON.stringify(report);

      assert.deepStrictEqual(getPlatformSupport(), report, `Native report: ${nativeJson}`);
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

      assert.strictEqual(callPlatformSupportInMXC(), nativeJson, `Native report: ${nativeJson}`);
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
      nativeJson = JSON.stringify({
        ...cleanReport, reason, bubblewrapNetwork: { proxyEnforcement: 'supported', warnings: [] },
      });
      const support = getPlatformSupport();

      assert.deepStrictEqual(support, cleanReport, `Native report: ${nativeJson}`);
      assert.strictEqual(getPlatformSupport(), support, `Native report: ${nativeJson}`);
      assert.deepStrictEqual(events, ['report', 'decode', 'free', 'unload'], `Native report: ${nativeJson}`);
    }
  });

  it('retries unsupported and partial reports until a clean success can be cached', () =>
  {
    for (const { report, expected } of [
      {
        report: { isSupported: true, reason: null, availableMethods: ['lxc'] },
        expected: { isSupported: true, reason: '', availableMethods: ['lxc'] },
      },
      {
        report: { isSupported: true, reason: 'LXC: container storage denied', availableMethods: ['bubblewrap'] },
        expected: { isSupported: true, reason: 'LXC: container storage denied', availableMethods: ['bubblewrap'] },
      },
      {
        report: { isSupported: false, reason: 'Neither Linux backend is available', availableMethods: [] },
        expected: { isSupported: false, reason: 'Neither Linux backend is available', availableMethods: [] },
      },
      {
        report: { isSupported: false, reason: null, availableMethods: [] },
        expected: { isSupported: false, reason: '', availableMethods: [] },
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

      assert.deepStrictEqual(recovered, cleanReport, message);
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

      assert.deepStrictEqual(getPlatformSupport(), cleanReport, `Recovery after native ${boundary} failure`);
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

    assert.throws(() => callPlatformSupportInMXC(), (error: unknown) => error === failure,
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

  it('ignores a relative MXC_BIN_DIR', () => {
    const override = path.join('relative', 'bin');
    process.env.MXC_BIN_DIR = override;
    _setWxcExecutableVerifier(() => true);

    const resolved = findWxcExecutable();
    assert.ok(resolved && path.isAbsolute(resolved) && !resolved.startsWith(override), `got: ${resolved}`);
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
