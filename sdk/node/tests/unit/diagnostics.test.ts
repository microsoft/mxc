// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire, Module } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import koffi from 'koffi';
import {
  parseVerboseLoggingDocument, VerboseLoggingOutcomeReason,
  NetworkDecisionReason, ConfigurationRecommendation,
} from '../../src/v1/index.js';
import { decodeVerboseLoggingResult } from '../../src/v1/diagnostics.js';
import { readVerboseLoggingJsonWithNative } from '../../src/bindings/diagnostics.js';
import { loadMxcFfi } from '../../src/native-library.js';
import { MxcError } from '../../src/v1/errors.js';

function transport() {
  return {
    version: 5,
    signatures: [{
      signature: {
        provider: 'learningModeNetworkDecision', providerGuid: 'provider', eventId: 1,
        reason: 'intentionalNetworkPolicyDeny', pid: 0,
        networkDecisionReason: 'authoredExplicitDeny',
        configurationRecommendation: 'reviewEgressDeny',
        networkEndpoint: { protocol: 'tcp', remoteAddress: '203.0.113.10', remotePort: 443 },
        properties: [['Name', 'first'], ['Name', 'second\0value']],
      },
      count: '9007199254740993',
    }],
    summary: {
      totalOccurrences: '18446744073709551615', overflowOccurrences: '9007199254740993',
      actionableOverflowOccurrences: '18446744073709551615', aggregateGroupsTruncated: true,
      processedEventsTruncated: true, actionableLimitReached: true,
    },
  };
}

describe('typed capture diagnostics', () => {
  it('maps exact counts, typed network advice, optional fields, and repeated property names', () => {
    const result = decodeVerboseLoggingResult(JSON.stringify(transport()));
    const group = result.signatures[0];
    assert.equal(group.signature.reason, VerboseLoggingOutcomeReason.IntentionalNetworkPolicyDeny);
    assert.equal(group.signature.networkDecisionReason, NetworkDecisionReason.AuthoredExplicitDeny);
    assert.equal(group.signature.configurationRecommendation, ConfigurationRecommendation.ReviewEgressDeny);
    assert.deepEqual(group.signature.networkEndpoint, {
      protocol: 'tcp', remoteAddress: '203.0.113.10', remotePort: 443,
    });
    assert.equal(Object.hasOwn(group.signature, 'eventName'), false);
    assert.deepEqual(group.signature.properties, [['Name', 'first'], ['Name', 'second\0value']]);
    assert.equal(group.count, 9007199254740993n);
    assert.equal(result.summary.totalOccurrences, 18446744073709551615n);
    assert.equal(result.summary.overflowOccurrences, 9007199254740993n);
    assert.equal(result.summary.actionableOverflowOccurrences, 18446744073709551615n);
    assert.equal(result.summary.processedEventsTruncated, true);
  });

  it('rejects invalid normalized transport instead of returning rounded or untyped data', () => {
    for (const value of [
      42, null, {}, { ...transport(), signatures: null },
      { ...transport(), version: 2 }, { ...transport(), version: 7 },
    ]) {
      assert.throws(() => decodeVerboseLoggingResult(JSON.stringify(value)),
        (error: unknown) => error instanceof MxcError && error.code === 'backend_error');
    }
    for (const count of [1, '-1', '18446744073709551616', '1e3', '01']) {
      const value = transport();
      (value.signatures[0] as { count: unknown }).count = count;
      assert.throws(() => decodeVerboseLoggingResult(JSON.stringify(value)), /invalid JSON/);
    }
    const value = transport();
    value.signatures[0].signature.reason = 'new-reason';
    assert.throws(() => decodeVerboseLoggingResult(JSON.stringify(value)), /invalid JSON/);
  });

  it('validates marshaling inputs before native loading', () => {
    for (const value of [null, 42, undefined]) {
      assert.throws(() => parseVerboseLoggingDocument(value as never), TypeError);
    }
    for (const value of ['{}\0trailing', '\uD800', '\uDC00', '\uD800x', 'x\uDC00',
      '\uD800\uD800', '\uDC00\uD800', '\uD83D\uDE80\0']) {
      assert.throws(() => parseVerboseLoggingDocument(value),
        (error: unknown) => error instanceof MxcError && error.code === 'malformed_request');
    }
  });

  it('frees native results and errors when decoding or native status handling fails', () => {
    for (const outcome of ['success', 'decodeFailure', 'nativeFailure'] as const) {
      const pointer = {};
      let freedResult = 0;
      let freedError = 0;
      const run = () => readVerboseLoggingJsonWithNative({
        parse: (_json, output) => { output[0] = pointer; return outcome === 'nativeFailure' ? 1 : 0; },
        freeString: value => { assert.equal(value, pointer); freedResult++; },
        freeError: () => { freedError++; },
      }, '{}', () => {
        if (outcome === 'decodeFailure') throw new Error('decode failed');
        return '{}';
      });
      if (outcome === 'success') assert.equal(run(), '{}');
      else assert.throws(run);
      assert.equal(freedResult, 1);
      assert.equal(freedError, 1);
    }
  });

  it('retries failed setup and reuses successful bindings across parse errors', t => {
    const directory = mkdtempSync(path.join(os.tmpdir(), 'mxc-diagnostics-binding-'));
    const filename = process.platform === 'win32' ? 'mxc_ffi.dll'
      : process.platform === 'darwin' ? 'libmxc_ffi.dylib' : 'libmxc_ffi.so';
    const previousDirectory = process.env.MXC_FFI_DIR;
    writeFileSync(path.join(directory, filename), '');
    process.env.MXC_FFI_DIR = directory;
    const runtimeManifest = path.join(directory, 'runtime', 'package.json');
    mkdirSync(path.join(directory, 'runtime', 'aci-edge-sandboxes'), { recursive: true });
    writeFileSync(runtimeManifest, JSON.stringify({
      version: JSON.parse(readFileSync(path.resolve('package.json'), 'utf8')).version,
    }));
    const runtimePackage = '@microsoft/mxc-sdk-nvx-runtime-win32-x64/package.json';
    const moduleLoader = Module as unknown as {
      _resolveFilename(request: string, ...args: unknown[]): string;
    };
    const originalResolve = moduleLoader._resolveFilename;
    const resolve = t.mock.method(moduleLoader, '_resolveFilename', (request: string, ...args: unknown[]) =>
      request === runtimePackage ? runtimeManifest : originalResolve.call(Module, request, ...args));
    assert.equal(createRequire(import.meta.url).resolve(runtimePackage), runtimeManifest);
    const output = Buffer.from(JSON.stringify(transport()) + '\0');
    let failure: 'load' | 'bind' | undefined = 'load';
    let parseFailure = false;
    let parseBindings = 0;
    let unloads = 0;
    let freedResults = 0;
    let freedErrors = 0;
    const load = t.mock.method(koffi, 'load', () => {
      if (failure === 'load') throw new Error(`library unavailable at ${directory}`);
      return {
        func(symbol: string) {
          if (symbol === 'const char *mxc_version(void)') return () => 'test';
          if (symbol === 'mxc_register_runtime_directory') assert.fail('this library has no MicroVM runtime');
          if (symbol === 'mxc_parse_verbose_logging_document_json') {
            parseBindings++;
            if (failure === 'bind') throw new Error('helper unavailable');
            return (_json: string, result: unknown[]) => {
              if (parseFailure) return 1;
              result[0] = output;
              return 0;
            };
          }
          if (symbol === 'mxc_string_free') return (pointer: unknown) => {
            assert.equal(pointer, output);
            freedResults++;
          };
          if (symbol === 'mxc_error_detail_free') return () => { freedErrors++; };
          throw new Error(`unexpected symbol: ${symbol}`);
        },
        unload() { unloads++; },
      };
    });
    try {
      for (const stage of ['load', 'bind'] as const) {
        failure = stage;
        assert.throws(() => parseVerboseLoggingDocument('{}'),
          (error: unknown) => {
            assert.ok(error instanceof MxcError);
            assert.equal(error.code, 'backend_error');
            assert.ok(error.message.includes(stage === 'load' ? 'Unable to load' : 'Unable to bind'));
            assert.ok(error.message.includes(stage === 'load' ? directory : 'helper unavailable'));
            return true;
          });
      }
      failure = undefined;
      assert.equal(parseVerboseLoggingDocument('{}').signatures[0].count, 9007199254740993n);
      parseFailure = true;
      assert.throws(() => parseVerboseLoggingDocument('{}'),
        (error: unknown) => error instanceof MxcError && error.code === 'malformed_request');
      parseFailure = false;
      assert.equal(parseVerboseLoggingDocument('{}').summary.totalOccurrences, 18446744073709551615n);
      assert.equal(load.mock.callCount(), 3);
      assert.equal(parseBindings, 2);
      assert.equal(unloads, 1);
      assert.equal(freedResults, 2);
      assert.equal(freedErrors, 3);
      if (process.platform === 'win32' && process.arch === 'x64') {
        assert.throws(() => loadMxcFfi([path.join(directory, filename)]), /this library has no MicroVM runtime/);
        assert.equal(unloads, 2);
      }
    } finally {
      load.mock.restore();
      resolve.mock.restore();
      if (previousDirectory === undefined) delete process.env.MXC_FFI_DIR;
      else process.env.MXC_FFI_DIR = previousDirectory;
      rmSync(directory, { recursive: true, force: true });
    }
  });
});
