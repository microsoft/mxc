// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  parseVerboseLoggingDocument, VerboseLoggingOutcomeReason,
  NetworkDecisionReason, ConfigurationRecommendation,
} from '../../src/v1/index.js';
import { decodeVerboseLoggingResult } from '../../src/v1/diagnostics.js';
import { readVerboseLoggingJsonWithNative } from '../../src/bindings/diagnostics.js';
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
    for (const value of ['{}\0trailing', '\uD800', '\uDC00']) {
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
});
