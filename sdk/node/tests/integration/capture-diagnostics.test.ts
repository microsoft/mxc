// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  parseVerboseLoggingDocument, VerboseLoggingOutcomeReason,
  VerboseLoggingProvider, MxcError,
} from '@microsoft/mxc-sdk/v1';

function artifact(version: number, reason: string, provider = 'kernelGeneral'): string {
  return `{"version":${version},"signatures":[{"signature":{
    "provider":${JSON.stringify(provider)},"providerGuid":"provider","eventId":14,
    "reason":${JSON.stringify(reason)},"pid":0,"properties":[["Name","one"],["Name","two\\u0000"]]},
    "count":9007199254740993}],"summary":{"totalOccurrences":18446744073709551615,
    "overflowOccurrences":9007199254740993,"actionableOverflowOccurrences":18446744073709551615,
    "aggregateGroupsTruncated":true,"processedEventsTruncated":false,"actionableLimitReached":true}}`;
}

describe('native verbose diagnostics reader', () => {
  it('reads supported versions and all typed outcomes with exact 64-bit counts', () => {
    for (const [version, reason] of [
      [3, VerboseLoggingOutcomeReason.ComActivation],
      [4, VerboseLoggingOutcomeReason.SchemaUnavailable],
      [5, VerboseLoggingOutcomeReason.IntentionalNetworkPolicyDeny],
      [6, VerboseLoggingOutcomeReason.Actionable],
    ] as const) {
      const endpoint = { protocol: 'tcp', remoteAddress: '203.0.113.10', remotePort: 443 };
      const input = version === 5
        ? artifact(version, reason).replace('"properties":',
          `"networkEndpoint":${JSON.stringify(endpoint)},"properties":`)
        : artifact(version, reason);
      const result = parseVerboseLoggingDocument(input);
      assert.equal(result.version, version);
      assert.equal(result.signatures[0].signature.reason, reason);
      assert.equal(result.signatures[0].count, 9007199254740993n);
      assert.equal(result.summary.totalOccurrences, 18446744073709551615n);
      assert.equal(result.summary.overflowOccurrences, 9007199254740993n);
      assert.equal(result.summary.actionableOverflowOccurrences, 18446744073709551615n);
      assert.deepEqual(result.signatures[0].signature.properties, [['Name', 'one'], ['Name', 'two\0']]);
      if (version === 5) assert.deepEqual(result.signatures[0].signature.networkEndpoint, endpoint);
    }
    for (const reason of Object.values(VerboseLoggingOutcomeReason)) {
      assert.equal(parseVerboseLoggingDocument(artifact(6, reason)).signatures[0].signature.reason, reason);
    }
    const seatbelt = parseVerboseLoggingDocument(artifact(6, VerboseLoggingOutcomeReason.Actionable, 'seatbelt'));
    assert.equal(seatbelt.signatures[0].signature.provider, VerboseLoggingProvider.Seatbelt);
  });

  it('rejects unsupported contracts without weakening the native version rules', () => {
    for (const input of [
      '', '{}', 'null', artifact(7, 'actionable'), artifact(3, 'schemaUnavailable'),
      artifact(4, 'intentionalNetworkPolicyDeny'), artifact(5, 'actionable', 'seatbelt'),
      artifact(6, 'unrecognizedReason'), `${artifact(6, 'actionable')} trailing`,
      artifact(6, 'actionable').replace('"pid":0', '"pid":0,"unknown":true'),
    ]) {
      assert.throws(() => parseVerboseLoggingDocument(input),
        (error: unknown) => error instanceof MxcError && error.code === 'malformed_request'
          && !error.message.includes('line 0'));
    }
  });

  it('preserves Unicode property values including surrogate pairs through native UTF-8', () => {
    const text = 'caf\u00e9 e\u0301 \u6f22\u5b57 \uD83D\uDE80';
    const input = artifact(6, 'actionable').replace('"one"', JSON.stringify(text));
    const document = parseVerboseLoggingDocument(input);
    assert.equal(document.signatures[0].signature.properties[0][1], text);
  });

  it('preserves counter boundaries and normalizes optional nulls without recomputing flags', () => {
    for (const count of [9007199254740993n, 18446744073709551615n]) {
      const input = artifact(6, 'actionable')
        .replaceAll('9007199254740993', count.toString())
        .replaceAll('18446744073709551615', count.toString());
      const document = parseVerboseLoggingDocument(input);
      assert.equal(document.signatures[0].count, count);
      assert.equal(document.summary.totalOccurrences, count);
      assert.equal(document.summary.overflowOccurrences, count);
      assert.equal(document.summary.actionableOverflowOccurrences, count);
    }

    const value = JSON.parse(artifact(6, 'actionable')
      .replaceAll('9007199254740993', '1').replaceAll('18446744073709551615', '1'));
    for (const field of ['eventName', 'accessType', 'resourceType', 'networkDecisionReason',
      'configurationRecommendation', 'networkEndpoint']) {
      value.signatures[0].signature[field] = null;
    }
    const signature = parseVerboseLoggingDocument(JSON.stringify(value)).signatures[0].signature;
    for (const field of ['eventName', 'accessType', 'resourceType', 'networkDecisionReason',
      'configurationRecommendation', 'networkEndpoint']) {
      assert.equal(Object.hasOwn(signature, field), false);
    }
    value.signatures = [];
    const empty = parseVerboseLoggingDocument(JSON.stringify(value));
    assert.deepEqual(empty.signatures, []);
    assert.equal(empty.summary.actionableLimitReached, true);
  });

  it('maps all access, resource, and network classifications through the native reader', () => {
    for (const [access, resource, decision, recommendation] of [
      ['read', 'file', 'appIsolationMissingCapability', 'addCapability'],
      ['write', 'ui', 'directDefaultDeny', 'addEgressAllow'],
      ['execute', 'network', 'authoredExplicitDeny', 'reviewEgressDeny'],
      ['unknown', 'capability', 'allowExclusion', 'reviewAllowExclusion'],
      ['unknown', 'other', 'proxyContainment', 'useConfiguredProxy'],
    ]) {
      const input = artifact(5, 'actionable').replace('"properties":', `
        "accessType":${JSON.stringify(access)},"resourceType":${JSON.stringify(resource)},
        "networkDecisionReason":${JSON.stringify(decision)},
        "configurationRecommendation":${JSON.stringify(recommendation)},"properties":`);
      const signature = parseVerboseLoggingDocument(input).signatures[0].signature;
      assert.equal(signature.accessType, access);
      assert.equal(signature.resourceType, resource);
      assert.equal(signature.networkDecisionReason, decision);
      assert.equal(signature.configurationRecommendation, recommendation);
    }
  });

  it('returns bounded input-free errors for control characters and oversized field names', () => {
    const marker = 'UNTRUSTED_DIAGNOSTIC';
    const oversizedName = marker + 'x'.repeat(1024 * 1024);
    for (const input of [
      artifact(6, `${marker}\n\u001b[31m`),
      artifact(6, 'actionable').replace('"version"', JSON.stringify(oversizedName)),
    ]) {
      assert.throws(() => parseVerboseLoggingDocument(input), (error: unknown) => {
        assert.ok(error instanceof MxcError);
        assert.equal(error.code, 'malformed_request');
        assert.ok(Buffer.byteLength(error.message, 'utf8') <= 512);
        assert.match(error.message, /^[\x20-\x7e]+$/);
        assert.ok(!error.message.includes(marker));
        assert.deepEqual(error.details, { ffiStatus: 1 });
        assert.equal(error.operation, undefined);
        assert.equal(error.nativeCode, undefined);
        assert.equal(error.remediation, undefined);
        assert.equal(error.cause, undefined);
        return true;
      });
    }
  });
});
