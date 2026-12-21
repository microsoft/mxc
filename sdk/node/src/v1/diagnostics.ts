// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

import { readVerboseLoggingJson } from '../bindings/diagnostics.js';
import { MxcError } from './errors.js';

/** Classification of an observed event, distinct from its network decision. */
export const VerboseLoggingOutcomeReason = {
  Actionable: 'actionable',
  /** No supported extractor exists, or validation within a supported extractor failed. */
  UnsupportedEventSchema: 'unsupportedEventSchema',
  SchemaUnavailable: 'schemaUnavailable',
  EventPayloadMalformed: 'eventPayloadMalformed',
  DecoderLimitReached: 'decoderLimitReached',
  UnsupportedPropertyEncoding: 'unsupportedPropertyEncoding',
  /** A required object-type value was absent, empty, or unparseable. */
  MissingObjectType: 'missingObjectType',
  /** A required object/resource-name value was absent, empty, or unparseable. */
  MissingObjectName: 'missingObjectName',
  UnsupportedObjectType: 'unsupportedObjectType',
  UnusableResourcePath: 'unusableResourcePath',
  UnresolvedCapability: 'unresolvedCapability',
  ComActivation: 'comActivation',
  ComInterfaceCall: 'comInterfaceCall',
  NotActionable: 'notActionable',
  IntentionalNetworkPolicyDeny: 'intentionalNetworkPolicyDeny',
  ProxyContainment: 'proxyContainment',
  UnknownNetworkReason: 'unknownNetworkReason',
  IncompleteNetworkEndpoint: 'incompleteNetworkEndpoint',
} as const;
export type VerboseLoggingOutcomeReason =
  (typeof VerboseLoggingOutcomeReason)[keyof typeof VerboseLoggingOutcomeReason];

/** Provider category retained by the artifact. */
export const VerboseLoggingProvider = {
  KernelGeneral: 'kernelGeneral',
  PrivacyAuditingPermissiveLearningMode: 'privacyAuditingPermissiveLearningMode',
  LearningModeNetworkDecision: 'learningModeNetworkDecision',
  Seatbelt: 'seatbelt',
} as const;
export type VerboseLoggingProvider =
  (typeof VerboseLoggingProvider)[keyof typeof VerboseLoggingProvider];

/** Classified access attempted by an observed event. */
export const AccessType = {
  Read: 'read', Write: 'write', Execute: 'execute', Unknown: 'unknown',
} as const;
export type AccessType = (typeof AccessType)[keyof typeof AccessType];

/** Classified resource observed in a signature. */
export const ResourceType = {
  File: 'file', Ui: 'ui', Network: 'network', Capability: 'capability', Other: 'other',
} as const;
export type ResourceType = (typeof ResourceType)[keyof typeof ResourceType];

/** Reason-specific classification of a network decision. */
export const NetworkDecisionReason = {
  AppIsolationMissingCapability: 'appIsolationMissingCapability',
  DirectDefaultDeny: 'directDefaultDeny',
  AuthoredExplicitDeny: 'authoredExplicitDeny',
  AllowExclusion: 'allowExclusion',
  ProxyContainment: 'proxyContainment',
} as const;
export type NetworkDecisionReason =
  (typeof NetworkDecisionReason)[keyof typeof NetworkDecisionReason];

/** Existing capture advice; parsing never applies it. */
export const ConfigurationRecommendation = {
  AddCapability: 'addCapability',
  AddEgressAllow: 'addEgressAllow',
  ReviewEgressDeny: 'reviewEgressDeny',
  ReviewAllowExclusion: 'reviewAllowExclusion',
  UseConfiguredProxy: 'useConfiguredProxy',
} as const;
export type ConfigurationRecommendation =
  (typeof ConfigurationRecommendation)[keyof typeof ConfigurationRecommendation];

/** An owned normalized artifact, retaining its original version. */
export interface VerboseLoggingDocument {
  readonly version: number;
  readonly signatures: readonly VerboseLoggingAggregate[];
  readonly summary: VerboseLoggingDocumentSummary;
}

/** An observed signature and its exact occurrence count. */
export interface VerboseLoggingAggregate {
  readonly signature: VerboseLoggingSignature;
  readonly count: bigint;
}

/** One signature retained by a verbose artifact. */
export interface VerboseLoggingSignature {
  readonly provider: VerboseLoggingProvider;
  /** Seatbelt uses a bundle identifier, not an ETW GUID. */
  readonly providerGuid: string;
  readonly eventId: number;
  readonly eventName?: string;
  readonly reason: VerboseLoggingOutcomeReason;
  readonly pid: number;
  readonly accessType?: AccessType;
  readonly resourceType?: ResourceType;
  readonly networkDecisionReason?: NetworkDecisionReason;
  readonly configurationRecommendation?: ConfigurationRecommendation;
  readonly networkEndpoint?: NetworkEndpoint;
  /** Ordered pairs; names can repeat. */
  readonly properties: readonly (readonly [string, string])[];
}

/** An endpoint retained without additional normalization. */
export interface NetworkEndpoint {
  readonly protocol: string;
  readonly remoteAddress: string;
  readonly remotePort?: number;
}

/** Original accounting; parsing does not recompute counts or flags. */
export interface VerboseLoggingDocumentSummary {
  readonly totalOccurrences: bigint;
  readonly overflowOccurrences: bigint;
  readonly actionableOverflowOccurrences: bigint;
  readonly aggregateGroupsTruncated: boolean;
  readonly processedEventsTruncated: boolean;
  /**
   * At least one otherwise valid unique denial was omitted because of the cap.
   * Filling the output or observing duplicates does not set it; false does not
   * prove completeness. Separate from verbose aggregate overflow.
   */
  readonly actionableLimitReached: boolean;
}

/**
 * Parse artifact versions 3-6 through the matching in-process native reader.
 * Unsupported content throws MxcError with code `malformed_request`.
 * No file I/O, backend probing, or redaction is performed. Counts are bigint,
 * so a result cannot be passed directly to ordinary JSON.stringify.
 * Malformed-input messages are printable ASCII, at most 512 UTF-8 bytes,
 * and contain no caller-supplied field names, values, or excerpts.
 */
export function parseVerboseLoggingDocument(json: string): VerboseLoggingDocument {
  if (typeof json !== 'string') throw new TypeError('verbose logging JSON must be a string');
  if (!isValidUnicodeInput(json)) {
    throw new MxcError('malformed_request', 'verbose logging JSON contains NUL or invalid Unicode');
  }
  return decodeVerboseLoggingResult(readVerboseLoggingJson(json));
}

function isValidUnicodeInput(json: string): boolean {
  for (let index = 0; index < json.length; index++) {
    const unit = json.charCodeAt(index);
    if (unit === 0) return false;
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = json.charCodeAt(++index);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return false;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      return false;
    }
  }
  return true;
}

/** @internal Decode normalized transport, not a versioned artifact contract. */
export function decodeVerboseLoggingResult(json: string): VerboseLoggingDocument {
  try {
    const value = record(JSON.parse(json));
    const summary = record(value.summary);
    const version = integer(value.version, 6);
    if (version < 3 || !Array.isArray(value.signatures)) throw new Error();
    return {
      version,
      signatures: value.signatures.map((entry): VerboseLoggingAggregate => {
        const group = record(entry);
        const signature = record(group.signature);
        if (!Array.isArray(signature.properties)) throw new Error();
        const endpoint = signature.networkEndpoint === undefined
          ? undefined : record(signature.networkEndpoint);
        return {
          count: count(group.count),
          signature: {
            provider: vocabulary(signature.provider, VerboseLoggingProvider),
            providerGuid: string(signature.providerGuid),
            eventId: integer(signature.eventId, 0xffff),
            ...(signature.eventName === undefined ? {} : { eventName: string(signature.eventName) }),
            reason: vocabulary(signature.reason, VerboseLoggingOutcomeReason),
            pid: integer(signature.pid, 0xffff_ffff),
            ...(signature.accessType === undefined ? {} : {
              accessType: vocabulary(signature.accessType, AccessType),
            }),
            ...(signature.resourceType === undefined ? {} : {
              resourceType: vocabulary(signature.resourceType, ResourceType),
            }),
            ...(signature.networkDecisionReason === undefined ? {} : {
              networkDecisionReason: vocabulary(signature.networkDecisionReason, NetworkDecisionReason),
            }),
            ...(signature.configurationRecommendation === undefined ? {} : {
              configurationRecommendation: vocabulary(
                signature.configurationRecommendation, ConfigurationRecommendation,
              ),
            }),
            ...(endpoint === undefined ? {} : {
              networkEndpoint: {
                protocol: string(endpoint.protocol),
                remoteAddress: string(endpoint.remoteAddress),
                ...(endpoint.remotePort === undefined ? {} : {
                  remotePort: integer(endpoint.remotePort, 0xffff),
                }),
              },
            }),
            properties: signature.properties.map(pair => {
              if (!Array.isArray(pair) || pair.length !== 2) throw new Error();
              return [string(pair[0]), string(pair[1])] as const;
            }),
          },
        };
      }),
      summary: {
        totalOccurrences: count(summary.totalOccurrences),
        overflowOccurrences: count(summary.overflowOccurrences),
        actionableOverflowOccurrences: count(summary.actionableOverflowOccurrences),
        aggregateGroupsTruncated: boolean(summary.aggregateGroupsTruncated),
        processedEventsTruncated: boolean(summary.processedEventsTruncated),
        actionableLimitReached: boolean(summary.actionableLimitReached),
      },
    };
  } catch {
    throw new MxcError('backend_error', 'native diagnostics reader returned invalid JSON');
  }
}

function record(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error();
  return value as Record<string, unknown>;
}

function string(value: unknown): string {
  if (typeof value !== 'string') throw new Error();
  return value;
}

function boolean(value: unknown): boolean {
  if (typeof value !== 'boolean') throw new Error();
  return value;
}

function integer(value: unknown, maximum: number): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value > maximum) {
    throw new Error();
  }
  return value;
}

function vocabulary<T extends string>(value: unknown, values: Record<string, T>): T {
  if (typeof value !== 'string' || !Object.values(values).includes(value as T)) throw new Error();
  return value as T;
}

function count(value: unknown): bigint {
  if (typeof value !== 'string' || !/^(0|[1-9][0-9]{0,19})$/.test(value)) throw new Error();
  const result = BigInt(value);
  if (result > 0xffff_ffff_ffff_ffffn) throw new Error();
  return result;
}
