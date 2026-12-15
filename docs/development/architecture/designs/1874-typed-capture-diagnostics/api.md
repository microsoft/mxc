# API proposal: typed capture diagnostics

> **Audience:** MXC developers

- **Issue:** [#1874](https://github.com/microsoft/mxc/issues/1874), with maintainer-applied `feature-accepted`.
- **Feature design spec:** [README.md](README.md), status Proposed.

Add a synchronous verbose-document reader and typed results to supported V1
entry points. This is additive; no V2 surface is required. Capture support,
artifact versions, native transport, and ownership are defined in the
[feature design](README.md).

## Caller scenario

The examples implement the first of the feature's
[two scenarios](README.md#problem-and-scope): inspect schema-unavailable
diagnostics from a saved artifact. Each helper receives complete JSON already
read by the application; it neither opens a file nor owns cleanup of that file.
Results are ordinary owned values with no disposal requirement.

### Rust

```rust
use mxc_sdk::v1::{
    diagnostics::{parse_verbose_logging_document, VerboseLoggingOutcomeReason},
    Error,
};

fn report_schema_failures(json: &str) -> Result<(), Error> {
    let document = parse_verbose_logging_document(json)?;
    for group in document.signatures() {
        if group.signature().reason() == VerboseLoggingOutcomeReason::SchemaUnavailable {
            println!("schema unavailable: {} occurrences", group.count());
        }
    }
    Ok(())
}
```

### .NET

```csharp
using System;
using Microsoft.Mxc.Sdk.V1;

static void ReportSchemaFailures(string json)
{
    var document = MxcDiagnostics.ParseVerboseLoggingDocument(json);
    foreach (var group in document.Signatures)
    {
        if (group.Signature.Reason == VerboseLoggingOutcomeReason.SchemaUnavailable)
            Console.WriteLine($"schema unavailable: {group.Count} occurrences");
    }
}
```

### Node

```typescript
import {
  parseVerboseLoggingDocument, VerboseLoggingOutcomeReason,
} from '@microsoft/mxc-sdk/v1';

function reportSchemaFailures(json: string): void {
  const document = parseVerboseLoggingDocument(json);
  for (const group of document.signatures) {
    if (group.signature.reason === VerboseLoggingOutcomeReason.SchemaUnavailable) {
      console.log(`schema unavailable: ${group.count} occurrences`);
    }
  }
}
```

For the network-inspection scenario, branch on
`VerboseLoggingOutcomeReason.IntentionalNetworkPolicyDeny` and inspect the
optional `NetworkDecisionReason.AuthoredExplicitDeny` and
`ConfigurationRecommendation.ReviewEgressDeny` values. Rust uses the equivalent
enum paths and snake_case accessors. A missing endpoint or recommendation stays
absent; the application must not invent an allow recommendation.

The [data-flow diagram](README.md#design-and-security) shows the shared parser.
No new container call sequence or cleanup API is involved.

## Proposed signatures and types

All names in this section are proposed public declarations, not existing APIs.
Each parser is synchronous and has no options or cancellation support.
The result model uses SDK-owned types distinct from the exhaustive legacy
`learning_mode_core` types.

### Rust

Entry point: `mxc_sdk::v1::diagnostics`. The existing
`mxc_sdk::v1::Error` and `ErrorCode` types carry failures.
Result structs have private fields, no public constructors, and no public
Serde deserialization entry point. They implement `Debug`, `Clone`,
`PartialEq`, and `Eq`.

All six new vocabulary enums have `#[non_exhaustive]` and implement
`Debug`, `Clone`, `Copy`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, and `Hash`.
Each exposes `as_str(self) -> &'static str`, `AsRef<str>`, and `Display` using
the exact artifact spelling. No `Default` variant is defined. The declarations
show the shared `as_str` contract on each enum.

```rust
use mxc_sdk::v1::Error;

pub fn parse_verbose_logging_document(json: &str) -> Result<VerboseLoggingDocument, Error>;

#[non_exhaustive]
pub enum VerboseLoggingOutcomeReason {
    Actionable,
    UnsupportedEventSchema,
    SchemaUnavailable,
    EventPayloadMalformed,
    DecoderLimitReached,
    UnsupportedPropertyEncoding,
    MissingObjectType,
    MissingObjectName,
    UnsupportedObjectType,
    UnusableResourcePath,
    UnresolvedCapability,
    ComActivation,
    ComInterfaceCall,
    NotActionable,
    IntentionalNetworkPolicyDeny,
    ProxyContainment,
    UnknownNetworkReason,
    IncompleteNetworkEndpoint,
}
impl VerboseLoggingOutcomeReason {
    pub fn as_str(self) -> &'static str;
}

#[non_exhaustive]
pub enum VerboseLoggingProvider {
    KernelGeneral,
    PrivacyAuditingPermissiveLearningMode,
    LearningModeNetworkDecision,
    Seatbelt,
}
impl VerboseLoggingProvider {
    pub fn as_str(self) -> &'static str;
}

#[non_exhaustive]
pub enum AccessType { Read, Write, Execute, Unknown }
impl AccessType {
    pub fn as_str(self) -> &'static str;
}

#[non_exhaustive]
pub enum ResourceType { File, Ui, Network, Capability, Other }
impl ResourceType {
    pub fn as_str(self) -> &'static str;
}

#[non_exhaustive]
pub enum NetworkDecisionReason {
    AppIsolationMissingCapability,
    DirectDefaultDeny,
    AuthoredExplicitDeny,
    AllowExclusion,
    ProxyContainment,
}
impl NetworkDecisionReason {
    pub fn as_str(self) -> &'static str;
}

#[non_exhaustive]
pub enum ConfigurationRecommendation {
    AddCapability,
    AddEgressAllow,
    ReviewEgressDeny,
    ReviewAllowExclusion,
    UseConfiguredProxy,
}
impl ConfigurationRecommendation {
    pub fn as_str(self) -> &'static str;
}

pub struct VerboseLoggingDocument { /* private fields */ }
impl VerboseLoggingDocument {
    pub fn version(&self) -> u32;
    pub fn signatures(&self) -> &[VerboseLoggingAggregate];
    pub fn summary(&self) -> &VerboseLoggingDocumentSummary;
}

pub struct VerboseLoggingAggregate { /* private fields */ }
impl VerboseLoggingAggregate {
    pub fn signature(&self) -> &VerboseLoggingSignature;
    pub fn count(&self) -> u64;
}

pub struct VerboseLoggingSignature { /* private fields */ }
impl VerboseLoggingSignature {
    pub fn provider(&self) -> VerboseLoggingProvider;
    pub fn provider_guid(&self) -> &str;
    pub fn event_id(&self) -> u16;
    pub fn event_name(&self) -> Option<&str>;
    pub fn reason(&self) -> VerboseLoggingOutcomeReason;
    pub fn pid(&self) -> u32;
    pub fn access_type(&self) -> Option<AccessType>;
    pub fn resource_type(&self) -> Option<ResourceType>;
    pub fn network_decision_reason(&self) -> Option<NetworkDecisionReason>;
    pub fn configuration_recommendation(&self) -> Option<ConfigurationRecommendation>;
    pub fn network_endpoint(&self) -> Option<&NetworkEndpoint>;
    pub fn properties(&self) -> &[(String, String)];
}

pub struct NetworkEndpoint { /* private fields */ }
impl NetworkEndpoint {
    pub fn protocol(&self) -> &str;
    pub fn remote_address(&self) -> &str;
    pub fn remote_port(&self) -> Option<u16>;
}

pub struct VerboseLoggingDocumentSummary { /* private fields */ }
impl VerboseLoggingDocumentSummary {
    pub fn total_occurrences(&self) -> u64;
    pub fn overflow_occurrences(&self) -> u64;
    pub fn actionable_overflow_occurrences(&self) -> u64;
    pub fn aggregate_groups_truncated(&self) -> bool;
    pub fn processed_events_truncated(&self) -> bool;
    pub fn actionable_limit_reached(&self) -> bool;
}
```

Returned values own their storage; accessor borrows are tied only to the result.
Non-exhaustive matches require a wildcard, but an unrecognized input string
still fails parsing. Extensibility of the SDK enum does not relax artifact
validation.

### .NET

Namespace: `Microsoft.Mxc.Sdk.V1`. Use existing
`MxcException` / `ErrorCode` failures. All result classes are sealed with internal
construction and read-only public properties. Collections must not expose
mutable backing storage. No public JSON serializer/deserializer or enum
conversion helper is added. Enum members are SDK values, not numeric artifact
representations; their numeric values must not be used as serialized reason codes.

```csharp
using System.Collections.Generic;

namespace Microsoft.Mxc.Sdk.V1;

public static class MxcDiagnostics
{
    public static VerboseLoggingDocument ParseVerboseLoggingDocument(string json);
}

public enum VerboseLoggingOutcomeReason
{
    Actionable,
    UnsupportedEventSchema,
    SchemaUnavailable,
    EventPayloadMalformed,
    DecoderLimitReached,
    UnsupportedPropertyEncoding,
    MissingObjectType,
    MissingObjectName,
    UnsupportedObjectType,
    UnusableResourcePath,
    UnresolvedCapability,
    ComActivation,
    ComInterfaceCall,
    NotActionable,
    IntentionalNetworkPolicyDeny,
    ProxyContainment,
    UnknownNetworkReason,
    IncompleteNetworkEndpoint,
}

public enum VerboseLoggingProvider
{
    KernelGeneral,
    PrivacyAuditingPermissiveLearningMode,
    LearningModeNetworkDecision,
    Seatbelt,
}

public enum AccessType { Read, Write, Execute, Unknown }
public enum VerboseLoggingResourceType { File, Ui, Network, Capability, Other }

public enum NetworkDecisionReason
{
    AppIsolationMissingCapability,
    DirectDefaultDeny,
    AuthoredExplicitDeny,
    AllowExclusion,
    ProxyContainment,
}

public enum ConfigurationRecommendation
{
    AddCapability,
    AddEgressAllow,
    ReviewEgressDeny,
    ReviewAllowExclusion,
    UseConfiguredProxy,
}

public sealed class VerboseLoggingDocument
{
    public uint Version { get; }
    public IReadOnlyList<VerboseLoggingAggregate> Signatures { get; }
    public VerboseLoggingDocumentSummary Summary { get; }
}

public sealed class VerboseLoggingAggregate
{
    public VerboseLoggingSignature Signature { get; }
    public ulong Count { get; }
}

public sealed class VerboseLoggingSignature
{
    public VerboseLoggingProvider Provider { get; }
    public string ProviderGuid { get; }
    public ushort EventId { get; }
    public string? EventName { get; }
    public VerboseLoggingOutcomeReason Reason { get; }
    public uint Pid { get; }
    public AccessType? AccessType { get; }
    public VerboseLoggingResourceType? ResourceType { get; }
    public NetworkDecisionReason? NetworkDecisionReason { get; }
    public ConfigurationRecommendation? ConfigurationRecommendation { get; }
    public NetworkEndpoint? NetworkEndpoint { get; }
    public IReadOnlyList<KeyValuePair<string, string>> Properties { get; }
}

public sealed class NetworkEndpoint
{
    public string Protocol { get; }
    public string RemoteAddress { get; }
    public ushort? RemotePort { get; }
}

public sealed class VerboseLoggingDocumentSummary
{
    public ulong TotalOccurrences { get; }
    public ulong OverflowOccurrences { get; }
    public ulong ActionableOverflowOccurrences { get; }
    public bool AggregateGroupsTruncated { get; }
    public bool ProcessedEventsTruncated { get; }
    public bool ActionableLimitReached { get; }
}
```

### Node / TypeScript

Import path: `@microsoft/mxc-sdk/v1`; no package-root export or new subpath.
Every vocabulary has a runtime constant object and a union derived from its
values. Constant-only use must not load the native library.
`readonly` is a TypeScript contract, not a promise of deeply frozen JavaScript
objects or an authenticity guarantee.

```typescript
export const VerboseLoggingOutcomeReason = {
  Actionable: 'actionable',
  UnsupportedEventSchema: 'unsupportedEventSchema',
  SchemaUnavailable: 'schemaUnavailable',
  EventPayloadMalformed: 'eventPayloadMalformed',
  DecoderLimitReached: 'decoderLimitReached',
  UnsupportedPropertyEncoding: 'unsupportedPropertyEncoding',
  MissingObjectType: 'missingObjectType',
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

export const VerboseLoggingProvider = {
  KernelGeneral: 'kernelGeneral',
  PrivacyAuditingPermissiveLearningMode: 'privacyAuditingPermissiveLearningMode',
  LearningModeNetworkDecision: 'learningModeNetworkDecision',
  Seatbelt: 'seatbelt',
} as const;
export type VerboseLoggingProvider =
  (typeof VerboseLoggingProvider)[keyof typeof VerboseLoggingProvider];

export const AccessType = {
  Read: 'read', Write: 'write', Execute: 'execute', Unknown: 'unknown',
} as const;
export type AccessType = (typeof AccessType)[keyof typeof AccessType];

export const ResourceType = {
  File: 'file', Ui: 'ui', Network: 'network', Capability: 'capability', Other: 'other',
} as const;
export type ResourceType = (typeof ResourceType)[keyof typeof ResourceType];

export const NetworkDecisionReason = {
  AppIsolationMissingCapability: 'appIsolationMissingCapability',
  DirectDefaultDeny: 'directDefaultDeny',
  AuthoredExplicitDeny: 'authoredExplicitDeny',
  AllowExclusion: 'allowExclusion',
  ProxyContainment: 'proxyContainment',
} as const;
export type NetworkDecisionReason =
  (typeof NetworkDecisionReason)[keyof typeof NetworkDecisionReason];

export const ConfigurationRecommendation = {
  AddCapability: 'addCapability',
  AddEgressAllow: 'addEgressAllow',
  ReviewEgressDeny: 'reviewEgressDeny',
  ReviewAllowExclusion: 'reviewAllowExclusion',
  UseConfiguredProxy: 'useConfiguredProxy',
} as const;
export type ConfigurationRecommendation =
  (typeof ConfigurationRecommendation)[keyof typeof ConfigurationRecommendation];

export function parseVerboseLoggingDocument(json: string): VerboseLoggingDocument;

export interface VerboseLoggingDocument {
  readonly version: number;
  readonly signatures: readonly VerboseLoggingAggregate[];
  readonly summary: VerboseLoggingDocumentSummary;
}

export interface VerboseLoggingAggregate {
  readonly signature: VerboseLoggingSignature;
  readonly count: bigint;
}

export interface VerboseLoggingSignature {
  readonly provider: VerboseLoggingProvider;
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
  readonly properties: readonly (readonly [string, string])[];
}

export interface NetworkEndpoint {
  readonly protocol: string;
  readonly remoteAddress: string;
  readonly remotePort?: number;
}

export interface VerboseLoggingDocumentSummary {
  readonly totalOccurrences: bigint;
  readonly overflowOccurrences: bigint;
  readonly actionableOverflowOccurrences: bigint;
  readonly aggregateGroupsTruncated: boolean;
  readonly processedEventsTruncated: boolean;
  readonly actionableLimitReached: boolean;
}
```

### Outcome meanings

The Node declarations above give the exact JSON spelling for each outcome.
The identically named Rust/.NET members have the same meaning.

| Member | Meaning |
| --- | --- |
| `Actionable` | Event produced an actionable denial candidate |
| `UnsupportedEventSchema` | Event schema has no supported actionable extractor, or validation within a supported extractor failed |
| `SchemaUnavailable` | Event schema could not be obtained |
| `EventPayloadMalformed` | Payload was malformed or conflicted with its schema |
| `DecoderLimitReached` | A decoder safety bound stopped processing |
| `UnsupportedPropertyEncoding` | Decoder could not consume a property encoding |
| `MissingObjectType` | Required object-type value was absent, empty, or unparseable |
| `MissingObjectName` | Required object/resource-name value was absent, empty, or unparseable |
| `UnsupportedObjectType` | Object category is outside the supported diagnostic model |
| `UnusableResourcePath` | Resource could not be converted to a safe usable path |
| `UnresolvedCapability` | Capability event lacked a usable capability denial |
| `ComActivation` | Classic COM activation observation |
| `ComInterfaceCall` | Classic COM interface-call observation |
| `NotActionable` | Recognized event does not produce an actionable policy denial |
| `IntentionalNetworkPolicyDeny` | Denial attributable to authored network policy |
| `ProxyContainment` | Denial associated with keeping network access on the configured proxy path |
| `UnknownNetworkReason` | Network decision reason is not recognized or cannot be attributed safely |
| `IncompleteNetworkEndpoint` | Endpoint information is insufficient for the structured network result |

The [network-denial contract](../../../../learning-mode.md#network-denial-sources)
defines the accompanying `NetworkDecisionReason` and
`ConfigurationRecommendation` semantics. Provider/access/resource values retain
the [existing artifact meanings](../../../../learning-mode.md#verbose-logging-event-signatures).
`AccessType.Unknown` is an existing classification value, not a fallback for
an unrecognized outcome string.

## Inputs, results, and SDK differences

### Required input and errors

`json` is required complete verbose artifact text, not an MXC request, file path,
or actionable denials document. There are no optional inputs or defaults.
Omission is a compile-time error in typed calls; Rust cannot pass null.

| Condition | Rust | .NET | Node |
| --- | --- | --- | --- |
| Valid supported document | `Ok(VerboseLoggingDocument)` | Return `VerboseLoggingDocument` | Return `VerboseLoggingDocument` |
| Empty/whitespace input, JSON `null`, invalid JSON, unsupported artifact content | `ErrorCode::MalformedRequest` | `MxcException` with `ErrorCode.MalformedRequest` | `MxcError` with `code: 'malformed_request'` |
| Runtime null/wrong input type | Not applicable to `&str` | `ArgumentNullException` for null; other types do not compile | `TypeError` for a non-string |
| Literal NUL in input | `ErrorCode::MalformedRequest` | `MxcException` with `ErrorCode.MalformedRequest` before marshaling | `MxcError` with `code: 'malformed_request'` before marshaling |
| Invalid Unicode scalar sequence | Not representable in `&str` | `MxcException` with `ErrorCode.MalformedRequest` before marshaling | `MxcError` with `code: 'malformed_request'` before marshaling |
| Native library/helper unavailable | Not applicable to linked Rust reader | Existing native-loading failure with actionable install/rebuild context | `MxcError` with `code: 'backend_error'` and actionable install/rebuild context |
| Native internal failure or invalid normalized transport | Existing SDK error, not malformed-input success | Existing native-error mapping / `ErrorCode.BackendError` for invalid transport | Existing native-error mapping / `code: 'backend_error'` for invalid transport |

Malformed-input errors use a fixed SDK-authored category and numeric line/column
when available, not input snippets. The complete public message, including any
binding-added prefix, must contain only printable ASCII (`U+0020` through
`U+007E`) and be at most 512 UTF-8 bytes. This also applies to validation before
marshaling. Do not copy caller-supplied field names, enum values, or document
excerpts into messages, structured details, inner exceptions, or error chains.
Do not forward Serde's formatted error text through any of those surfaces.
The shared Rust adapter applies this rule before exposing an error directly or
through the C ABI; .NET and Node preserve it.

Validation errors do not carry a native operation/status when no OS API failed.
Categories and locations aid diagnosis; message wording is not a stable
machine-readable subcode API.
`null` on optional JSON fields is different from JSON `null` as the entire input.

No timeout/cancellation is supported; success returns the whole model and failure
returns none. No result or error transfers a container identifier, recovery token,
native handle, or disposal obligation.

### Result fields

| Field | Meaning and representation |
| --- | --- |
| `version` | Original artifact version, not SDK API version; unsigned 32-bit |
| `signatures` | Ordered retained aggregates; empty is valid; never null |
| `count` | Aggregate occurrence count, unsigned 64-bit; not a unique-denial count |
| `provider` / `providerGuid` | Provider category and retained provider identifier; Seatbelt's identifier is not an ETW GUID |
| `eventId` / `eventName` | Provider-scoped unsigned 16-bit identifier and optional schema name |
| `reason` | Outcome classification, not the network-policy decision or a permission grant |
| `pid` | Retained unsigned 32-bit process ID; zero is retained, not treated as missing |
| `accessType` / `resourceType` | Optional existing classifications |
| `networkDecisionReason` | Optional reason-specific network classification, distinct from `reason` |
| `configurationRecommendation` | Optional existing advice; not automatically applied or inferred |
| `networkEndpoint` | Optional endpoint; retain protocol/address text without adding new validation or normalization |
| `remotePort` | Optional unsigned 16-bit port; do not fabricate one |
| `properties` | Ordered string pairs; names may repeat; never project into a dictionary |
| `totalOccurrences` | All recorded outcomes, including overflow, as supplied by the artifact |
| `overflowOccurrences` | Outcomes represented by overflow accounting |
| `actionableOverflowOccurrences` | Actionable occurrences represented by overflow accounting |
| `aggregateGroupsTruncated` | Artifact reports omitted aggregate groups |
| `processedEventsTruncated` | Artifact reports incomplete event processing |
| `actionableLimitReached` | At least one otherwise valid unique denial was omitted from the actionable output because of the cap |

Exactly filling the actionable output, or observing duplicates of retained
denials afterward, does not set `actionableLimitReached`. A further distinct,
otherwise valid denial sets it because that denial is omitted; verbose accounting
continues. This flag is separate from verbose aggregate overflow, and false does
not prove overall completeness. The reader preserves the supplied flag rather
than inferring it from counts.

All results own their data. Optional values map to Rust `Option`, .NET nullable
properties, and omitted Node properties. JSON-null and missing optional values
both normalize to absence. Empty strings already permitted by the native contract
remain empty; parsing does not apply backend defaults or repair a document.

Language differences:

- .NET uses `VerboseLoggingResourceType` to avoid shadowing the framework's
  `System.Security.AccessControl.ResourceType`. Rust and Node use `ResourceType`.
- Rust and .NET counts use native unsigned 64-bit integer types. Node uses
  `bigint`; do not convert to `number` without an application-owned range check.
  Ordinary `JSON.stringify` does not accept a result containing `bigint`.
- Node `version`, `eventId`, `pid`, and `remotePort` use `number` within their
  native integer ranges, which are exactly representable. Count conversion
  never passes through `number`.
- Rust exposes borrowed accessors over owned values; .NET uses read-only SDK
  classes/collections; TypeScript exposes readonly interfaces.
- Rust `as_str()`/`Display` and Node constant values expose artifact strings.
  .NET enums are comparison values; `ToString()` returns member names, not an
  artifact serializer.
- .NET and Node use the matching native library for parsing. Constants alone
  do not need it. No backend availability probe is performed.

## Compatibility and request mapping

Existing callers still compile and behave the same. No published SDK struct,
class, interface, function signature, enum, or request mapping changes.
The new Rust types are separate from legacy `learning_mode_core` exports.
In particular, keep the legacy provider/reason enums exhaustive and preserve
the legacy analyzer's overflow projection.

This API uses no MXC request fields. It accepts a previously produced artifact,
whose [version validation](README.md#proposed-behavior) is separate from the V1
SDK API. Result normalization is not a request adapter or policy validation.
Do not regenerate released request schemas or extend generated request types.

New Rust enums start non-exhaustive. This is source extensibility, not a promise
to accept future artifact versions. New vocabulary must remain restricted to
the artifact versions that define it. Future API changes must follow the normal
published-API versioning rules.

[Backend availability](README.md#backend-applicability-and-availability) and
[execution/lifecycle behavior](README.md#execution-and-container-lifecycle-support)
remain unchanged. Unsupported capture configuration continues to fail through
its existing operation; a reader cannot enable it.

## Validation and documentation

Use the feature's [shared fixtures, functional scenario, and CI plan](README.md#acceptance-criteria-and-validation-plan).
SDK-specific checks additionally verify:

- Consumer examples compile using only supported versioned imports, with all
  declared members and no hardcoded reason strings.
- Rust enum matching retains its new wildcard requirement while the legacy
  exhaustive-match regression still compiles.
- Node constants and unions agree; constants can be imported without native
  loading. New unit files run in the explicit test runner, not only type-check.
- .NET internal DTOs, enums, and collections have explicit `MxcJsonContext`
  roots and use `MxcJson`; the AOT program exercises every new serialization
  shape on `net8.0` and `net10.0`, without invoking native parsing itself.
- Real FFI-backed SDK tests exercise invalid input, exact counts, mapping
  failures, and deterministic freeing. Generate .NET bindings through the
  build and run the existing binding-generation check.

Update these existing consumer references during implementation:

| SDK | README/examples | Signature and type references |
| --- | --- | --- |
| Rust | [mxc-sdk README](../../../../../src/mxc-sdk/README.md), reader comparison example | [V1 API](../../../../api-reference/rust/v1/api.md), [V1 types](../../../../api-reference/rust/v1/types.md) |
| .NET | [.NET README](../../../../../sdk/dotnet/README.md), enum comparison example | [V1 API](../../../../api-reference/dotnet/v1/api.md), [V1 types](../../../../api-reference/dotnet/v1/types.md) |
| Node | [Node README](../../../../../sdk/node/README.md), constants and bigint example | [V1 API](../../../../api-reference/node/v1/api.md), [V1 types](../../../../api-reference/node/v1/types.md) |

Document errors, native dependency, strict version support, optional-field
normalization, and Node bigint handling. No API is added to V1.Dev or package
root. The feature design owns the Learning Mode guide and CI runbook updates.

## Review checklist

- [ ] Examples demonstrate a useful caller task and correct ownership.
- [ ] Concrete versioned entry points are named; any new API version is justified.
- [ ] Defaults, optional values, errors, and cancellation are explicit.
- [ ] Rust, .NET, and Node offer equivalent feature support through idiomatic APIs.
- [ ] SDK behavior differences are intentional and documented; naming and syntax follow each language's conventions.
- [ ] Backend and execution-mode support decisions are linked; SDK discovery results and errors reflect them.
- [ ] Compatibility and request mapping are addressed; breaking changes are prominent.
- [ ] Public API validation and consumer documentation updates are planned.
- [ ] Answers and examples are concise; shared design details are linked, not repeated.
