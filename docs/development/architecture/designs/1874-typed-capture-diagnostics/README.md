# Feature design: typed capture diagnostics

> **Audience:** MXC developers

- **Status:** Proposed
- **Issue:** [#1874](https://github.com/microsoft/mxc/issues/1874), with maintainer-applied `feature-accepted`.
- **Contributor:** [@richiemsft](https://github.com/richiemsft).
- **Implementation PRs:** Not started.

Expose SDK-owned outcome values and a parser for existing verbose capture JSON
through Rust, .NET, and Node V1 APIs. Reuse the native version-aware reader;
do not change capture, artifact formats, or existing SDK results.
Declarations and caller examples are in the [API proposal](api.md).

Scope is accepted; this documentation-only proposal requests design/API review
under the [feature process](../../../guides/authoring-a-new-feature.md).
Design/API approval and merge are required before an implementation PR.
The [prototype](https://github.com/microsoft/mxc/tree/70a3175e2ba256c99324f09f9c8b45ebf12f06d6)
linked from the issue is supporting evidence, not part of this PR or an approved
implementation.

## Problem and scope

Applications consuming `denials.verbose.json` must currently hardcode outcome
strings and maintain their own document types. The complete capture model is
internal. The older Rust analyzer exposes exhaustive enums that cannot represent
all current capture diagnostics without breaking existing callers.

Two usage scenarios:

1. **Explain incomplete analysis.** An application reads a version-6 artifact
   containing `schemaUnavailable`. Parsing returns the typed
   `VerboseLoggingOutcomeReason.SchemaUnavailable` value, its occurrence count,
   and the original summary flags. The application can distinguish this decoder
   outcome from an actionable denial without matching a string literal.
   The reader neither retries capture nor changes permissions.

2. **Inspect an intentional network denial.** A support tool reads a version-5
   artifact containing `intentionalNetworkPolicyDeny`, with
   `networkDecisionReason: "authoredExplicitDeny"` and
   `configurationRecommendation: "reviewEgressDeny"`. The result retains all
   three typed values and any supplied endpoint. The tool can explain that the
   authored deny should be reviewed rather than recommend a new allow rule.
   Parsing does not apply the recommendation.

The application owns reading and retaining the artifact in both cases.
Parsing creates no files or handles requiring caller disposal.

Non-goals: automatic artifact loading, embedding diagnostics in execution
metadata, a new trace analyzer, runtime discovery of reasons supported by a
particular host, policy generation, automatic recommendations beyond the
existing fields, new backend capture support, public JSON serialization helpers,
or changing the legacy Rust analyzer.

## Proposed behavior

The caller supplies one complete verbose logging document as a Unicode string.
The synchronous reader returns an owned, normalized typed result or an error;
there is no partial result. There are no options, implicit defaults, cancellation
token, or asynchronous variant. Applications perform file I/O separately.

Accept artifact versions 3, 4, 5, and 6 through the existing
`parse_supported_verbose_document` dispatch:

| Version | Accepted vocabulary and fields |
| --- | --- |
| 3 | Two legacy providers, 13 legacy outcome reasons, no `eventName` or structured network fields |
| 4 | Version 3 plus `learningModeNetworkDecision`, `schemaUnavailable`, and optional `eventName` |
| 5 | Version 4 plus the four network outcome reasons and optional structured network fields |
| 6 | Version 5 plus the `seatbelt` provider; current capture output version |

Reject unsupported versions, unknown fields, missing required fields, malformed
JSON, trailing non-whitespace content, invalid numeric ranges, and enum values
not allowed by the declared artifact version. Do not retry with a newer contract,
map an unsupported value to `notActionable`, or invent an `Unknown` variant.
The reader validates document structure, not the authenticity of the capture
or the correctness of a suggested policy change.

Preserve the original artifact version, signature order, property-pair order,
duplicate property names, counters, and truncation flags. Do not regroup
signatures, recompute totals, or add semantic restrictions absent from the
existing reader. Missing or JSON-null optional values normalize to absence,
as they do today. Older versions do not acquire fabricated network fields.
An empty `signatures` array with a valid summary succeeds; empty input does not.

All 18 outcome reasons and the accompanying typed fields are specified in
[api.md](api.md#proposed-signatures-and-types). Count values remain exact
unsigned 64-bit quantities, including in Node.

Execution, container lifecycle, discovery, capability probing, request validation,
and capture operations are unchanged. Existing capture output paths and sibling
naming remain as documented in [Learning Mode](../../../../learning-mode.md#verbose-logging-event-signatures).
For example, `denials.123.json` has the sibling
`denials.123.verbose.json`. No new output path or request field is introduced.

## Execution and container lifecycle support

| Operation or mode | Behavior |
| --- | --- |
| Captured create-and-run execution | Unchanged; parse an artifact after capture finalization succeeds |
| Create-and-run with live stdin/stdout/stderr | Unchanged; terminal settling and existing capture finalization still determine artifact readiness |
| Create-and-run with a PTY | Unchanged; this reader does not add capture support to a PTY path |
| Execution in an existing container, with captured output, live pipes, or a PTY | Unchanged; parse an artifact only if that existing path produces one |
| Provision, start, stop, deprovision | Unchanged; parsing neither requires nor advances a container lifecycle |
| Saved artifact inspection | Supported without a live container or the producing backend |

There is no new valid lifecycle call order or persistent container state.
The caller must not read an artifact while its producer is still writing or
before paired-output finalization succeeds.

## Backend applicability and availability

Parsing has no backend argument and works on supported SDK hosts even when the
producing backend is unavailable. The table distinguishes reading saved
diagnostics from producing new capture data.

| Backend | Planned support | Required host features and how they are checked | What the probe/availability API reports |
| --- | --- | --- | --- |
| ProcessContainer | Yes: read existing capture artifacts; capture itself unchanged | Reader needs no PSEC or ETW support; production still uses existing capture capability checks | Unchanged; availability does not imply capture support |
| Seatbelt | Yes: read existing artifacts, including version-6 Seatbelt signatures; capture itself unchanged | Reader needs no macOS logging service; production retains its existing development-contract requirements | Unchanged; no typed V1 capture configuration added |
| Bubblewrap | Not applicable to producing this artifact | No backend checks for reading saved artifacts | Unchanged |
| LXC | Not applicable to producing this artifact | No backend checks for reading saved artifacts | Unchanged |
| WSLC | Not applicable to producing this artifact | No backend checks for reading saved artifacts | Unchanged |
| IsolationSession | Not applicable to producing this artifact | No backend checks for reading saved artifacts | Unchanged |
| Windows Sandbox | Not applicable to producing this artifact | No backend checks for reading saved artifacts | Unchanged |
| NVX MicroVM | Not applicable to producing this artifact | No backend checks for reading saved artifacts | Unchanged |
| Hyperlight | Not applicable to producing this artifact | No backend checks for reading saved artifacts | Unchanged |
| W365 Agents | Not applicable to producing this artifact | No remote service or credentials needed for reading saved artifacts | Unchanged |
| Abstract VM containment intent | Not applicable; selects a concrete backend | No containment selection during parsing | Unchanged |

No backend or experimental classification changes. Unsupported or unenforceable
capture policy remains rejected by the existing backend path; this reader does
not accept requests, grant experimental authorization, or bypass those checks.
The .NET/Node reader requires the matching `mxc_ffi` library, not the producing
backend's runtime. Enum members and constants can be used without native loading.

## Contracts, APIs, and compatibility

- **Request fields, defaults, and publication change: No.** No request-contract
  adapters, released schemas, or generated request types need modification.
- **Public APIs change: Yes, additive V1 APIs.** See the [API proposal](api.md).
  There is no source or behavior change to existing execution results.
- **Artifact format changes: No.** Artifact `version` and SDK V1 are separate.
  The new reader retains per-artifact-version validation.
- **Legacy Rust source compatibility: Preserved.** Do not extend or mark
  non-exhaustive the existing `learning_mode_core::VerboseLoggingOutcomeReason`
  or `VerboseLoggingProvider`. Keep their exhaustive-match regression test and
  the legacy overflow projection.
- **Native compatibility:** The new C ABI helper and language bindings ship
  together. Arbitrary native/managed version mixing is not supported. An older
  library missing the helper produces an actionable binding error, not a local
  parser fallback.

## Design and security

```mermaid
flowchart LR
    caller["Caller reads verbose artifact"]
    rust["Rust V1 diagnostics API"]
    managed[".NET / Node V1 diagnostics API"]
    ffi["mxc_ffi parser helper"]
    reader["Existing version 3-6 reader"]
    adapter["Owned typed result adapter"]
    caller --> rust
    caller --> managed
    managed --> ffi
    rust --> reader
    ffi --> reader
    reader --> adapter
    adapter --> rust
    adapter --> ffi
```

Keep the existing closed artifact contracts and capture model in
`core/learning_mode_core/capture_diagnostics.rs`. Add a focused public adapter in
`src/mxc-sdk/src/diagnostics.rs`, exposed only through `v1::diagnostics`.
The FFI helper delegates to the same reader and adapter. Do not make the internal
capture module public, duplicate version validation in each SDK, or move
backend behavior into `mxc_common`.

The new helper follows the existing JSON-output/structured-error C ABI pattern:

```c
int32_t mxc_parse_verbose_logging_document_json(
    const char* document_json_utf8,
    char** out_json,
    MxcErrorDetail* error);
```

Initialize outputs, contain panics, and use the existing string/error free
functions. The internal normalized transport uses decimal strings for aggregate
and summary counts; adapters convert them to `ulong` and `bigint` without
passing through a floating-point JSON number. It retains the source artifact
version as data but is not itself an artifact accepted for on-disk interchange.
Do not expose a serializer for this transport.

This changes no isolation, permissions, policy trust, or container resource
ownership. No new crate or broad refactor is needed. The reader performs no
backend probes, trace decoding, telemetry, workload execution, or file access.
Its allocations follow the existing parser's behavior; this proposal adds no
new configurable input limits or promise of constant memory use for arbitrary input.
Existing decoder/producer bounds are not evidence that caller-supplied JSON
is small.

.NET and Node reject literal NUL and invalid Unicode strings before UTF-8
C-string marshaling, rather than parse only a prefix or replace invalid code
units. JSON escape sequences remain ordinary JSON and are checked by the native
reader. Internal .NET DTOs use `MxcJson`, explicit source-generation roots,
and AOT-safe conversions. Generated P/Invoke bindings are regenerated, not edited.

Parsing does not redact caller-supplied properties. The producer's redaction
rules are unchanged, and a forged artifact is not made safe for logging by
successful parsing. The shared public adapter must replace parser error text
with a fixed SDK-authored category and numeric location when available, never
copying input field names or values. Malformed-input messages must be printable
ASCII and at most 512 UTF-8 bytes, including binding-added prefixes. Apply the
[API error requirements](api.md#required-input-and-errors) at the Rust and C ABI
boundaries and preserve them in .NET and Node; do not expose the original Serde
message through error details or nested errors.

The main alternative is independent pure-managed and TypeScript parsers.
That removes their native-library dependency but duplicates four closed artifact
contracts and risks different acceptance behavior. Constants alone do not provide
typed parsed results. Extending the legacy Rust enums would break exhaustive
matches. Neither alternative is selected.

Report vulnerabilities through [SECURITY.md](../../../../../SECURITY.md), not a public spec.

## Resource ownership and failure recovery

The caller owns artifact paths and file I/O. Returned values own their strings
and collections; they borrow neither input buffers nor native allocations.
No backend adapter, OS trace service, remote service, container, mount, process,
or network configuration participates in parsing.

FFI output strings and error details are temporary binding-owned allocations.
Bindings release all non-null allocations on success, mapping failure, and
native error before returning or throwing. No public result requires disposal.
Normal value destruction or garbage collection releases result memory.

Malformed input returns no partial document and changes no state. The caller
can correct input or install a reader supporting the artifact version and retry.
Missing or mismatched native libraries require installing the matching library.
There is no parser timeout/cancellation or cleanup-retry API. Process exit
reclaims process-local allocations; there is no remote or persisted parser state
to recover. A subsequent parse or container creation is independent.

An application that separately encounters file I/O or capture-finalization
failure follows the existing file/capture recovery path; this API does not
replace those errors or delete retained ETL files. Do not delete an artifact's
parent directory unless the caller independently owns it.

## Acceptance criteria and validation plan

All tests below are planned, not executed implementation results.
No existing CI checks are removed or replaced.

| Proposed test/scenario | Input/action | Required assertion |
| --- | --- | --- |
| `capture_diagnostics_api` Rust integration target and equivalent .NET/Node parser tests | Shared version-3/4/5/6 fixtures through public entry points | Same typed values, original version, ordered signatures/properties, optional fields, and flags |
| Reason coverage in the shared fixture corpus | Each of the 18 reasons in a version permitting it; all accompanying enums and Seatbelt provider | Typed members/constants match the parsed values; no string matching in caller examples |
| Strict contract rejection | Unknown version/field/value, missing required field, newer vocabulary under an older version, malformed JSON, trailing data, invalid numeric range | Malformed-input error and no partial result in all SDKs |
| Parser error safety through Rust, the C ABI helper, .NET, and Node | Unknown enum value containing JSON-escaped newline and terminal escape characters; unknown field name at least 1 MiB long, each in an otherwise valid artifact | Malformed-input error and no partial result; complete message is printable ASCII, at most 512 UTF-8 bytes including binding prefixes, and contains only an SDK-authored category/location, not input names or values; error details and nested errors do not expose original parser text |
| Exact-count transport | Counts and each summary counter at `2^53 + 1` and `u64::MAX` | Exact Rust `u64`, .NET `ulong`, and Node `bigint` values |
| Empty/optional/property cases | Empty valid document; omitted and null optional fields; repeated property names | Empty document succeeds; optional values normalize as today; property pairs are not collapsed into a dictionary |
| `learning_mode_public_api_compat` | Existing exhaustive legacy matches and legacy projection tests | Compile and pass unchanged |
| Native ownership/error cases | Null/invalid-UTF-8 inputs, null output storage, invalid input, repeated parse/free | Existing status conventions, initialized outputs, no leaked result/error allocation |
| Binding boundary cases | Literal NUL, unpaired surrogate, escaped `\u0000`, absent native helper | No prefix parsing or replacement; escaped data follows native contract; actionable setup error |
| Constant-only consumer | Import/reference reason values without a usable native library | Constants work without native loading |
| .NET AOT smoke program | Every new transport DTO, enum, and collection shape with reflection disabled | Serialize/deserialize via source-generated resolver; publish and run on both target frameworks |
| ProcessContainer capture integration | Public SDK deny-and-record capture of a known file read, then parse verbose sibling | Workload read is denied; typed actionable/file/read signature appears with nonzero count and original summary; caller artifacts cleaned up |

Host-independent fixtures and public native binding tests run on supported
Windows, Linux, and macOS SDK CI hosts. Rust tests join the existing native build
test jobs. Node tests join
`SDK.Unit.Test.Job.yml` / `SDK.Integration.Test.Job.yml`; add new unit files to
the explicit `sdk/node/package.json` runner list. .NET tests and reflection-free
AOT coverage join `SDK.Dotnet.Test.Job.yml` for `net8.0` and `net10.0`.
Verify generated bindings with `scripts/check-dotnet-bindings-codegen.js`.

Extend `streaming_processcontainer.rs`, `MxcProcessTests.cs`, and
`windows-process-container.test.ts` for the public capture scenario. Windows
x64/ARM64 scheduled ProcessContainer hosts must advertise the native PSEC and
denial-capture capability required by the scenario; do not infer support from an
OS build number. Existing capability checks determine support. Unsupported hosts
exercise existing rejection and cannot satisfy the functional capture gate.

Wire scenario discovery and required pass results into the Windows SDK bundle
and the `process` lane of
`scripts/ci/run_backend_validation_tests.ps1`, reached through
`Validation.Tests.Scheduled.yml` and `Validation.Tests.Matrix.Job.yml`.
Missing discovery, empty selections, or a skipped required capture case must
not pass that gate. Capturing a real event does not need to generate every
decoder failure or enormous counter; shared fixtures cover those cases.

No new execution-mode, lifecycle, policy-interaction, or cleanup-failure
behavior is claimed. Preserve their existing suites. The parser needs no
backend host to validate a saved Seatbelt artifact; that coverage does not claim
new V1 Seatbelt capture configuration or exercise macOS capture services.
Follow the [validation runbook](../../../build-and-test/ci-validation-infrastructure.md)
and record exact executed commands and results in implementation PRs.

## Delivery and documentation

1. Submit this feature design with [api.md](api.md) as a documentation-only PR
   for accepted issue [#1874](https://github.com/microsoft/mxc/issues/1874).
   Resolve the review decisions below and merge the approved specs before
   opening an implementation PR.
2. Add the Rust V1 model/reader and shared fixture tests while preserving the
   legacy API.
3. Add the C ABI helper, owned normalized transport, and generated binding tests.
4. Add equivalent .NET and Node public APIs, including AOT and exact-count
   coverage. These adapters can be developed independently once the helper exists.
5. Add required scheduled capture validation and complete the
   [SDK documentation updates](api.md#validation-and-documentation).

No request-schema/backend-enforcement PR, contract publication change, or
experimental authorization change is needed. Update
[Learning Mode](../../../../learning-mode.md#verbose-logging-event-signatures)
with links to the SDK reader and update the validation runbook for the new
required functional case. Keep exact declaration details in the versioned
references, not duplicated in the guide.

## Open questions

- Review decisions: confirm the additive V1 surface, synchronous native-backed
  reader, and lossless Node `bigint` result representation. Maintainers resolve
  these during design/API review before the specs are accepted and merged.

## Review checklist

- [x] The issue has maintainer-applied `feature-accepted`; scope and contributor are agreed.
- [ ] One or two meaningful usage examples, non-goals, defaults, and failure behavior are clear.
- [ ] Every backend is considered, with explicit capability checks and probe/availability behavior.
- [ ] Execution modes and container lifecycle support are explicit; exclusions are explained.
- [ ] Resource ownership, partial failures, failed cleanup, and subsequent container creation are addressed.
- [ ] Security, contract/API compatibility, and any breaking changes are addressed.
- [ ] A separate API proposal is linked when public APIs change.
- [ ] Acceptance criteria and the CI plan cover observable behavior.
- [ ] Delivery and documentation changes are scoped; material questions are resolved.
- [ ] Answers are concise; diagrams explain the design without repeating the text.
- [ ] Maintainers have approved the spec and its status is Accepted before merge.
