# Feature design: Drive mapping query policy

> **Audience:** MXC developers

- **Status:** Proposed
- **Issue:** [#2025](https://github.com/microsoft/mxc/issues/2025). Maintainer scope acceptance is pending.
- **Contributor:** @almedina_microsoft
- **Implementation PRs:** [#1974](https://github.com/microsoft/mxc/pull/1974). Implementation must not merge before maintainer design approval.

## Problem and scope

Windows ProcessContainer workloads may need to resolve an existing drive letter
to its target through `QueryDosDeviceW`. Windows access checks can deny the
query independently of access to files on that drive.

Add `processContainer.driveMappings.allowQuery` as an explicit opt-in request
for drive-mapping queries through the dedicated PSEC `drive_mappings_query`
field. Windows owns the corresponding capability assignment and access grants.

This permission is limited to querying local drive-mapping metadata. It grants
neither access to files on local drives nor network access. A local mapping may
point to a network share; reading that mapping's target does not authorize
connecting to the share or accessing its contents. Filesystem and network
policies remain unchanged.

Two usage scenarios:

1. A developer tool resolves a fixed or `subst` drive before interpreting a
   path. With `allowQuery: true` and Windows capability grants installed, a
   query for that drive returns the same target as the host control. Reading
   an ungranted file remains denied.
2. A tool inspects a local drive-letter mapping that points to a network share.
   With the same opt-in and Windows prerequisites, it can read the locally
   recorded target without gaining permission to connect to the share.

Non-goals: creating, changing, or deleting mappings; enumerating all DOS device
names; granting `WNetGetConnectionW` access; filesystem or network access;
query brokering; host ACL edits; or publishing new typed SDK inputs.

## Proposed behavior

```json
{
  "version": "1.1.0-alpha",
  "processContainer": {
    "driveMappings": {
      "allowQuery": true
    }
  }
}
```

| Input | Effect |
| --- | --- |
| `driveMappings` omitted | Add no capability; preserve omission |
| `driveMappings: {}` | Add no capability; preserve object presence |
| `allowQuery: false` | Add no capability |
| `allowQuery: true` | Require Windows drive-query support, then set PSEC `drive_mappings_query` to true |
| `driveMappingsQuery` in `processContainer.capabilities` | Reject before creation, regardless of `allowQuery` or host support |
| Null, non-object settings, non-boolean value, or unknown member | Reject during contract parsing |

Defaults belong in the ProcessContainer backend, not shared parsing. For
otherwise valid requests, omitted, empty, and false settings do not require
drive-query support or change existing creation behavior. False is not an
explicit denial of access granted independently by Windows.

Reserve `driveMappingsQuery` in the caller-supplied capability list, comparing
case-insensitively after trimming surrounding whitespace. Reuse the reserved-name
validation pattern used for learning-mode capabilities. Reject the entry even
when `allowQuery` is true or the Windows feature is disabled, with an actionable
message directing callers to `processContainer.driveMappings.allowQuery` in the
development contract. Do not ignore the entry or translate it into an opt-in.
Other capability names retain their existing validation and behavior.

The permission is assigned when creating the process security environment.
It does not guarantee that every query succeeds: Windows still checks the
queried object and its current ACL. A query denied by Windows is returned to
the workload normally; MXC does not retry outside containment.

If policy preparation removes query permission from a valid request, set an
enabled `allowQuery` to false in the returned candidate. Otherwise normal
creation would silently enable it again. A request containing the reserved
capability-list entry is invalid and must also be rejected by preparation,
not repaired into an accepted request. Preparation does not grant access,
modify host state, or launch a workload.

## Execution and container lifecycle support

| Operation or mode | Support |
| --- | --- |
| Create-and-run with buffered output | Yes; capability is assigned before workload creation |
| Live stdio streaming | Yes; the same sandbox creation path applies |
| Node V1.Dev executor-backed ConPTY | Same policy through the executor; no new PTY API |
| Direct native in-process PTY | Remains unsupported by ProcessContainer |
| Execute in an existing container | Not applicable; ProcessContainer has no persistent container |
| Provision, start, stop, deprovision | Unchanged; this proposal adds no lifecycle operations |

Existing execution, cancellation, exit-status, and output contracts remain
unchanged. Executor startup is not proof of sandbox creation or query access;
executor-backed PTY reports later policy refusal through its existing output
and exit-status behavior.

## Backend applicability and availability

| Backend | Planned support | Host checks and availability |
| --- | --- | --- |
| Native Windows ProcessContainer | Yes | Native PSEC availability; true additionally requires PSEC 1.4 and advertised drive-query support |
| Bubblewrap | No | Reject the ProcessContainer section |
| LXC | No | Reject the ProcessContainer section |
| Seatbelt | No | Reject the ProcessContainer section |
| WSLC | No | Reject the ProcessContainer section |
| IsolationSession | No | Reject the ProcessContainer section |
| Windows Sandbox | No | Reject the ProcessContainer section |
| Hyperlight | No | Reject the ProcessContainer section |
| Nanvix MicroVM | No | Reject the ProcessContainer section |
| Windows 365 for Agents | No | Reject the ProcessContainer section |

No backend or experimental backend status changes.

For `allowQuery: true`, use the existing Windows support-query path to require
both PSEC schema 1.4 support and
`QueryProcessSecurityEnvironmentSupport` advertising
`PSE_SUPPORT_DRIVE_MAPPINGS_QUERY` (`0x40`). Synchronize MXC's schema copy,
generated bindings, and support enum with this OS contract; do not infer support
from the Windows build number, MXC JSON version, or successful capability
assignment.

Host support does not select the request's serialized version.
`choose_min_required_psec_version_for_request()` must raise the minimum to
PSEC 1.4 when `allowQuery` is true, retaining any higher version required by
other policy fields. Serialize that selected version with
`drive_mappings_query: true`; never send an enabled field in PSEC 1.0 through
1.3. Omitted, empty, and false settings do not raise the minimum by themselves.
If the host cannot support the selected version, reject rather than retrying
with an older version or dropping the field.

Use the same decision in `BaseContainerRunner::can_backend_service_request()`
and request-aware probing. Missing support, a missing API, or a failed support
query rejects the request before environment or workload creation. Follow the
existing unsupported-feature pattern: an internal drive-query-specific decision
maps to public `backend_unavailable`, with a message naming
`processContainer.driveMappings.allowQuery` and the missing requirement. A failed
support query must be identified as a query failure, not reported as confirmed
lack of support. The probe must report the same rejection reason.

Do not silently remove the opt-in, retry through the capability-name list,
broaden ACLs, or launch outside containment. This pre-creation failure is not a
Learning Mode access-denial event and does not automatically produce a prepared
policy candidate.

Feature support is distinct from authorization to a particular mapping. On a
supported host, the query can still be denied by that object's ACL; return that
denial to the workload normally. A generic backend-availability probe does not
guarantee that a request or an individual mapping is supported.

## Contracts, APIs, and compatibility

- Add the closed `driveMappings` object and optional boolean `allowQuery` only
  to the development contract, `1.1.0-alpha`.
- Preserve absent object, empty object, false, and true through the development
  adapter and shared normalization into the backend.
- Published `0.9.0-alpha` and `1.0.0` field sets and released schema artifacts
  remain unchanged and reject the new property.
- The reserved-name rejection applies to all supported JSON contracts and typed
  V1 SDK requests that supply `driveMappingsQuery` in the capability list,
  including case and surrounding-whitespace variants. This intentionally
  tightens runtime validation of previously accepted inputs; it is not a
  backwards-compatible pass-through. Maintainer approval must explicitly cover
  this compatibility change before implementation is merged. Existing requests
  without the reserved entry retain their behavior.
- Existing development JSON entry points can carry the field; retain their
  normal experimental authorization requirements.
- No public Rust, .NET, or Node signatures or typed SDK request shapes change.
  A separate API proposal is therefore not included. Promotion to a published
  contract and typed SDK support require separate review.

## Design and security

```mermaid
sequenceDiagram
    participant Caller as Application / CLI
    participant MXC
    participant Windows as Windows / PSEC
    participant Workload as Sandboxed workload

    Caller->>MXC: Submit development request
    MXC->>MXC: Validate request and preserve optional settings
    opt allowQuery is true
        MXC->>Windows: Query PSEC version and drive-query support
        alt Support absent or cannot be established
            MXC-->>Caller: backend_unavailable with specific reason
            Note over MXC,Workload: No environment or workload is created
        else Support established
            MXC->>MXC: Select PSEC 1.4 or later and set drive_mappings_query to true
        end
    end
    opt Request passes all support and policy checks
        MXC->>Windows: Create environment with PSEC specification
        Windows-->>MXC: Environment created with sandbox token
        MXC->>Workload: Start with sandbox token
        Workload->>Windows: QueryDosDeviceW(drive)
        Windows->>Windows: Check token and drive mapping ACL
        Windows-->>Workload: Mapping target or access denied
    end
```

The contract owns shape validation, the adapter preserves presence, and the
backend checks support and encodes the opt-in only for true. Windows adds
`driveMappingsQuery` alongside the existing `AgenticAppContainer` marker.
Existing PSEC serialization and creation remain the single handoff. No new
crate or execution path is needed.

Windows owns access checks on the per-logon DOS device directory and drive
symbolic links. MXC must not broaden their ACLs or grant drive contents as a
workaround. Mapping targets can reveal server, share, and local-device names;
callers should opt in only when that information is needed.

A named policy describes intent without requiring callers to know a Windows
capability string. The dedicated, versioned PSEC field and OS-advertised support
flag let MXC reject unsupported hosts instead of relying on capability
assignment alone.

## Resource ownership and failure recovery

No mappings, mounts, files, network connections, services, or persistent host
ACLs are created by this feature. The capability belongs to the existing
process security environment and child token. MXC retains its existing handle
and workload cleanup; Windows retains token and object lifetime ownership.

Parsing failure creates no sandbox. PSEC refusal must launch no workload and
must preserve the existing actionable error. A failed query creates no
feature-owned resource and must not trigger broader privileges or a retry.
Timeout, cancellation, caller exit, and failed sandbox cleanup retain their
existing behavior and error reporting; no feature-specific cleanup is added.
A later creation uses a fresh environment and does not inherit policy state
from an earlier request. There is no existing container to leave partially
modified and no feature-specific manual recovery.

## Acceptance criteria and validation plan

Extend `tests/scripts/run_processcontainer_policy_tests.ps1` and its existing
probe. It runs in the scheduled ProcessContainer validation family through
`Validation.Tests.Scheduled.yml` and `Validation.Tests.Matrix.Job.yml`.
Use Windows x64/ARM64 hosts with native PSEC, and a Windows image with the
agreed capability grants for positive query coverage. The exact supported
builds and feature configuration must be supplied before claiming OS coverage.

| Scenario | Required assertion |
| --- | --- |
| Omitted, empty, false, and true settings | Preserve presence in parsing; only true derives the capability; inspect real child token |
| Reserved capability-list entry, including case and whitespace variants | Reject with omitted/false/true opt-in on supported and unsupported hosts; no environment or workload is created |
| Reserved entry in published contracts and typed V1 SDK requests | Same rejection; ordinary capability-list requests without the reserved name retain their behavior |
| Invalid shapes and published contracts | Reject before creating a sandbox |
| Other backends and lifecycle requests | Valid control succeeds; adding the incompatible section fails |
| PSEC version selection | True selects the maximum of PSEC 1.4 and the minimum required by other fields; omitted/empty/false alone preserve existing selection |
| Serialized PSEC specification | Decode the buffer passed to native creation; true carries the selected version of at least 1.4 and the enabled field, never a 1.0-1.3 version |
| PSEC creation refusal | Dedicated opt-in reaches the native boundary; no workload sentinel is produced |
| Preparation removes query permission | Candidate sets the opt-in to false and reaches PSEC without the capability; an invalid reserved-name entry is rejected, not repaired |
| Fixed-drive query on supported Windows | Paired queries on the same mapping deny omitted/empty/false settings and return the host control's target with true; see regression coverage below |
| Private `subst` and mapped-network-drive fixtures | Resolve fixture targets with true; restore caller-owned fixtures in finally blocks |
| Least-privilege interaction | Ungranted file access stays denied; observed host ACLs remain unchanged |
| Network isolation | With network policy set to deny, enabling drive-mapping queries does not enable network connections or access to share contents |
| Buffered, streaming, executor-backed PTY | Same capability and refusal behavior; output/cancellation semantics unchanged |
| Refusal followed by fresh creation | No leaked feature state; a subsequent valid request succeeds |
| Supported host | PSEC 1.4 and drive-query support are confirmed; true reaches creation through the dedicated field |
| Missing schema support, API, or drive-query support bit | True returns `backend_unavailable` with the specific requirement; no environment or workload sentinel is produced |
| Support-query failure | True returns `backend_unavailable` identifying the failed query; probe agrees and no environment or workload is created |
| Omitted, empty, or false on a host without drive-query support | No drive-query-specific rejection; existing policy validation still applies |
| Supported host denies a particular mapping | Workload receives the normal query error; no brokering or privilege retry |

Add contract fixtures and parser tests, PSEC-boundary tests, and preparation
regressions. Version assertions must inspect the actual buffer passed to
`CreateProcessSecurityEnvironment`, not just the host-support probe or the
version-selection helper. Regenerate schema and TypeScript artifacts using registered
codegen; do not hand-edit them. No existing CI check is removed.
Positive query scenarios require successful unrestricted controls and must not
count skips on unconfigured hosts as successful enforcement coverage.
Network fixtures must not depend on production shares or credentials.

### Regression coverage: QueryDosDeviceW opt-in

Turn the failure tracked by [#2025](https://github.com/microsoft/mxc/issues/2025)
into a regression scenario in the existing ProcessContainer policy suite and
probe. On the same patched Windows host, with drive-query support enabled,
query the same eligible local drive mapping using fresh sandboxes. Keep the
caller, mapping, and remaining policy unchanged, with normal sandbox enforcement,
no explicit `driveMappingsQuery` capability entry, and no host ACL changes.

| Configuration | Required query result |
| --- | --- |
| Unrestricted control | Succeeds and establishes the expected target |
| `driveMappings` omitted | Denied |
| `driveMappings: {}` | Denied |
| `allowQuery: false` | Denied |
| `allowQuery: true` | Succeeds and returns the control's expected target |

A fixture that already allows the omitted, empty, or false case cannot count
as evidence that the opt-in grants access. Denial on an older or different host
does not replace this same-host comparison. Missing support, unsuitable fixtures,
or skipped queries must not count as a passing regression.

Retain child-token checks, but do not use them in place of the actual queries.
With the opt-in enabled, also verify that ungranted file access remains denied
and a deny-network policy still blocks connections and access to share contents.

### SDK regression coverage and scheduled execution

The executor suite does not establish SDK coverage. Extend the existing
development-JSON scenarios below, reusing the query probe and capability-dependent
fixture from the regression scenario rather than adding a separate test framework.
Run the omitted/empty/false/true comparison through each claimed execution mode.
Use `1.1.0-alpha` for the new field; preserve published-contract rejection.

| SDK path | Cases to extend and required assertions |
| --- | --- |
| Rust capture and streaming | Extend `dev_json_processcontainer_capture_and_pipes`; verify the setting reaches Windows and the query returns the expected denial or target. |
| .NET capture and streaming | Extend `MxcProcessTests.DevJson_CapturesOutputAndStreamsInput`, including its prepared-request variant; verify the same query results through run and streaming entry points. |
| Node capture and streaming | Extend `V1.Dev runJson captures output and exit status` and `V1.Dev spawnJson supports bidirectional pipes` in `sdk/node/tests/integration/dev.test.ts`; verify policy and query results through both paths. |
| Node executor-backed PTY | Extend `V1.Dev spawnWithPtyJson supports an interactive terminal` in the same suite; verify the query result, and preserve terminal input, output, and exit-status behavior. |

For policy preparation, extend Rust
`dev_json_processcontainer_policy_feedback_restricts_current_request` and add
drive-query removal scenarios alongside the existing .NET `DevEntryPointTests`
and Node development-JSON preparation tests. Verify preparation launches no
workload, sets an enabled opt-in to false when query permission must be removed,
and returns a candidate that the caller can explicitly accept. Inputs containing
the reserved capability name must fail validation rather than produce a candidate.
Execute that candidate through the SDK and verify query permission is not
silently re-enabled. Retain the file and network restriction checks.

Schedule these SDK cases through `Invoke-ProcessContainerStreamingTests` in
`scripts/ci/run_backend_validation_tests.ps1`, in addition to the executor suite:

- Register new or renamed Rust cases in the exact-name selection and
  `Get-LibtestFailure` required-test checks.
- Register .NET cases and development-contract theory variants in the applicable
  class selection and `Get-XunitSuiteFailure` required-result checks.
- Register Node cases in `$requiredNodeTests`, which controls both the execution
  name filter and `Get-NodeSuiteFailure` required-result checks.

Update the corresponding discovery requirements in
`scripts/ci/build-windows-sdk-test-bundle.ps1` and include the shared probe and
fixtures in the bundle. Require feature-scenario results, not just discovery of
an existing parent test. A missing, filtered, or skipped feature scenario on a
required validation host must not count as passing coverage.

## Delivery and documentation

1. Coordinate scope in [#2025](https://github.com/microsoft/mxc/issues/2025),
   obtain `feature-accepted`, and confirm the coordinated Windows support
   contract and its availability on test images.
2. Obtain maintainer design approval before merging implementation.
3. Land all MXC-side implementation together in
   [#1974](https://github.com/microsoft/mxc/pull/1974): the development contract
   and adapter, reserved capability-name validation, backend support checks,
   PSEC version selection and handoff, policy preparation, generated artifacts,
   functional tests, and scheduled validation wiring. No intermediate change
   may accept `allowQuery: true` without its support checks, enforcement, and
   functional coverage. The Windows OS changes remain a separate prerequisite.
4. Update the development policy reference, schema examples, ProcessContainer
   filesystem guide, and validation runbook with the approved support contract.

No contract publication, SDK API promotion, or experimental authorization
change is included.

## Open questions

- Windows owners: confirm availability of the PSEC 1.4 field and drive-query
  support flag on test images, the grant lifecycle for existing and new mappings,
  and a supported negative-test image.
- Maintainers and Windows owners: confirm the CI images and fixtures for real
  query-success coverage.

## Review checklist

- [ ] The issue has maintainer-applied `feature-accepted`; scope and contributor are agreed.
- [x] One or two meaningful usage examples, non-goals, defaults, and failure behavior are clear.
- [ ] Every backend is considered, with explicit capability checks and probe/availability behavior.
- [x] Execution modes and container lifecycle support are explicit; exclusions are explained.
- [x] Resource ownership, partial failures, failed cleanup, and subsequent container creation are addressed.
- [x] Security, contract/API compatibility, and any breaking changes are addressed.
- [x] A separate API proposal is linked when public APIs change. Not applicable: no public API change is proposed.
- [ ] Acceptance criteria and the CI plan cover observable behavior.
- [ ] Delivery and documentation changes are scoped; material questions are resolved.
- [ ] Answers are concise; diagrams explain the design without repeating the text.
- [ ] Maintainers have approved the spec and its status is Accepted before merge.
- [ ] Windows support contract and CI prerequisites are confirmed.
