# Feature design: Drive mapping query policy

> **Audience:** MXC developers

- **Status:** Proposed
- **Issue:** [#1464](https://github.com/microsoft/mxc/issues/1464). Maintainer scope acceptance is pending.
- **Contributor:** @almedina_microsoft
- **Implementation PRs:** [#1974](https://github.com/microsoft/mxc/pull/1974). Implementation must not merge before maintainer design approval.

## Problem and scope

Windows ProcessContainer workloads may need to resolve an existing drive letter
to its target through `QueryDosDeviceW`. Windows access checks can deny the
query independently of access to files on that drive.

Add `processContainer.driveMappings.allowQuery` as an explicit opt-in request
for the `driveMappingsQuery` Windows capability. Windows owns the corresponding
access grants; MXC assigns the capability through the existing PSEC mechanism.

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
| `allowQuery: true` | Add `driveMappingsQuery` to the PSEC capability list |
| Null, non-object settings, non-boolean value, or unknown member | Reject during contract parsing |

Defaults belong in the ProcessContainer backend, not shared parsing. Reuse
case-insensitive capability de-duplication. False is not an explicit denial:
it does not revoke a capability supplied through `processContainer.capabilities`
or access granted independently by Windows.

The permission is assigned when creating the process security environment.
It does not guarantee that every query succeeds: Windows still checks the
queried object and its current ACL. A query denied by Windows is returned to
the workload normally; MXC does not retry outside containment.

If policy preparation removes this capability, remove any explicit capability
entry and set an enabled `allowQuery` to false in the returned candidate.
Otherwise normal creation would silently add it back. Preparation does not
grant access, modify host state, or launch a workload.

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
| Native Windows ProcessContainer | Yes | Existing native PSEC availability and capability assignment; no current signal establishes the separate query ACL grants |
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

The proposed implementation uses the existing PSEC capability-name list,
not a new PSEC field or an invented version-support bit. A backend probe can
report ProcessContainer availability but cannot establish drive-query access.
Request-aware probing must not claim that Windows has installed these grants.
Native unavailability, invalid requests, and PSEC creation refusal remain errors.

A host may accept capability assignment while still denying the query. This
proposal defines the policy as a capability request, consistent with explicit
named capabilities. Whether MXC should instead require a new Windows support
signal and reject such hosts before creation is an approval question below.
No query-success guarantee should be published without that decision.

## Contracts, APIs, and compatibility

- Add the closed `driveMappings` object and optional boolean `allowQuery` only
  to the development contract, `1.1.0-alpha`.
- Preserve absent object, empty object, false, and true through the development
  adapter and shared normalization into the backend.
- Published `0.9.0-alpha` and `1.0.0` contracts remain unchanged and reject
  the new property. Published request behavior gets no implicit capability.
- Existing development JSON entry points can carry the field; retain their
  normal experimental authorization requirements.
- No public Rust, .NET, or Node signatures or typed SDK request inputs change.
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
        MXC->>MXC: Add driveMappingsQuery capability
    end
    MXC->>Windows: Create environment with PSEC capability list
    Windows-->>MXC: Environment created with sandbox token
    MXC->>Workload: Start with sandbox token
    Workload->>Windows: QueryDosDeviceW(drive)
    Windows->>Windows: Check token and drive mapping ACL
    Windows-->>Workload: Mapping target or access denied
```

The contract owns shape validation, the adapter preserves presence, and the
backend adds the capability only for true. Existing PSEC serialization and
creation remain the single handoff. No new crate or execution path is needed.

Windows owns access checks on the per-logon DOS device directory and drive
symbolic links. MXC must not broaden their ACLs or grant drive contents as a
workaround. Mapping targets can reveal server, share, and local-device names;
callers should opt in only when that information is needed.

The alternative is requiring callers to know the capability string and place
it in `processContainer.capabilities`. A named policy describes intent and
allows MXC to evolve the Windows handoff without changing caller requests.
A dedicated PSEC field is another option if Windows requires versioned feature
detection; that would need a separate OS contract agreement.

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
| Explicit capability plus true | No case-insensitive duplicate in serialized PSEC capabilities |
| Invalid shapes and published contracts | Reject before creating a sandbox |
| Other backends and lifecycle requests | Valid control succeeds; adding the incompatible section fails |
| PSEC creation refusal | Exact capability reaches the native boundary; no workload sentinel is produced |
| Preparation removes capability | Both sources are removed; accepted candidate reaches PSEC without the capability |
| Fixed-drive query on supported Windows | Host control succeeds; sandbox returns matching target with true |
| Private `subst` and mapped-network-drive fixtures | Resolve fixture targets with true; restore caller-owned fixtures in finally blocks |
| Least-privilege interaction | Ungranted file access stays denied; observed host ACLs remain unchanged |
| Network isolation | With network policy set to deny, enabling drive-mapping queries does not enable network connections or access to share contents |
| Buffered, streaming, executor-backed PTY | Same capability and refusal behavior; output/cancellation semantics unchanged |
| Refusal followed by fresh creation | No leaked feature state; a subsequent valid request succeeds |
| Host without capability query grants | Token assignment is distinct from query success; query remains denied, not brokered |

Add contract fixtures and parser tests, PSEC-boundary tests, and preparation
regressions. Regenerate schema and TypeScript artifacts using registered
codegen; do not hand-edit them. No existing CI check is removed.
Positive query scenarios require successful unrestricted controls and must not
count skips on unconfigured hosts as successful enforcement coverage.
Network fixtures must not depend on production shares or credentials.

## Delivery and documentation

1. Coordinate scope in [#1464](https://github.com/microsoft/mxc/issues/1464),
   obtain `feature-accepted`, and resolve the
   host-support decision in this documentation-only PR.
2. Obtain maintainer design approval before merging implementation.
3. Deliver the development contract, adapter, backend capability handoff,
   preparation handling, generated artifacts, and functional tests separately.
4. Update the development policy reference, schema examples, ProcessContainer
   filesystem guide, and validation runbook with the approved support contract.

No contract publication, SDK API promotion, or experimental authorization
change is included.

## Open questions

- Maintainers: accept the capability-request semantics, or require query-support
  detection and rejection before creation? The current PSEC API does not
  advertise the separate Windows ACL grants.
- Windows owners: confirm the capability name, supported images/builds, grant
  lifecycle for existing and new mappings, and a supported negative-test image.
- Maintainers and Windows owners: confirm named capabilities versus a dedicated
  versioned PSEC field, and the CI image/fixtures for real query-success coverage.

## Review checklist

- [ ] Tracking issue has maintainer-applied `feature-accepted`.
- [x] Usage, non-goals, defaults, and failure behavior are described.
- [x] Backend and execution/lifecycle scope are explicit.
- [x] Ownership, recovery, security, and compatibility are addressed.
- [x] No public SDK API change is proposed.
- [x] Acceptance criteria and scheduled validation plan are specified.
- [ ] Windows support contract and CI prerequisites are confirmed.
- [x] Design folder uses tracking issue number 1464.
- [ ] Material open questions are resolved.
- [ ] Maintainers approve the design and change its status to Accepted.
