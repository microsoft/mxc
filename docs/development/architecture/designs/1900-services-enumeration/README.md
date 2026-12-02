# Feature design: Windows services enumeration policy

> **Audience:** MXC developers

- **Status:** Proposed
- **Issue:** [#1900](https://github.com/microsoft/mxc/issues/1900). Maintainer scope acceptance is pending.
- **Contributor:** @beervoley
- **Implementation PRs:** [#1868](https://github.com/microsoft/mxc/pull/1868) (request contract and native ProcessContainer behavior). Related OS change: Windows OS PR 17662109 (adds the PSEC 1.3 `services` field).

Add `processContainer.services.enumerateVisible` to the development request
contract. MXC sends it to Windows as the PSEC 1.3 `services` field. Windows
turns that field into the service-enumeration capability on the sandbox token.
Callers state the intent; they do not name a Windows capability.
No public SDK API changes: the setting is reachable only through the
development contract (`1.1.0-alpha`).

## Problem and scope

Sandboxed workloads on native Windows ProcessContainer cannot list services
(`sc.exe query`, `Get-Service`, service-aware build and test tools). Windows
gates that behind a service-enumeration capability. A dedicated PSEC field
keeps the caller-facing request stable and avoids exposing an OS implementation
detail in every request, while the OS owns the capability mapping.

Two usage scenarios:

1. **Tooling that lists services.** A request runs `sc.exe query type= service
   state= all` with `processContainer.services.enumerateVisible: true`. The
   command lists the services visible to the sandbox and exits 0. It cannot
   create, reconfigure, start, or stop services.
2. **Keep service enumeration disabled.** A development-contract request that
   does not need service visibility omits `services`, supplies `services: {}`,
   or sets `enumerateVisible: false`. The token carries no service-enumeration
   capability, and service queries are denied as before.

Non-goals: service creation, configuration, or control; per-service filtering;
exposing the setting through published contracts or the high-level V1 SDKs;
non-Windows or non-ProcessContainer backends; revoking a capability granted
by another request field.

## Proposed behavior

- **Caller provides:** `processContainer.services.enumerateVisible`, a boolean,
  in a `1.1.0-alpha` request. **Result:** the sandbox token does or does not
  carry service enumeration.
- **Changed operations:** ProcessContainer sandbox creation (PSEC
  serialization) and request validation. Execution, stdio, PTY, probe, and
  lifecycle operations are otherwise unchanged.
- **Defaults:**
  - `services` omitted: nothing is sent; no service-enumeration permission
    is added, regardless of host version.
  - `services: {}` (empty object): no permission is added, but section
    presence is preserved and requires PSEC 1.3.
  - `enumerateVisible: true` / `false`: used as written.
- `false` and the empty object add no permission. They do not revoke a
  permission granted independently elsewhere in the request.
- **Unsupported requests are rejected, not ignored:**
  - Any explicit `services` on a host without PSEC 1.3.
  - Any `services` on a backend other than native Windows ProcessContainer
    (including non-Windows backends).
  - Any ProcessContainer request when native PSEC is unavailable;
    ProcessContainer is native-only.
  - `null` or non-boolean `enumerateVisible` values (schema validation).
- Published contracts (`0.9.0-alpha`, `1.0.0`) and V1 SDK callers cannot
  express `services`. They preserve existing PSEC version-selection rules
  (starting at 1.0 and increasing for requested features) and get no grant
  from this setting.
- Backend delivery requires the functional Windows CI coverage below.

## Execution and container lifecycle support

The policy is part of the PSEC passed when the process security environment is
created, so it applies uniformly:

| Mode | Support |
| --- | --- |
| Run-to-completion, buffered output | Yes |
| Live stdio streaming | Yes (policy is independent of stdio) |
| Interactive PTY | Unsupported by ProcessContainer; unchanged by this feature |
| Existing container execution | Not applicable: ProcessContainer has no persistent container; each run creates its own security environment |

ProcessContainer has no provision/start/stop/deprovision lifecycle state, so
there is no lifecycle persistence to describe. Create-and-run is the only path.

## Backend applicability and availability

| Backend | Planned support | Required host features and how they are checked | What the probe/availability API reports |
| --- | --- | --- | --- |
| Native Windows ProcessContainer (BaseContainer) | Yes | Native PSEC availability; any present `services` section also requires PSEC 1.3, checked through the existing version-support query | Native PSEC unavailability rejects the request before creation; an unsupported `services` section fails with an actionable error naming `processContainer.services` and PSEC 1.3 |
| AppContainer fallback tiers | Not applicable: ProcessContainer is native-only | Not applicable | Not applicable |
| Bubblewrap, LXC | No: Windows capability | Validator rejects any `services` | Request rejected |
| WSLC, Windows Sandbox | No: capability is for the native Windows token | Validator rejects any `services` | Request rejected |

- A host can run ProcessContainer but lack PSEC 1.3. That is detected by the
  PSEC version query; explicit `services`, including an empty object, is then
  rejected. Omission does not require PSEC 1.3.
- No experimental backend is added and no backend's experimental status changes.

## Contracts, APIs, and compatibility

- **Request fields change:** Yes. `processContainer.services` (object) with
  `enumerateVisible` (boolean, optional) in the development contract
  `1.1.0-alpha` only. Omitted: see Defaults. Published contracts are not
  edited.
- **Public APIs change:** No. The V1 Rust, .NET, and Node SDKs do not expose
  the field, so no `api.md` is needed. Exposing it publicly is a separate
  spec once the field is promoted to a published contract.
- **Compatibility:** No change for published contracts, V1 SDK callers, or
  development-contract requests that omit `services`. Host upgrades do not
  implicitly grant enumeration.
- **Policy identity:** hash the caller's optional services policy before
  backend construction in both create-and-run execution paths (`run.rs` and
  `dispatch.rs`). There is no host-resolved default to hash. Explicit `true`
  must differ from omitted, empty, and false policies; requests that omit
  `services` retain their existing hashes on older and PSEC 1.3 hosts.

## Design and security

- Components:
  - Contract types, adapter, and generated schema carry the field.
  - The request model holds an optional internal setting.
  - The validator rejects services policy on unsupported backends.
  - The BaseContainer runner rejects unavailable native PSEC and requires
    PSEC 1.3 for a present services section.
  - The PSEC serializer emits `services` and bumps the minor version to 1.3.
- Flow:

```mermaid
sequenceDiagram
    participant C as Caller (1.1.0-alpha request)
    participant M as MXC
    participant W as Windows (CreateProcessSecurityEnvironment)
    C->>M: processContainer services (optional)
    M->>M: validate backend and PSEC support for explicit services
    M->>W: PSEC request with optional services policy
    W->>W: map to service-enumeration capability on token
    W-->>M: security environment
    M-->>C: process runs
```

- **Isolation and permissions change:** Yes. The sandbox may enumerate
  services visible to it. Enforcement is by Windows via the token capability.
  Only explicit `enumerateVisible: true` adds this permission, and the setting
  is limited to the development contract. The OS feature
  that implements the capability can be disabled, and Windows then fails the
  request closed rather than ignoring it.
- No refactor or new crate.

## Resource ownership and failure recovery

The policy is a token attribute created and owned by the Windows security
environment, which MXC creates per run and releases with the process through
the existing ProcessContainer cleanup. It introduces no new processes,
storage, mounts, network configuration, or temporary files. Validation
failures occur before any security environment is created, so nothing is
left behind. If Windows rejects PSEC 1.3, creation fails with the existing
error path and cleanup behavior; a later creation is independent of the failed
one.

## Acceptance criteria and validation plan

- **Observable results:**
  - `enumerateVisible: true` yields a token with the service-enumeration
    capability and a working `sc.exe query`.
  - `false` and the empty object add no capability.
  - Omitted `services` adds no capability on any host and preserves existing
    version selection.
  - Published-contract and V1 SDK requests preserve existing PSEC version
    selection and receive no grant from this setting.
  - Explicit `services` is rejected on an older host or on non-ProcessContainer
    backends. If native PSEC is unavailable, ProcessContainer rejects the
    request before creation, whether or not `services` is present.
- **Existing tests (Rust unit, run by `cargo test -p mxc-sdk --lib`):** schema
  and parser mapping, section presence, host gating through an injected
  version query, rejection when native PSEC is unavailable, validator rejection
  across backends, and policy hash.
- **Proposed functional tests (Windows CI, PSEC 1.3 host):** run a command with
  `enumerateVisible` true, false, omitted, and an empty services object, and
  assert service listing succeeds only for explicit true. Check published
  requests remain non-granting and service-management access is denied even
  with enumeration enabled. On older hosts, every present services section
  must fail before the workload executes. Add these scenarios to
  `run_processcontainer_policy_tests.ps1`, reached through
  `Invoke-ProcessContainerTests` in scheduled Windows backend validation, in
  the same PR that delivers backend behavior.
- **Required host matrix:** a PSEC 1.3-enabled Windows host for positive and
  negative enforcement; an older host for explicit-policy rejection; and a
  host with the OS enumeration feature disabled for creation-failure coverage.
  A skipped or unavailable host scenario is not evidence that it passed.
- No CI checks are removed or replaced.

## Delivery and documentation

1. OS change (PSEC 1.3 `services` field, Windows OS PR 17662109), shipped in a
   Windows build.
2. Request contract and native ProcessContainer behavior (#1868), including
   scheduled functional Windows coverage as a delivery gate. No separate
   backend PR is needed because the field is ProcessContainer-specific.
3. Public SDK exposure and contract publication: not planned; separate spec.

Docs: `docs/schema.md` and `docs/containment-policy/dev/policy.md` document the
field, opt-in behavior, and limits (included in #1868). No API reference changes.

## Open questions

- Which Windows build and CI host will provide PSEC 1.3 for functional tests?
  (Owner: @beervoley with the OS team.)

## Review checklist

- [ ] The issue has maintainer-applied `feature-accepted`; scope and contributor are agreed.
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
