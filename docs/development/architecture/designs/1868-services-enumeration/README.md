# Feature design: Windows services enumeration policy

> **Audience:** MXC developers

- **Status:** Proposed
- **Issue:** To be filed; this folder is named for implementation PR [#1868](https://github.com/microsoft/mxc/pull/1868) until an issue number exists. Rename the folder to the issue number.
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
gates that behind a service-enumeration capability. Granting it by name
through a general capability list would make the capability name a public
Windows contract that must be documented and approved, and would expose an OS
implementation detail in every request. A dedicated PSEC field keeps the
caller-facing request stable while the OS owns the capability mapping.

Two usage scenarios:

1. **Tooling that lists services.** A request runs `sc.exe query type= service
   state= all` with `processContainer.services.enumerateVisible: true`. The
   command lists the services visible to the sandbox and exits 0. It cannot
   create, reconfigure, start, or stop services.
2. **Opt out of the default.** A development-contract request that does not
   need service visibility sets `enumerateVisible: false` (or omits it where
   the default does not apply). The token carries no service-enumeration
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
  - `services` omitted: on a BaseContainer host that supports PSEC 1.3,
    `enumerateVisible` defaults to `true`; on older hosts nothing is sent and
    the OS default applies.
  - `services: {}` (empty object): treated as omitted, so the same default.
  - `enumerateVisible: true` / `false`: used as written.
- `false` and the empty object add no permission. They do not revoke a
  permission granted independently elsewhere in the request.
- **Unsupported requests are rejected, not ignored:**
  - Any explicit `services` on a host without PSEC 1.3.
  - Any `services` on a backend other than native Windows ProcessContainer
    (including AppContainer fallback tiers and non-Windows backends).
  - `null` or non-boolean values (schema validation).
- Published contracts (`0.9.0-alpha`, `1.0.0`) and V1 SDK callers cannot
  express `services`. They keep PSEC 1.1 and get no implicit grant.
- Deferred: functional Windows CI coverage (see validation plan).

## Execution and container lifecycle support

The policy is part of the PSEC passed when the process security environment is
created, so it applies uniformly:

| Mode | Support |
| --- | --- |
| Run-to-completion, buffered output | Yes |
| Live stdio streaming | Yes (policy is independent of stdio) |
| Interactive PTY | Yes (policy is independent of PTY) |
| Existing container execution | Not applicable: ProcessContainer has no persistent container; each run creates its own security environment |

ProcessContainer has no provision/start/stop/deprovision lifecycle state, so
there is no lifecycle persistence to describe. Create-and-run is the only path.

## Backend applicability and availability

| Backend | Planned support | Required host features and how they are checked | What the probe/availability API reports |
| --- | --- | --- | --- |
| Native Windows ProcessContainer (BaseContainer) | Yes | PSEC 1.3 support, checked through the same PSEC version-support query used for other PSEC fields | Existing availability result; a request carrying `services` on an older host fails with an actionable error naming `processContainer.services` and PSEC 1.3 |
| ProcessContainer AppContainer fallback tiers | No: cannot enforce the field | Fallback detector refuses to fall back when `services` is set | Request rejected rather than downgraded |
| Bubblewrap, LXC | No: Windows capability | Validator rejects any `services` | Request rejected |
| WSLC, Windows Sandbox | No: capability is for the native Windows token | Validator rejects any `services` | Request rejected |

- A host can run ProcessContainer but lack PSEC 1.3. That is detected by the
  PSEC version query; explicit `services` is then rejected and the implicit
  default is skipped.
- No experimental backend is added and no backend's experimental status changes.

## Contracts, APIs, and compatibility

- **Request fields change:** Yes. `processContainer.services` (object) with
  `enumerateVisible` (boolean, optional) in the development contract
  `1.1.0-alpha` only. Omitted: see Defaults. Published contracts are not
  edited.
- **Public APIs change:** No. The V1 Rust, .NET, and Node SDKs do not expose
  the field, so no `api.md` is needed. Exposing it publicly is a separate
  spec once the field is promoted to a published contract.
- **Compatibility:** No change for published contracts or V1 SDK callers.
  Development-contract callers see a new default grant on PSEC 1.3 hosts; this
  is why the default is scoped to the development contract.
- **Policy identity:** the implicit default is included in `mxc.PolicyHash`
  only when set, so existing hashes are unchanged.

## Design and security

- Components:
  - Contract types, adapter, and generated schema carry the field.
  - The request model holds an optional internal setting.
  - The validator and fallback detector reject unsupported backends and tiers.
  - The BaseContainer runner decides the default from the PSEC version query.
  - The PSEC serializer emits `services` and bumps the minor version to 1.3.
- Flow:

```mermaid
sequenceDiagram
    participant C as Caller (1.1.0-alpha request)
    participant M as MXC
    participant W as Windows (CreateProcessSecurityEnvironment)
    C->>M: processContainer.services?
    M->>M: validate backend; resolve default from PSEC 1.3 support
    M->>W: PSEC 1.3 with services.enumerateVisible
    W->>W: map to service-enumeration capability on token
    W-->>M: security environment
    M-->>C: process runs
```

- **Isolation and permissions change:** Yes. The sandbox may enumerate
  services visible to it. Enforcement is by Windows via the token capability.
  The default-on behavior widens what dev-contract sandboxes can see; it is
  limited to the development contract and opt-out is explicit. The OS feature
  that implements the capability can be disabled, and Windows then fails the
  request closed rather than ignoring it.
- No refactor or new crate.
- **Alternatives:**
  - Add a public named capability the user lists. Rejected: makes a Windows
    capability a documented public contract and requires separate OS approval.
  - Always grant it implicitly with no field. Rejected: cannot be opted out and
    would change published-contract and V1 SDK behavior.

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
  - Omitted `services` on a PSEC 1.3 host in the dev contract yields the
    capability; on an older host it yields none and succeeds.
  - Published-contract and V1 SDK requests are PSEC 1.1 with no grant.
  - Explicit `services` is rejected on an older host, on non-ProcessContainer
    backends, and in AppContainer fallback tiers.
- **Existing tests (Rust unit, run by `cargo test -p mxc-sdk --lib`):** schema
  and parser mapping, default scoping per contract version, host gating,
  validator rejection across backends, and policy hash.
- **Proposed functional tests (Windows CI, PSEC 1.3 host):** run a command with
  `enumerateVisible` true, false, and omitted, and assert service listing
  succeeds only for the first and third; assert service control (for example
  `sc.exe stop`) is denied in all cases; assert explicit `services` fails on a
  PSEC 1.1 host. These are to be added to the Windows ProcessContainer suite
  in the scheduled Windows pipeline; they are not yet implemented.
- **Cannot be tested today:** PSEC 1.3 behavior on hosts whose OS build lacks
  the field (needs a PSEC 1.2 host in CI).
- No CI checks are removed or replaced.

## Delivery and documentation

1. OS change (PSEC 1.3 `services` field, Windows OS PR 17662109), shipped in a
   Windows build.
2. Request contract and native ProcessContainer behavior (#1868). No separate
   backend PR is needed because the field is ProcessContainer-specific.
3. Functional Windows CI coverage (follow-up).
4. Public SDK exposure and contract publication: not planned; separate spec.

Docs: `docs/schema.md` documents the field, defaults, and limits (included in
#1868). No API reference or example changes.

## Open questions

- Should the dev-contract default stay on, or become opt-in before promotion
  to a published contract? (Owner: maintainers.)
- Which Windows build and CI host will provide PSEC 1.3 for functional tests?
  (Owner: @beervoley with the OS team.)
- Confirm the issue number for this folder name.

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
