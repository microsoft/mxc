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
No SDK signatures change: the setting is reachable through the development
contract (`1.1.0-alpha`), including the existing V1.Dev JSON APIs.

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
exposing the setting through published contracts or typed V1 request inputs;
non-Windows or non-ProcessContainer backends; revoking a capability granted
by another request field.

## Proposed behavior

- **Caller provides:** `processContainer.services.enumerateVisible`, a boolean,
  in a `1.1.0-alpha` request. **Result:** the sandbox token does or does not
  carry service enumeration.
- **Changed operations:** ProcessContainer sandbox creation (PSEC
  serialization), request validation, and request-aware compatibility
  probing. Execution, stdio, PTY, host-only probing, and lifecycle operations
  are otherwise unchanged.
- **Defaults:**
  - `services` omitted: nothing is sent; no service-enumeration permission
    is added, regardless of host version.
  - `services: {}` (empty object): no permission is added, but section
    presence is preserved and requires PSEC 1.3.
  - `enumerateVisible: true` / `false`: used as written.
- `false` and the empty object add no permission. They do not revoke a
  permission granted independently elsewhere in the request.
- **Execution and request-aware probing reject unsupported requests, rather
  than ignoring policy** (empty-observation preparation is a no-op, as below):
  - Any explicit `services` on a host without PSEC 1.3.
  - Any `services` on a backend other than native Windows ProcessContainer
    (including non-Windows backends).
  - Any ProcessContainer request when native PSEC is unavailable;
    ProcessContainer is native-only.
  - `null` or non-boolean `enumerateVisible` values (schema validation).
- Published contracts (`0.9.0-alpha`, `1.0.0`) and typed V1 request inputs
  cannot express `services`. They preserve existing PSEC version-selection
  rules (starting at 1.0 and increasing for requested features) and get no
  grant from this setting. V1.Dev JSON callers can submit the development
  contract and receive the same services behavior as the CLI.
- Backend delivery requires the functional Windows CI coverage below.

## Execution and container lifecycle support

The policy is part of the PSEC passed when the process security environment is
created, so it applies uniformly:

| Mode | Support |
| --- | --- |
| Run-to-completion, buffered output | Yes |
| Live stdio streaming | Yes (policy is independent of stdio) |
| Direct native in-process PTY | Unsupported by ProcessContainer; unchanged by this feature |
| Node V1.Dev executor-backed PTY | Existing `spawnWithPtyJson` runs `wxc-exec` under ConPTY; the executor enforces the same services policy without a new API |
| Existing container execution | Not applicable: ProcessContainer has no persistent container; each run creates its own security environment |

ProcessContainer has no provision/start/stop/deprovision lifecycle state, so
there is no lifecycle persistence to describe. Create-and-run is the only path.

For Node's executor-backed PTY, the Promise resolves when the executor starts,
before policy validation or sandbox creation. Later services-policy refusal
appears in combined terminal output and a nonzero exit status, not as a rejected
startup Promise. Preserve the existing
[Node V1.Dev failure contract](../../../../api-reference/node/v1/dev.md);
this proposal does not add native in-process PTY support.

## Backend applicability and availability

| Backend | Planned support | Required host features and how they are checked | What the probe/availability API reports |
| --- | --- | --- | --- |
| Native Windows ProcessContainer (BaseContainer) | Yes | Native PSEC availability; any present `services` section also requires PSEC 1.3, checked through the existing version-support query in the shared request serviceability decision | A request-aware probe returns no tier and an actionable error naming `processContainer.services` and PSEC 1.3 when services are unsupported; host facts remain available. Native PSEC unavailability also rejects the request before creation |
| AppContainer fallback tiers | Not applicable: ProcessContainer is native-only | Not applicable | Not applicable |
| Bubblewrap, LXC | No: Windows capability | Validator rejects any `services` | Request rejected |
| WSLC, Windows Sandbox | No: capability is for the native Windows token | Validator rejects any `services` | Request rejected |

- A host can run ProcessContainer but lack PSEC 1.3. That is detected by the
  PSEC version query; explicit `services`, including an empty object, is then
  rejected by both request-aware probing and creation eligibility. Omission
  does not require PSEC 1.3.
- `wxc-exec --probe <config>` parses the supplied request and uses the same
  serviceability decision as launch. An unsupported services request returns
  an error and exits nonzero without creating a security environment or
  executing the workload. Bare `--probe` checks generic availability, not
  compatibility with a services request; its output can still report
  `base-container` on a pre-1.3 host.
- A successful request-aware probe with an explicit `services` section
  establishes support for that section's PSEC 1.3 requirement, not general
  selected-version compatibility or OS approval of creation. Requests omitting
  services retain the existing probe behavior; launch separately validates the
  selected PSEC version. Launch rechecks compatibility, and Windows can still
  refuse creation, for example because of administrative policy. The probe
  neither creates a test environment nor establishes OS feature enablement.
- No experimental backend is added and no backend's experimental status changes.

## Contracts, APIs, and compatibility

- **Request fields change:** Yes. `processContainer.services` (object) with
  `enumerateVisible` (boolean, optional) in the development contract
  `1.1.0-alpha` only. Omitted: see Defaults. Published contracts are not
  edited.
- **Public API signatures change:** No; no `api.md` is needed. Typed V1
  request inputs remain unchanged. Existing
  [Rust V1.Dev](../../../../api-reference/rust/v1/dev.md),
  [.NET V1.Dev](../../../../api-reference/dotnet/v1/dev.md), and
  [Node V1.Dev](../../../../api-reference/node/v1/dev.md) JSON execution and
  policy-preparation APIs already accept requests declaring the development
  contract. They can therefore carry `services` without new SDK signatures.
  Runtime experimental authorization remains independent of contract choice.
- **Compatibility:** No change for published-contract requests, typed V1
  callers, or development-contract JSON requests that omit `services`.
  Executing development JSON with an explicit services section requires PSEC
  1.3 through the existing V1.Dev APIs as well as the CLI. Empty-observation
  preparation does not establish host compatibility. Host upgrades do not
  implicitly grant enumeration.
- **Policy preparation:** Empty observations (`results: []`) return valid,
  authorized request JSON byte-for-byte unchanged, with no edits, including
  any services policy. This skips backend serviceability and is not host
  validation or approval; it can succeed on a pre-1.3 host that cannot execute
  the request. Contract, phase, and experimental-authorization checks still
  apply, as specified by the
  [accepted preparation design](../1634-creation-policy-correction/README.md).
  With nonempty observations, candidate compatibility is checked and a
  restrictive candidate must preserve omitted, empty, false, and true services
  policies distinctly. Removing an unrelated denied capability must not erase
  the section or change its value. Candidate validation and subsequent
  execution use the same prospective PSEC, including the services section and
  required version. Execution always rechecks launch eligibility.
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
  - The shared BaseContainer serviceability decision rejects unavailable
    native PSEC and requires PSEC 1.3 for a present services section, for both
    request-aware probes and launch.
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
  is limited to the development contract. If Windows refuses creation,
  including on a feature-disabled build or configuration if the OS team
  supplies one, MXC must propagate the refusal rather than retrying without
  the services policy. No supported feature-toggle mechanism is established
  by this proposal.
- No refactor or new crate.

## Resource ownership and failure recovery

The policy is a token attribute created and owned by the Windows security
environment, which MXC creates per run and releases with the process through
the existing ProcessContainer cleanup. It introduces no new processes,
storage, mounts, network configuration, or temporary files. Validation
failures occur before any security environment is created, so nothing is
left behind. If Windows rejects PSEC 1.3, creation fails with the existing
error path and cleanup behavior; a later creation is independent of the failed
one. A creation refusal must not launch work or trigger a retry with services
removed.

## Acceptance criteria and validation plan

- **Observable results:**
  - `enumerateVisible: true` yields a token with the service-enumeration
    capability and a working `sc.exe query`.
  - `false` and the empty object add no capability.
  - Omitted `services` adds no capability on any host and preserves existing
    version selection.
  - Published-contract and typed V1 requests preserve existing PSEC version
    selection and receive no grant from this setting. V1.Dev JSON requests
    declaring the development contract preserve and enforce services policy.
  - Execution and request-aware probing reject explicit `services` on an
    older host or on non-ProcessContainer backends. If native PSEC is
    unavailable, ProcessContainer rejects execution before creation, whether
    or not `services` is present. Empty-observation preparation is not an
    execution-compatibility check.
  - Request-aware probes reject unsupported services without creation or
    workload execution, while host-only probes retain generic availability.
    A successful request-aware probe establishes only the services-specific
    version support described above, not creation approval.
- **Existing tests (Rust unit, run by `cargo test -p mxc-sdk --lib`):** schema
  and parser mapping, section presence, host gating through an injected
  version query, rejection when native PSEC is unavailable, validator rejection
  across backends, and policy hash.
- **SDK and probe regression coverage:** exercise the engine probe with
  missing, pre-1.3, and 1.3 version queries and all four services shapes.
  Exercise public V1.Dev JSON execution and nonempty-observation policy
  preparation that removes `registryRead`; verify services presence/value
  survive, preparation creates no resources, and the prospective PSEC
  matches the one subsequently submitted for creation. Cover both accepted
  candidates and pre-creation rejection on unsupported hosts.
  Separately, pass empty observations through public V1.Dev preparation on
  injected missing, pre-1.3, and 1.3 version-query configurations for all four
  services shapes. Assert byte-for-byte unchanged JSON, no edits, no native
  creation or workload, and no backend serviceability check; subsequent
  execution must still reject explicit services when 1.3 is unsupported.
- **Injected creation-refusal regression:** make the version query accept
  PSEC 1.3, then call public V1.Dev `spawn_json` with explicit services. Capture
  the PSEC passed to `CreateProcessSecurityEnvironment` and assert version
  1.3 and the unchanged services value; make that call return a known failing
  HRESULT (for example `E_ACCESSDENIED`). Assert exactly one creation call,
  propagation of that HRESULT and creation-operation context, no workload
  launch, and no retry with services removed or disabled. This proves creation
  was reached, unlike older-host version rejection, and does not require a
  feature-disabled physical host. It checks MXC's response to a refusal, not
  Windows' feature-disabled enforcement.
- **Proposed functional tests (Windows CI, PSEC 1.3 host):** run a command with
  `enumerateVisible` true, false, omitted, and an empty services object, and
  assert service listing succeeds only for explicit true. Check published
  requests remain non-granting. For management denial, use the installed
  `BITS` service and the same elevated test identity outside and inside the
  sandbox. First require unsandboxed `OpenSCManagerW` access with
  `SC_MANAGER_CREATE_SERVICE` and `OpenServiceW("BITS")` access with
  `SERVICE_CHANGE_CONFIG`, `SERVICE_START`, and `SERVICE_STOP` to succeed.
  Close the handles without modifying a service. In the enumeration-enabled
  sandbox, require those management-access attempts to fail with
  `ERROR_ACCESS_DENIED` (5), while enumeration succeeds. A denied
  `SC_MANAGER_CONNECT` also establishes denial of dependent service opens;
  assert error 5 there rather than treating an arbitrary open failure as
  management denial. Missing BITS, unavailable tooling, other errors, or a
  failed unsandboxed positive control make the scenario unverified, not a
  passing denial test.
  On older hosts, every present services section
  must fail before the workload executes. Check request-aware CLI probes for
  each explicit services shape on supported and older hosts, including
  retained host facts, no tier on rejection, and no workload execution.
  Add these scenarios to
  `run_processcontainer_policy_tests.ps1`, reached through
  `Invoke-ProcessContainerTests` in scheduled Windows backend validation, in
  the same PR that delivers backend behavior.
- **Node executor-backed PTY coverage:** extend the scheduled Windows Node
  V1.Dev `dev.test.js` cases with development services requests through
  `spawnWithPtyJson`. On a services-enabled PSEC 1.3 host, verify the same
  enumeration and management-access assertions for true, false, empty, and
  omitted services. On an older host, verify explicit services resolves the
  startup Promise but reports the services/PSEC 1.3 refusal through terminal
  output and a nonzero executor exit; a workload sentinel must stay absent.
  Do not expect policy refusal to reject the startup Promise.
- **Required coverage and host provisioning:** the real-host PSEC 1.3
  enforcement run, older-host version-rejection run, and injected
  creation-refusal regression above are distinct requirements. Record the
  actual build, version-query result, and enforcement results; generic
  `base-container` availability does not establish these states. Use separate
  hosts or images as needed, not an assumed toggle on one machine.
  The OS team must identify the services-enabled build/image and a CI host
  for required positive/negative enforcement before backend delivery.
  For an older-host run, use an image whose version query demonstrably lacks
  PSEC 1.3; reject explicit services before any creation call or workload.
  Real feature-disabled coverage is currently **unverified**: no supported
  provisioning mechanism has been identified. Ask the OS team for a specific
  build/image or supported configuration procedure and record it before
  claiming this scenario was exercised. If supplied, establish PSEC 1.3
  support and creation-time refusal with explicit services; do not substitute
  an older-host rejection. Until then, injected refusal covers MXC error
  propagation only. A skip, missing host, or unavailable prerequisite cannot
  satisfy any required execution or count as a successful enforcement run.
- No CI checks are removed or replaced.

## Delivery and documentation

1. OS change (PSEC 1.3 `services` field, Windows OS PR 17662109), shipped in a
   Windows build.
2. Request contract and native ProcessContainer behavior (#1868), including
   scheduled functional Windows coverage as a delivery gate. No separate
   backend PR is needed because the field is ProcessContainer-specific.
3. Typed V1 SDK exposure and contract publication: not planned; separate spec.

Docs: `docs/schema.md` and `docs/containment-policy/dev/policy.md` document the
field, opt-in behavior, and limits (included in #1868). No API reference changes.

## Open questions

- Which Windows build and CI host will provide PSEC 1.3 for functional tests?
  (Owner: @beervoley with the OS team.)
- Can the OS team supply a real feature-disabled build/image or supported
  configuration procedure while retaining PSEC 1.3 version support? This
  scenario remains unverified until that mechanism and results are recorded.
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
