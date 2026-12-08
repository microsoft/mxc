# Feature design: W365 pool discovery and saved routing

> **Audience:** MXC developers

- **Status:** Proposed
- **Issue:** [#1821](https://github.com/microsoft/mxc/issues/1821)
- **Contributor:** W365 team (planned implementation).
- **Implementation PRs:** Not started.

This extends the [#1615 design](../1615-w365a-backend/README.md) only for discovery and saved nonsecret routing.
All unchanged architecture, execution modes, backend availability, policy rejection and credentials follow that design.

## Problem and scope

Callers should discover an assigned pool and reuse a checkout from another process without resupplying service endpoints.

- **New provision:** omit `poolId`, supply `userObjectId` and caller-owned credentials;
  select the first usable assigned pool, save routing and return `w365:{poolId}:{sessionId}`.
  The caller retains the ID and eventually deprovisions it.
- **Fresh process:** pass that ID and current credentials to start, execute two
  commands sharing guest state, then deprovision; no Graph call or endpoint settings.

No authentication providers/caches, token persistence, import, implicit rediscovery, daemon, background pruning or hostname-record compatibility.

## Proposed behavior

Provision accepts an optional `w365Agents.provision.poolId`; explicit null, empty and malformed GUIDs remain rejected.
This proposal additionally rejects nil pool/user GUIDs and makes `userObjectId` required, including for `Local` sessions.
These are intentional development-behavior changes, not existing validation. An explicit pool is fetched directly and never replaced.
Otherwise list assigned pools in service order; empty lists and exhausted candidates fail explicitly.

Provision requires a caller-supplied `W365A_GRAPH_TOKEN`, separate from CP/DP credentials.
`W365A_GRAPH_ENVIRONMENT` selects `public` (default when omitted) or `canary`; other values fail explicitly.
Missing/invalid Graph credentials fail explicitly. Later lifecycle calls use saved routing and require neither Graph setting.
MXC never acquires, refreshes or stores tokens.

Use public Graph `/beta/me/cloudPcPools` or Canary `/testprodbeta_cpc_sh/me/cloudPcPools`.
Within the selected base, fetch
`/deviceManagement/virtualEndpoint/cloudPcPools/{id}` and require a matching ID.
Require integer `sessionUsage.availableSessionsCount > 0`; skip zero/negative
without checkout. Missing/malformed metadata fails. Read authoritative `poolUrl`
from the matching pool resource, never endpoint variables or region reconstruction.

Discovery enumerates the Graph token principal's assignments, not assignments looked up
for `userObjectId`. For supported `HumanUser` and `Local` flows, pass the requested user type
and `userObjectId` unchanged to checkout; the service validates the identity relationship
and authorization. MXC does not parse token claims, look up identities or enforce equality.
`Agentic` remains rejected before any Graph or checkout request because its required
auxiliary authentication is unsupported; this proposal does not enable it.
Differing identities alone do not require an explicit `poolId`; use one to target a pool
outside the enumerated assignments, subject to Graph and checkout authorization.
MXC does not search another user's assignments or infer them from `userObjectId`.

Try another pool only after a definitive HTTP 4xx checkout rejection other than 408/429,
with no allocated cleanup identity and `possiblySucceeded=false`. Checkout 401/403 remain
eligible under those conditions: they do not prove that other pools will reject the caller.
Stop on Graph errors, checkout 408/5xx or any uncertain allocation; never replay an uncertain checkout.
On checkout 429, stop selection conservatively to avoid amplifying throttling, not because
all pools are known to be throttled. Surface available `Retry-After` information without
automatically sleeping or retrying. Allow at most two seconds after response headers
to receive each checkout body, capped by the remaining checkout/selection budget.
This receive limit applies to success and error responses; it avoids abandoning
potential cleanup identities merely because throttle headers arrived.
Unreadable or malformed nonempty bodies remain uncertain and cannot permit
another checkout, even with a 4xx status. Retain the HTTP status, body-error code
and any recoverable cleanup identity. Retain per-pool failure details in the final error.

Use one 120-second selection deadline across Graph pagination, pool-detail fetches and checkout
attempts. This is proposed MXC policy, not a service guarantee. Use a 30-second Graph listing
budget across pages, 30 seconds per detail fetch and 45 seconds per checkout, each bounded
by the remaining selection budget.
Deadline exhaustion stops further selection/checkout and returns an explicit error;
it must not bypass recovery persistence for a known allocation.
Validate checkout `computerUrl`, persist routing, then report success.

## Execution and container lifecycle support

Modes and call order remain as in [#1615](../1615-w365a-backend/README.md#execution-and-container-lifecycle-support).
Provision saves routing; fresh-process start/exec/stop/deprovision load it without
Graph or endpoint variables. Full URLs drive readiness/exec requests. Stop and
deprovision retain CP authority and `/api/sessions/{id}?api-version=2.0`.
No create-and-run execution or PTY support is added.

### Service URL interpretation

`poolUrl` is the checkout endpoint, not an origin or a base for rebuilding
`/api/pools/{poolId}/sessions`. POST to its full path, preserving any service-provided query parameters.
Add `api-version=3.0` if absent; retain a single existing `api-version=3.0`.
Conflicting or duplicate API-version parameters fail explicitly before checkout.
Save the service-provided URL, not the derived request URL.

`computerUrl` identifies the validated computer resource, not a readiness/exec endpoint.
Append `/status` or `/microsoft.exec` to its resource path before the query, preserving
its query and API version; do not prepend another `/computers/{id}` or replace the path.
Release alone extracts the authority from the saved `poolUrl` and uses the existing API 2.0 target,
discarding that URL's path/query. This is internal URL handling, not separate caller configuration.

The following uses the endpoint shapes in the existing W365 client and the regional
hosts documented in the [backend guide](../../../../backends/w365agents/w365agents-backend.md#configuration-and-contract).
`{region}` stands for the service-provided region; `{poolId}` and `{sessionId}` stand for valid GUIDs.
These are URL-shape examples,
not captured Graph responses:

- Graph returns `poolUrl`: `https://{region}.sessionmanagement.regional.cloudinferenceplatform.azure.com/api/pools/{poolId}/sessions`
- Checkout returns `computerUrl`: `https://{poolId}.{region}.remotinginterface.regional.cloudinferenceplatform.azure.com/computers/{sessionId}?api-version=1.0`

| Operation | Resulting request URL |
| --- | --- |
| Checkout POST | `https://{region}.sessionmanagement.regional.cloudinferenceplatform.azure.com/api/pools/{poolId}/sessions?api-version=3.0` |
| Readiness GET | `https://{poolId}.{region}.remotinginterface.regional.cloudinferenceplatform.azure.com/computers/{sessionId}/status?api-version=1.0` |
| Exec HTTP upgrade GET | `https://{poolId}.{region}.remotinginterface.regional.cloudinferenceplatform.azure.com/computers/{sessionId}/microsoft.exec?api-version=1.0` |
| Release DELETE | `https://{region}.sessionmanagement.regional.cloudinferenceplatform.azure.com/api/sessions/{sessionId}?api-version=2.0` |

These shapes explain URL interpretation, not endpoint reconstruction: production requests use
the validated URLs returned by the service, rather than deriving hosts from pool IDs or regions.
Preserve any other service-provided path prefixes/query parameters without assigning them new meaning.

### API 3.0 checkout request and response

The implementation uses the following protocol in addition to the endpoint rules above:

- The initial POST carries JSON `userObjectId` and optional `sessionKind`.
  `Local` maps to `"local"` and `HumanUser` maps to `"human"`; omitted
  `userType` omits `sessionKind`. These replace the previous identity headers.
- The service waits for checkout to finish before returning
  `status: "Succeeded"`, a valid `sessionId` and the `computerUrl`.
  MXC validates and saves these values from that initial response.
- A POST with `x-ms-sessionId` is an existing-session lookup: it reads stored
  state without allocating or completing a checkout. Its response does not
  supply `computerUrl`, so MXC does not use it to complete provisioning or
  recover data-plane routing.
- HTTP errors, unexpected states such as `Created`, mismatched computer IDs
  or deadline exhaustion return an error and preserve any known session ID
  with CP-only cleanup routing. They never trigger a completion POST or an
  automatic replay of an uncertain allocation.

## Backend applicability and availability

Only `w365_agents` changes; supported hosts, authorization, probes and policy rejection remain
[unchanged](../1615-w365a-backend/README.md#backend-applicability-and-availability).
Graph access and private writable per-user storage are additional provisioning requirements, checked during the operation, not by a remote availability probe.
Every other backend is unaffected and gains no discovery or routing-store dependency.

## Contracts, APIs, and compatibility

Only the development contract makes `poolId` optional; parsers preserve omission versus invalid input.
The [API proposal](api.md) describes this caller-visible request-contract change, not a new typed SDK authoring API.
Published contracts, public SDK signatures/types and opaque IDs do not change.
**Breaking development behavior:** explicit-pool requests that previously omitted `userObjectId`,
including `Local` sessions, will now fail before discovery or checkout. Nil pool/user GUIDs that
previously passed validation will also fail. Callers must supply a valid non-nil `userObjectId`
and use a non-nil explicit pool ID or omit `poolId` for discovery.
Approval of this proposal must explicitly accept these restrictions for the experimental
`1.1.0-alpha` W365 flow; they are not a claim of backward-compatible validation.
Existing-ID operations now require a matching local routing record; old or cross-machine IDs fail explicitly, without import or implicit rediscovery.
Explicit acceptance must also cover mandatory Graph credentials for explicit-pool
provisioning and loss of new-version cleanup for IDs without routing records.
Before upgrading, callers must release existing reservations with the previous
version and original configuration; already-stranded reservations need the
previous version or service-operator reconciliation, not another checkout.
See the [consumer migration guidance](../../../../backends/w365agents/w365agents-backend.md#upgrading-an-experimental-w365-caller).
Start/exec use `W365A_DP_TOKEN` when supplied, otherwise `W365A_CP_TOKEN`.
An explicitly empty or invalid DP token fails locally without fallback.

## Design and security

Keep discovery, checkout and storage in existing W365 backend modules in `mxc-sdk`; no new crate or broad refactor.
Preflight storage before discovery. Save versioned, bounded per-user records keyed by canonical `w365:{poolId}:{sessionId}`,
containing the service-provided full CP URL and validated checkout `computerUrl`, never credentials or responses.

Use locks, atomic writes, owner/link checks and exact identity/destination validation.
Graph is the trust source for `poolUrl`: accept it only from the matching pool resource
fetched over verified TLS from the selected fixed Graph origin (`graph.microsoft.com` or
`canary.graph.microsoft.com`). Graph tokens and pagination stay on that origin.
The selected checkout service supplies the trusted `computerUrl` for that checkout.
CP and DP origins may differ; send each operation's caller-supplied token only to its
validated destination, and never follow redirects.

Validate returned URLs locally before use or saving: require HTTPS port 443 and a valid
DNS hostname; reject embedded credentials, authentication query parameters and fragments.
These are safety/format checks, not independent proof of W365 ownership: trust comes
from Graph and the selected checkout service, not a hostname pattern inferred from examples.
On every record load, repeat ownership/link, identity and URL checks before attaching credentials.
Protected storage preserves the previously established routing trust; a saved source label
alone does not prove provenance. Do not query Graph again to validate a saved destination.
This supersedes #1615's prohibition on connecting to service-returned URLs; its prohibition
on unrelated-origin credential forwarding remains.
Different paths/queries are conflicting destinations.
Missing, corrupt, foreign or conflicting records fail explicitly.
Credentials remain caller-supplied for every operation and are never saved.
Endpoint variables and reconstructed hostnames are rejected as alternatives: they cannot preserve authoritative routing across processes.

## Resource ownership and failure recovery

W365 owns the remote reservation; the caller retains release responsibility.
The routing cache neither owns the reservation nor proves remote status/readiness.
Whenever checkout returns a valid cleanup identity, preserve its CP-only recovery routing before
returning a subsequent error, including HTTP failures such as 408/500 and invalid checkout metadata.
A CP-only record supports stop/deprovision, not start/exec; it does not prove allocation succeeded.
Never retry checkout automatically. If saving recovery routing also fails, report both failures,
the cleanup identity, CP destination and cleanup context, never success or a second checkout.
If recovery routing cannot be saved, report that MXC cleanup cannot load it and direct service-operator reconciliation; do not fabricate a usable record.

Timeout, cancellation, process exit or connectivity loss must not trigger replay.
Retain recovery state after failed/uncertain release; release acceptance does not prove reset completion.
Stop retains routing, even though it requests remote release. Successful deprovision removes
the matching local record under the same lock and ownership/link checks used for writes.
Use existing release success responses (200/202/204/404); do not wait for reset completion.
Thus stop followed by fresh-process deprovision remains possible, but after successful
deprovision, further calls for that ID fail explicitly because routing is missing.
If local deletion fails, surface the cleanup error with the ID and state that remote
release succeeded; do not report complete deprovision success or replay checkout.
Report both operation and cleanup failures with the ID.
A subsequent explicit provision is independent; it neither cleans up nor overwrites the earlier reservation/record.
Existing-ID retries require valid saved routing and service authorization; they do not infer success from local state.

## Acceptance criteria and validation plan

Extend `w365_lifecycle` (including `lifecycle_contract_and_recovery_fixture` and Windows `lifecycle_fresh_executor_fixture`),
Node `w365-fixture.ts` and .NET `MxcLifecycleW365Tests.cs`.
Use existing loopback TLS fixtures and isolated `test-support` builds on supported Windows/Linux/macOS hosts with OpenSSL.
The [validation runbook](../../../build-and-test/ci-validation-infrastructure.md#offline-tls-fixtures)
describes build/SDK jobs; `Validation.Tests.Scheduled.yml` reuses native build jobs.

Provide a `test-support`-only loopback Graph transport override with fixture CA validation;
shipping builds ignore it and retain the fixed production Graph origins.
Each native/Node/.NET scenario uses a private temporary routing root inherited by child processes,
with targeted cleanup of that root. Exercise actual OS ownership and link protections using
Unix owner/symlink and Windows owner/ACL/reparse-point fixtures, not just mismatched JSON identities.
Add a test-only fault at post-checkout atomic publication, distinct from preflight failure.
These fixture controls must not change shipping transport or storage behavior.

- Graph transport: assert list, paginated-list and direct-detail GET methods/paths,
  public/Canary prefixes and checkout order against the local listener, with no live Graph calls.
- Graph configuration: missing/local-invalid credentials or unsupported environment values
  fail before any Graph request or checkout. Credentials rejected by Graph return an explicit
  authentication failure after the Graph request, with no checkout.
- Omitted/explicit pool: assert list order/direct fetch, null/invalid rejection,
  no checkout for nonpositive capacity, and explicit errors for malformed metadata.
- Differing Graph/requested identities: assert discovery uses the Graph principal's list
  and checkout receives the unchanged requested identity, without local equality checks.
  Cover service acceptance and rejection for `HumanUser` and `Local`;
  preserve service errors and apply the same checkout failover rules.
  For `Agentic`, assert an explicit unsupported-auxiliary-authentication error
  before any Graph or checkout request.
- Replace existing omitted-`userObjectId` success cases, including `Local` sessions,
  with rejection before Graph/checkout; assert nil pool/user GUID rejection and
  successful explicit-pool/discovery requests with a valid non-nil user identity.
- Definitive rejection versus timeout/uncertain allocation: assert permitted
  failover only, and no second checkout after uncertainty or persistence failure.
  Checkout 401/403 with no cleanup identity and `possiblySucceeded=false` may advance
  to the next pool; 429 must stop, preserve `Retry-After` and issue no further checkout.
  Assert shared-deadline exhaustion across pages/candidates, requests capped by the remaining
  budget, retained per-pool errors and recovery persistence when allocation is known at expiry.
- Extend the existing HTTP 408/500 checkout cases with valid cleanup IDs: assert one checkout,
  saved CP-only routing and successful fresh-process deprovision without Graph or endpoint settings.
  Start/exec must reject the incomplete record; failed recovery writes must report both failures and cleanup context.
- Fresh-process lifecycle: assert saved full paths/queries are used, no Graph or
  endpoint settings are needed, output/exit results are preserved and release uses API 2.0.
  Add proposed `lifecycle_fresh_sdk_process_fixture` in `w365_lifecycle`, using a native SDK
  subprocess helper for Linux/macOS provision followed by separate start, exec and deprovision
  processes sharing the scenario's temporary store. Build the helper and require test discovery
  and execution in `Build.Linux.Job.yml` and `Build.MacOS.Job.yml`, reused by scheduled validation.
  Retain Windows fresh-executor coverage; this does not add lifecycle operations to Unix executors.
- Post-checkout persistence failure: inject atomic-publication failure after a successful checkout;
  assert exactly one checkout, an error containing the allocated ID and CP cleanup context,
  no replay and no fabricated usable record. An unwritable root alone tests only preflight.
- Assert the exact methods, paths and queries in the service-URL example, including the
  pool/session resource paths and API versions. An existing single checkout `api-version=3.0`
  must not be duplicated; conflicting/duplicate versions must fail without checkout.
- Invalid DP metadata, storage corruption/conflict, ownership/link violations and
  failed release: assert allocated-ID recovery, explicit failures, retained recovery
  state and independent subsequent provision without overwriting earlier state.
- Routing retirement: assert stop retains the record and fresh-process deprovision removes
  it on each existing release success response, including 202/404. Failed/uncertain release
  retains it; calls after removal fail locally without network requests. Inject deletion
  failure and assert an explicit local-cleanup error identifying the successful remote release.
- Rejected URLs from both service responses and saved records: cover HTTP, invalid hosts/ports,
  embedded credentials, fragments and authentication query parameters. Assert an explicit error
  and zero token-bearing requests to the rejected destination. Redirects and Graph pagination
  outside the selected origin must not forward credentials; an unfamiliar hostname
  alone is not rejected under the service-returned destination trust policy.

No CI checks are removed; unchanged probes/policy/modes retain existing coverage.
Offline fixtures cannot prove deployed Graph permissions or service compatibility; live validation needs separate authorization.
No runtime validation was performed for this spec.

## Delivery and documentation

After approval: development-contract types/adapters and generated artifacts first, then backend discovery/storage with functional fixtures and existing CI gates.
Update the canonical W365 guide and affected examples for routing/recovery.
No contract publication, experimental authorization change or SDK signature work.
See the [API proposal's validation and documentation plan](api.md#validation-and-documentation).
The [original design and API proposal](../1615-w365a-backend/README.md) remain unchanged.

## Open questions

None.

## Review checklist

- [ ] The issue has maintainer-applied `feature-accepted`; scope and contributor are agreed.
- [x] One or two meaningful usage examples, non-goals, defaults, and failure behavior are clear.
- [x] Every backend is considered, with explicit capability checks and probe/availability behavior.
- [x] Execution modes and container lifecycle support are explicit; exclusions are explained.
- [x] Resource ownership, partial failures, failed cleanup, and subsequent container creation are addressed.
- [x] Security, contract/API compatibility, and any breaking changes are addressed.
- [x] A separate API proposal is linked when public APIs change.
- [x] Acceptance criteria and the CI plan cover observable behavior.
- [x] Delivery and documentation changes are scoped; material questions are resolved.
- [x] Answers are concise; diagrams explain the design without repeating the text.
- [ ] Maintainers have approved the spec and its status is Accepted before merge.
