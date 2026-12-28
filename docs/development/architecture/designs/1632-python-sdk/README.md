# Feature design: Python SDK

> **Audience:** MXC developers

- **Status:** Proposed
- **Issue:** [#1632](https://github.com/microsoft/mxc/issues/1632)
- **Implementation PRs:** Seven dependent layers, described below.
- **API proposal:** [api.md](api.md)

## Problem and scope

Python applications need typed, in-process access to MXC without maintaining
executor wrappers. Add `sdk/python`, distributed as `microsoft-mxc` and imported
through `mxc.v1`. The Python package loads the existing `mxc_ffi` C ABI.

Two useful scenarios:

- Run a build command with restricted filesystem/network policy, collect both
  outputs and the exit/timeout result, and release execution resources.
- Provision an IsolationSession or WSLC container, run several commands with
  live streams, then explicitly stop and deprovision it.

Non-goals: new containment behavior, contract changes, a Python orchestrator,
automatic policy relaxation, runtime downloads, or changes to existing SDK APIs.

## Proposed behavior

Use Python 3.12 or later, typed dataclasses for authoring, closed string enums,
and explicit per-operation options. Expose synchronous operations from `mxc.v1`
and asynchronous equivalents from `mxc.v1.aio`. Include `py.typed`.

The typed SDK owns its published V1 contract target, generated from
`schemas/schema-version.json`. It never authorizes experimental execution.
Omitted inputs remain omitted except where the existing V1 authoring adapter
defines a default. Explicit empty collections and false values survive mapping.
Python does not replace native semantic validation or silently drop policy.

Workload nonzero exits and timeouts are results. Dispatch, native loading,
invalid input, and I/O failures are exceptions. Warnings and structured native
error details remain available after native memory is freed.

## Execution and container lifecycle support

Provide captured execution, live standard streams, inherited stdio, PTY
execution, and provision/start/execute/stop/deprovision with validation.
Extended creation also supports `merged_pipes` on ProcessContainer: stdin
remains writable, both outputs share `standard_output`, and `standard_error`
is absent. Ordering follows writes to the shared pipe, not workload buffering.
Other backends reject the mode before creating a container.
Lifecycle capabilities remain backend-specific; Python introduces no no-op
implementations. A container identifier is opaque and can be persisted.

Native PTY support covers Bubblewrap, LXC, Seatbelt direct execution and
IsolationSession creation, and IsolationSession existing-container execution.
ProcessContainer's executor-backed terminal exception in Node/.NET is not
reimplemented in Python: its PTY operation rejects explicitly. WSLC PTY also
rejects. Inherited stdio follows the native ProcessContainer/Bubblewrap/Seatbelt
support matrix and refers to OS descriptors, not Python `StringIO` objects.

Create-and-run execution owns its ephemeral execution resources. Existing-
container execution does not imply ownership of the provisioned container.
WSLC's documented terminate/timeout container deletion behavior is unchanged.

## Backend applicability and availability

| Backend | Planned support | Required host features and checks | Discovery |
| --- | --- | --- | --- |
| ProcessContainer | Typed create-and-run, separate/merged pipes and inherited stdio; no Python PTY | Windows PSEC capability probe | Native availability, tier, capabilities, warnings |
| Bubblewrap | Typed create-and-run, pipes, inherited stdio and PTY | Linux namespaces and installed Bubblewrap | Native availability |
| LXC | Typed create-and-run, pipes and PTY | Linux LXC installation and host privileges | Native availability |
| Seatbelt | Typed create-and-run, pipes, inherited stdio and direct PTY | macOS Seatbelt | Native availability |
| IsolationSession | Typed creation, lifecycle, pipes and PTY | Windows session support and native build feature | Native availability |
| WSLC | Typed creation/lifecycle and pipes; no PTY | Windows WSL runtime, native build feature and colocated daemon/SDK | Native availability |
| Windows Sandbox | Dev JSON only, operations already supported by native engine | Windows feature and host support | Advisory native availability |
| MicroVM | Dev JSON only; separately supplied optional runtime | Windows x64 hypervisor, native feature and signed runtime | Advisory native availability |
| Hyperlight | Dev JSON only when compiled/supported | Native feature and host hypervisor | Advisory native availability |
| W365 agents | Dev JSON only | Existing native service configuration | Native discovery does not promise service connectivity |

Availability is advisory, not a guarantee of V1 creation or a particular
operation. The engine rejects unsupported policy before creating a sandbox.
No backend's experimental status changes.

## Contracts, APIs, and compatibility

No MXC request fields, published schemas, backend defaults, or existing SDK
APIs change. Python maps authoring types to the existing contracts. The
separate `mxc.v1.dev` API accepts caller-authored MXC request JSON and an
independent experimental option.

The Python package and bundled native assets share the product version. The
C ABI is release-coupled, not a stable external ABI. Reject a mismatched native
version and missing required symbols explicitly. Maintain ABI declaration
checks against the Rust source and regenerate/check SDK contract constants.

## Design and security

```mermaid
flowchart LR
    P["mxc.v1 typed requests"] --> A["Python request adapter"]
    J["mxc.v1.dev request JSON"] --> F["mxc_ffi C ABI"]
    A --> F
    F --> E["Existing engine and backend validation"]
```

Use standard-library `ctypes`; no new Rust crate or CPython extension.
Native bindings, handles, and JSON adapters are private. Public exports live
only in supported versioned modules. Preserve native string/result ownership,
panic containment, errors, feature gates, and telemetry behavior.

The main alternatives are an executor wrapper (different ownership and error
semantics) or a PyO3 wrapper over the Rust facade (a second language binding
implementation and Python ABI-specific builds). Neither is needed here.

## Resource ownership and failure recovery

- A process owns its native execution handle. Taken streams have independent
  ownership. Process control calls are serialized; stream read/write/free
  operations are serialized per stream. The GIL is not a native-handle lock.

- Context managers provide deterministic `close`; finalization is only a
  fallback. Closing a running execution kills it according to native semantics.
  Stdin close delivers EOF. Independent output closers unblock blocked readers
  before their handles are freed. Native modules stay loaded while handles live.

- Poll native `try_wait` for cancellable waits. Never race a blocking native
  `wait` against `kill` or free. Drain both outputs concurrently and surface
  read failures promptly. Request timeouts use native timeout controls.

- Async adapters run blocking work off the event loop. Task cancellation waits
  for owned launch results and cleanup; it must not orphan a returned process.
  Cancelled typed captured execution terminates its workload. Dev
  existing-container capture also retains a cancellable native handle.
  Dev create-and-run capture instead uses native run-to-completion semantics
  to preserve backend capture limits; cancellation waits for native completion
  and cleanup, and the request timeout bounds execution. Cancelling a wait on
  an explicitly caller-owned process does not implicitly destroy that process.
  A cancelled lifecycle operation may finish natively; await its outcome before
  delivering cancellation, and deprovision a newly allocated container if its
  identifier would otherwise be lost.

- Persistent resources remain owned by the backend service and caller until
  explicit stop/deprovision. Python does not claim that process exit cleans
  persistent state. Preserve identifiers on errors where native supplies them;
  stop/deprovision can be retried according to that backend's existing rules.
  Report both primary and cleanup failures with Python exception chaining/groups,
  rather than replacing the original failure.
  Failed cancellation rollback retains the completed result in
  `MxcCleanupError.recovery_result`, including any newly allocated container ID.

## Acceptance criteria and validation plan

| Proposed test group | Input/action and assertion | Host / CI |
| --- | --- | --- |
| `test_native` | Discovery results copied and freed; malformed JSON retains actionable errors; mismatched library refuses loading | All Python SDK PR jobs |
| `test_requests` | Existing shared V1 fixtures map to identical contracts, including empty environment and false/zero values | All Python SDK PR jobs |
| `test_process` | Echo, simultaneous large outputs, nonzero exit, timeout, stdin EOF, kill, close/read race, failed output and failed wait | Unit fakes plus real native SDK jobs |
| `test_aio` | Event loop remains responsive; cancellation during launch/capture does not leak; cancellation during caller-owned wait preserves process | All Python SDK PR jobs |
| `test_lifecycle` | Provision/start/two executions/stop/deprovision; invalid ID and unsupported phase fail explicitly | Scheduled IsolationSession/WSLC hosts |
| `test_pty` | Concurrent output drain, input, resize, exit and disposal; unsupported combinations reject | Linux/macOS jobs and scheduled IsolationSession |
| `test_dev` | Preserve request text/version; separate experimental flag; strict policy preparation and unknown-field rejection | All Python SDK PR jobs; Windows policy fixtures |
| Installed wheel tests | Install outside checkout with overrides unset; discovery, capture, streaming and cleanup work; missing runtime fails | Every native wheel target |

Host baselines: Windows x64/ARM64 with MSVC runtime assets; Ubuntu 24.04/26.04
x64/ARM64 with Bubblewrap; macOS ARM64 with Seatbelt. A Linux artifact built on
Ubuntu 24.04 currently requires glibc 2.39. Do not label it as compatible with
older glibc. Audit/repair dependencies before publication.

Use the existing GitHub/Azure build artifacts. Scheduled tests consume
prebuilt wheels and fail on an empty required selection or missing backend.
Do not rebuild on validation hosts. Existing SDK and backend checks remain.
Native ARM64 execution and macOS behavior require their CI hosts.

## Delivery and documentation

Each branch/PR targets the previous branch; only the first targets `main`.

1. Design and API proposal (this layer).
2. Package, native loading, discovery, errors, ABI checks and wheel bootstrap.
3. Typed requests, policy mapping and captured execution.
4. Live processes, stream ownership, inherited stdio and async operations.
5. Container lifecycle, validation and native PTYs.
6. Probe, filesystem helpers, telemetry and Dev JSON/policy preparation.
7. Wheel distribution, GitHub/Azure CI, version tooling and full references.

Review the design before merging implementation. Keep the issue open while
delivery is in progress. [API documentation](api.md#validation-and-documentation)
lists consumer updates. No contract publication or authorization change is
part of this feature.

## Open questions

PyPI project ownership and the governed production publishing identity need
maintainer configuration before public release. The implementation must not
invent credentials or bypass the official release pipeline.
