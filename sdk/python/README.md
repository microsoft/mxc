# MXC Python SDK

> **Audience:** MXC consumers

`microsoft-mxc` provides typed Python access to the in-process MXC engine.
Python 3.12 or later is required. Public APIs are versioned:

```python
from mxc.v1 import get_available_backends, get_platform_support

print(get_platform_support())
print(get_available_backends())
```

Availability is advisory; it does not guarantee that a request or execution
mode can run. Native loading and discovery failures raise `MxcError`; they
are not reported as an unsupported host.

## Captured execution

```python
from mxc.v1 import ContainerRequest, FilesystemPolicy, run

result = run(
    ContainerRequest(
        command="echo hello",
        filesystem=FilesystemPolicy(readonly_paths=["/work"]),
        timeout_ms=10_000,
    )
)
print(result.stdout, result.exit_code, result.timed_out)
```

Commands follow the selected backend's command-line syntax. Use an explicit
shell when shell builtins or expansion are needed (for example
`C:\\Windows\\System32\\cmd.exe /c echo hello` on Windows).
The `Process` containment default selects native process containment;
concrete backend choices use SDK-owned classes such as `Bubblewrap` or `Wslc`.

Omitted environment uses the backend default. An explicit empty environment
replaces it with an empty environment; use `inherit_default_environment=True`
to layer variables over the backend default. Policy, defaults and unsupported
requests are enforced by the native engine. Nonzero workload exits and
timeouts are returned in `ExecutionResult`; native failures raise `MxcError`.

## Live streams and asyncio

```python
from mxc.v1 import ContainerRequest, spawn

with spawn(ContainerRequest(command="echo hello", timeout_ms=10_000)) as process:
    output = process.standard_output
    assert output is not None
    print(output.read())
    print(process.wait())
```

Drain stdout and stderr concurrently for workloads that produce both. Streams
are binary; writes may be partial. Close stdin when the command needs EOF.
Waiting without taking stdin closes it; waiting without taking output drains
and discards that output. `close` is idempotent and terminates a still-running
workload. Container resources provisioned independently are not implicitly
deprovisioned. Use context managers for deterministic cleanup.
Terminal observations finalize native execution before returning a completed
`WaitResult`. Backend teardown and metadata collection can take time even
after process exit; use the async operations on event-loop/UI threads.

`spawn_with_extended_options` with `SpawnExtendedOptions(stdio="inherit")`
uses the caller's OS standard streams on supported backends.
`stdio="merged_pipes"` instead creates a shared stdout/stderr pipe on
ProcessContainer. Read it through `standard_output`; `standard_error` is
`None`. Stdin remains writable. Output follows writes to the shared pipe;
the workload's own buffering is unchanged. Other backends reject this mode
before creating a container.

```python
import asyncio
from mxc.v1 import ContainerRequest, aio


async def main():
    result = await aio.run(ContainerRequest(command="echo hello", timeout_ms=10_000))
    print(result.stdout)


asyncio.run(main())
```

Async process and stream handles use `async with` and awaitable I/O/control
methods. Each stream has a serialized I/O lane; process control and cleanup
remain independent of blocked reads or writes. Captured executions use their
own workers so long-running commands do not block new launches or discovery.
Python callback context is preserved when operations move to workers.
Cancelling typed captured execution terminates and cleans up its workload;
cancelling a wait on a caller-owned process does not kill it. Launch cancellation
waits for native completion and reclaims the returned handle before completing.
Cancelling a blocked stream read closes that reader. Cancelling a blocked write
or stdin close terminates the workload because native writers have no independent
closer. Repeated stdin closes wait for the same cleanup operation.
If cancellation rollback fails, the cancellation exception is chained to
`mxc.v1.errors.MxcCleanupError`; its `recovery_result` preserves the completed
operation's result so the caller can retry cleanup.

## Container lifecycle operations

```python
from mxc.v1 import (
    ExecutionRequest,
    WslcProvisionRequest,
    provision_container,
    start_container,
    run_in_container,
    stop_container,
    deprovision_container,
)

container = provision_container(WslcProvisionRequest(image="alpine:latest"))
try:
    start_container(container.container_id)
    try:
        print(
            run_in_container(
                container.container_id,
                ExecutionRequest(command="echo hello", timeout_ms=10_000),
            ).stdout
        )
    finally:
        stop_container(container.container_id)
finally:
    deprovision_container(container.container_id)
```

Isolated WSLC provisioning requires a warmed image store or a local image tar.
Unrestricted directional networking can instead permit image download; see the
[WSLC guide](../../docs/backends/wslc/wsl-container-getting-started.md).
`IsolationSessionProvisionRequest` requires an explicit
`IsolationSessionNetwork` (unrestricted egress, ingress, and host loopback).
Host support and backend build features are required.

`validate_provision`, `validate_start`, `validate_process`, `validate_stop`,
and `validate_deprovision` return warnings without performing their operation.
Validation is advisory, not a reservation. The `aio` module supplies awaitable
lifecycle operations on workers separate from execution and interruption.
An active execution can still be killed while its container is stopping.
Cancellation waits for native completion; a newly
provisioned container is deprovisioned if cancellation would lose its ID.
Other lifecycle cancellations can leave the requested native transition
completed, so the caller still owns recovery with its known ID.

## Interactive terminals

`spawn_with_pty` and `spawn_in_container_with_pty` return `MxcPtyProcess` with
binary input/output and `resize(rows, columns)`. Options take `PtySize` (24 by
80 by default, dimensions 1 through 32767). Drain output concurrently with
input and waiting; macOS can block workload exit until terminal output is read.

Native create-and-run PTYs support Bubblewrap, LXC, Seatbelt direct execution,
and IsolationSession. Existing-container PTYs support IsolationSession only.
Python does not add Node's executor-backed ProcessContainer PTY exception.
Unsupported combinations fail explicitly. Seatbelt PTY rejects `gui_access`.
Async equivalents return `AsyncMxcPtyProcess`.

## Probes and policy helpers

`probe(request=None)` returns typed Windows ProcessContainer capability facts
without creating a container. It rejects explicitly on other platforms.
Host discovery is advisory; launch still checks the current host and policy.

`mxc.v1.policy.filesystem` exposes `get_available_tools_policy`,
`get_user_profile_policy`, and `get_temporary_files_policy`. These return
read-only/read-write path fragments without creating directories or changing
ACLs. Tool discovery filters system-critical locations, including equivalent
Windows `\\?\` paths; optional
`ToolsPolicyOptions(container_type="processcontainer")` filters directories
already accessible to application containers. ACL inspection failures warn
and retain the directory. Review any fragment before adding it to a request.
PowerShell discovery also grants its history directory read-write access.

## Telemetry consent

`get_telemetry_consent_status`, `request_telemetry_consent(presenter, locale=None)`,
and `withdraw_telemetry_consent` use the native canonical consent resources.
The presenter receives a typed prompt and returns `"yes"`, `"no"`, or
`"dismissed"`; Python supplies no UI. Async equivalents run the synchronous
presenter on a worker thread; applications marshal UI work to their UI thread.
Exceptions from presenters never unwind across the C ABI.

Operations report `not-applicable`/`notApplicable` off Windows. A failed
consent query emits a warning and returns blocked policy, undetermined
consent, and an `error`, matching the fail-closed SDK behavior. Consent and
the compatibility telemetry option do not control Required collection for
supported contracts; see [telemetry](../../docs/telemetry.md).

## Caller-authored MXC request JSON

`mxc.v1.dev` accepts complete request JSON with a caller-declared contract
version. `JsonOptions(experimental=True)` separately authorizes experimental
backends; neither a development version nor the Dev import grants permission.
Typed `mxc.v1` operations never enable experimental authorization.

Dev exposes captured/streaming/inherited/PTY creation, existing-container
execution, lifecycle operations, and their validation operations. Request text
is passed unchanged to native validation. Lifecycle/validation methods return
the complete response JSON. Async counterparts live in `mxc.v1.dev.aio`.
Extended Dev creation accepts `SpawnExtendedJsonOptions(stdio="merged_pipes")`
on ProcessContainer, with the same combined-output ownership as typed creation.
Experimental authorization remains independent and is checked natively before
backend stdio support.

Dev create-and-run capture uses native run-to-completion semantics, including
backend capture limits. Cancelling its async call waits for native completion
and cleanup; use the request timeout to bound that operation. Typed captures
and Dev existing-container captures instead own cancellable process handles.
Request inspection never rewrites caller text or rejects duplicate `_comment`
members that the native contract accepts.

`prepare_policy_json(request_json, failures, options=None)` creates no workload.
It returns `PreparedPolicyRequest` with candidate request text and ordered
edits; the caller must inspect and accept it before a separate creation call.
Creation is strict and never silently relaxes policy or retries.
Policy observations can be extracted from an `MxcError`, stored, and merged
with the Dev helpers. Unknown numeric codes and unsigned 64-bit decimal
strings remain inspectable; observations are not approval.

Storage helpers reject duplicate keys, invalid Unicode, non-finite numbers,
cycles, excess batches/details, and oversized JSON. Preparation limits input
request text to 8 MiB and its result to 32 MiB/4096 edits. JSON Pointer edit
paths distinguish a real null from absence through the edit operation.

## Building from a checkout

Build `mxc_ffi` with the pinned Rust toolchain from `src`, then from the
repository root stage its native output:

```text
python sdk/python/tools/stage_runtime.py --native-dir src/target/release
```

From `sdk/python`:

```text
python -m build --wheel
python -m pytest
python -m ruff check .
python -m mypy
```

The wheel contains the native runtime and does not compile code during
installation. Native assets and Python bindings must have the same product
version. For checkout tests only, `MXC_FFI_DIR` can select an explicit matching
native directory. Empty overrides are ignored. There is no search of the
current directory or system PATH.
The installed wheel requires no such override.

For full validation, cross-platform wheel repair, offline installed consumers,
and release-pipeline configuration, see the
[Python development guide](../../docs/development/build-and-test/python-sdk.md).

## Supported packages and hosts

Wheels are platform-specific: Windows x64/ARM64, Linux x64/ARM64 with glibc
2.39 or later, and macOS ARM64 (macOS 15 or later). Backend-specific Windows
builds, privileges, services and features still apply; use discovery and
the corresponding backend guide before launch.

On Windows x64, MicroVM Dev JSON execution additionally uses the
`microsoft-mxc-nvx-runtime-win-amd64` package at exactly the SDK package version.
The SDK registers installed assets automatically; it never downloads a runtime
or authorizes experimental execution on the caller's behalf.
