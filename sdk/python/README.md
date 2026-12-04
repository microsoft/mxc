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
Cancelling captured execution terminates and cleans up its workload;
cancelling a wait on a caller-owned process does not kill it. Launch cancellation
waits for native completion and reclaims the returned handle before completing.
Cancelling a blocked stream read closes that reader. Cancelling a blocked write
or stdin close terminates the workload because native writers have no independent
closer. Repeated stdin closes wait for the same cleanup operation.
If cancellation rollback fails, the cancellation exception is chained to
`mxc.v1.errors.MxcCleanupError`; its `recovery_result` preserves the completed
operation's result so the caller can retry cleanup.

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
