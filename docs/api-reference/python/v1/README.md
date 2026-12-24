# Python V1 SDK

> **Audience:** MXC consumers

Install `microsoft-mxc` with Python 3.12 or later and import from `mxc.v1`.
Wheels contain matching native runtime assets; Rust is not needed to install.

| Reference | Contents |
| --- | --- |
| [Operations](api.md) | Synchronous and asyncio signatures, execution choices |
| [Types](types.md) | Requests, policy, results, errors and owning handles |
| [Dev JSON](dev.md) | Caller-authored contracts and separate policy preparation |
| [SDK guide](../../../../sdk/python/README.md) | Examples, prerequisites, ownership and cancellation |

Typed V1 selects its published contract; callers do not select a JSON version
or authorize experimental execution. Dev JSON operations accept registered
contracts and an independent experimental option. Host availability remains
advisory and unsupported policy fails before sandbox creation.

Use `run` for captured text, `spawn` for binary pipes,
`spawn_with_extended_options` for inherited OS stdio, and `spawn_with_pty`
for a caller-controlled terminal. Persistent-container execution takes the
`ContainerId` from provision. Explicitly stop and deprovision persistent
containers; closing an execution handle is not that cleanup operation.
On ProcessContainer, `SpawnExtendedOptions(stdio="merged_pipes")` returns one
shared stdout/stderr pipe through `standard_output`, with no `standard_error`.
Stdin is unchanged. Other backends reject merged output before creation.

Native PTY support covers Bubblewrap, LXC, Seatbelt direct execution and
IsolationSession creation, and IsolationSession existing-container execution.
Python has no executor-backed ProcessContainer PTY route. WSLC PTY is
unsupported. Drain terminal output while the workload runs.

`mxc.v1.aio` and `mxc.v1.dev.aio` provide asyncio APIs with the same typed
inputs/results. Typed captured-execution cancellation terminates the owned workload;
cancelling a caller-owned wait does not. A cancelled provision is reclaimed
before its ID can be lost. Presenter callbacks in async telemetry operations
run on the native worker and must marshal any UI work themselves.
Dev create-and-run capture instead waits for native completion when cancelled,
preserving native backend capture limits; use its request timeout.
