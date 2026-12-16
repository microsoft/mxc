# Windows OS-version support

This is the reference for **Windows OS support of the `processcontainer` and `isolation_session` backends**.

## Releases

| Windows 11 release | Process Isolation | Session Isolation |
|--------------------|-------------------|------------------|
| 24H2 | [26100.9278](https://support.microsoft.com/en-us/servicing/os/windows-11/2026/08/kb5120998-windows-11-24h2-25h2-update) | [26100.9550](https://support.microsoft.com/en-us/servicing/os/windows-11/2026/09/kb5124010-windows-11-24h2-25h2-update) |
| 25H2 | [26200.9278](https://support.microsoft.com/en-us/servicing/os/windows-11/2026/08/kb5120998-windows-11-24h2-25h2-update) | [26200.9550](https://support.microsoft.com/en-us/servicing/os/windows-11/2026/09/kb5124010-windows-11-24h2-25h2-update) |
| 26H2 | [26300.9550](https://support.microsoft.com/en-us/servicing/os/windows-11/2026/09/kb5124010-windows-11-24h2-25h2-update) | [26300.9550](https://support.microsoft.com/en-us/servicing/os/windows-11/2026/09/kb5124010-windows-11-24h2-25h2-update) |
| 26H1 | [28000.2804](https://support.microsoft.com/en-us/servicing/os/windows-11/2026/08/kb5120996-windows-11-26h1-update) | [28000.3086](https://support.microsoft.com/en-us/servicing/os/windows-11/2026/09/kb5124006-windows-11-26h1-update) |

Meeting the Session Isolation build does not guarantee that isolation sessions
are available; see
[IsolationSession availability](../isolation-session/availability.md).

## Named kernel objects

Each ProcessContainer launch passes a private BaseNamedObjects isolation
prefix on `CreateProcessW`. Unqualified names passed to calls such as
`CreateSemaphoreA` are created in that per-launch directory. The prefix is
one path component and is not applied to the session directory's existing
objects. While the creating process holds the semaphore, a host open of
that short name fails with not found. A process the guest starts can open
that name and create its own short name.

When the child token has an AppContainer package SID, MXC adds one allow
entry on the named-pipe device for that SID. `CreatePipe` requests those
rights for a new `\\.\pipe\Win32Pipes.<pid>.<n>` name. There is no separate
pipe directory for that call, so every process with that package SID can
create a new pipe name while the entry exists. Existing pipe instances keep
their own access checks. The entry is removed when the last sandbox using
that SID is torn down, and removal deletes only the entry MXC added.

The host process needs `READ_CONTROL` and `WRITE_DAC` on `\\.\pipe`, which
normally means it is elevated. If it cannot read or update the device, or a
deny entry for the package SID or for a group in the child token already
blocks pipe creation, MXC leaves the device unchanged, records a launch
warning, and still starts the process. `CreatePipe` can then fail with
access denied. A null device DACL is left unchanged. Holder records live in
the ProgramData known folder at `MXC\named-pipe-grants`. That directory
allows only Administrators and SYSTEM, and the file lock gives up after a
short wait instead of blocking later launches. A host that exits before
teardown leaves the entry until a later MXC process on this machine runs.
The session object directory is not modified. A package-SID grant does not
change how the file system translates `\\.\pipe\LOCAL\`.

## Merged output pipes

The Rust V1 `spawn_with_extended_options` and
`dev::spawn_with_extended_options_json` operations accept
`SpawnStdio::MergedPipes`. The C ABI uses
`mxc_spawn_extended_json` with `MXC_SPAWN_STDIO_MERGED_PIPES` (`2`).
Both child output handles refer to one pipe, read as stdout; stderr is absent.
The child handles are independently owned: closing stdout does not close
stderr, and closing stderr does not close stdout.
Stdin and container cleanup responsibilities are unchanged. This mode needs
only the normal ProcessContainer prerequisites above, not a newer PSEC API.
The .NET V1 `SpawnWithExtendedOptions` and
`V1.Dev.MxcContainer.SpawnWithExtendedOptionsJson` accept
`SpawnStdio.MergedPipes`, returning combined output through `StandardOutput`
and null `StandardError`. Other backends reject it before container creation.
Node V1 stdio options remain separate pipes or inherited streams.

## Learning Mode capture compatibility

`processContainer.captureDenials` selects its capture provider by runtime
capability probing rather than by the release table above. Native
ProcessContainer capture requires the PSEC create/query/close exports plus one
compatible Learning Mode start export and both lifecycle exports:

- `StartLearningModeTraceWithOptions` (preferred) or `StartLearningModeTrace`
- `StopLearningModeTrace`
- `CloseLearningModeTrace`

The option-aware start collects access and network events. The legacy start
collects access events only, so its trace cannot contain WFP network decisions.
If the selected option-aware call fails, MXC reports that failure and does not
retry through the legacy export. When native capture is unavailable or cannot
fully honor the request, MXC fails with `backend_unavailable` before creating a
container.

Internal validation found no native capture support on build `26657.1002` and
the complete option-aware contract on build `26663.1000`. These are validation
points, not public support boundaries; runtime probing remains authoritative.
