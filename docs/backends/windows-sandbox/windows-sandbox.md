# Windows Sandbox Backend

> **Audience:** MXC consumers and developers

## Overview

The Windows Sandbox backend provides VM-level isolation using
[Windows Sandbox](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-overview).
It is experimental and requires `--experimental`.

The backend has two execution modes:

- **Create-and-run execution:** each invocation launches a fresh disposable VM, runs one
  command, and tears the VM down before returning. Teardown is best-effort, not
  kernel-guaranteed — a launcher hard-kill can leave a wedged orphan; see the
  reference doc's "Hard-kill orphans and `--force-reclaim`" section.
- **Container lifecycle operations:** `provision`, `start`, repeated `exec`, `stop`, and
  `deprovision` calls share one VM through a detached host daemon.

## Architecture

```text
wxc-exec.exe
  |
  `-- mxc_engine
        |
        `-- windows_sandbox_lifecycle::WindowsSandboxRunner
              |-- create-and-run ScriptRunner
              `-- lifecycle StatefulSandboxBackend
                    |
                    `-- wxc-windows-sandbox-daemon.exe
                          (owns the VM between phase processes)

WindowsSandbox.exe
  |
  `-- wxc-windows-sandbox-guest.exe
        |-- consumes the launch nonce
        |-- publishes its TCP address
        |-- authenticates and pairs channels by role
        |-- locks down the guest firewall
        `-- runs commands through cmd.exe /C
```

### Components

| Component | Location | Purpose |
|---|---|---|
| Execution engine module | `src/mxc-sdk/src/core/mxc_engine/` | Selects backends for create-and-run execution and container lifecycle operations |
| Lifecycle module | `src/mxc-sdk/src/backends/windows_sandbox/lifecycle/` | Policy, launch, bridge, records, ownership, and teardown |
| Host daemon | `src/mxc-sdk/src/bin/windows_sandbox_daemon/` | Owns the VM and guest connection between lifecycle calls |
| Shared protocol module | `src/mxc-sdk/src/backends/windows_sandbox/common/` | Nonce authentication and control framing |
| Guest agent | `src/mxc-sdk/src/bin/windows_sandbox_guest/` | Runs commands and bridges stdio inside the VM |

## Create-and-Run Execution

1. Validate policy and reject an existing Tokio runtime before side effects.
2. Acquire the per-session mutex for the host's single Windows Sandbox VM.
3. Reconcile any stale create-and-run marker and provably-owned orphan.
4. Create secured per-run state, a launch nonce, and `.wsb`
   configuration.
5. Launch `WindowsSandbox.exe` and record PID-plus-creation-time ownership proof.
6. Wait for guest rendezvous and open authenticated control, stdin, stdout, and
   stderr channels.
7. Execute one command and capture the exit status and output.
8. Tear down the owned VM and remove the marker after confirmed exit.

Every invocation follows the complete lifecycle; create-and-run execution never
reuses a warm VM.

## Container Lifecycle Operations

The lifecycle API keeps the VM alive across separate `wxc-exec
--operation` processes. ["MXC request JSON"](../../schema.md#mxc-request-json) carries `phase` and, after
provision, `sandboxId` in JSON. Direct executor calls omit those routing fields
from JSON and pass them as `--operation` and `--container-id`. The backend is
inferred from the `wsb:` sandbox ID after provision.

| Phase | Behaviour |
|---|---|
| `provision` | Creates a `wsb:<8-hex>` ID and stores immutable filesystem policy; no VM is launched |
| `start` | Spawns the detached daemon, launches the VM, and waits until the guest is ready |
| `exec` | Runs one command through the existing guest connection; only one exec is admitted at a time |
| `stop` | Requests daemon teardown and waits for the VM and daemon to exit |
| `deprovision` | Stops if necessary and removes the sandbox records |

The daemon persists its PID, creation time, authentication nonce, active
sandbox ID, readiness, and VM ownership proof under
`%TEMP%\wxc-wsb\state-aware`. It receives its authentication nonce over stdin,
not the command line.

The host supports only one Windows Sandbox VM per logon session. Create-and-run and
lifecycle VM owners share the same host-slot mutex. Orphan reclaim requires
recorded PID-plus-creation-time proof intersecting the live process set;
unproven VMs are treated as foreign and left untouched.

There is no idle watchdog. A container started through lifecycle operations remains active until
`stop` or `deprovision`.

## Configuration

### Create-and-run execution

```json
{
  "version": "1.1.0-alpha",
  "containment": "windows_sandbox",
  "process": {
    "commandLine": "powershell -NoProfile -Command \"Write-Output 'hello'\"",
    "timeout": 60000
  }
}
```

The guest runs `process.commandLine` through `cmd.exe /C`. Before passing
untrusted values after `--` to `wxc-exec.exe`, see
[`wxc-exec` command arguments](../../schema.md#wxc-exec-command-arguments).

### Provision

The provision "MXC request JSON" is:

```json
{
  "version": "1.1.0-alpha",
  "phase": "provision",
  "containment": "windows_sandbox",
  "filesystem": {
    "readwritePaths": ["C:\\workspace"],
    "readonlyPaths": ["C:\\inputs"]
  }
}
```

For a direct executor call, remove `phase` from that JSON and invoke:

```text
wxc-exec.exe config.json --operation provision
```

Subsequent lifecycle calls carry the returned `sandboxId` in "MXC request JSON". Direct
executor calls remove `phase` and `sandboxId` from JSON and pass
`--operation <phase> --container-id <id>`.

The legacy `windowsSandbox.idleTimeoutMs`, `idleTimeout`, and
`daemonPipeName` fields remain parseable for schema compatibility but do not
affect either execution mode. Create-and-run execution emits a targeted warning only for
non-default values.

## Policy Support

### Create-and-run execution

| Policy | Behaviour |
|---|---|
| `filesystem.readwritePaths` | Existing directories mapped read-write at the same path |
| `filesystem.readonlyPaths` | Existing directories mapped read-only at the same path |
| `filesystem.deniedPaths` | Accepted outside shares; rejected when overlapping a mapped share |
| Omitted network policy | Guest firewall blocks external networking |
| `network.egress` or `network.ingress` supplied (even empty or deny-only) | Rejected; omit both sections to use guest isolation |
| Retired `defaultPolicy` and host lists | Rejected by the version-specific JSON request type |
| Network proxy | Rejected |

Mapped paths must be absolute existing directories. Files, nested mapped roots,
and conflicting read-only/read-write entries are rejected.
Mappings overlapping the guest's Windows directory, controller payload,
rendezvous, controller-private state, workload work directory, or controller
and workload profiles are rejected.
Read-write host mappings must also be outside the directory containing the
MXC binaries: equal, parent, and child directories are rejected, including
junction aliases. Keep writable data in a separate directory. Read-only
mappings of the binary directory remain supported.

### Container lifecycle operations

Filesystem policy is accepted only during `provision` and is immutable
afterward. Later phases reject filesystem policy. Network and UI policy are not
accepted by container lifecycle operations; the guest still enforces its unconditional
network lockdown.

## Security Model

- **VM boundary:** workload code runs in a separate Windows instance.
- **Guest privilege separation:** an elevated controller manages networking,
  while commands and descendants run as the guest-local standard account
  `MxcWorkload`. Each fresh VM has fresh credentials. The process is created
  suspended and assigned to a mandatory kill-on-close job before execution.
  Initialization failures never fall back to administrator execution.
- **Authenticated channels:** every guest TCP connection presents a random
  per-launch 32-byte nonce and a channel-role byte.
- **Role-based pairing:** sockets are paired by declared role, not TCP accept
  order.
- **Network isolation:** all firewall profiles must be enabled with inbound and
  outbound default-block policy. Before readiness, the controller verifies the
  running firewall services, effective profiles, interface coverage, and the two
  exact management rules. Those rules bind the host address and exclusive
  listener port to the protected controller image. Workloads cannot execute that
  image, reuse the listener port, or change firewall policy.
- **Secured records:** nonce, rendezvous, marker, and lifecycle record directories
  use owner-only ACLs and reject roots owned by another user.
- **Ownership-scoped teardown:** PID-plus-creation-time proof prevents PID reuse
  or a foreign VM from being treated as owned.
- **One lifecycle execution at a time:** the daemon admits only one execution at a
  time and restores the guest slot before reporting terminal completion.

Same-user processes remain within the backend's trust boundary.
This refers to host processes running as the same host user, not workload
authority over the elevated guest controller. Startup originates from the
read-only payload mapping and stages a fresh controller image under
`C:\MxcController`, protected by guest-local owner/SYSTEM ACLs. The unprivileged
workload bootstrap uses the read-only payload, not the management-authorized
private image. Writable host mappings contain no privileged bootstrap code.
Failure to remove the launch nonce or verify effective firewall policy prevents
readiness.

Workloads that require guest administrator rights are unsupported. The workload
has its own profile, `HKCU`, and temporary directory; its default working
directory is `C:\MxcWorkload`. Tools installed only in the controller's profile
are not inherited. Explicit supported work directories and ordinary mapped
read/write data remain available.

This is a maintainer-approved security-servicing correction for every accepted
Windows Sandbox request, including existing V1.Dev JSON entrypoints. JSON forms
and SDK signatures are unchanged. Administrator-dependent workloads are intentionally
unsupported, without an opt-out to restore elevated execution.

Both functional suites verify denied host/external TCP and external UDP traffic and management
exception containment. Each brackets its negative checks with fresh,
unrestricted test guests that reach an owned host TCP listener, `1.1.1.1:443`,
and the NTP service at `162.159.200.1:123` over UDP.
The tests fail if either positive control is unreachable; DNS failure or an
offline host cannot count as proof of isolation. These controls need direct
TCP/UDP access and an idle Sandbox slot; they do not change the host firewall.
When the unrestricted guest has an IPv6 default route, it must also reach
`[2606:4700:4700::1111]:443` and the workload must be denied the same connection.
No IPv6 default route is explicitly reported as unexercised coverage.

The held-VM suite also checks mapped read-only/read-write data, a Unicode
working directory, stdin EOF, large simultaneous stdout/stderr, and descendant
cleanup after root exit, timeout, and stop during execution. The one-shot suite
also checks mapped data and caller termination after a descendant has actually
started. Upgrade the executor, guest, and daemon together. Older lifecycle
sessions must be stopped and restarted; their execution compatibility is
intentionally refused.

Nightly validation schedules Windows 25H2 x64 and ARM64 candidate lanes.
Disabled Sandbox features produce explicit skips, not execution evidence.
An enabled image must execute both suites serially with paired artifacts;
missing prerequisites or suite failures fail the lane. A Sandbox-enabled
nightly runner remains a release prerequisite; scheduling a skipped lane does
not satisfy it.

## Prerequisites

| Requirement | Check |
|---|---|
| Windows edition supporting Windows Sandbox | `winver` |
| Windows Sandbox optional feature enabled | `Test-Path "$env:WINDIR\System32\WindowsSandbox.exe"` |
| Hardware virtualisation and Hyper-V support | `systeminfo` |

Enabling the optional feature requires a reboot. No host Python installation is
required.

## Known Limitations

1. Create-and-run execution pays the full VM boot cost on every invocation.
2. Only one Windows Sandbox VM can be active per logon session.
3. Create-and-run stdin is buffered and capped at 64 MiB.
4. Filesystem sharing supports directories only.
5. Network access is block-only; allow-lists, block-lists, proxies, and
   unrestricted outbound access are unsupported.
6. Container lifecycle operations have no idle timeout.

## Testing

```powershell
.\tests\scripts\run_windows_sandbox_one_shot_tests.ps1
.\tests\scripts\run_windows_sandbox_state_aware_tests.ps1
```

Both suites require a Windows host with the Windows Sandbox optional feature.

## Further Reading

- [Windows Sandbox backend reference](windows-sandbox-reference.md)
- [Container lifecycle architecture](../../development/architecture/container-lifecycle.md)
