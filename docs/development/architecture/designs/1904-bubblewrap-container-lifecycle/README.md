# Feature design: Bubblewrap container lifecycle (shared localhost)

> **Audience:** MXC developers

- **Status:** Proposed
- **Issue:** [#1904](https://github.com/microsoft/mxc/issues/1904)
- **Contributor:** `@LiorLev`
- **Implementation PRs:** Not started.
- **Prototype validation:** In a Linux VM, a local, uncommitted prototype
  passed all five lifecycle integration tests (normally skipped by Cargo) and
  focused cleanup unit tests.
  Supervisor-death behavior was tested only with the default loopback-only
  network policy. Proxy/slirp behavior after supervisor death, cleanup after a
  real stuck PID namespace, and CI wiring remain unverified.

Bubblewrap is one-shot only today: every command gets a fresh network
namespace, so a server one command starts on `127.0.0.1` is unreachable from
the next. This design adds the existing
[container lifecycle](../../container-lifecycle.md) operations (provision,
start, exec, stop, deprovision) to the Bubblewrap backend. A started container
owns one network namespace; every exec joins it, so commands in the same
container share loopback. Each exec is otherwise still its own Bubblewrap
sandbox. Bubblewrap lifecycle support is proposed as an experimental backend,
accessed through MXC's existing raw-JSON lifecycle entry points. See
[`api.md`](api.md) for usage.

## Problem and scope

- **Problem:** Agent hosts such as the Copilot cloud agent run many commands
  per session. A common step is to start a dev server in one command and test
  it from another (`curl http://localhost:3000`). With Bubblewrap each command
  is a separate sandbox with its own loopback, so the second command cannot
  connect. Callers must either give up Bubblewrap's network isolation or
  run the server and the test in one command, which agents don't do.
- **Solution:** callers provision and start a Bubblewrap container once, run
  each command with exec, and stop/deprovision at the end. Network policy is
  applied once, at start, to the shared namespace. A holder keeps the
  container's network and PID namespaces alive; each exec joins them before
  Bubblewrap creates its own workload sandbox.
- **Example 1: dev server plus test, no egress.**
  1. Provision `{ "containment": "bubblewrap", "filesystem": { "readwritePaths": ["/work"] } }`
     (egress defaults to deny), then start. The result has `sandboxId: "bwrap:<token>"`.
  2. Exec `npm run dev -- --port 3000` as a live process (stdout streamed).
  3. Exec `curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3000/`: prints `200`.
  4. From the host, or from a second container, `127.0.0.1:3000` is not
     reachable.
  5. Stop terminates the server and container PID 1, then confirms that the
     recorded supervisor and PID 1 identities are gone; deprovision deletes the
     container's state directory.
- **Example 2: egress only through a proxy.** Provision with
  `network.egress.default: "deny"` and
  `runtimeConfig.networkProxy: "http://127.0.0.1:8080"`, then start. Every
  exec gets `HTTP_PROXY`/`HTTPS_PROXY` pointing at the proxy (reached through
  the slirp gateway `10.0.2.2:8080`) and can reach it; direct egress (for example `curl https://1.1.1.1`) times out. The
  proxy's network plumbing is created once at start, not per command.
- **Not covered:**
  - Sharing anything other than the network namespace. Each exec keeps its own
    inner PID, mount, IPC and nested user namespace. Files persist between execs
    only through granted host paths.
  - Processes outliving their exec: a process the workload backgrounds ends
    when that exec's command exits (see [Open questions](#open-questions)).
  - Changing filesystem or network policy after provision.
  - Root callers and setuid `bwrap` (rejected; see [Design and security](#design-and-security)).
  - Proxy URLs must use a numeric IP address, not a hostname (otherwise
    rejected with `policy_validation`).
  - Using a container across a host reboot or user logout. This is
    unsupported, not a guarantee that the processes stop: a reboot ends them,
    but the holder is detached and may keep running after logout, depending on
    the host's login-session settings. Callers must stop and deprovision before
    logout. See [Logout and reboot](#resource-ownership-and-failure-recovery) for the
    cleanup callers can rely on.
  - Typed SDK methods, until Bubblewrap lifecycle support graduates.
  - Other Linux backends (LXC).

## Proposed behavior

A container has one long-lived network namespace shared by its commands. A
background **holder** keeps the namespaces alive and supervises a child that
acts as PID 1 in the container PID namespace. Each command runs in its own
Bubblewrap sandbox and joins the container namespaces before creating its own
inner PID namespace.

- **Provision:** takes a new development request
  `{ version, phase: "provision", containment: "bubblewrap" }`, plus optional
  `filesystem`, `network`, `runtimeConfig` and `telemetry`. MXC checks the
  requested settings using the same rules it applies to a regular Bubblewrap
  command, then saves them in a new container record. Returns
  `sandboxId: "bwrap:<token>"`. Nothing runs yet.
- **Start:** launches the holder in a user namespace. The holder starts a
  child in new network, PID, and mount namespaces; that child mounts `/proc`
  and runs as PID 1 and the reaper in the container PID namespace. The holder
  applies the saved network policy once. The persisted holder and PID 1
  identities are used to verify cleanup, including on a later retry. See
  [Design](#design-and-security).
- **Exec:** runs one command (command line, environment, working directory,
  timeout) through `nsenter` into the holder's user, network, mount, and PID
  namespaces, then starts Bubblewrap with the saved filesystem policy.
  Bubblewrap creates separate inner PID and mount namespaces for the command's
  workload. Commands in the same container share `localhost`.
- **Stop:** kills the holder process group and container PID 1. Linux
  terminates the processes in that PID namespace, including execs in nested
  PID namespaces. MXC waits until the recorded holder supervisor and PID 1
  identities are gone, using each PID and process start time. Linux does not
  reap a PID-namespace init until all PIDs in that namespace are gone
  ([kernel cleanup](https://github.com/torvalds/linux/blob/master/kernel/pid_namespace.c)).
  If MXC cannot confirm cleanup before the timeout, Stop returns
  `backend_error` and retains the record so another MXC process can retry
  without reopening the old `/proc` view. After a successful stop, the record
  stays so the container can be started again.
- **Deprovision:** stops the container if it is running, then deletes its
  record only after cleanup is confirmed. If the record is unreadable or
  cleanup is unconfirmed, it returns `backend_error` and preserves the record
  for retry. The `sandboxId` can't be used after successful deprovision.

**Errors and edge cases**

| Situation | Result |
| --- | --- |
| Experimental opt-in missing | Every operation fails with `backend_unavailable` |
| Unsupported policy | Provision fails with `policy_validation`, before any record is created |
| Missing host prerequisites or network setup failure | Provision or start fails, depending on when the prerequisite is checked; startup/setup errors fail at start |
| Exec includes `network` or `runtimeConfig.networkProxy` | `policy_validation` (network policy is fixed at provision) |
| Exec before start, or after deprovision | `backend_error` |
| Start on a running container | `backend_error` |
| Start after container PID 1 died on its own | Cleans up the recorded supervisor and starts a new holder only if cleanup is confirmed; otherwise returns `backend_error` and retains the record. If only the supervisor died, PID 1 is still running and Start returns `backend_error` (already running); proposed: "unhealthy, run Stop first" ([question 8](#open-questions)) |
| Start fails partway through (holder exits, readiness timeout, record write fails) | Start returns the startup error only after confirming the new holder is gone. If that cleanup is unconfirmed, Start returns `backend_error` and keeps the partial holder identities in the record so Stop, Start, or Deprovision can retry; see [Start failure](#resource-ownership-and-failure-recovery) |
| Stop on a stopped container | Succeeds and does nothing |
| Process identity cannot be checked, or cleanup is not confirmed before timeout | `backend_error`; record remains for retry; unreadable process data is not treated as proof of exit |

**Defaults:** omitted `filesystem` uses the same defaults as a regular
Bubblewrap command. Omitted `network` denies egress and ingress; commands in
the container can still reach each other over loopback.

**Unchanged:** regular Bubblewrap commands, discovery and probe APIs, and
the lifecycle of every other backend.

## Execution and container lifecycle support

| Mode | What it does | Create-and-run (one-shot) | Exec in a started container |
| --- | --- | --- | --- |
| Run to completion, buffered output | Wait for the command to finish, then return its captured output. | Unchanged | Yes |
| Live stdio streaming | Send input and receive output while the command runs. | Unchanged | Yes |
| Interactive PTY | Provide an interactive terminal, such as a shell. | Unchanged | Yes (wiring planned in the implementation PR) |

- All five lifecycle operations are supported. Valid order: provision → start
  → exec (any number, concurrently) → stop → (start again → exec …) →
  deprovision. Deprovision is valid from any state.
- Between calls, MXC persists a per-container record containing policy, proxy
  address, holder and PID 1 identities (PID plus start time), and `nsenter`
  path in a user-private state directory; see
  [Resource ownership](#resource-ownership-and-failure-recovery).
- Create-and-run is unchanged and does not use the lifecycle. Its behavior is
  equivalent to provision + start + one exec + stop + deprovision, except that
  one-shot cleanup is tied to the single command.

## Backend applicability and availability

| Backend | Planned support | Host requirements and when they're checked | What the probe reports |
| --- | --- | --- | --- |
| Bubblewrap | Yes | Linux with unprivileged user namespaces; non-root caller and non-setuid `bwrap` (checked at provision). `unshare`, `nsenter`, `ip`, POSIX `sh`, and `sleep` are required at start. Firewall rules also require the tools described in the [Bubblewrap backend guide](../../../../backends/bwrap/bubblewrap-backend.md); `slirp4netns` is required when egress or a proxy is allowed. | Unchanged. It reports whether Bubblewrap is available, not whether the lifecycle will work; lifecycle operations perform the additional checks. |
| IsolationSession | Not applicable; already supports the lifecycle | Unchanged | Unchanged |
| WSLC | Not applicable; already supports the lifecycle | Unchanged | Unchanged |
| Windows Sandbox | Not applicable; already supports the lifecycle | Unchanged | Unchanged |
| MicroVM | Not applicable; already supports the lifecycle | Unchanged | Unchanged |
| W365 Agents | Not applicable; already supports the lifecycle | Unchanged | Unchanged |
| LXC | No; out of scope for #1904 | Not applicable | Unchanged |
| Seatbelt | No; out of scope for #1904 | Not applicable | Unchanged |
| Process container | No; out of scope for #1904 | Not applicable | Unchanged |
| Hyperlight | No; out of scope for #1904 | Not applicable | Unchanged |
| VM | No; out of scope for #1904 | Not applicable | Unchanged |
| Nanvix | No; out of scope for #1904 | Not applicable | Unchanged |

- **Can the backend run but lack this feature?** Yes. Regular Bubblewrap
  commands can work for root callers or with setuid `bwrap`, but the lifecycle
  doesn't; provision rejects those with `backend_unavailable`.
- **Experimental status:** regular Bubblewrap commands stay
  production-supported. Only the lifecycle requires the caller's experimental
  opt-in; the rest of the backend isn't affected.
- **Unenforceable policy:** rejected rather than silently ignored. For
  example, a proxy must be given as an IP address, not a hostname; otherwise
  provision fails with `policy_validation`.

## Contracts, APIs, and compatibility

- **Request fields:** Yes. One new development request root, version
  `1.1.0-alpha` only:
  - `provision` with `containment: "bubblewrap"`. Fields: `version`, `phase`,
    `containment`, optional `filesystem`, `network`, `runtimeConfig`,
    `telemetry`, `$schema`, `_comment`. No backend-specific section.
  - `start`/`exec`/`stop`/`deprovision` use the existing development roots,
    routed by the `bwrap:` id prefix. Exec rejects `network` and
    `runtimeConfig.networkProxy`.
  - Published contracts are not edited. The dev schema is regenerated.
- **Public APIs:** No new functions. The existing raw-JSON lifecycle entry
  points accept the new root; see [`api.md`](api.md).
- **Compatibility:** No change to existing requests or runtime behavior.

## Design and security

**Components:**

- `bubblewrap/common/container.rs` (new): the container record and state
  directory, the holder and container PID 1, and joining their namespaces.
- `bubblewrap/common/state_aware.rs` (new): `StatefulSandboxBackend` for Bubblewrap.
- `bwrap_runner.rs` / `bwrap_command.rs`: a spawn path that uses `nsenter` to
  join the holder's namespaces before running `bwrap` without `--unshare-net`.
- `proxy_network.rs`: lets the holder, rather than each run, own the firewall
  and `slirp4netns`.
- `mxc_contract` / `mxc_common` / `mxc_engine`: the new root, binding,
  `bwrap` id prefix, dispatch and experimental gate.

```mermaid
sequenceDiagram
    participant C as Caller
    participant M as MXC
    participant H as Holder (userns + netns + mountns)
    participant I as Container PID 1
    participant N as nsenter
    participant B as bwrap (per exec)
    C->>M: provision {containment: bubblewrap, policy}
    M-->>C: sandboxId bwrap:<token>
    C->>M: start
    M->>H: create holder user namespace and start unshare
    H->>I: create net+PID+mount namespaces, mount /proc, and run reaper as PID 1
    H->>I: apply firewall (+ slirp4netns when configured)
    C->>M: exec "npm run dev"
    M->>N: join holder user+net+mount+PID namespaces
    N->>B: start bwrap (own PID/mount/userns)
    C->>M: exec "curl 127.0.0.1:3000"
    M->>N: join holder namespaces
    N->>B: start second bwrap
    B-->>C: 200
    C->>M: stop / deprovision
    M->>H: kill holder process group and container PID 1
    I-->>M: Linux terminates namespace processes
    M->>M: verify recorded holder and PID 1 identities are gone
```

- **Isolation and trust:** Yes, they change in one bounded way. Commands in
  the same container share a network namespace, and so loopback, listening
  sockets and firewall. Their Bubblewrap workloads retain separate inner PID,
  mount and IPC namespaces. Enforcement:
  - The holder creates the user namespace. A child creates the network, PID,
    and mount namespaces, mounts `/proc`, and acts as PID 1 and the reaper
    inside the container PID namespace. It installs the firewall before execs
    can use the network.
  - Each exec uses `nsenter` to join the holder's user, network, mount, and PID
    namespaces before launching Bubblewrap. Bubblewrap then creates the
    workload's own nested PID, mount, and user namespaces. The workload has no
    capabilities in the holder's namespaces, so it cannot change the firewall
    or routes.
  - Stop kills the holder process group and container PID 1. MXC persists
    both process identities (PID plus start time). It confirms
    process exit from `/proc/<pid>/stat`; a missing PID or a different start
    time means the recorded process is gone, while read or parse errors fail
    cleanup rather than being treated as success. Linux only reaps PID 1 after
    all processes in its PID namespace, including nested namespaces, are gone.
    This lets a later MXC process retry without reopening the old `/proc` view.
    If cleanup cannot be confirmed before the timeout, Stop returns an error
    and retains the record. The prototype does not have a separate admission
    lock: new execs fail after PID 1 exits, but the ordering of an exec racing
    with Stop still needs validation.
  - Separate containers have separate namespaces and cannot reach each other.
    The host cannot reach a container's loopback.
  - Root callers and setuid `bwrap` are refused: neither can join a
    user-owned namespace without widening privilege.
  - The state directory is user-private (`$XDG_RUNTIME_DIR/mxc-bwrap`, else
    `$TMPDIR/mxc-bwrap-<uid>` created `0700`; proposed: `$XDG_STATE_HOME/mxc`, see [question 6](#open-questions)). The record's holder identity is
    checked (PID plus start time) before joining or killing.
- **Refactor or new crate:** No. New modules stay under `mxc-sdk`'s
  Bubblewrap backend.
- **Main alternative:** share the network another way, for example one
  long-lived `bwrap` with commands injected through `bwrap --userns`, or a
  host-side port forward between one-shot sandboxes. These either give up
  per-command PID and mount isolation or open host-visible ports, and they
  don't fit the existing lifecycle API that other backends already use.

## Resource ownership and failure recovery

No external service is involved. MXC owns everything below on the local host;
the caller owns the `sandboxId` and calling stop/deprovision.

| Stage | Resources | Released by |
| --- | --- | --- |
| Provision | State directory with record | Deprovision |
| Start | Detached holder supervisor and its child PID 1; user, network, mount, and PID namespaces; firewall rules; `slirp4netns` when used | Stop or deprovision |
| Exec | `nsenter` and one `bwrap` process tree in the holder's namespaces, with separate inner PID and mount namespaces for the workload | Command exit, kill, timeout, or stop |

- **Partial failure:**
  - If provision fails after creating the directory, MXC removes it.
  - If start fails after launching the holder, MXC kills the holder and does
    not record it.
  - The holder's child is PID 1 in the container PID namespace and reaps
    orphaned commands. Stop kills the holder process group and PID 1, then
    waits until the recorded supervisor and PID 1 are gone. Because Linux
    cannot reap PID 1 until every PID in its namespace is gone, this check
    also covers nested exec namespaces. It uses persisted PIDs and start times,
    so a retry from another MXC process does not depend on the first process's
    open `/proc` handle. Unreadable process data or a timeout returns
    `backend_error` and preserves the record. The prototype does not implement
    a separate exec-admission gate; the behavior of an exec racing with Stop
    remains to be validated.
  - Exec failures leave the container running and usable.
- **Caller or MXC exit:** the holder is detached and keeps running until stop or
  deprovision, so a later MXC process can keep using the container. Each
  exec's `bwrap` dies with its MXC parent (`--die-with-parent`). If an exec is
  orphaned, container PID 1 (the holder supervisor's child) adopts and reaps
  it. The kernel terminates the remaining processes in the container PID
  namespace only when container PID 1 exits.
- **Holder supervisor dies on its own:** a Linux VM prototype test killed only
  the recorded supervisor in a loopback-only container. Container PID 1
  remained alive, a subsequent exec fetched HTTP 200 from a server on
  `127.0.0.1`, and Start refused to replace the live container. Stop and
  Deprovision then cleaned it up. This does not establish behavior for
  proxy-enabled containers: whether slirp4netns egress continues, and whether
  new execs should be rejected if the supervisor dies, remain untested and
  need a design decision. Do not infer that all network access remains usable.
- **Container PID 1 dies on its own:** the kernel terminates the remaining
  processes in the container PID namespace. Exec fails with `backend_error`;
  Start cleans up the recorded supervisor and creates a fresh network only if
  cleanup is confirmed. Otherwise, Start returns `backend_error` and does not
  launch a replacement holder for that container.
- **Start failure:** Start must never leave a holder running without a record
  that points to it. Required behavior: Start persists the supervisor's
  identity before waiting for readiness, and PID 1's identity as soon as the
  holder reports it. On any later startup failure it runs the same confirmed
  cleanup as Stop; only a confirmed cleanup clears those identities. If
  cleanup is unconfirmed, Start returns `backend_error` and the record is kept
  for retry. The implementation must also close the window in which PID 1
  exists but its identity is not yet recorded, because killing only the
  supervisor does not end PID 1 (see "Holder supervisor exits" below). One
  option is to tie PID 1 to the supervisor during startup, for example with
  `unshare --kill-child`; the chosen mechanism must be tested.
  **Prototype gap:** the prototype records identities only after readiness,
  kills only the supervisor's process group on startup failure without
  confirming it, and drops the holder if both the record write and the
  follow-up cleanup fail. This is an implementation gate.
- **Cleanup failure:** stop/deprovision return `backend_error` with the cause.
  The record retains the holder leader and PID 1 identities (PID plus start
  time) and `nsenter` path, so Stop, Start after holder death, and Deprovision
  can all retry the same cleanup check. A missing PID or changed start time
  confirms the recorded process is gone; a `/proc` read or parse error does
  not. The prototype uses a five-second shutdown timeout.
- **Logout and reboot:** continuing to use a container after logout or reboot
  is unsupported. MXC does not stop the holder at logout. Whether it survives
  depends on the host's login-session settings (for example, systemd-logind
  `KillUserProcesses`). What callers can rely on:
  - **Today (prototype):** no cleanup guarantee after logout. The record lives under
    `$XDG_RUNTIME_DIR` when set; if that directory is removed while the holder
    is still running, the record is lost and MXC cannot find or stop the
    holder.
  - **Proposed ([question 6](#open-questions), untested):** the record moves
    to `$XDG_STATE_HOME/mxc`. After logout, the same user can call Stop and
    then Deprovision with the original `sandboxId`; they stop a surviving
    holder or confirm it is gone. After a reboot, the boot ID no longer
    matches, so the record counts as already cleaned up and Deprovision
    removes it. Exec and Start after logout remain unsupported.
- **Next container after failed cleanup:** unaffected. Each container has a
  random token, its own directory and its own namespaces, and leftover holders
  hold no shared resource. This isolation behavior is specified but the
  cleanup-failure/new-container scenario has not been tested yet.
- **Leaked holders:** if the caller never calls stop, the detached holder can
  remain running until logout ends it (if the host does so) or a reboot. MXC
  does not reap holders on its own; see [Open questions](#open-questions).

## Acceptance criteria and validation plan

| Scenario | Assertion | Test |
| --- | --- | --- |
| Shared loopback | Server from exec 1 returns HTTP 200 to exec 2 | MXC prototype test `src/mxc-sdk/tests/bubblewrap_lifecycle.rs`; passed in Linux VM |
| Isolation between containers | A second container cannot connect | Same MXC prototype test; passed in Linux VM |
| Host isolation | The host cannot connect to the container's loopback | Same MXC prototype test; passed in Linux VM |
| Deprovisioned id | Start after deprovision fails | Same MXC prototype test; passed in Linux VM |
| Proxy mode | Exec sees proxy env, reaches the proxy; direct egress times out | Proxy smoke test passed in Linux VM. Lifecycle coverage, including proxy behavior after supervisor death, remains an implementation gate |
| Firewall not changeable | Workload `ip route`/`iptables` changes fail; policy still enforced | Proposed lifecycle case in `run_bwrap_capabilities_test.sh` |
| Policy fixed at provision | Exec with `network` or `networkProxy` → `policy_validation` | Proposed unit tests in `state_aware_binding` |
| Experimental gate | Any phase without opt-in → `backend_unavailable` | Proposed unit test in `mxc_engine` |
| Unsupported host | Root caller / setuid `bwrap` → rejected at provision | Proposed: root lane of the capabilities test |
| Lifecycle errors | Exec before start, double start, double stop, holder killed externally then start | Proposed additions to the lifecycle test |
| Stop ends active exec | Start a long-running exec, stop from the same MXC process, and verify the exec ended and new execs are rejected | MXC prototype test `src/mxc-sdk/tests/bubblewrap_lifecycle.rs`; passed in Linux VM |
| Stop from a different process (exec owner still alive) | Process A starts the container and exits. Process B starts a long-running exec and stays alive while process C stops the container. Stop succeeds and B's exec ends. | MXC prototype test `src/mxc-sdk/tests/bubblewrap_lifecycle.rs`; passed in Linux VM |
| Stop after exec owner exits | Process B starts an exec and then exits before process C stops the container. Verify that no exec processes remain and Stop completes. | Not yet tested; implementation gate |
| Holder supervisor exits | Kill only the recorded supervisor in a loopback-only container; verify PID 1 remains, a new exec still reaches localhost, and Start does not replace the live container | MXC prototype test `src/mxc-sdk/tests/bubblewrap_lifecycle.rs`; passed in Linux VM. Proxy/slirp egress is not covered |
| Host-side `nsenter` exits by the time Stop returns (observed, not guaranteed) | After Stop returns, check whether the host-side `nsenter` process for a running exec has exited | MXC prototype test `src/mxc-sdk/tests/bubblewrap_lifecycle.rs`; observed exited in 10/10 repeated same-process runs in Linux VM. Stop does not track or wait for launchers; whether it must is an open question |
| Exec racing with Stop | A concurrent exec is either rejected or terminated before Stop reports success | Not yet tested; implementation gate, run in the Linux job in `Build.Linux.Job.yml` |
| Exec after Stop begins (proposed gate, [question 5](#open-questions)) | From another process, start Exec while Stop holds the record lock and the record is `stopping`; Exec fails with `backend_error` and no workload starts | Not yet tested; implementation gate |
| Launchers gone after Stop (proposed, [question 7](#open-questions)) | With several running execs, including ones owned by other processes, every recorded launcher identity is gone when Stop returns; an unconfirmed launcher makes Stop return `backend_error` with state retained | Not yet tested; implementation gate |
| Exec after supervisor killed (proposed, [question 8](#open-questions)) | Kill only the supervisor in loopback-only and proxy containers; Exec fails as unhealthy and says to stop and start the container, Start fails as unhealthy and says to run Stop, then Stop and Deprovision succeed | Not yet tested; implementation gate |
| Stale record after reboot (proposed, [question 6](#open-questions)) | A record with a different boot ID is treated as cleaned up, even when its PID and start time match a live process; Start and Deprovision succeed without signalling it | Not yet tested; implementation gate (simulate by rewriting the recorded boot ID) |
| Cleanup after logout (proposed, [question 6](#open-questions)) | Start a container, remove `$XDG_RUNTIME_DIR` (or end the login session) while the holder survives, then Stop and Deprovision with the original `sandboxId` from a new session; both succeed and no holder or PID 1 remains | Not yet tested; implementation gate |
| Cleanup retry | Force a cleanup timeout, then retry from a fresh process; Start and Deprovision preserve state when cleanup is unconfirmed | MXC prototype unit tests passed in Linux VM, using an injected timeout |
| Start failure cleanup | Inject failure after the supervisor starts, after PID 1 starts, and at the record write; verify no holder or PID 1 survives without a record, and unconfirmed cleanup leaves a retryable record | Not yet tested; implementation gate |
| Real stuck PID namespace | Container processes outlive the Stop timeout; Stop returns `backend_error`, retains the record, and a later retry succeeds | Not yet tested; implementation gate |
| Isolation after cleanup failure | Inject cleanup failure for container A; while A's record/resources remain, provision and start container B and verify B works and is isolated from A | Proposed lifecycle test, run in the Linux job in `Build.Linux.Job.yml` |
| PTY | `spawnInContainerWithPty` runs an interactive shell joined to the network | Proposed: extend Bubblewrap PTY tests |
| Dev schema | Generated schema matches checked-in schema | Existing schema check |

- **Prototype validation:** all five lifecycle integration tests (normally
  skipped by Cargo) were run manually in the Linux test VM with
  `cargo test -p mxc-sdk --test bubblewrap_lifecycle -- --ignored --nocapture`;
  all passed. They cover shared loopback/isolation, same-process Stop, Stop
  from a fresh MXC process after the starter exits while the exec owner stays
  alive, supervisor exit with a loopback-only container, and `nsenter` exit by
  the time Stop returns (the latter also passed 10 repeated runs). Focused unit
  tests for process identity, timeout/retry, and Start / Deprovision preserving
  state on unconfirmed cleanup also passed.
  The loopback test starts Python's HTTP server on
  `127.0.0.1:39217` in one exec and fetches it with Python `urllib` in another.
  This verifies the same shared-localhost behavior as the port-3000 `curl`
  example, but does not exercise `curl` itself.
- **CI:** the prototype lifecycle tests are not wired into CI yet. Before
  merge:
  - **Pull requests:** run `bubblewrap_lifecycle` (`--ignored`) in the `linux`
    job of `Build.Linux.Job.yml`, after its existing "Install Bubblewrap"
    step. That job covers GitHub-hosted Ubuntu 24.04 and 26.04 on both x64
    (`x86_64-unknown-linux-gnu`) and arm64 (`aarch64-unknown-linux-gnu`).
  - **Nightly:** add the lifecycle tests to the Bubblewrap backend branch of
    `scripts/ci/run_backend_validation_tests.sh`, which
    `Validation.Tests.Scheduled.yml` runs Monday–Saturday at 08:00 UTC
    (`nightly` plan in `scripts/ci/validation-test-matrix.json`). The plan runs
    on Ubuntu 26.04, Ubuntu 24.04, RHEL 10, and Debian 13, x64 only. Their
    arm64 entries have no runner pool. This lane runs prebuilt binaries, so the
    lifecycle tests must be shipped as a test binary or script in the
    artifact.
  - **SDK smoke tests:** Node and .NET in `SDK.Integration.Test.Job.yml` and
    `SDK.Dotnet.Test.Job.yml` (Ubuntu 24.04 and 26.04, which already install
    Bubblewrap); see [`api.md`](api.md#validation-and-documentation).
  - The tests need unprivileged user namespaces, `bwrap`, `slirp4netns`, and
    `python3`. The implementation gates below must pass in these lanes before
    merge.
- **CI checks removed:** No.
- **Implementation gates (not yet validated):** proxy/slirp egress after
  supervisor exit, a real stuck PID namespace and subsequent cleanup,
  exec-owner exit, concurrent Exec/Stop, Start failure cleanup, isolation
  after failed cleanup, and logout/runtime-directory cleanup. If the proposed
  answers to open questions 5–8 are accepted, their rows above (Stop gate,
  launcher tracking, unhealthy container, boot ID) are gates too. Logout
  recovery depends on accepting question 6; see [Open questions](#open-questions).

## Delivery and documentation

1. **Contract and gate:** the dev root, binding, dispatch, `bwrap` prefix, the
   experimental gate, and the regenerated dev schema.
2. **Backend:** holder, joined spawn, lifecycle backend, unit and e2e tests,
   and CI wiring.
3. **PTY and docs:** PTY exec plus documentation.

These can land as one PR if reviewers prefer.

- **Docs:** add a lifecycle section to the
  [Bubblewrap backend guide](../../../../backends/bwrap/bubblewrap-backend.md),
  and add Bubblewrap to the backend table in
  [container-lifecycle.md](../../container-lifecycle.md). SDK documentation is
  listed in [`api.md`](api.md#validation-and-documentation).

## Open questions

1. **Backgrounded processes.** Each workload has its own inner PID namespace
   and ends with its exec, so `npm run dev &` in a command that then returns
   does not keep the server alive. Callers must keep a server as its own live
   exec (as the Copilot runtime does with long-running shells). Is this
   acceptable for the first version, or should workloads be allowed to persist
   after their exec returns? *(MXC reviewers)*
2. **Leaked holders.** Should MXC reap holders whose record is gone or whose
   owner exited, for example by sweeping at provision, or is caller-owned
   cleanup enough? *(MXC reviewers)*
3. **DNS for direct egress.** One-shot runs pin resolver addresses per run.
   For a long-lived container, should start pin them once, or should
   direct-egress containers be limited to IP rules at first? *(Contributor,
   with MXC reviewers)*
4. **Graduation.** What is the bar for moving from the dev contract to a
   published contract and the typed SDK surface? *(MXC maintainers)*
5. **Exec/Stop race.** Does Stop need an explicit admission gate to serialize
   new execs, or is killing the holder and confirming an empty PID namespace
   sufficient? *(MXC reviewers)*
   **Proposed (untested):** yes, a cross-process gate. Exec and Stop can run
   in different MXC processes, so both take an exclusive `flock` on the
   container record. Stop marks the record `stopping` under the lock before
   signalling anything. Exec checks under the same lock and fails with
   `backend_error` once Stop has started. An exec that joined before Stop dies
   with the PID namespace, and its launcher is covered by question 7.
6. **Logout recovery.** How must the holder be terminated or discovered if
   `$XDG_RUNTIME_DIR` is removed while it is still running? The current
   prototype does not guarantee cleanup in that case. *(MXC reviewers)*
   **Proposed (untested):** move the container state directory from
   `$XDG_RUNTIME_DIR` to `$XDG_STATE_HOME/mxc` (default
   `~/.local/state/mxc`), so a holder still running after logout can be found
   and cleaned up. That directory survives reboots, so the record also stores
   the boot ID from `/proc/sys/kernel/random/boot_id`. A record whose boot ID
   doesn't match the current boot is treated as already cleaned up. Otherwise
   a reused PID with a coincidentally matching start time could pass the
   identity check after a reboot. This gives recovery, not termination: MXC
   still does not stop the holder at logout. Callers must stop before logout,
   or call Stop and Deprovision afterwards to clean up a holder that survived.
7. **Host-side `nsenter` launchers.** Stop does not track or wait for the
   `nsenter` parent that stays outside the container PID namespace. It was
   observed to have exited when Stop returned, but that is not guaranteed.
   Must Stop wait for (or kill) these launchers before reporting success?
   *(MXC reviewers)*
   **Proposed (untested):** yes. The host-side `nsenter` parent has itself
   joined the container's network namespace, so while it is alive it keeps that
   namespace referenced. Stop's claim that everything is gone is therefore not
   safe without tracking launchers. Each Exec writes its launcher's identity
   (PID plus start time) to its own file in the container directory, not to the
   shared record, so concurrent execs don't race to update it. Stop waits until
   every recorded launcher is gone, using the same identity check as PID 1,
   before reporting success. Unconfirmed launchers make Stop return
   `backend_error` with state retained.
8. **Exec after supervisor death.** If the holder supervisor dies while PID 1
   survives, Exec still succeeds today; loopback works, but proxy/slirp
   networking may not. Should Exec (and Start) report the container as
   unhealthy instead? *(MXC reviewers)*
   **Proposed (untested):** yes, in every network mode, including
   loopback-only, so Exec is refused whenever the container's health is
   unknown. Exec and Start check both the supervisor and PID 1 identities. If
   the supervisor is gone but PID 1 is alive, Exec fails with `backend_error`
   ("container unhealthy; stop and start it"), and Start fails as unhealthy and
   tells the caller to run Stop first. Stop and Deprovision clean up as today. This
   replaces the current prototype behavior described under "Holder supervisor
   exits".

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
