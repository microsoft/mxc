# Feature design: Bubblewrap container lifecycle (shared localhost)

> **Audience:** MXC developers

- **Status:** Proposed
- **Issue:** [#1904](https://github.com/microsoft/mxc/issues/1904)
- **Contributor:** `@LiorLev`
- **Implementation PRs:** Not started.

Bubblewrap is one-shot only today: every command gets a fresh network
namespace, so a server one command starts on `127.0.0.1` is unreachable from
the next. This design adds the existing
[container lifecycle](../../container-lifecycle.md) operations (provision,
start, exec, stop, deprovision) to the Bubblewrap backend. A started container
owns one network namespace; every exec joins it, so commands in the same
container share loopback. Each exec is otherwise still its own Bubblewrap
sandbox. The lifecycle is experimental and reached through the development
request contract; see [`api.md`](api.md) for SDK usage.

## Problem and scope

- **Problem:** Agent hosts such as the Copilot cloud agent run many commands
  per session. A common step is to start a dev server in one command and test
  it from another (`curl http://localhost:3000`). With Bubblewrap each command
  is a separate sandbox with its own loopback, so the second command cannot
  connect. Callers must either give up Bubblewrap's network isolation or
  run the server and the test in one command, which agents don't do.
- **Solution:** callers provision and start a Bubblewrap container once, run
  each command with exec, and stop/deprovision at the end. Network policy is
  applied once, at start, to the shared namespace.
- **Example 1: dev server plus test, no egress.**
  1. Provision `{ "containment": "bubblewrap", "filesystem": { "readwritePaths": ["/work"] } }`
     (egress defaults to deny), then start. The result has `sandboxId: "bwrap:<token>"`.
  2. Exec `npm run dev -- --port 3000` as a live process (stdout streamed).
  3. Exec `curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3000/`: prints `200`.
  4. From the host, or from a second container, `127.0.0.1:3000` is not
     reachable.
  5. Stop kills the server and the network namespace; deprovision deletes the
     container's state directory.
- **Example 2: egress only through a proxy.** Provision with
  `network.egress.default: "deny"` and
  `runtimeConfig.networkProxy: { "address": "10.0.2.2:8080" }`, then start.
  Every exec gets `HTTP_PROXY`/`HTTPS_PROXY` pointing at the proxy and can reach
  it; direct egress (for example `curl https://1.1.1.1`) times out. The
  proxy's network plumbing is created once at start, not per command.
- **Not covered:**
  - Sharing anything other than the network namespace. Each exec keeps its own
    PID, mount, IPC and nested user namespace. Files persist between execs
    only through granted host paths.
  - Processes outliving their exec: a process the workload backgrounds ends
    when that exec's command exits (see [Open questions](#open-questions)).
  - Changing filesystem or network policy after provision.
  - Root callers and setuid `bwrap` (rejected; see [Design and security](#design-and-security)).
  - A proxy named by hostname (rejected with `policy_validation`; IP literals only).
  - Containers that survive a host reboot or user logout.
  - The typed (non-dev) lifecycle SDK surface; that follows graduation.
  - Other Linux backends (LXC).

## Proposed behavior

A container has one long-lived network namespace shared by its commands. A
background **holder** owns that network namespace and acts as PID 1 in a
container PID namespace. Each command runs in its own Bubblewrap sandbox and
joins the container namespaces before creating its own inner PID namespace.

- **Provision:** takes a new development request
  `{ version, phase: "provision", containment: "bubblewrap" }`, plus optional
  `filesystem`, `network`, `runtimeConfig` and `telemetry`. MXC checks the
  requested settings using the same rules it applies to a regular Bubblewrap
  command, then saves them in a new container record. Returns
  `sandboxId: "bwrap:<token>"`. Nothing runs yet.
- **Start:** launches the holder, which creates the container's network and
  PID namespaces and applies the saved network policy once. See
  [Design](#design-and-security).
- **Exec:** runs one command (command line, environment, working directory,
  timeout) in a new Bubblewrap sandbox that joins the holder's network and PID
  namespaces and uses the saved filesystem policy. Bubblewrap creates a
  separate inner PID namespace for the command's workload. Commands in the
  same container share `localhost`.
- **Stop:** asks the holder to stop accepting execs, terminate active commands,
  reap orphaned commands, and exit. The caller waits until the container PID
  namespace has no remaining processes before reporting success. If commands
  cannot be stopped and reaped before the timeout, stop returns `backend_error`
  and retains the record so cleanup can be retried. The record stays after a
  successful stop, so the container can be started again.
- **Deprovision:** stops the container if it is running, then deletes its
  record. The `sandboxId` can't be used afterwards.

**Errors and edge cases**

| Situation | Result |
| --- | --- |
| Experimental opt-in missing | Every operation fails with `backend_unavailable` |
| Unsupported policy | Provision fails with `policy_validation`, before any record is created |
| Missing host prerequisites or network setup failure | Provision or start fails, depending on when the prerequisite is checked; startup/setup errors fail at start |
| Exec includes `network` or `runtimeConfig.networkProxy` | `policy_validation` (network policy is fixed at provision) |
| Exec before start, or after deprovision | `backend_error` |
| Start on a running container | `backend_error` |
| Start after the holder died on its own | Cleans up and starts a new holder |
| Stop on a stopped container | Succeeds and does nothing |
| Stop cannot confirm all execs exited and were reaped before timeout | `backend_error`; record remains for retry |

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
- Between calls, MXC persists only a small per-container record (policy,
  proxy address, holder PID and identity) in a user-private state directory;
  see [Resource ownership](#resource-ownership-and-failure-recovery).
- Create-and-run is unchanged and does not use the lifecycle. Its behavior is
  equivalent to provision + start + one exec + stop + deprovision, except that
  one-shot cleanup is tied to the single command.

## Backend applicability and availability

| Backend | Planned support | Host requirements and when they're checked | What the probe reports |
| --- | --- | --- | --- |
| Bubblewrap | Yes | Linux with unprivileged user namespaces; non-root caller and non-setuid `bwrap` (checked at provision). `unshare` and `ip`, plus `slirp4netns` when egress or a proxy is allowed (checked at start). | Unchanged. It reports whether Bubblewrap is available, not whether the lifecycle will work; lifecycle operations perform the additional checks. |
| IsolationSession, WSLC, Windows Sandbox, MicroVM, W365 Agents | Not applicable; they already support the lifecycle | Unchanged | Unchanged |
| LXC, Seatbelt, process container, Hyperlight, VM, Nanvix | No; out of scope for #1904 | Not applicable | Unchanged |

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
  directory, the network holder, and joining its namespaces.
- `bubblewrap/common/state_aware.rs` (new): `StatefulSandboxBackend` for Bubblewrap.
- `bwrap_runner.rs` / `bwrap_command.rs`: a joined-network spawn path that
  enters the holder's namespaces and runs `bwrap` without `--unshare-net`.
- `proxy_network.rs`: lets the holder, rather than each run, own the firewall
  and `slirp4netns`.
- `mxc_contract` / `mxc_common` / `mxc_engine`: the new root, binding,
  `bwrap` id prefix, dispatch and experimental gate.

```mermaid
sequenceDiagram
    participant C as Caller
    participant M as MXC
    participant H as Holder (userns + netns + PID 1)
    participant B as bwrap (per exec)
    C->>M: provision {containment: bubblewrap, policy}
    M-->>C: sandboxId bwrap:<token>
    C->>M: start
    M->>H: create user+net+PID namespaces, apply firewall (+ slirp4netns)
    C->>M: exec "npm run dev"
    M->>B: join container namespaces → bwrap (own PID/mount/userns)
    C->>M: exec "curl 127.0.0.1:3000"
    M->>B: join container namespaces → bwrap
    B-->>C: 200
    C->>M: stop / deprovision
    M->>H: stop admission, terminate/reap execs, exit
    H-->>M: shutdown complete
    M->>M: confirm PID namespace is empty
```

- **Isolation and trust:** Yes, they change in one bounded way. Commands in
  the same container share a network namespace, and so loopback, listening
  sockets and firewall. Their Bubblewrap workloads retain separate inner PID,
  mount and IPC namespaces. Enforcement:
  - The holder creates the user, network and PID namespaces; it is PID 1 in
    the container PID namespace. It installs the firewall before any exec.
  - Each exec joins the holder's user, network and PID namespaces before
    launching Bubblewrap. Bubblewrap then creates the workload's own nested PID
    namespace and user namespace. The workload has no capabilities in the
    holder's namespaces, so it cannot change the firewall or routes.
  - An admission gate serializes new execs with stop. Stop closes the gate,
    terminates active commands and waits for command owners to reap their
    children; the holder reaps commands orphaned when an MXC process exits.
    Stop reports success only once the container PID namespace is empty. If it
    cannot confirm that before its timeout, it returns an error and retains
    the record for retry.
  - Separate containers have separate namespaces and cannot reach each other.
    The host cannot reach a container's loopback.
  - Root callers and setuid `bwrap` are refused: neither can join a
    user-owned namespace without widening privilege.
  - The state directory is user-private (`$XDG_RUNTIME_DIR/mxc-bwrap`, else
    `$TMPDIR/mxc-bwrap-<uid>` created `0700`). The record's holder identity is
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
| Start | Holder process (detached session, PID 1 in the container PID namespace), its user+net+PID namespaces, firewall rules, `slirp4netns` when used | Stop or deprovision |
| Exec | One `bwrap` process tree in the holder's namespaces, with a separate inner PID namespace for the workload | Command exit, kill, timeout, or stop |

- **Partial failure:**
  - If provision fails after creating the directory, MXC removes it.
  - If start fails after launching the holder, MXC kills the holder and does
    not record it.
  - The holder controls exec admission and is PID 1 in the container PID
    namespace. On stop it terminates active commands, reaps orphaned commands,
    and exits. Command-owning MXC processes reap their own execs. Stop waits
    until no process remains in the container PID namespace; on timeout it
    returns `backend_error` and preserves the record for retry.
  - Exec failures leave the container running and usable.
- **Caller or MXC exit:** the holder is detached and keeps running until stop or
  deprovision, so a later MXC process can keep using the container. Each
  exec's `bwrap` dies with its MXC parent (`--die-with-parent`). If an exec is
  orphaned, the holder (PID 1 in the container PID namespace) adopts and
  reaps it. If the holder exits unexpectedly, the kernel terminates remaining
  processes in that PID namespace.
- **Holder dies on its own:** exec fails with `backend_error`; start cleans up
  and creates a fresh network.
- **Cleanup failure:** stop/deprovision return `backend_error` with the cause.
  The holder PID and state path stay in the record, and both operations can
  be retried. Manual cleanup: kill the holder PID from the record and delete
  `…/mxc-bwrap/<token>`. Logout clears `$XDG_RUNTIME_DIR`; the holder
  then has no record and must be killed by PID.
- **Next container after failed cleanup:** unaffected. Each container has a
  random token, its own directory and its own namespaces, and leftover holders
  hold no shared resource.
- **Leaked holders:** if the caller never calls stop, the holder stays until
  killed or logout. See [Open questions](#open-questions).

## Acceptance criteria and validation plan

| Scenario | Assertion | Test |
| --- | --- | --- |
| Shared loopback | Server from exec 1 returns HTTP 200 to exec 2 | `tests/bubblewrap_lifecycle.rs` |
| Isolation between containers | A second container cannot connect | Same test |
| Host isolation | The host cannot connect to the container's loopback | Same test |
| Deprovisioned id | Start after deprovision fails | Same test |
| Proxy mode | Exec sees proxy env, reaches the proxy; direct egress times out | Proposed: extend the Bubblewrap proxy-networking suite |
| Firewall not changeable | Workload `ip route`/`iptables` changes fail; policy still enforced | Proposed lifecycle case in `run_bwrap_capabilities_test.sh` |
| Policy fixed at provision | Exec with `network` or `networkProxy` → `policy_validation` | Proposed unit tests in `state_aware_binding` |
| Experimental gate | Any phase without opt-in → `backend_unavailable` | Proposed unit test in `mxc_engine` |
| Unsupported host | Root caller / setuid `bwrap` → rejected at provision | Proposed: root lane of the capabilities test |
| Lifecycle errors | Exec before start, double start, double stop, holder killed externally then start | Proposed additions to the lifecycle test |
| Stop ends and reaps execs | Start a long-running exec, then stop from another MXC process; stop succeeds only after the exec has ended and its process is reaped | Proposed lifecycle test, run in the Linux job in `Build.Linux.Job.yml` |
| Stop after exec owner exits | Start an exec, exit the MXC process that launched it, then stop from another process; verify no exec processes remain and stop completes | Proposed lifecycle test, run in the Linux job in `Build.Linux.Job.yml` |
| Cleanup retry and isolation | Inject cleanup failure for container A; while A's record/resources remain, provision and start container B and verify B works and is isolated from A; retry A's stop and verify it succeeds | Proposed lifecycle test, run in the Linux job in `Build.Linux.Job.yml` |
| PTY | `spawnInContainerWithPty` runs an interactive shell joined to the network | Proposed: extend Bubblewrap PTY tests |
| Dev schema | Generated schema matches checked-in schema | Existing schema check |

- **CI:** the lifecycle test needs unprivileged user namespaces, `bwrap` and
  `python3`. It will run in the `linux` job alongside the existing Bubblewrap
  streaming/PTY tests, and on the Bubblewrap scheduled-validation hosts.
- **CI checks removed:** No.
- **Not testable in CI:** logout clearing `$XDG_RUNTIME_DIR` (covered by
  manual validation).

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
